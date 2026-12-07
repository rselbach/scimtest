//! Pure-Rust localhost-only read-only LDAPv3 facade over live SQLite directories.
//!
//! Security invariants:
//! - Always binds strictly to `127.0.0.1:<port>` (never exposed to non-loopback or public tunnel).
//! - Strictly read-only: Bind, Search, Unbind, and Extended WhoAmI only. Any write operation
//!   returns LDAP result code 53 (`unwillingToPerform`).

use std::{
    collections::VecDeque,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

use crate::{Error, Store, model::Directory};

const OID_WHOAMI: &str = "1.3.6.1.4.1.4203.1.11.3";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LdapEntry {
    pub dn: String,
    pub attributes: Vec<(String, Vec<String>)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LdapQueryLog {
    pub timestamp: String,
    pub op: String,
    pub base_dn: String,
    pub filter: String,
    pub entries_returned: usize,
    pub result_code: u8,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LdapStatus {
    pub running: bool,
    pub port: u16,
    pub env_id: String,
    pub env_slug: String,
    pub base_dn: String,
    pub bind_dn: String,
    pub query_log: Vec<LdapQueryLog>,
}

struct RunningInstance {
    port: u16,
    env_id: String,
    env_slug: String,
    base_dn: String,
    bind_dn: String,
    cancel: CancellationToken,
}

struct LdapInner {
    running: Option<RunningInstance>,
    logs: VecDeque<LdapQueryLog>,
}

#[derive(Clone)]
pub struct LdapService(Arc<Mutex<LdapInner>>);

impl Default for LdapService {
    fn default() -> Self {
        Self::new()
    }
}

impl LdapService {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(LdapInner {
            running: None,
            logs: VecDeque::new(),
        })))
    }

    pub fn base_dn_for_slug(slug: &str) -> String {
        let clean: String = slug
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let dc = if clean.is_empty() { "default" } else { &clean };
        format!("dc={dc},dc=scimtest,dc=local")
    }

    pub fn start(
        &self,
        store: Store,
        env_id: String,
        port: u16,
        bind_password: String,
        runtime: &tokio::runtime::Handle,
    ) -> Result<LdapStatus, Error> {
        let dir = store.directory(&env_id)?;
        let env_slug = dir.environment.slug.clone();
        let base_dn = Self::base_dn_for_slug(&env_slug);
        let bind_dn = format!("cn=admin,{base_dn}");

        // Stop any existing listener cleanly first
        self.stop();

        let std_listener =
            std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).map_err(
                |err| {
                    Error::Validation(format!(
                        "Could not bind LDAPv3 listener on 127.0.0.1:{port}: {err}"
                    ))
                },
            )?;
        std_listener
            .set_nonblocking(true)
            .map_err(|err| Error::Validation(format!("LDAP listener setup failed: {err}")))?;
        let actual_port = std_listener
            .local_addr()
            .map_err(|err| Error::Validation(format!("LDAP local_addr failed: {err}")))?
            .port();

        let cancel = CancellationToken::new();
        {
            let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.running = Some(RunningInstance {
                port: actual_port,
                env_id: env_id.clone(),
                env_slug: env_slug.clone(),
                base_dn: base_dn.clone(),
                bind_dn: bind_dn.clone(),
                cancel: cancel.clone(),
            });
        }

        let service = self.clone();
        let base_dn_task = base_dn.clone();
        let bind_dn_task = bind_dn.clone();
        let _entered = runtime.enter();
        let listener = TcpListener::from_std(std_listener)
            .map_err(|err| Error::Validation(format!("Tokio LDAP listener error: {err}")))?;

        runtime.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let svc = service.clone();
                                let st = store.clone();
                                let eid = env_id.clone();
                                let bdn = base_dn_task.clone();
                                let adm = bind_dn_task.clone();
                                let pwd = bind_password.clone();
                                let c = cancel.clone();
                                tokio::spawn(async move {
                                    let _ = handle_connection(stream, svc, st, eid, bdn, adm, pwd, c).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(self.status())
    }

    pub fn stop(&self) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inst) = guard.running.take() {
            inst.cancel.cancel();
        }
    }

    pub fn status(&self) -> LdapStatus {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let query_log: Vec<LdapQueryLog> = guard.logs.iter().cloned().collect();
        match &guard.running {
            Some(inst) => LdapStatus {
                running: true,
                port: inst.port,
                env_id: inst.env_id.clone(),
                env_slug: inst.env_slug.clone(),
                base_dn: inst.base_dn.clone(),
                bind_dn: inst.bind_dn.clone(),
                query_log,
            },
            None => LdapStatus {
                running: false,
                query_log,
                ..Default::default()
            },
        }
    }

    pub fn clear_logs(&self) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.logs.clear();
    }

    fn log_query(&self, op: &str, base_dn: &str, filter: &str, entries: usize, code: u8) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.logs.push_front(LdapQueryLog {
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            op: op.to_owned(),
            base_dn: base_dn.to_owned(),
            filter: filter.to_owned(),
            entries_returned: entries,
            result_code: code,
        });
        while guard.logs.len() > 100 {
            guard.logs.pop_back();
        }
    }

    /// Projects the live SQLite directory into LDAP DIT entries for search or UI browsing.
    pub fn project_dit(dir: &Directory) -> Vec<LdapEntry> {
        let base_dn = Self::base_dn_for_slug(&dir.environment.slug);
        let users_ou = format!("ou=users,{base_dn}");
        let groups_ou = format!("ou=groups,{base_dn}");
        let dc_val = dir.environment.slug.clone();

        let mut entries = vec![
            LdapEntry {
                dn: base_dn.clone(),
                attributes: vec![
                    ("objectClass".into(), vec!["top".into(), "domain".into()]),
                    ("dc".into(), vec![dc_val]),
                ],
            },
            LdapEntry {
                dn: users_ou.clone(),
                attributes: vec![
                    (
                        "objectClass".into(),
                        vec!["top".into(), "organizationalUnit".into()],
                    ),
                    ("ou".into(), vec!["users".into()]),
                ],
            },
            LdapEntry {
                dn: groups_ou.clone(),
                attributes: vec![
                    (
                        "objectClass".into(),
                        vec!["top".into(), "organizationalUnit".into()],
                    ),
                    ("ou".into(), vec!["groups".into()]),
                ],
            },
        ];

        // Map user_id -> DN and group memberships
        let mut user_dn_by_id = std::collections::HashMap::new();
        for user in dir.users.iter().filter(|u| !u.deleted) {
            let uid = if !user.fields.username.trim().is_empty() {
                user.fields.username.trim().to_owned()
            } else {
                user.fields
                    .email
                    .split('@')
                    .next()
                    .unwrap_or(&user.id)
                    .to_owned()
            };
            let dn = format!("uid={},ou=users,{base_dn}", escape_dn(&uid));
            user_dn_by_id.insert(user.id.clone(), (uid, dn));
        }

        let mut group_dns_for_user: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for group in dir.groups.iter().filter(|g| !g.deleted) {
            let gdn = format!(
                "cn={},ou=groups,{base_dn}",
                escape_dn(&group.fields.display_name)
            );
            for mid in &group.fields.member_ids {
                group_dns_for_user
                    .entry(mid.clone())
                    .or_default()
                    .push(gdn.clone());
            }
        }

        for user in dir.users.iter().filter(|u| !u.deleted) {
            let Some((uid, dn)) = user_dn_by_id.get(&user.id) else {
                continue;
            };
            let cn = format!("{} {}", user.fields.given_name, user.fields.family_name)
                .trim()
                .to_owned();
            let uac = if user.fields.active { "512" } else { "514" };
            let mut attrs = vec![
                (
                    "objectClass".into(),
                    vec![
                        "top".into(),
                        "person".into(),
                        "organizationalPerson".into(),
                        "inetOrgPerson".into(),
                        "user".into(),
                    ],
                ),
                ("uid".into(), vec![uid.clone()]),
                ("sAMAccountName".into(), vec![uid.clone()]),
                (
                    "cn".into(),
                    vec![if cn.is_empty() { uid.clone() } else { cn }],
                ),
                ("givenName".into(), vec![user.fields.given_name.clone()]),
                ("sn".into(), vec![user.fields.family_name.clone()]),
                ("mail".into(), vec![user.fields.email.clone()]),
                ("userPrincipalName".into(), vec![user.fields.email.clone()]),
                ("userAccountControl".into(), vec![uac.into()]),
            ];
            if !user.fields.department.is_empty() {
                attrs.push(("department".into(), vec![user.fields.department.clone()]));
            }
            if !user.fields.employee_number.is_empty() {
                attrs.push((
                    "employeeNumber".into(),
                    vec![user.fields.employee_number.clone()],
                ));
            }
            if !user.fields.organization.is_empty() {
                attrs.push(("o".into(), vec![user.fields.organization.clone()]));
            }
            if let Some(member_of) = group_dns_for_user.get(&user.id)
                && !member_of.is_empty()
            {
                attrs.push(("memberOf".into(), member_of.clone()));
            }
            entries.push(LdapEntry {
                dn: dn.clone(),
                attributes: attrs,
            });
        }

        for group in dir.groups.iter().filter(|g| !g.deleted) {
            let gdn = format!(
                "cn={},ou=groups,{base_dn}",
                escape_dn(&group.fields.display_name)
            );
            let members: Vec<String> = group
                .fields
                .member_ids
                .iter()
                .filter_map(|mid| user_dn_by_id.get(mid).map(|(_, dn)| dn.clone()))
                .collect();
            let mut attrs = vec![
                (
                    "objectClass".into(),
                    vec!["top".into(), "groupOfNames".into(), "group".into()],
                ),
                ("cn".into(), vec![group.fields.display_name.clone()]),
                (
                    "displayName".into(),
                    vec![group.fields.display_name.clone()],
                ),
            ];
            if !members.is_empty() {
                attrs.push(("member".into(), members));
            }
            entries.push(LdapEntry {
                dn: gdn,
                attributes: attrs,
            });
        }

        entries
    }
}

fn escape_dn(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace(',', "\\,")
        .replace('+', "\\+")
        .replace('=', "\\=")
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut stream: TcpStream,
    service: LdapService,
    store: Store,
    env_id: String,
    base_dn: String,
    admin_dn: String,
    bind_password: String,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    let mut bound_dn = String::new();
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    loop {
        let n = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = stream.read(&mut chunk) => res?,
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 2 << 20 {
            return Ok(());
        }

        while let Some((msg_bytes, consumed)) = extract_ber_element(&buf) {
            let msg_owned = msg_bytes.to_vec();
            buf.drain(0..consumed);
            let Ok((msg_id, op_tag, op_body)) = parse_ldap_message(&msg_owned) else {
                return Ok(());
            };

            match op_tag {
                // BindRequest (APPLICATION 0)
                0x60 => {
                    let (dn, pwd) = parse_bind_request(op_body);
                    let ok = if dn.is_empty() {
                        // Anonymous bind always allowed for read-only testing
                        bound_dn.clear();
                        true
                    } else if !bind_password.is_empty() {
                        if pwd == bind_password {
                            bound_dn = dn.clone();
                            true
                        } else {
                            false
                        }
                    } else {
                        // No bind password configured: accept admin DN or any active user DN/email
                        let valid_user = store.directory(&env_id).ok().is_some_and(|dir| {
                            dn.eq_ignore_ascii_case(&admin_dn)
                                || dir.users.iter().any(|u| {
                                    !u.deleted
                                        && u.fields.active
                                        && (u.fields.email.eq_ignore_ascii_case(&dn)
                                            || dn.to_ascii_lowercase().contains(&format!(
                                                "uid={}",
                                                u.fields.username.to_ascii_lowercase()
                                            )))
                                })
                        });
                        if valid_user {
                            bound_dn = dn.clone();
                        }
                        valid_user
                    };
                    let (code, diag) = if ok {
                        (0u8, "")
                    } else {
                        (49u8, "Invalid credentials")
                    };
                    service.log_query("BIND", &dn, "", 0, code);
                    let resp = encode_ldap_result(msg_id, 0x61, code, "", diag);
                    stream.write_all(&resp).await?;
                }
                // UnbindRequest (APPLICATION 2)
                0x42 => {
                    service.log_query("UNBIND", &bound_dn, "", 0, 0);
                    return Ok(());
                }
                // SearchRequest (APPLICATION 3)
                0x63 => {
                    let Some(req) = parse_search_request(op_body) else {
                        let resp = encode_ldap_result(msg_id, 0x65, 2, "", "Malformed search");
                        stream.write_all(&resp).await?;
                        continue;
                    };
                    let filter_str = req.filter.describe();
                    let matched: Vec<LdapEntry> = if req.base_dn.is_empty() && req.scope == 0 {
                        vec![LdapEntry {
                            dn: String::new(),
                            attributes: vec![
                                ("supportedLDAPVersion".into(), vec!["3".into()]),
                                ("namingContexts".into(), vec![base_dn.clone()]),
                                ("supportedExtension".into(), vec![OID_WHOAMI.into()]),
                                ("vendorName".into(), vec!["scimtest".into()]),
                            ],
                        }]
                    } else if let Ok(dir) = store.directory(&env_id) {
                        LdapService::project_dit(&dir)
                            .into_iter()
                            .filter(|entry| {
                                matches_scope(&entry.dn, &req.base_dn, req.scope)
                                    && req.filter.matches(entry)
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };

                    let mut response_wire = Vec::new();
                    for entry in &matched {
                        response_wire
                            .extend_from_slice(&encode_search_entry(msg_id, entry, &req.attrs));
                    }
                    response_wire.extend_from_slice(&encode_ldap_result(msg_id, 0x65, 0, "", ""));
                    stream.write_all(&response_wire).await?;
                    service.log_query("SEARCH", &req.base_dn, &filter_str, matched.len(), 0);
                }
                // ExtendedRequest (APPLICATION 23) — WhoAmI
                0x77 => {
                    let oid = parse_extended_oid(op_body).unwrap_or_default();
                    if oid == OID_WHOAMI {
                        let authz = if bound_dn.is_empty() {
                            String::new()
                        } else {
                            format!("dn:{bound_dn}")
                        };
                        let resp = encode_extended_response(msg_id, 0, "", &authz);
                        service.log_query("WHOAMI", &bound_dn, &oid, 0, 0);
                        stream.write_all(&resp).await?;
                    } else {
                        let resp =
                            encode_extended_response(msg_id, 2, "Unsupported extended OID", "");
                        stream.write_all(&resp).await?;
                    }
                }
                // Any write operation (Modify 0x66, Add 0x68, Del 0x4A, ModDN 0x6C) -> 53 unwillingToPerform
                0x66 | 0x68 | 0x4A | 0x6C => {
                    let resp_tag = match op_tag {
                        0x66 => 0x67,
                        0x68 => 0x69,
                        0x4A => 0x6B,
                        _ => 0x6D,
                    };
                    service.log_query("WRITE_REJECTED", &base_dn, "", 0, 53);
                    let resp = encode_ldap_result(
                        msg_id,
                        resp_tag,
                        53,
                        "",
                        "scimtest LDAPv3 facade is strictly read-only",
                    );
                    stream.write_all(&resp).await?;
                }
                _ => {
                    let resp = encode_ldap_result(msg_id, 0x65, 53, "", "Unsupported LDAP op");
                    stream.write_all(&resp).await?;
                }
            }
        }
    }
}

fn matches_scope(entry_dn: &str, base_dn: &str, scope: u8) -> bool {
    let e = entry_dn.to_ascii_lowercase();
    let b = base_dn.to_ascii_lowercase();
    if b.is_empty() {
        return true;
    }
    match scope {
        0 => e == b, // baseObject
        1 => {
            // singleLevel
            if let Some(prefix) = e.strip_suffix(&format!(",{b}")) {
                !prefix.is_empty() && !prefix.contains(',')
            } else {
                false
            }
        }
        _ => e == b || e.ends_with(&format!(",{b}")), // wholeSubtree
    }
}

// ---------- Minimal RFC 4511 BER Codec ----------

fn extract_ber_element(data: &[u8]) -> Option<(&[u8], usize)> {
    if data.len() < 2 {
        return None;
    }
    let (len, header_len) = decode_ber_length(&data[1..])?;
    let total = 1 + header_len + len;
    if data.len() < total {
        return None;
    }
    Some((&data[..total], total))
}

fn decode_ber_length(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || data.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for &b in &data[1..1 + count] {
        len = (len << 8) | (b as usize);
    }
    Some((len, 1 + count))
}

fn decode_ber_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let (len, hdr) = decode_ber_length(&data[1..])?;
    let start = 1 + hdr;
    let end = start + len;
    if data.len() < end {
        return None;
    }
    Some((tag, &data[start..end], &data[end..]))
}

fn decode_ber_int(bytes: &[u8]) -> i64 {
    let mut val = 0i64;
    for &b in bytes {
        val = (val << 8) | i64::from(b);
    }
    val
}

fn parse_ldap_message(raw: &[u8]) -> Result<(i64, u8, &[u8]), ()> {
    let (tag, body, _) = decode_ber_tlv(raw).ok_or(())?;
    if tag != 0x30 {
        return Err(());
    }
    let (id_tag, id_val, rest) = decode_ber_tlv(body).ok_or(())?;
    if id_tag != 0x02 {
        return Err(());
    }
    let msg_id = decode_ber_int(id_val);
    let (op_tag, op_body, _) = decode_ber_tlv(rest).ok_or(())?;
    Ok((msg_id, op_tag, op_body))
}

fn parse_bind_request(body: &[u8]) -> (String, String) {
    let Some((_, _, rest)) = decode_ber_tlv(body) else {
        return (String::new(), String::new());
    }; // version
    let Some((_, dn_bytes, rest)) = decode_ber_tlv(rest) else {
        return (String::new(), String::new());
    };
    let dn = String::from_utf8_lossy(dn_bytes).into_owned();
    let pwd = decode_ber_tlv(rest)
        .filter(|(tag, _, _)| *tag == 0x80)
        .map(|(_, bytes, _)| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default();
    (dn, pwd)
}

fn parse_extended_oid(body: &[u8]) -> Option<String> {
    let (tag, bytes, _) = decode_ber_tlv(body)?;
    if tag == 0x80 {
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        None
    }
}

#[derive(Debug)]
enum LdapFilter {
    And(Vec<LdapFilter>),
    Or(Vec<LdapFilter>),
    Not(Box<LdapFilter>),
    Present(String),
    Eq(String, String),
    Substrings {
        attr: String,
        initial: Option<String>,
        any: Vec<String>,
        final_part: Option<String>,
    },
    MatchAll,
}

impl LdapFilter {
    fn matches(&self, entry: &LdapEntry) -> bool {
        match self {
            Self::MatchAll => true,
            Self::And(subs) => subs.iter().all(|f| f.matches(entry)),
            Self::Or(subs) => subs.iter().any(|f| f.matches(entry)),
            Self::Not(inner) => !inner.matches(entry),
            Self::Present(attr) => entry
                .attributes
                .iter()
                .any(|(k, vals)| k.eq_ignore_ascii_case(attr) && !vals.is_empty()),
            Self::Eq(attr, val) => entry.attributes.iter().any(|(k, vals)| {
                k.eq_ignore_ascii_case(attr) && vals.iter().any(|v| v.eq_ignore_ascii_case(val))
            }),
            Self::Substrings {
                attr,
                initial,
                any,
                final_part,
            } => entry.attributes.iter().any(|(k, vals)| {
                if !k.eq_ignore_ascii_case(attr) {
                    return false;
                }
                vals.iter().any(|v| {
                    let lower = v.to_ascii_lowercase();
                    if let Some(init) = initial
                        && !lower.starts_with(&init.to_ascii_lowercase())
                    {
                        return false;
                    }
                    if let Some(fin) = final_part
                        && !lower.ends_with(&fin.to_ascii_lowercase())
                    {
                        return false;
                    }
                    any.iter()
                        .all(|mid| lower.contains(&mid.to_ascii_lowercase()))
                })
            }),
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::MatchAll => "(objectClass=*)".into(),
            Self::And(subs) => {
                format!("(&{})", subs.iter().map(Self::describe).collect::<String>())
            }
            Self::Or(subs) => format!("(|{})", subs.iter().map(Self::describe).collect::<String>()),
            Self::Not(inner) => format!("(!{})", inner.describe()),
            Self::Present(a) => format!("({a}=*)"),
            Self::Eq(a, v) => format!("({a}={v})"),
            Self::Substrings {
                attr,
                initial,
                any,
                final_part,
            } => format!(
                "({attr}={}*{}*{})",
                initial.as_deref().unwrap_or(""),
                any.join("*"),
                final_part.as_deref().unwrap_or("")
            ),
        }
    }
}

struct SearchReq {
    base_dn: String,
    scope: u8,
    filter: LdapFilter,
    attrs: Vec<String>,
}

fn parse_search_request(body: &[u8]) -> Option<SearchReq> {
    let (_, base_bytes, rest) = decode_ber_tlv(body)?;
    let base_dn = String::from_utf8_lossy(base_bytes).into_owned();
    let (_, scope_bytes, rest) = decode_ber_tlv(rest)?;
    let scope = scope_bytes.first().copied().unwrap_or(2);
    let (_, _, rest) = decode_ber_tlv(rest)?; // derefAliases
    let (_, _, rest) = decode_ber_tlv(rest)?; // sizeLimit
    let (_, _, rest) = decode_ber_tlv(rest)?; // timeLimit
    let (_, _, rest) = decode_ber_tlv(rest)?; // typesOnly
    let (ftag, fbody, rest) = decode_ber_tlv(rest)?;
    let filter = parse_filter(ftag, fbody);
    let mut attrs = Vec::new();
    if let Some((0x30, mut attr_list, _)) = decode_ber_tlv(rest) {
        while let Some((_, a_bytes, next)) = decode_ber_tlv(attr_list) {
            attrs.push(String::from_utf8_lossy(a_bytes).into_owned());
            attr_list = next;
        }
    }
    Some(SearchReq {
        base_dn,
        scope,
        filter,
        attrs,
    })
}

fn parse_filter(tag: u8, body: &[u8]) -> LdapFilter {
    match tag {
        // AND / OR
        0xA0 | 0xA1 => {
            let mut items = Vec::new();
            let mut rem = body;
            while let Some((t, b, next)) = decode_ber_tlv(rem) {
                items.push(parse_filter(t, b));
                rem = next;
            }
            if tag == 0xA0 {
                LdapFilter::And(items)
            } else {
                LdapFilter::Or(items)
            }
        }
        // NOT
        0xA2 => {
            if let Some((t, b, _)) = decode_ber_tlv(body) {
                LdapFilter::Not(Box::new(parse_filter(t, b)))
            } else {
                LdapFilter::MatchAll
            }
        }
        // equalityMatch
        0xA3 => {
            if let Some((_, a, rest)) = decode_ber_tlv(body)
                && let Some((_, v, _)) = decode_ber_tlv(rest)
            {
                LdapFilter::Eq(
                    String::from_utf8_lossy(a).into_owned(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            } else {
                LdapFilter::MatchAll
            }
        }
        // substrings
        0xA4 => {
            if let Some((_, a, rest)) = decode_ber_tlv(body)
                && let Some((_, mut seq, _)) = decode_ber_tlv(rest)
            {
                let mut initial = None;
                let mut any = Vec::new();
                let mut final_part = None;
                while let Some((st, sb, next)) = decode_ber_tlv(seq) {
                    let s = String::from_utf8_lossy(sb).into_owned();
                    match st {
                        0x80 => initial = Some(s),
                        0x81 => any.push(s),
                        0x82 => final_part = Some(s),
                        _ => {}
                    }
                    seq = next;
                }
                LdapFilter::Substrings {
                    attr: String::from_utf8_lossy(a).into_owned(),
                    initial,
                    any,
                    final_part,
                }
            } else {
                LdapFilter::MatchAll
            }
        }
        // present
        0x87 => LdapFilter::Present(String::from_utf8_lossy(body).into_owned()),
        // extensibleMatch (e.g. memberOf:1.2.840.113556.1.4.1941:=cn=...)
        0xA9 => {
            let mut attr = String::new();
            let mut val = String::new();
            let mut rem = body;
            while let Some((t, b, next)) = decode_ber_tlv(rem) {
                match t {
                    0x82 => attr = String::from_utf8_lossy(b).into_owned(),
                    0x83 => val = String::from_utf8_lossy(b).into_owned(),
                    _ => {}
                }
                rem = next;
            }
            if !attr.is_empty() && !val.is_empty() {
                LdapFilter::Eq(attr, val)
            } else {
                LdapFilter::MatchAll
            }
        }
        _ => LdapFilter::MatchAll,
    }
}

fn encode_ber_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(tag);
    let len = payload.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(payload);
    out
}

fn encode_ber_int(tag: u8, value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 && bytes[start] == 0 && (bytes[start + 1] & 0x80 == 0) {
        start += 1;
    }
    encode_ber_tlv(tag, &bytes[start..])
}

fn encode_ldap_message(msg_id: i64, op: &[u8]) -> Vec<u8> {
    let mut body = encode_ber_int(0x02, msg_id);
    body.extend_from_slice(op);
    encode_ber_tlv(0x30, &body)
}

fn encode_ldap_result(
    msg_id: i64,
    resp_tag: u8,
    result_code: u8,
    matched_dn: &str,
    diagnostic: &str,
) -> Vec<u8> {
    let mut payload = encode_ber_int(0x0A, i64::from(result_code));
    payload.extend_from_slice(&encode_ber_tlv(0x04, matched_dn.as_bytes()));
    payload.extend_from_slice(&encode_ber_tlv(0x04, diagnostic.as_bytes()));
    let op = encode_ber_tlv(resp_tag, &payload);
    encode_ldap_message(msg_id, &op)
}

fn encode_extended_response(
    msg_id: i64,
    result_code: u8,
    diagnostic: &str,
    response_value: &str,
) -> Vec<u8> {
    let mut payload = encode_ber_int(0x0A, i64::from(result_code));
    payload.extend_from_slice(&encode_ber_tlv(0x04, b""));
    payload.extend_from_slice(&encode_ber_tlv(0x04, diagnostic.as_bytes()));
    if !response_value.is_empty() {
        payload.extend_from_slice(&encode_ber_tlv(0x8B, response_value.as_bytes()));
    }
    let op = encode_ber_tlv(0x78, &payload);
    encode_ldap_message(msg_id, &op)
}

fn encode_search_entry(msg_id: i64, entry: &LdapEntry, requested_attrs: &[String]) -> Vec<u8> {
    let mut attrs_buf = Vec::new();
    let filter_attrs =
        !requested_attrs.is_empty() && !requested_attrs.iter().any(|a| a == "*" || a == "+");
    for (name, values) in &entry.attributes {
        if filter_attrs
            && !requested_attrs
                .iter()
                .any(|req| req.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let mut vals_set = Vec::new();
        for v in values {
            vals_set.extend_from_slice(&encode_ber_tlv(0x04, v.as_bytes()));
        }
        let mut partial = encode_ber_tlv(0x04, name.as_bytes());
        partial.extend_from_slice(&encode_ber_tlv(0x31, &vals_set));
        attrs_buf.extend_from_slice(&encode_ber_tlv(0x30, &partial));
    }
    let mut body = encode_ber_tlv(0x04, entry.dn.as_bytes());
    body.extend_from_slice(&encode_ber_tlv(0x30, &attrs_buf));
    let op = encode_ber_tlv(0x64, &body);
    encode_ldap_message(msg_id, &op)
}

/// Client-side test helper for building BER-encoded LDAP requests (Bind & Search).
pub mod client_wire {
    use super::*;

    pub fn bind_request(msg_id: i64, dn: &str, password: &str) -> Vec<u8> {
        let mut body = encode_ber_int(0x02, 3);
        body.extend_from_slice(&encode_ber_tlv(0x04, dn.as_bytes()));
        body.extend_from_slice(&encode_ber_tlv(0x80, password.as_bytes()));
        encode_ldap_message(msg_id, &encode_ber_tlv(0x60, &body))
    }

    pub fn search_eq(msg_id: i64, base_dn: &str, scope: u8, attr: &str, val: &str) -> Vec<u8> {
        let mut body = encode_ber_tlv(0x04, base_dn.as_bytes());
        body.extend_from_slice(&encode_ber_int(0x0A, i64::from(scope)));
        body.extend_from_slice(&encode_ber_int(0x0A, 0)); // deref never
        body.extend_from_slice(&encode_ber_int(0x02, 0)); // sizeLimit
        body.extend_from_slice(&encode_ber_int(0x02, 0)); // timeLimit
        body.extend_from_slice(&encode_ber_tlv(0x01, &[0])); // typesOnly=false
        let mut eq = encode_ber_tlv(0x04, attr.as_bytes());
        eq.extend_from_slice(&encode_ber_tlv(0x04, val.as_bytes()));
        body.extend_from_slice(&encode_ber_tlv(0xA3, &eq));
        body.extend_from_slice(&encode_ber_tlv(0x30, &[])); // all attrs
        encode_ldap_message(msg_id, &encode_ber_tlv(0x63, &body))
    }
}
