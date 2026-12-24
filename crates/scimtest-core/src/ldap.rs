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
            user_dn_by_id.insert(user.id.clone(), user_identity(user, &base_dn));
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

fn user_identity(user: &crate::model::User, base_dn: &str) -> (String, String) {
    let username = user.fields.username.trim();
    let uid = if username.is_empty() {
        user.fields.email.split('@').next().unwrap_or(&user.id)
    } else {
        username
    };
    (
        uid.to_owned(),
        format!("uid={},ou=users,{base_dn}", escape_dn(uid)),
    )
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
                    bound_dn.clear();
                    let bind = parse_bind_request(op_body);
                    let (dn, pwd) = bind.unwrap_or_default();
                    let (code, diag) = if bind.is_none() {
                        (2, "Malformed bind")
                    } else if dn.is_empty() && pwd.is_empty() {
                        (0, "")
                    } else if !dn.is_empty() && bind_password.is_empty() {
                        (
                            49,
                            "Bind password must be configured for authenticated binds",
                        )
                    } else if !dn.is_empty()
                        && crate::oidc::constant_equal(pwd, &bind_password)
                        && (dn.eq_ignore_ascii_case(&admin_dn)
                            || store.directory(&env_id).is_ok_and(|dir| {
                                dir.users.iter().any(|user| {
                                    !user.deleted
                                        && user.fields.active
                                        && (dn.eq_ignore_ascii_case(&user.fields.email)
                                            || dn.eq_ignore_ascii_case(
                                                &user_identity(user, &base_dn).1,
                                            ))
                                })
                            }))
                    {
                        bound_dn.push_str(dn);
                        (0, "")
                    } else {
                        (49, "Invalid credentials")
                    };
                    service.log_query("BIND", dn, "", 0, code);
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
                    let req = match parse_search_request(op_body) {
                        Ok(req) => req,
                        Err(err) => {
                            let (code, diag) = match err {
                                FilterError::TooComplex => {
                                    (53, "LDAP filter exceeds maximum complexity")
                                }
                                FilterError::Malformed => (2, "Malformed search"),
                            };
                            stream
                                .write_all(&encode_ldap_result(msg_id, 0x65, code, "", diag))
                                .await?;
                            continue;
                        }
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
    let total = 1usize.checked_add(header_len)?.checked_add(len)?;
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
    let start = 1usize.checked_add(hdr)?;
    let end = start.checked_add(len)?;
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

fn parse_bind_request(body: &[u8]) -> Option<(&str, &str)> {
    let (0x02, [3], rest) = decode_ber_tlv(body)? else {
        return None;
    };
    let (0x04, dn, rest) = decode_ber_tlv(rest)? else {
        return None;
    };
    let (0x80, password, []) = decode_ber_tlv(rest)? else {
        return None;
    };
    Some((
        std::str::from_utf8(dn).ok()?,
        std::str::from_utf8(password).ok()?,
    ))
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
}

impl LdapFilter {
    fn matches(&self, entry: &LdapEntry) -> bool {
        match self {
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

const MAX_FILTER_DEPTH: usize = 32;
const MAX_FILTER_NODES: usize = 256;

#[derive(Debug)]
enum FilterError {
    TooComplex,
    Malformed,
}

fn take_tlv<'a>(input: &mut &'a [u8], expected: u8) -> Result<&'a [u8], FilterError> {
    let (tag, body, rest) = decode_ber_tlv(input).ok_or(FilterError::Malformed)?;
    if tag != expected {
        return Err(FilterError::Malformed);
    }
    *input = rest;
    Ok(body)
}

fn ldap_text(bytes: &[u8]) -> Result<String, FilterError> {
    String::from_utf8(bytes.to_vec()).map_err(|_| FilterError::Malformed)
}

fn parse_search_request(mut body: &[u8]) -> Result<SearchReq, FilterError> {
    let base_dn = ldap_text(take_tlv(&mut body, 0x04)?)?;
    let &[scope @ 0..=2] = take_tlv(&mut body, 0x0a)? else {
        return Err(FilterError::Malformed);
    };
    take_tlv(&mut body, 0x0a)?; // derefAliases
    take_tlv(&mut body, 0x02)?; // sizeLimit
    take_tlv(&mut body, 0x02)?; // timeLimit
    take_tlv(&mut body, 0x01)?; // typesOnly
    let (tag, bytes, mut rest) = decode_ber_tlv(body).ok_or(FilterError::Malformed)?;
    let filter = parse_filter(tag, bytes, 1, &mut 0)?;
    let mut list = take_tlv(&mut rest, 0x30)?;
    if !rest.is_empty() {
        return Err(FilterError::Malformed);
    }
    let mut attrs = Vec::new();
    while !list.is_empty() {
        attrs.push(ldap_text(take_tlv(&mut list, 0x04)?)?);
    }
    Ok(SearchReq {
        base_dn,
        scope,
        filter,
        attrs,
    })
}

fn parse_filter(
    tag: u8,
    mut body: &[u8],
    depth: usize,
    nodes: &mut usize,
) -> Result<LdapFilter, FilterError> {
    use FilterError::{Malformed, TooComplex};
    if depth > MAX_FILTER_DEPTH || *nodes >= MAX_FILTER_NODES {
        return Err(TooComplex);
    }
    *nodes += 1;
    if body.is_empty() {
        return Err(Malformed);
    }
    let attribute = |bytes: &[u8]| {
        if bytes.is_empty() {
            return Err(Malformed);
        }
        ldap_text(bytes)
    };
    let filter = match tag {
        0xA0 | 0xA1 => {
            let mut items = Vec::new();
            while !body.is_empty() {
                let (tag, child, rest) = decode_ber_tlv(body).ok_or(Malformed)?;
                items.push(parse_filter(tag, child, depth + 1, nodes)?);
                body = rest;
            }
            if tag == 0xA0 {
                LdapFilter::And(items)
            } else {
                LdapFilter::Or(items)
            }
        }
        0xA2 => {
            let (tag, child, rest) = decode_ber_tlv(body).ok_or(Malformed)?;
            body = rest;
            LdapFilter::Not(Box::new(parse_filter(tag, child, depth + 1, nodes)?))
        }
        0xA3 => LdapFilter::Eq(
            attribute(take_tlv(&mut body, 0x04)?)?,
            ldap_text(take_tlv(&mut body, 0x04)?)?,
        ),
        0xA4 => {
            let attr = attribute(take_tlv(&mut body, 0x04)?)?;
            let mut seq = take_tlv(&mut body, 0x30)?;
            if seq.is_empty() {
                return Err(Malformed);
            }
            let mut initial = None;
            let mut any = Vec::new();
            let mut final_part = None;
            while !seq.is_empty() {
                let (part, bytes, rest) = decode_ber_tlv(seq).ok_or(Malformed)?;
                let value = ldap_text(bytes)?;
                match part {
                    0x80 if initial.is_none() && any.is_empty() => initial = Some(value),
                    0x81 => any.push(value),
                    0x82 if rest.is_empty() => final_part = Some(value),
                    _ => return Err(Malformed),
                }
                seq = rest;
            }
            LdapFilter::Substrings {
                attr,
                initial,
                any,
                final_part,
            }
        }
        0x87 => return Ok(LdapFilter::Present(attribute(body)?)),
        // Only the default equality rule is implemented.
        0xA9 => LdapFilter::Eq(
            attribute(take_tlv(&mut body, 0x82)?)?,
            ldap_text(take_tlv(&mut body, 0x83)?)?,
        ),
        _ => return Err(Malformed),
    };
    if !body.is_empty() {
        return Err(Malformed);
    }
    Ok(filter)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EnvironmentInput, UserInput};

    async fn result(stream: &mut TcpStream, request: &[u8]) -> u8 {
        stream.write_all(request).await.unwrap();
        let mut buf = Vec::new();
        while extract_ber_element(&buf).is_none() {
            assert_ne!(stream.read_buf(&mut buf).await.unwrap(), 0);
        }
        let (_, _, body) = parse_ldap_message(&buf).unwrap();
        let (tag, bytes, _) = decode_ber_tlv(body).unwrap();
        assert_eq!(tag, 0x0a);
        bytes[0]
    }

    #[tokio::test]
    async fn bind_requires_an_exact_identity_and_search_limits_are_enforced_on_the_wire() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.db")).unwrap();
        let env = store
            .create_environment(EnvironmentInput {
                name: "Greendale".into(),
                ..Default::default()
            })
            .unwrap();
        store
            .create_user(
                &env.id,
                UserInput {
                    given_name: "Troy".into(),
                    family_name: "Barnes".into(),
                    username: "troy".into(),
                    email: "troy@greendale.edu".into(),
                    active: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let ldap = LdapService::new();
        let start = |password: &str| {
            ldap.start(
                store.clone(),
                env.id.clone(),
                0,
                password.into(),
                &tokio::runtime::Handle::current(),
            )
            .unwrap()
        };
        let status = start("");
        let mut tcp = TcpStream::connect(("127.0.0.1", status.port))
            .await
            .unwrap();
        for (dn, pwd, expected) in [
            (status.bind_dn.as_str(), "", 49),
            ("", "troy", 49),
            ("", "", 0),
        ] {
            assert_eq!(
                result(&mut tcp, &client_wire::bind_request(1, dn, pwd)).await,
                expected
            );
        }
        let status = start("greendale");
        let mut tcp = TcpStream::connect(("127.0.0.1", status.port))
            .await
            .unwrap();
        let user = format!("UID=TROY,ou=users,{}", status.base_dn);
        for (dn, expected) in [
            (status.bind_dn.as_str(), 0),
            ("ou=x,uid=troy,dc=evil", 49),
            (&user, 0),
            ("Troy@greendale.edu", 0),
        ] {
            assert_eq!(
                result(&mut tcp, &client_wire::bind_request(1, dn, "greendale")).await,
                expected
            );
        }
        let present = encode_ber_tlv(0x87, b"uid");
        let nested = (0..200).fold(present.clone(), |inner, _| encode_ber_tlv(0xa2, &inner));
        for (filter, expected) in [
            (nested, 53),
            (encode_ber_tlv(0xa0, &present.repeat(256)), 53),
            (encode_ber_tlv(0x89, b"uid"), 2),
            (encode_ber_tlv(0xa2, &present.repeat(2)), 2),
            (encode_ber_tlv(0xa3, &[4, 6, 1]), 2),
        ] {
            let mut body = encode_ber_tlv(4, status.base_dn.as_bytes());
            for tag in [10, 10, 2, 2, 1] {
                body.extend(encode_ber_tlv(tag, &[0]));
            }
            body.extend(filter);
            body.extend(encode_ber_tlv(0x30, &[]));
            let request = encode_ldap_message(2, &encode_ber_tlv(0x63, &body));
            assert_eq!(result(&mut tcp, &request).await, expected);
        }
        ldap.stop();
    }
}
