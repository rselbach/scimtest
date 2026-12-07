use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{ENTERPRISE_SCHEMA, GROUP_SCHEMA, USER_SCHEMA};
use crate::{
    Error, Store,
    model::{Directory, Group, GroupInput, GroupPatch, User, UserInput, UserPatch},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScimServerPreset {
    #[default]
    Strict,
    Entra,
    Okta,
    NoPatch,
    Flaky429,
}

impl ScimServerPreset {
    pub const ALL: &'static [Self] = &[
        Self::Strict,
        Self::Entra,
        Self::Okta,
        Self::NoPatch,
        Self::Flaky429,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Entra => "entra",
            Self::Okta => "okta",
            Self::NoPatch => "no_patch",
            Self::Flaky429 => "flaky_429",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "entra" => Self::Entra,
            "okta" => Self::Okta,
            "no_patch" => Self::NoPatch,
            "flaky_429" => Self::Flaky429,
            _ => Self::Strict,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Strict => "Strict RFC 7644",
            Self::Entra => "Entra Target (string bools)",
            Self::Okta => "Okta Target",
            Self::NoPatch => "No PATCH (501)",
            Self::Flaky429 => "Flaky 429 (every 3rd)",
        }
    }

    pub fn supports_patch(self) -> bool {
        self != Self::NoPatch
    }

    pub fn accepts_string_booleans(self) -> bool {
        self == Self::Entra
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimServerConfig {
    pub environment_id: String,
    pub enabled: bool,
    pub bearer_token: String,
    pub tunnel_exposed: bool,
    pub preset: ScimServerPreset,
    pub latency_ms: u32,
    pub fail_every_n: u32,
    pub next_error_status: u16,
    pub require_etag: bool,
    pub updated_at: String,
}

impl ScimServerConfig {
    pub fn default_for(env_id: &str) -> Self {
        Self {
            environment_id: env_id.to_owned(),
            enabled: false,
            bearer_token: String::new(),
            tunnel_exposed: false,
            preset: ScimServerPreset::Strict,
            latency_ms: 0,
            fail_every_n: 0,
            next_error_status: 0,
            require_etag: false,
            updated_at: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScimServerMetrics {
    pub request_count: u64,
    pub warnings: Vec<String>,
    pub last_request_at: String,
}

#[derive(Clone, Default)]
pub struct ScimServerRuntime(Arc<Mutex<HashMap<String, ScimServerMetrics>>>);

impl ScimServerRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_request(&self, env_id: &str) -> u64 {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(env_id.to_owned()).or_default();
        entry.request_count += 1;
        entry.last_request_at = Utc::now().to_rfc3339();
        entry.request_count
    }

    pub fn add_warning(&self, env_id: &str, warning: String) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(env_id.to_owned()).or_default();
        entry.warnings.push(warning);
        if entry.warnings.len() > 25 {
            let excess = entry.warnings.len() - 25;
            entry.warnings.drain(0..excess);
        }
    }

    pub fn metrics(&self, env_id: &str) -> ScimServerMetrics {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(env_id).cloned().unwrap_or_default()
    }

    pub fn clear_warnings(&self, env_id: &str) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(env_id) {
            entry.warnings.clear();
        }
    }
}

impl Store {
    pub fn scim_server_config(&self, env_id: &str) -> Result<ScimServerConfig, Error> {
        let connection = self.connection()?;
        let row = connection
            .query_row(
                "SELECT environment_id, enabled, bearer_token, tunnel_exposed, preset,
                        latency_ms, fail_every_n, next_error_status, require_etag, updated_at
                 FROM scim_server_configs WHERE environment_id = ?1",
                [env_id],
                |row| {
                    Ok(ScimServerConfig {
                        environment_id: row.get(0)?,
                        enabled: row.get::<_, i64>(1)? != 0,
                        bearer_token: row.get(2)?,
                        tunnel_exposed: row.get::<_, i64>(3)? != 0,
                        preset: ScimServerPreset::parse(&row.get::<_, String>(4)?),
                        latency_ms: row.get::<_, i64>(5)?.clamp(0, 30_000) as u32,
                        fail_every_n: row.get::<_, i64>(6)?.clamp(0, 10_000) as u32,
                        next_error_status: row.get::<_, i64>(7)?.clamp(0, 599) as u16,
                        require_etag: row.get::<_, i64>(8)? != 0,
                        updated_at: row.get(9)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_else(|| ScimServerConfig::default_for(env_id)))
    }

    pub fn save_scim_server_config(
        &self,
        cfg: &ScimServerConfig,
    ) -> Result<ScimServerConfig, Error> {
        // Ensure environment exists
        self.directory(&cfg.environment_id)?;
        let mut saved = cfg.clone();
        saved.updated_at = Utc::now().to_rfc3339();
        let connection = self.connection()?;
        connection.execute(
            "INSERT INTO scim_server_configs (
                environment_id, enabled, bearer_token, tunnel_exposed, preset,
                latency_ms, fail_every_n, next_error_status, require_etag, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(environment_id) DO UPDATE SET
                enabled = excluded.enabled,
                bearer_token = excluded.bearer_token,
                tunnel_exposed = excluded.tunnel_exposed,
                preset = excluded.preset,
                latency_ms = excluded.latency_ms,
                fail_every_n = excluded.fail_every_n,
                next_error_status = excluded.next_error_status,
                require_etag = excluded.require_etag,
                updated_at = excluded.updated_at",
            params![
                saved.environment_id,
                i64::from(saved.enabled),
                saved.bearer_token,
                i64::from(saved.tunnel_exposed),
                saved.preset.as_str(),
                i64::from(saved.latency_ms),
                i64::from(saved.fail_every_n),
                i64::from(saved.next_error_status),
                i64::from(saved.require_etag),
                saved.updated_at,
            ],
        )?;
        drop(connection);
        self.changed();
        Ok(saved)
    }

    pub fn consume_scim_server_one_shot_error(&self, env_id: &str) -> Result<u16, Error> {
        let cfg = self.scim_server_config(env_id)?;
        if cfg.next_error_status == 0 {
            return Ok(0);
        }
        let code = cfg.next_error_status;
        let mut updated = cfg;
        updated.next_error_status = 0;
        self.save_scim_server_config(&updated)?;
        Ok(code)
    }
}

pub fn generate_bearer_token() -> String {
    format!("scim_{}", uuid::Uuid::new_v4().simple())
}

pub fn scim_error(status: u16, scim_type: Option<&str>, detail: &str) -> Value {
    let mut obj = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
        "status": status.to_string(),
        "detail": detail,
    });
    if let Some(kind) = scim_type {
        obj["scimType"] = json!(kind);
    }
    obj
}

pub fn service_provider_config(cfg: &ScimServerConfig) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://datatracker.ietf.org/doc/html/rfc7644",
        "patch": { "supported": cfg.preset.supports_patch() },
        "bulk": { "supported": true, "maxOperations": 100, "maxPayloadSize": 1048576 },
        "filter": { "supported": true, "maxResults": 200 },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": cfg.require_etag },
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Authentication scheme using the OAuth Bearer Token Standard",
                "primary": true
            }
        ],
        "meta": {
            "resourceType": "ServiceProviderConfig"
        }
    })
}

pub fn schemas_document() -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 3,
        "startIndex": 1,
        "itemsPerPage": 3,
        "Resources": [
            { "id": USER_SCHEMA, "name": "User", "description": "User Account" },
            { "id": ENTERPRISE_SCHEMA, "name": "EnterpriseUser", "description": "Enterprise User" },
            { "id": GROUP_SCHEMA, "name": "Group", "description": "Group" }
        ]
    })
}

pub fn resource_types_document(base_url: &str) -> Value {
    let base = base_url.trim_end_matches('/');
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 2,
        "startIndex": 1,
        "itemsPerPage": 2,
        "Resources": [
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "schema": USER_SCHEMA,
                "schemaExtensions": [{ "schema": ENTERPRISE_SCHEMA, "required": false }],
                "meta": { "location": format!("{base}/ResourceTypes/User"), "resourceType": "ResourceType" }
            },
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
                "schema": GROUP_SCHEMA,
                "meta": { "location": format!("{base}/ResourceTypes/Group"), "resourceType": "ResourceType" }
            }
        ]
    })
}

pub fn compute_etag(value: &Value) -> String {
    let canonical = serde_json::to_vec(value).unwrap_or_default();
    let digest = Sha256::digest(&canonical);
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("W/\"{hex}\"")
}

pub fn user_to_scim(user: &User, base_url: &str) -> (Value, String) {
    let base = base_url.trim_end_matches('/');
    let display = format!("{} {}", user.fields.given_name, user.fields.family_name)
        .trim()
        .to_owned();
    let username = if user.fields.username.is_empty() {
        user.fields.email.clone()
    } else {
        user.fields.username.clone()
    };
    let mut schemas = vec![USER_SCHEMA];
    let has_enterprise = !user.fields.employee_number.is_empty()
        || !user.fields.cost_center.is_empty()
        || !user.fields.organization.is_empty()
        || !user.fields.division.is_empty()
        || !user.fields.department.is_empty()
        || !user.fields.manager_id.is_empty();
    if has_enterprise {
        schemas.push(ENTERPRISE_SCHEMA);
    }
    let mut obj = json!({
        "schemas": schemas,
        "id": user.id,
        "externalId": user.id,
        "userName": username,
        "displayName": if display.is_empty() { username.clone() } else { display },
        "active": user.fields.active,
        "name": {
            "givenName": user.fields.given_name,
            "familyName": user.fields.family_name,
        },
        "emails": [
            {
                "value": user.fields.email,
                "type": "work",
                "primary": true
            }
        ],
        "meta": {
            "resourceType": "User",
            "location": format!("{base}/Users/{}", user.id),
        }
    });
    if has_enterprise {
        let mut ent = serde_json::Map::new();
        if !user.fields.employee_number.is_empty() {
            ent.insert("employeeNumber".into(), json!(user.fields.employee_number));
        }
        if !user.fields.cost_center.is_empty() {
            ent.insert("costCenter".into(), json!(user.fields.cost_center));
        }
        if !user.fields.organization.is_empty() {
            ent.insert("organization".into(), json!(user.fields.organization));
        }
        if !user.fields.division.is_empty() {
            ent.insert("division".into(), json!(user.fields.division));
        }
        if !user.fields.department.is_empty() {
            ent.insert("department".into(), json!(user.fields.department));
        }
        if !user.fields.manager_id.is_empty() {
            ent.insert("manager".into(), json!({ "value": user.fields.manager_id }));
        }
        obj[ENTERPRISE_SCHEMA] = Value::Object(ent);
    }
    let etag = compute_etag(&obj);
    obj["meta"]["version"] = json!(etag);
    (obj, etag)
}

pub fn group_to_scim(group: &Group, dir: &Directory, base_url: &str) -> (Value, String) {
    let base = base_url.trim_end_matches('/');
    let members: Vec<Value> = group
        .fields
        .member_ids
        .iter()
        .map(|uid| {
            let display = dir
                .users
                .iter()
                .find(|u| u.id == *uid)
                .map(|u| {
                    let n = format!("{} {}", u.fields.given_name, u.fields.family_name)
                        .trim()
                        .to_owned();
                    if n.is_empty() {
                        u.fields.email.clone()
                    } else {
                        n
                    }
                })
                .unwrap_or_else(|| uid.clone());
            json!({
                "value": uid,
                "display": display,
                "$ref": format!("{base}/Users/{uid}")
            })
        })
        .collect();
    let mut obj = json!({
        "schemas": [GROUP_SCHEMA],
        "id": group.id,
        "externalId": group.id,
        "displayName": group.fields.display_name,
        "members": members,
        "meta": {
            "resourceType": "Group",
            "location": format!("{base}/Groups/{}", group.id),
        }
    });
    let etag = compute_etag(&obj);
    obj["meta"]["version"] = json!(etag);
    (obj, etag)
}

/// Evaluates common RFC 7644 filter expressions (`eq`, `co`, `sw`, `pr`, optional `and`).
pub fn matches_filter(resource: &Value, filter: &str) -> bool {
    let filter = filter.trim();
    if filter.is_empty() {
        return true;
    }
    // Split top-level " and " (case-insensitive)
    let lower = filter.to_ascii_lowercase();
    if let Some(pos) = lower.find(" and ") {
        let left = &filter[..pos];
        let right = &filter[pos + 5..];
        return matches_filter(resource, left) && matches_filter(resource, right);
    }
    let trimmed = filter.trim_matches(|c| c == '(' || c == ')').trim();
    let mut parts = trimmed.splitn(3, char::is_whitespace);
    let Some(attr) = parts.next() else {
        return true;
    };
    let Some(op) = parts.next() else {
        return true;
    };
    let op = op.to_ascii_lowercase();
    let raw_val = parts
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"')
        .to_owned();

    let candidates = extract_attr_values(resource, attr);
    match op.as_str() {
        "pr" => !candidates.is_empty(),
        "eq" => candidates.iter().any(|v| v.eq_ignore_ascii_case(&raw_val)),
        "co" => {
            let needle = raw_val.to_ascii_lowercase();
            candidates
                .iter()
                .any(|v| v.to_ascii_lowercase().contains(&needle))
        }
        "sw" => {
            let needle = raw_val.to_ascii_lowercase();
            candidates
                .iter()
                .any(|v| v.to_ascii_lowercase().starts_with(&needle))
        }
        _ => true,
    }
}

fn extract_attr_values(resource: &Value, attr: &str) -> Vec<String> {
    let attr_lower = attr.to_ascii_lowercase();
    if attr_lower == "emails.value" || attr_lower == "emails[type eq \"work\"].value" {
        return resource
            .get("emails")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| e.get("value").and_then(Value::as_str).map(str::to_owned))
            .collect();
    }
    if attr_lower == "name.givenname" {
        return resource
            .pointer("/name/givenName")
            .and_then(Value::as_str)
            .map(|s| vec![s.to_owned()])
            .unwrap_or_default();
    }
    if attr_lower == "name.familyname" {
        return resource
            .pointer("/name/familyName")
            .and_then(Value::as_str)
            .map(|s| vec![s.to_owned()])
            .unwrap_or_default();
    }
    let Some(map) = resource.as_object() else {
        return Vec::new();
    };
    for (k, v) in map {
        if k.eq_ignore_ascii_case(attr) {
            return match v {
                Value::String(s) => vec![s.clone()],
                Value::Bool(b) => vec![b.to_string()],
                Value::Number(n) => vec![n.to_string()],
                _ => Vec::new(),
            };
        }
    }
    Vec::new()
}

pub fn parse_bool_with_quirk(
    value: &Value,
    preset: ScimServerPreset,
    warnings: &mut Vec<String>,
    field: &str,
) -> Result<bool, String> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("false") => {
            warnings.push(format!(
                "Non-RFC string boolean on `{field}` = \"{s}\" (Entra quirk)"
            ));
            if preset.accepts_string_booleans() {
                Ok(s.eq_ignore_ascii_case("true"))
            } else {
                Err(format!(
                    "Field `{field}` must be a JSON boolean under {} preset (got string \"{s}\")",
                    preset.label()
                ))
            }
        }
        other => Err(format!("Field `{field}` must be a boolean (got {other})")),
    }
}

pub fn parse_user_input_from_scim(
    body: &Value,
    preset: ScimServerPreset,
    warnings: &mut Vec<String>,
) -> Result<UserInput, String> {
    let username = body
        .get("userName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let email_from_list = body
        .get("emails")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|e| e.get("primary").and_then(Value::as_bool) == Some(true))
                .or_else(|| arr.first())
        })
        .and_then(|e| e.get("value").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_owned();
    let email = if !email_from_list.is_empty() {
        email_from_list
    } else if username.contains('@') {
        username.clone()
    } else if !username.is_empty() {
        format!("{username}@scim.local")
    } else {
        return Err("Missing required `userName` or `emails[0].value`".into());
    };
    let mut given_name = body
        .pointer("/name/givenName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let mut family_name = body
        .pointer("/name/familyName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    if given_name.is_empty()
        && let Some(display) = body.get("displayName").and_then(Value::as_str)
    {
        let mut split = display.trim().splitn(2, char::is_whitespace);
        given_name = split.next().unwrap_or("").to_owned();
        if family_name.is_empty() {
            family_name = split.next().unwrap_or("").trim().to_owned();
        }
    }
    if given_name.is_empty() {
        given_name = email.split('@').next().unwrap_or("User").to_owned();
    }
    let active = match body.get("active") {
        Some(v) => parse_bool_with_quirk(v, preset, warnings, "active")?,
        None => true,
    };
    let ent = body.get(ENTERPRISE_SCHEMA);
    let ent_str = |k: &str| {
        ent.and_then(|e| e.get(k))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned()
    };
    let manager_id = ent
        .and_then(|e| e.get("manager"))
        .and_then(|m| m.get("value").or(Some(m)))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();

    Ok(UserInput {
        given_name,
        family_name,
        email,
        username,
        active,
        employee_number: ent_str("employeeNumber"),
        cost_center: ent_str("costCenter"),
        organization: ent_str("organization"),
        division: ent_str("division"),
        department: ent_str("department"),
        manager_id,
        attributes: Default::default(),
    })
}

pub fn apply_user_patch_ops(
    existing: &User,
    body: &Value,
    preset: ScimServerPreset,
    warnings: &mut Vec<String>,
) -> Result<UserPatch, String> {
    let ops = body
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or_else(|| "PatchOp payload missing `Operations` array".to_owned())?;
    let mut patch = UserPatch::default();
    for op in ops {
        let verb = op
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("replace")
            .to_ascii_lowercase();
        let path = op.get("path").and_then(Value::as_str).unwrap_or("").trim();
        let value = op.get("value");

        if path.is_empty()
            && let Some(Value::Object(map)) = value
        {
            for (k, v) in map {
                apply_single_user_attr(&mut patch, existing, &verb, k, Some(v), preset, warnings)?;
            }
            continue;
        }
        apply_single_user_attr(&mut patch, existing, &verb, path, value, preset, warnings)?;
    }
    Ok(patch)
}

fn apply_single_user_attr(
    patch: &mut UserPatch,
    _existing: &User,
    verb: &str,
    path: &str,
    value: Option<&Value>,
    preset: ScimServerPreset,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let lower = path.to_ascii_lowercase();
    let is_remove = verb == "remove";
    if lower == "active" {
        if let Some(v) = value {
            patch.active = Some(parse_bool_with_quirk(v, preset, warnings, "active")?);
        }
    } else if lower == "username" {
        if let Some(s) = value.and_then(Value::as_str) {
            patch.username = Some(s.trim().to_owned());
        }
    } else if lower == "name.givenname" {
        patch.given_name = Some(if is_remove {
            String::new()
        } else {
            value
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned()
        });
    } else if lower == "name.familyname" {
        patch.family_name = Some(if is_remove {
            String::new()
        } else {
            value
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned()
        });
    } else if lower == "name"
        && let Some(Value::Object(map)) = value
    {
        if let Some(g) = map.get("givenName").and_then(Value::as_str) {
            patch.given_name = Some(g.trim().to_owned());
        }
        if let Some(f) = map.get("familyName").and_then(Value::as_str) {
            patch.family_name = Some(f.trim().to_owned());
        }
    } else if lower.starts_with("emails") {
        if let Some(s) = value.and_then(Value::as_str) {
            patch.email = Some(s.trim().to_owned());
        } else if let Some(arr) = value.and_then(Value::as_array)
            && let Some(first) = arr
                .first()
                .and_then(|e| e.get("value"))
                .and_then(Value::as_str)
        {
            patch.email = Some(first.trim().to_owned());
        }
    } else if lower.ends_with("department") {
        patch.department = Some(if is_remove {
            String::new()
        } else {
            value
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned()
        });
    } else if lower.ends_with("employeenumber") {
        patch.employee_number = Some(if is_remove {
            String::new()
        } else {
            value
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned()
        });
    } else if lower.ends_with("costcenter") {
        patch.cost_center = Some(if is_remove {
            String::new()
        } else {
            value
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned()
        });
    } else if lower.ends_with("organization") {
        patch.organization = Some(if is_remove {
            String::new()
        } else {
            value
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned()
        });
    } else if lower.ends_with("division") {
        patch.division = Some(if is_remove {
            String::new()
        } else {
            value
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned()
        });
    }
    Ok(())
}

pub fn parse_group_input_from_scim(body: &Value) -> Result<GroupInput, String> {
    let display_name = body
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    if display_name.is_empty() {
        return Err("Missing required `displayName`".into());
    }
    let member_ids = extract_member_ids(body.get("members"));
    Ok(GroupInput {
        display_name,
        member_ids,
    })
}

pub fn apply_group_patch_ops(existing: &Group, body: &Value) -> Result<GroupPatch, String> {
    let ops = body
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or_else(|| "PatchOp payload missing `Operations` array".to_owned())?;
    let mut patch = GroupPatch::default();
    let mut members = existing.fields.member_ids.clone();
    let mut members_changed = false;

    for op in ops {
        let verb = op
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("replace")
            .to_ascii_lowercase();
        let path = op.get("path").and_then(Value::as_str).unwrap_or("").trim();
        let lower = path.to_ascii_lowercase();
        let value = op.get("value");

        if path.is_empty()
            && let Some(Value::Object(map)) = value
        {
            if let Some(dn) = map.get("displayName").and_then(Value::as_str) {
                patch.display_name = Some(dn.trim().to_owned());
            }
            if let Some(m) = map.get("members") {
                members = extract_member_ids(Some(m));
                members_changed = true;
            }
            continue;
        }
        if lower == "displayname" {
            if let Some(dn) = value.and_then(Value::as_str) {
                patch.display_name = Some(dn.trim().to_owned());
            }
        } else if lower == "members" {
            let incoming = extract_member_ids(value);
            match verb.as_str() {
                "add" => {
                    for id in incoming {
                        if !members.contains(&id) {
                            members.push(id);
                        }
                    }
                    members_changed = true;
                }
                "remove" => {
                    if incoming.is_empty() {
                        members.clear();
                    } else {
                        members.retain(|m| !incoming.contains(m));
                    }
                    members_changed = true;
                }
                _ => {
                    members = incoming;
                    members_changed = true;
                }
            }
        } else if lower.starts_with("members[") && verb == "remove" {
            // e.g. members[value eq "user_123"]
            if let Some(start) = path.find('"')
                && let Some(end) = path[start + 1..].find('"')
            {
                let target = &path[start + 1..start + 1 + end];
                members.retain(|m| m != target);
                members_changed = true;
            }
        }
    }
    if members_changed {
        patch.member_ids = Some(members);
    }
    Ok(patch)
}

fn extract_member_ids(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| {
                item.get("value")
                    .and_then(Value::as_str)
                    .or_else(|| item.as_str())
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .collect(),
        Some(Value::Object(map)) => map
            .get("value")
            .and_then(Value::as_str)
            .map(|s| vec![s.trim().to_owned()])
            .unwrap_or_default(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_owned()],
        _ => Vec::new(),
    }
}
