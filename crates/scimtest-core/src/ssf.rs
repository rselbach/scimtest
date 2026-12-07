use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Error, Store, protocols::sign_typed_jwt};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SsfEventType {
    SessionRevoked,
    TokenClaimsChange,
    CredentialChange,
    AssuranceLevelChange,
    AccountDisabled,
    CredentialCompromise,
}

impl SsfEventType {
    pub const ALL: &'static [Self] = &[
        Self::SessionRevoked,
        Self::TokenClaimsChange,
        Self::CredentialChange,
        Self::AssuranceLevelChange,
        Self::AccountDisabled,
        Self::CredentialCompromise,
    ];

    pub fn uri(self) -> &'static str {
        match self {
            Self::SessionRevoked => {
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
            }
            Self::TokenClaimsChange => {
                "https://schemas.openid.net/secevent/caep/event-type/token-claims-change"
            }
            Self::CredentialChange => {
                "https://schemas.openid.net/secevent/caep/event-type/credential-change"
            }
            Self::AssuranceLevelChange => {
                "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"
            }
            Self::AccountDisabled => {
                "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
            }
            Self::CredentialCompromise => {
                "https://schemas.openid.net/secevent/risc/event-type/credential-compromise"
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SessionRevoked => "CAEP: session-revoked",
            Self::TokenClaimsChange => "CAEP: token-claims-change",
            Self::CredentialChange => "CAEP: credential-change",
            Self::AssuranceLevelChange => "CAEP: assurance-level-change",
            Self::AccountDisabled => "RISC: account-disabled",
            Self::CredentialCompromise => "RISC: credential-compromise",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsfConfig {
    pub environment_id: String,
    pub enabled: bool,
    pub push_url: String,
    pub push_bearer_token: String,
    pub auto_emit_on_leaver: bool,
    pub updated_at: String,
}

impl SsfConfig {
    pub fn default_for(env_id: &str) -> Self {
        Self {
            environment_id: env_id.to_owned(),
            enabled: true,
            push_url: String::new(),
            push_bearer_token: String::new(),
            auto_emit_on_leaver: true,
            updated_at: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityEventRecord {
    pub jti: String,
    pub environment_id: String,
    pub event_type: SsfEventType,
    pub subject_email: String,
    pub reason: String,
    pub set_jwt: String,
    pub created_at: String,
    pub acknowledged: bool,
    pub push_status: String,
}

#[derive(Default)]
struct SsfMemory {
    /// Queued & recent SET records per environment_id.
    events: HashMap<String, VecDeque<SecurityEventRecord>>,
}

#[derive(Clone, Default)]
pub struct SsfRuntime(Arc<Mutex<SsfMemory>>);

impl SsfRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mints a signed RFC 8417 Security Event Token (`typ: secevent+jwt`), queues it for
    /// RFC 8936 Poll receivers, and returns the record (caller can also push via `deliver_push`).
    pub fn emit(
        &self,
        store: &Store,
        env_id: &str,
        issuer: &str,
        event_type: SsfEventType,
        subject_email: &str,
        reason: &str,
    ) -> Result<SecurityEventRecord, Error> {
        let key = store.active_signing_key(env_id)?;
        let now = Utc::now();
        let jti = format!("set_{}", uuid::Uuid::new_v4().simple());
        let event_payload = match event_type {
            SsfEventType::SessionRevoked => json!({
                "event_timestamp": now.timestamp(),
                "initiating_entity": "admin",
                "reason_admin": { "en": reason },
            }),
            SsfEventType::AccountDisabled => json!({
                "reason": if reason.is_empty() { "admin_action" } else { reason },
            }),
            SsfEventType::TokenClaimsChange => json!({
                "event_timestamp": now.timestamp(),
                "claims": { "role": "updated", "reason": reason },
            }),
            SsfEventType::AssuranceLevelChange => json!({
                "event_timestamp": now.timestamp(),
                "current_level": "nist-aal2",
                "previous_level": "nist-aal1",
                "change_direction": "increase",
            }),
            SsfEventType::CredentialChange => json!({
                "event_timestamp": now.timestamp(),
                "credential_type": "password",
                "change_type": "revoke",
            }),
            SsfEventType::CredentialCompromise => json!({
                "event_timestamp": now.timestamp(),
                "reason": reason,
            }),
        };

        let claims = json!({
            "iss": issuer,
            "iat": now.timestamp(),
            "jti": jti,
            "sub_id": {
                "format": "email",
                "email": subject_email,
            },
            "events": {
                event_type.uri(): event_payload,
            }
        });
        let set_jwt = sign_typed_jwt(&key, "secevent+jwt", &claims)?;
        let record = SecurityEventRecord {
            jti,
            environment_id: env_id.to_owned(),
            event_type,
            subject_email: subject_email.to_owned(),
            reason: reason.to_owned(),
            set_jwt,
            created_at: now.to_rfc3339(),
            acknowledged: false,
            push_status: "Queued (Poll)".into(),
        };

        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let queue = guard.events.entry(env_id.to_owned()).or_default();
        queue.push_front(record.clone());
        while queue.len() > 100 {
            queue.pop_back();
        }
        Ok(record)
    }

    pub fn update_push_status(&self, env_id: &str, jti: &str, status: String) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(queue) = guard.events.get_mut(env_id)
            && let Some(ev) = queue.iter_mut().find(|e| e.jti == jti)
        {
            ev.push_status = status;
        }
    }

    /// RFC 8936 Poll handler: acknowledges any `ack` JTIs and returns up to `max_events` unacked SETs.
    pub fn poll(
        &self,
        env_id: &str,
        ack: &[String],
        max_events: usize,
    ) -> (HashMap<String, String>, bool) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = guard.events.get_mut(env_id) else {
            return (HashMap::new(), false);
        };
        for jti in ack {
            if let Some(ev) = queue.iter_mut().find(|e| e.jti == *jti) {
                ev.acknowledged = true;
            }
        }
        let limit = max_events.clamp(1, 50);
        let unacked: Vec<&SecurityEventRecord> = queue.iter().filter(|e| !e.acknowledged).collect();
        let more_available = unacked.len() > limit;
        let sets: HashMap<String, String> = unacked
            .into_iter()
            .take(limit)
            .map(|e| (e.jti.clone(), e.set_jwt.clone()))
            .collect();
        (sets, more_available)
    }

    pub fn events(&self, env_id: &str) -> Vec<SecurityEventRecord> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .events
            .get(env_id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_events(&self, env_id: &str) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(q) = guard.events.get_mut(env_id) {
            q.clear();
        }
    }
}

/// RFC 8935 Push Delivery (`POST push_url` with `Content-Type: application/secevent+jwt`).
pub async fn deliver_push(cfg: &SsfConfig, set_jwt: &str) -> String {
    let url = cfg.push_url.trim();
    if url.is_empty() {
        return "Queued (Poll)".into();
    }
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return "Push client error".into();
    };
    let mut req = client
        .post(url)
        .header("content-type", "application/secevent+jwt")
        .header("accept", "application/json")
        .body(set_jwt.to_owned());
    if !cfg.push_bearer_token.trim().is_empty() {
        req = req.bearer_auth(cfg.push_bearer_token.trim());
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() || resp.status().as_u16() == 202 => {
            format!("Pushed ({})", resp.status().as_u16())
        }
        Ok(resp) => format!("Push failed (HTTP {})", resp.status().as_u16()),
        Err(err) => format!("Push error: {err}"),
    }
}

pub fn ssf_configuration_document(issuer: &str) -> Value {
    let base = issuer.trim_end_matches('/');
    json!({
        "spec_version": "1_0-ID2",
        "issuer": base,
        "jwks_uri": format!("{base}/jwks"),
        "delivery_methods_supported": [
            "https://schemas.openid.net/secevent/risc/delivery-method/push",
            "https://schemas.openid.net/secevent/risc/delivery-method/poll"
        ],
        "poll_endpoint": format!("{base}/ssf/poll"),
        "events_supported": SsfEventType::ALL.iter().map(|e| e.uri()).collect::<Vec<_>>(),
    })
}

impl Store {
    pub fn ssf_config(&self, env_id: &str) -> Result<SsfConfig, Error> {
        let conn = self.connection()?;
        let row = conn
            .query_row(
                "SELECT environment_id, enabled, push_url, push_bearer_token, auto_emit_on_leaver, updated_at
                 FROM ssf_configs WHERE environment_id = ?1",
                [env_id],
                |row| {
                    Ok(SsfConfig {
                        environment_id: row.get(0)?,
                        enabled: row.get::<_, i64>(1)? != 0,
                        push_url: row.get(2)?,
                        push_bearer_token: row.get(3)?,
                        auto_emit_on_leaver: row.get::<_, i64>(4)? != 0,
                        updated_at: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_else(|| SsfConfig::default_for(env_id)))
    }

    pub fn save_ssf_config(&self, cfg: &SsfConfig) -> Result<SsfConfig, Error> {
        self.directory(&cfg.environment_id)?;
        let mut saved = cfg.clone();
        saved.updated_at = Utc::now().to_rfc3339();
        let conn = self.connection()?;
        conn.execute(
            "INSERT INTO ssf_configs (environment_id, enabled, push_url, push_bearer_token, auto_emit_on_leaver, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(environment_id) DO UPDATE SET
                enabled = excluded.enabled,
                push_url = excluded.push_url,
                push_bearer_token = excluded.push_bearer_token,
                auto_emit_on_leaver = excluded.auto_emit_on_leaver,
                updated_at = excluded.updated_at",
            params![
                saved.environment_id,
                i64::from(saved.enabled),
                saved.push_url,
                saved.push_bearer_token,
                i64::from(saved.auto_emit_on_leaver),
                saved.updated_at,
            ],
        )?;
        drop(conn);
        self.changed();
        Ok(saved)
    }
}
