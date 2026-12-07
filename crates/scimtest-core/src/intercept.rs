use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};

pub const DEFAULT_PAUSE_TIMEOUT_SECS: u64 = 60;
pub const MAX_TUNNELED_PAUSE_TIMEOUT_SECS: u64 = 90;
pub const MAX_CONCURRENT_TUNNELED_PAUSES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointStage {
    OidcAuthorize,
    OidcToken,
    SamlSso,
    ScimInbound,
}

impl BreakpointStage {
    pub const ALL: &'static [Self] = &[
        Self::OidcAuthorize,
        Self::OidcToken,
        Self::SamlSso,
        Self::ScimInbound,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::OidcAuthorize => "OIDC /authorize",
            Self::OidcToken => "OIDC /token",
            Self::SamlSso => "SAML /sso",
            Self::ScimInbound => "Inbound Mock SCIM",
        }
    }

    pub fn from_request_path(method: &str, path: &str) -> Option<(Self, String)> {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        match segments.as_slice() {
            ["oidc", slug, "authorize"] => Some((Self::OidcAuthorize, (*slug).to_owned())),
            ["oidc", slug, "token"] if method.eq_ignore_ascii_case("POST") => {
                Some((Self::OidcToken, (*slug).to_owned()))
            }
            ["saml", slug, "sso"] => Some((Self::SamlSso, (*slug).to_owned())),
            ["scim", "v2", slug, ..]
                if matches!(
                    method.to_ascii_uppercase().as_str(),
                    "POST" | "PUT" | "PATCH" | "DELETE"
                ) =>
            {
                Some((Self::ScimInbound, (*slug).to_owned()))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakpointRule {
    pub id: String,
    pub enabled: bool,
    pub stage: BreakpointStage,
    /// Optional environment slug filter; empty matches any environment.
    pub env_slug: String,
    /// Optional substring filter against the request path.
    pub path_contains: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PausedExchange {
    pub id: String,
    pub stage: BreakpointStage,
    pub env_slug: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub content_type: String,
    pub body: String,
    pub tunneled: bool,
    pub paused_at: DateTime<Utc>,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InterceptAction {
    ResumeOriginal,
    ResumeEdited { status: Option<u16>, body: String },
    Abort { status: u16, message: String },
}

#[derive(Clone, Debug)]
pub struct InterceptSnapshot {
    pub enabled: bool,
    pub rules: Vec<BreakpointRule>,
    pub paused: Vec<PausedExchange>,
    pub timeout_secs: u64,
}

struct PendingSlot {
    exchange: PausedExchange,
    responder: Option<oneshot::Sender<InterceptAction>>,
}

struct GateState {
    enabled: bool,
    timeout_secs: u64,
    rules: Vec<BreakpointRule>,
    pending: HashMap<String, PendingSlot>,
    active_tunneled: usize,
}

impl Default for GateState {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_secs: DEFAULT_PAUSE_TIMEOUT_SECS,
            rules: vec![
                BreakpointRule {
                    id: "bp_oidc_token".into(),
                    enabled: true,
                    stage: BreakpointStage::OidcToken,
                    env_slug: String::new(),
                    path_contains: String::new(),
                },
                BreakpointRule {
                    id: "bp_saml_sso".into(),
                    enabled: true,
                    stage: BreakpointStage::SamlSso,
                    env_slug: String::new(),
                    path_contains: String::new(),
                },
                BreakpointRule {
                    id: "bp_scim_inbound".into(),
                    enabled: true,
                    stage: BreakpointStage::ScimInbound,
                    env_slug: String::new(),
                    path_contains: String::new(),
                },
            ],
            pending: HashMap::new(),
            active_tunneled: 0,
        }
    }
}

struct Inner {
    state: Mutex<GateState>,
    revision: watch::Sender<u64>,
}

/// Lock-free async breakpoint gate.
///
/// The internal `std::sync::Mutex` is ONLY acquired for quick in-memory state updates
/// and is NEVER held across `.await`. RAII `PausedGuard` guarantees every paused slot
/// is released on resume, abort, timeout, or client disconnect.
#[derive(Clone)]
pub struct InterceptGate(Arc<Inner>);

impl Default for InterceptGate {
    fn default() -> Self {
        Self::new()
    }
}

struct PausedGuard {
    gate: InterceptGate,
    id: String,
    tunneled: bool,
}

impl Drop for PausedGuard {
    fn drop(&mut self) {
        let mut guard = self.gate.0.state.lock().unwrap_or_else(|e| e.into_inner());
        let removed = guard.pending.remove(&self.id).is_some();
        if self.tunneled && removed {
            guard.active_tunneled = guard.active_tunneled.saturating_sub(1);
        }
        drop(guard);
        if removed {
            self.gate.bump();
        }
    }
}

impl InterceptGate {
    pub fn new() -> Self {
        let (revision, _) = watch::channel(0u64);
        Self(Arc::new(Inner {
            state: Mutex::new(GateState::default()),
            revision,
        }))
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.revision.subscribe()
    }

    fn bump(&self) {
        self.0.revision.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn snapshot(&self) -> InterceptSnapshot {
        let guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut paused: Vec<PausedExchange> =
            guard.pending.values().map(|s| s.exchange.clone()).collect();
        paused.sort_by_key(|p| p.paused_at);
        InterceptSnapshot {
            enabled: guard.enabled,
            rules: guard.rules.clone(),
            paused,
            timeout_secs: guard.timeout_secs,
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        let to_release = {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.enabled = enabled;
            if !enabled {
                guard
                    .pending
                    .values_mut()
                    .filter_map(|slot| slot.responder.take())
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            }
        };
        for tx in to_release {
            let _ = tx.send(InterceptAction::ResumeOriginal);
        }
        self.bump();
    }

    pub fn set_timeout_secs(&self, secs: u64) {
        {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.timeout_secs = secs.clamp(5, 300);
        }
        self.bump();
    }

    pub fn toggle_rule(&self, id: &str) {
        {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rule) = guard.rules.iter_mut().find(|r| r.id == id) {
                rule.enabled = !rule.enabled;
            }
        }
        self.bump();
    }

    pub fn upsert_rule(&self, rule: BreakpointRule) {
        {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                guard.rules.push(rule);
            }
        }
        self.bump();
    }

    pub fn remove_rule(&self, id: &str) {
        {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.rules.retain(|r| r.id != id);
        }
        self.bump();
    }

    pub fn resolve(&self, id: &str, action: InterceptAction) -> bool {
        let sender = {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pending.get_mut(id).and_then(|s| s.responder.take())
        };
        if let Some(tx) = sender {
            let ok = tx.send(action).is_ok();
            self.bump();
            ok
        } else {
            false
        }
    }

    pub fn resume_all(&self) {
        let senders: Vec<_> = {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .pending
                .values_mut()
                .filter_map(|s| s.responder.take())
                .collect()
        };
        for tx in senders {
            let _ = tx.send(InterceptAction::ResumeOriginal);
        }
        self.bump();
    }

    /// Checks whether an exchange matches any enabled breakpoint rule; if so, parks
    /// asynchronously (holding NO locks) until resolved or timed out.
    #[allow(clippy::too_many_arguments)]
    pub async fn maybe_pause(
        &self,
        stage: BreakpointStage,
        env_slug: &str,
        method: &str,
        path: &str,
        status: u16,
        content_type: &str,
        body: String,
        tunneled: bool,
    ) -> InterceptAction {
        let (id, rx, timeout_secs) = {
            let mut guard = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.enabled {
                return InterceptAction::ResumeOriginal;
            }
            let matched = guard.rules.iter().any(|rule| {
                rule.enabled
                    && rule.stage == stage
                    && (rule.env_slug.is_empty() || rule.env_slug.eq_ignore_ascii_case(env_slug))
                    && (rule.path_contains.is_empty() || path.contains(&rule.path_contains))
            });
            if !matched {
                return InterceptAction::ResumeOriginal;
            }
            if tunneled && guard.active_tunneled >= MAX_CONCURRENT_TUNNELED_PAUSES {
                return InterceptAction::ResumeOriginal;
            }
            let timeout = if tunneled {
                guard.timeout_secs.min(MAX_TUNNELED_PAUSE_TIMEOUT_SECS)
            } else {
                guard.timeout_secs
            };
            let id = format!("bp_{}", uuid::Uuid::new_v4().simple());
            let (tx, rx) = oneshot::channel();
            if tunneled {
                guard.active_tunneled += 1;
            }
            guard.pending.insert(
                id.clone(),
                PendingSlot {
                    exchange: PausedExchange {
                        id: id.clone(),
                        stage,
                        env_slug: env_slug.to_owned(),
                        method: method.to_owned(),
                        path: path.to_owned(),
                        status,
                        content_type: content_type.to_owned(),
                        body,
                        tunneled,
                        paused_at: Utc::now(),
                        timeout_secs: timeout,
                    },
                    responder: Some(tx),
                },
            );
            (id, rx, timeout)
        };
        // Mutex guard is dropped before awaiting.
        self.bump();

        let _raii = PausedGuard {
            gate: self.clone(),
            id,
            tunneled,
        };

        match tokio::time::timeout(Duration::from_secs(timeout_secs), rx).await {
            Ok(Ok(action)) => action,
            _ => InterceptAction::ResumeOriginal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pause_edit_and_resume_works_without_holding_locks() {
        let gate = InterceptGate::new();
        gate.set_enabled(true);
        let gate_clone = gate.clone();

        let handle = tokio::spawn(async move {
            gate_clone
                .maybe_pause(
                    BreakpointStage::OidcToken,
                    "greendale",
                    "POST",
                    "/oidc/greendale/token",
                    200,
                    "application/json",
                    r#"{"access_token":"orig"}"#.into(),
                    false,
                )
                .await
        });

        let mut paused_id = String::new();
        for _ in 0..50 {
            let snap = gate.snapshot();
            if let Some(first) = snap.paused.first() {
                paused_id = first.id.clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!paused_id.is_empty(), "expected paused exchange");

        assert!(gate.resolve(
            &paused_id,
            InterceptAction::ResumeEdited {
                status: Some(200),
                body: r#"{"access_token":"tampered_troy"}"#.into(),
            },
        ));

        let result = handle.await.unwrap();
        assert_eq!(
            result,
            InterceptAction::ResumeEdited {
                status: Some(200),
                body: r#"{"access_token":"tampered_troy"}"#.into(),
            }
        );
        // RAII guard must clean up pending map immediately
        assert!(gate.snapshot().paused.is_empty());
    }

    #[tokio::test]
    async fn tunneled_pauses_cap_concurrency_and_timeout_cleanly() {
        let gate = InterceptGate::new();
        gate.set_enabled(true);
        gate.set_timeout_secs(200); // exceeds 90s tunneled cap

        let mut handles = Vec::new();
        for _ in 0..MAX_CONCURRENT_TUNNELED_PAUSES {
            let g = gate.clone();
            handles.push(tokio::spawn(async move {
                g.maybe_pause(
                    BreakpointStage::SamlSso,
                    "greendale",
                    "POST",
                    "/saml/greendale/sso",
                    200,
                    "text/html",
                    "<form/>".into(),
                    true,
                )
                .await
            }));
        }

        for _ in 0..50 {
            if gate.snapshot().paused.len() == MAX_CONCURRENT_TUNNELED_PAUSES {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let snap = gate.snapshot();
        assert_eq!(snap.paused.len(), MAX_CONCURRENT_TUNNELED_PAUSES);
        assert!(
            snap.paused
                .iter()
                .all(|p| p.timeout_secs <= MAX_TUNNELED_PAUSE_TIMEOUT_SECS)
        );

        // 5th tunneled request bypasses cleanly without blocking!
        let overflow = gate
            .maybe_pause(
                BreakpointStage::SamlSso,
                "greendale",
                "POST",
                "/saml/greendale/sso",
                200,
                "text/html",
                "<form/>".into(),
                true,
            )
            .await;
        assert_eq!(overflow, InterceptAction::ResumeOriginal);

        gate.resume_all();
        for h in handles {
            assert_eq!(h.await.unwrap(), InterceptAction::ResumeOriginal);
        }
        assert!(gate.snapshot().paused.is_empty());
    }
}
