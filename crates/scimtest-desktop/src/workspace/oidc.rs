use std::collections::BTreeSet;

use rune::TextEdit;
use scimtest_core::oidc::{Faults, Identity, PlaygroundInput, ProtocolError};
use serde_json::Value;

use super::{Workspace, WorkspacePanel};

pub(super) mod view;

#[derive(Default)]
pub(super) struct Inspector {
    pub user: String,
    pub login_identifier: TextEdit,
    #[allow(dead_code)] // Hooked up at Gate 2 in view.rs:1472
    pub mfa: bool,
    pub keys: Vec<scimtest_core::signing::SigningKeyView>,
    pub fault: &'static str,
    pub refresh: bool,
    #[allow(dead_code)] // Hooked up at Gate 2 in view.rs:1472
    pub refresh_scope: TextEdit,
    pub result: Option<Value>,
    pub inspections: Vec<Value>,
    pub sessions: Vec<Value>,
    pub holders: Vec<Value>,
    pub flows: Vec<Value>,
    pub expanded_inspections: BTreeSet<usize>,
    pub expanded_flows: BTreeSet<usize>,
    pub previous_claims_open: bool,
    pub rotate_grace: &'static str,
    pub rotate_validity: &'static str,
}

impl Workspace {
    pub(super) fn refresh_identity(&mut self) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        if self.identity_refreshing || self.busy {
            self.identity_refresh_pending = true;
            return;
        }
        self.identity_refreshing = true;
        self.identity_refresh_pending = false;
        let identity = self.identity.clone();
        let store = self.store.clone();
        let requested_id = id.clone();
        self.background(
            move || {
                let id = requested_id;
                let settings = store.directory(&id)?.environment.settings;
                let saml = settings.supports_saml();
                Ok::<_, ProtocolError>(Snapshot {
                    inspections: identity.inspections(&id)?,
                    sessions: identity.sessions(&id)?,
                    holders: identity.token_holders(&id)?,
                    flows: identity.flows(&id)?,
                    keys: if saml || settings.supports_oidc() {
                        store.signing_key_views(&id)?
                    } else {
                        Vec::new()
                    },
                    saml_inspections: if saml {
                        identity.saml_inspections(&id)?
                    } else {
                        Vec::new()
                    },
                    saml_logouts: if saml {
                        identity.saml_logouts(&id)?
                    } else {
                        Vec::new()
                    },
                    presets: identity.resilience_presets(&id)?,
                    run: identity.resilience_run(&id)?,
                    manual: identity.faults(&id)?,
                    lifecycle: identity.lifecycle_runs(&id)?,
                })
            },
            move |view, result| {
                view.identity_refreshing = false;
                if view.selected.as_ref() == Some(&id) {
                    match result {
                        Ok(snapshot) => {
                            view.oidc.inspections = snapshot.inspections;
                            view.oidc.sessions = snapshot.sessions;
                            view.oidc.holders = snapshot.holders;
                            view.oidc.flows = snapshot.flows;
                            view.oidc.keys = snapshot.keys;
                            view.saml.inspections = snapshot.saml_inspections;
                            view.saml.logouts = snapshot.saml_logouts;
                            view.resilience.presets = snapshot.presets;
                            view.resilience.run = snapshot.run;
                            view.resilience.manual = snapshot.manual;
                            view.lifecycle.runs = snapshot.lifecycle;
                        }
                        Err(error) => view.fail(error.description),
                    }
                } else {
                    view.identity_refresh_pending = true;
                }
                if view.identity_refresh_pending {
                    view.refresh_identity();
                }
            },
        );
    }

    pub(super) fn identity_command(
        &mut self,
        action: impl FnOnce(Identity, String) -> Result<String, ProtocolError> + Send + 'static,
    ) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        if self.busy {
            return;
        }
        self.busy = true;
        self.identity_refresh_pending = false;
        let identity = self.identity.clone();
        let requested_id = id.clone();
        self.background(
            move || action(identity, requested_id),
            move |view, result| {
                view.busy = false;
                if view.selected.as_ref() != Some(&id) {
                    return;
                }
                match result {
                    Ok(message) => {
                        if matches!(
                            view.editor,
                            Some(super::Editor::Faults(_) | super::Editor::Lifecycle(_))
                        ) {
                            view.close_editor();
                        }
                        if !message.is_empty() {
                            view.message = message;
                            view.failed = false;
                        }
                    }
                    Err(error) => view.fail(error.description),
                }
                view.refresh_identity();
            },
        );
    }

    pub(super) fn run_oidc(&mut self) {
        self.execute_oidc_playground(false, String::new());
    }

    #[allow(dead_code)] // Hooked up at Gate 2 in view.rs:1472
    pub(super) fn run_oidc_refresh(&mut self) {
        let scope = self.oidc.refresh_scope.text.trim().to_owned();
        self.execute_oidc_playground(true, scope);
    }

    fn execute_oidc_playground(&mut self, force_refresh: bool, refresh_scope: String) {
        if self.busy {
            return;
        }
        let Some(directory) = self.directory() else {
            return;
        };
        let identifier_mode = directory.environment.settings.chooser_mode == "identifier";
        let active_users: Vec<_> = directory
            .projected_users()
            .into_iter()
            .filter(|user| user.fields.active && !user.deleted)
            .collect();
        let entered_identifier = self.oidc.login_identifier.text.trim().to_owned();
        let (user_id, login_identifier) = if identifier_mode && !entered_identifier.is_empty() {
            let matched = active_users
                .iter()
                .find(|user| {
                    user.fields.email.eq_ignore_ascii_case(&entered_identifier)
                        || user
                            .fields
                            .username
                            .eq_ignore_ascii_case(&entered_identifier)
                })
                .map(|user| user.id.clone())
                .unwrap_or_default();
            (matched, entered_identifier)
        } else {
            let user = active_users
                .into_iter()
                .min_by_key(|user| user.id != self.oidc.user);
            let Some(user) = user else {
                self.fail("Select an active user to run sign-in".into());
                return;
            };
            (user.id, user.fields.email)
        };
        let id = directory.environment.id.clone();
        let refresh = force_refresh || self.oidc.refresh;
        let input = PlaygroundInput {
            user_id,
            login_identifier,
            refresh,
            refresh_scope,
            faults: fault(self.oidc.fault),
        };
        self.open_panel(WorkspacePanel::OidcPlayground);
        self.oidc.previous_claims_open = false;
        let store = self.store.clone();
        let base = self.api_url.clone();
        let request_id = id.clone();
        self.busy = true;
        self.task(
            scimtest_core::oidc::playground(store, request_id, base, input),
            move |view, result, _| {
                view.busy = false;
                if view.selected.as_ref() != Some(&id) {
                    return;
                }
                match result {
                    Ok(result) => {
                        view.failed = result.get("error").is_some();
                        view.message = result["error"]
                            .as_str()
                            .unwrap_or(if refresh {
                                "Tokens refreshed"
                            } else {
                                "Sign-in completed"
                            })
                            .into();
                        view.oidc.result = Some(result);
                    }
                    Err(error) => view.fail(error.description),
                }
                view.refresh_identity();
            },
        );
    }
}

struct Snapshot {
    inspections: Vec<Value>,
    sessions: Vec<Value>,
    holders: Vec<Value>,
    flows: Vec<Value>,
    keys: Vec<scimtest_core::signing::SigningKeyView>,
    saml_inspections: Vec<Value>,
    saml_logouts: Vec<Value>,
    presets: Vec<scimtest_core::oidc::ResiliencePreset>,
    run: Option<scimtest_core::oidc::ResilienceRun>,
    manual: Faults,
    lifecycle: Vec<scimtest_core::oidc::LifecycleRun>,
}

pub(in crate::workspace) fn fault(name: &str) -> Option<Faults> {
    let mut fault = Faults::default();
    match name {
        "Expired ID token" => fault.id_token_ttl = Some("-1m".into()),
        "Broken signature" => fault.break_signature = true,
        "Missing email" => fault.drop_claims = vec!["email".into()],
        "Wrong audience" => fault.tamper = vec!["wrong_audience".into()],
        "Unsigned token" => fault.tamper = vec!["alg_none".into()],
        "Token endpoint error" => fault.token_error = "temporarily_unavailable".into(),
        _ => return None,
    }
    Some(fault)
}
