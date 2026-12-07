use rune::{El, FileDialogOptions, FileDialogResult, ScrollSpec, TextEdit, Tx, col, el, row};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, ScrollBar, Switch, TextArea, TextInput,
};
use scimtest_core::{
    intercept::{BreakpointStage, InterceptAction, InterceptSnapshot, PausedExchange},
    lab::VerificationState,
    rp::{
        ExternalIdp, RpCapture, apply_saml_metadata_xml, fetch_oidc_discovery_into, infer_persona,
    },
    scim::server::{ScimServerConfig, ScimServerMetrics, ScimServerPreset},
};

use super::{
    Tab, Workspace,
    view::{Choice, badge_pill, copy_button, dropdown, empty_card, font_text, rule},
    workbench::copy_secret_button,
};
use crate::theme::{MEDIUM, SEMIBOLD, Ui};

fn mono_text(content: impl Into<String>, size: f32, color: rune::Color, ui: &Ui) -> El {
    font_text(content, size, 400.0, color, ui).font(ui.k.ty.mono)
}

pub(super) struct BreakpointsState {
    pub snapshot: InterceptSnapshot,
    pub selected_paused_id: Option<String>,
    pub edit_status: TextEdit,
    pub edit_body: TextEdit,
    pub timeout_input: TextEdit,
}

impl Default for BreakpointsState {
    fn default() -> Self {
        Self {
            snapshot: InterceptSnapshot {
                enabled: false,
                rules: Vec::new(),
                paused: Vec::new(),
                timeout_secs: scimtest_core::intercept::DEFAULT_PAUSE_TIMEOUT_SECS,
            },
            selected_paused_id: None,
            edit_status: TextEdit::new("200"),
            edit_body: TextEdit::new(""),
            timeout_input: TextEdit::new("60"),
        }
    }
}

pub(super) struct MockScimState {
    pub config: ScimServerConfig,
    pub metrics: ScimServerMetrics,
    pub bearer_input: TextEdit,
    pub latency_input: TextEdit,
    pub fail_every_input: TextEdit,
}

impl Default for MockScimState {
    fn default() -> Self {
        Self {
            config: ScimServerConfig::default_for(""),
            metrics: ScimServerMetrics::default(),
            bearer_input: TextEdit::new(""),
            latency_input: TextEdit::new("0"),
            fail_every_input: TextEdit::new("0"),
        }
    }
}

pub(super) struct ReverseRpState {
    pub idps: Vec<ExternalIdp>,
    pub selected_id: Option<String>,
    pub captures: Vec<RpCapture>,
    pub draft: ExternalIdp,
    pub name_edit: TextEdit,
    pub slug_edit: TextEdit,
    pub discovery_url_edit: TextEdit,
    pub oidc_issuer_edit: TextEdit,
    pub oidc_auth_edit: TextEdit,
    pub oidc_token_edit: TextEdit,
    pub oidc_userinfo_edit: TextEdit,
    pub oidc_jwks_edit: TextEdit,
    pub oidc_client_id_edit: TextEdit,
    pub oidc_client_secret_edit: TextEdit,
    pub oidc_scopes_edit: TextEdit,
    pub saml_entity_edit: TextEdit,
    pub saml_sso_edit: TextEdit,
    pub saml_slo_edit: TextEdit,
    pub saml_cert_edit: TextEdit,
    pub saml_meta_paste: TextEdit,
}

impl Default for ReverseRpState {
    fn default() -> Self {
        let draft = ExternalIdp::new_draft("External IdP");
        let mut s = Self {
            idps: Vec::new(),
            selected_id: None,
            captures: Vec::new(),
            draft: draft.clone(),
            name_edit: TextEdit::new(""),
            slug_edit: TextEdit::new(""),
            discovery_url_edit: TextEdit::new(""),
            oidc_issuer_edit: TextEdit::new(""),
            oidc_auth_edit: TextEdit::new(""),
            oidc_token_edit: TextEdit::new(""),
            oidc_userinfo_edit: TextEdit::new(""),
            oidc_jwks_edit: TextEdit::new(""),
            oidc_client_id_edit: TextEdit::new(""),
            oidc_client_secret_edit: TextEdit::new(""),
            oidc_scopes_edit: TextEdit::new("openid profile email"),
            saml_entity_edit: TextEdit::new(""),
            saml_sso_edit: TextEdit::new(""),
            saml_slo_edit: TextEdit::new(""),
            saml_cert_edit: TextEdit::new(""),
            saml_meta_paste: TextEdit::new(""),
        };
        s.load_draft(draft);
        s
    }
}

impl ReverseRpState {
    pub fn load_draft(&mut self, idp: ExternalIdp) {
        self.name_edit = TextEdit::new(&idp.name);
        self.slug_edit = TextEdit::new(&idp.slug);
        self.oidc_issuer_edit = TextEdit::new(&idp.oidc_issuer);
        self.oidc_auth_edit = TextEdit::new(&idp.oidc_authorization_endpoint);
        self.oidc_token_edit = TextEdit::new(&idp.oidc_token_endpoint);
        self.oidc_userinfo_edit = TextEdit::new(&idp.oidc_userinfo_endpoint);
        self.oidc_jwks_edit = TextEdit::new(&idp.oidc_jwks_uri);
        self.oidc_client_id_edit = TextEdit::new(&idp.oidc_client_id);
        self.oidc_client_secret_edit = TextEdit::new(&idp.oidc_client_secret);
        self.oidc_scopes_edit = TextEdit::new(&idp.oidc_scopes);
        self.saml_entity_edit = TextEdit::new(&idp.saml_idp_entity_id);
        self.saml_sso_edit = TextEdit::new(&idp.saml_sso_url);
        self.saml_slo_edit = TextEdit::new(&idp.saml_slo_url);
        self.saml_cert_edit = TextEdit::new(&idp.saml_idp_certificate_pem);
        self.draft = idp;
    }

    pub fn collect_draft(&self) -> ExternalIdp {
        let mut out = self.draft.clone();
        out.name = self.name_edit.text.trim().to_owned();
        out.slug = self.slug_edit.text.trim().to_owned();
        out.oidc_issuer = self.oidc_issuer_edit.text.trim().to_owned();
        out.oidc_authorization_endpoint = self.oidc_auth_edit.text.trim().to_owned();
        out.oidc_token_endpoint = self.oidc_token_edit.text.trim().to_owned();
        out.oidc_userinfo_endpoint = self.oidc_userinfo_edit.text.trim().to_owned();
        out.oidc_jwks_uri = self.oidc_jwks_edit.text.trim().to_owned();
        out.oidc_client_id = self.oidc_client_id_edit.text.trim().to_owned();
        out.oidc_client_secret = self.oidc_client_secret_edit.text.trim().to_owned();
        out.oidc_scopes = self.oidc_scopes_edit.text.trim().to_owned();
        out.saml_idp_entity_id = self.saml_entity_edit.text.trim().to_owned();
        out.saml_sso_url = self.saml_sso_edit.text.trim().to_owned();
        out.saml_slo_url = self.saml_slo_edit.text.trim().to_owned();
        out.saml_idp_certificate_pem = self.saml_cert_edit.text.trim().to_owned();
        out
    }
}

impl Workspace {
    pub(super) fn refresh_breakpoints(&mut self) {
        let snap = self.identity.intercept().snapshot();
        let current_still_paused = self
            .breakpoints
            .selected_paused_id
            .as_deref()
            .is_some_and(|id| snap.paused.iter().any(|p| p.id == id));
        if !current_still_paused {
            if let Some(first) = snap.paused.first() {
                self.select_paused_exchange(first);
            } else {
                self.breakpoints.selected_paused_id = None;
            }
        }
        self.breakpoints.snapshot = snap;
    }

    fn select_paused_exchange(&mut self, ex: &PausedExchange) {
        self.breakpoints.selected_paused_id = Some(ex.id.clone());
        self.breakpoints.edit_status = TextEdit::new(ex.status.to_string());
        self.breakpoints.edit_body = TextEdit::new(&ex.body);
    }

    pub(super) fn refresh_mock_scim(&mut self) {
        let Some(env_id) = self.selected.clone() else {
            return;
        };
        let cfg = self
            .store
            .scim_server_config(&env_id)
            .unwrap_or_else(|_| ScimServerConfig::default_for(&env_id));
        let metrics = self.identity.scim_server().metrics(&env_id);
        let env_changed = self.mock_scim.config.environment_id != env_id;
        if env_changed || self.mock_scim.config != cfg {
            self.mock_scim.bearer_input = TextEdit::new(&cfg.bearer_token);
            self.mock_scim.latency_input = TextEdit::new(cfg.latency_ms.to_string());
            self.mock_scim.fail_every_input = TextEdit::new(cfg.fail_every_n.to_string());
        }
        self.mock_scim.config = cfg;
        self.mock_scim.metrics = metrics;
    }

    pub(super) fn save_mock_scim_config(&mut self, mut cfg: ScimServerConfig) {
        let Some(env_id) = self.selected.clone() else {
            return;
        };
        cfg.environment_id = env_id;
        cfg.bearer_token = self.mock_scim.bearer_input.text.trim().to_owned();
        cfg.latency_ms = self
            .mock_scim
            .latency_input
            .text
            .trim()
            .parse::<u32>()
            .unwrap_or(0)
            .min(10_000);
        cfg.fail_every_n = self
            .mock_scim
            .fail_every_input
            .text
            .trim()
            .parse::<u32>()
            .unwrap_or(0)
            .min(1000);
        if cfg.tunnel_exposed && cfg.bearer_token.is_empty() {
            self.fail(
                "Set a Bearer token before exposing Inbound Mock SCIM Server over the public tunnel."
                    .into(),
            );
            return;
        }
        let store = self.store.clone();
        self.background(
            move || store.save_scim_server_config(&cfg),
            |view, res| match res {
                Ok(saved) => {
                    view.mock_scim.config = saved;
                    view.flash("Saved Inbound Mock SCIM 2.0 Server settings".into());
                }
                Err(err) => view.fail(err.to_string()),
            },
        );
    }

    pub(super) fn refresh_reverse_rp(&mut self) {
        let idps = self.store.external_idps().unwrap_or_default();
        let captures = self
            .identity
            .rp()
            .captures(self.reverse_rp.selected_id.as_deref());
        let selected_valid = self
            .reverse_rp
            .selected_id
            .as_deref()
            .is_some_and(|id| idps.iter().any(|i| i.id == id));
        if !selected_valid && let Some(first) = idps.first().cloned() {
            self.reverse_rp.selected_id = Some(first.id.clone());
            self.reverse_rp.load_draft(first);
        }
        self.reverse_rp.idps = idps;
        self.reverse_rp.captures = captures;
    }

    fn save_reverse_rp_draft(&mut self) {
        let draft = self.reverse_rp.collect_draft();
        let store = self.store.clone();
        self.background(
            move || store.save_external_idp(&draft),
            |view, res| match res {
                Ok(saved) => {
                    view.reverse_rp.selected_id = Some(saved.id.clone());
                    view.reverse_rp.load_draft(saved);
                    view.refresh_reverse_rp();
                    view.flash("Saved External IdP profile".into());
                }
                Err(err) => view.fail(err.to_string()),
            },
        );
    }

    fn fetch_reverse_rp_discovery(&mut self) {
        let url = self.reverse_rp.discovery_url_edit.text.trim().to_owned();
        if url.is_empty() {
            self.fail("Enter an OIDC issuer or /.well-known/openid-configuration URL".into());
            return;
        }
        let mut draft = self.reverse_rp.collect_draft();
        let handle = self.executor.clone();
        self.background(
            move || -> Result<ExternalIdp, scimtest_core::Error> {
                handle.block_on(fetch_oidc_discovery_into(&mut draft, &url))?;
                Ok(draft)
            },
            |view, res| match res {
                Ok(updated) => {
                    view.reverse_rp.load_draft(updated);
                    view.flash("Imported OIDC Discovery endpoints".into());
                }
                Err(err) => view.fail(err.to_string()),
            },
        );
    }

    fn import_reverse_rp_saml_metadata(&mut self, xml: String) {
        let mut draft = self.reverse_rp.collect_draft();
        match apply_saml_metadata_xml(&mut draft, &xml) {
            Ok(()) => {
                self.reverse_rp.load_draft(draft);
                self.reverse_rp.saml_meta_paste = TextEdit::new("");
                self.flash("Imported SAML IdP Metadata XML".into());
            }
            Err(err) => self.fail(err.to_string()),
        }
    }

    fn point_reverse_rp_at_active_env(&mut self) {
        let Some(dir) = self.directory().cloned() else {
            self.fail("Select a local environment first".into());
            return;
        };
        let env = dir.environment;
        let base = self.effective_base_url();
        let slug = env.slug.clone();
        let mut draft = ExternalIdp::new_draft(&format!("{} (Self-Loop)", env.name));
        draft.slug = format!("{}-rp", env.slug);
        draft.protocol = if env.settings.supports_oidc() && env.settings.supports_saml() {
            "both".into()
        } else if env.settings.supports_saml() {
            "saml".into()
        } else {
            "oidc".into()
        };
        let issuer = format!("{}/oidc/{slug}", base.trim_end_matches('/'));
        draft.oidc_issuer = issuer.clone();
        draft.oidc_authorization_endpoint = format!("{issuer}/authorize");
        draft.oidc_token_endpoint = format!("{issuer}/token");
        draft.oidc_userinfo_endpoint = format!("{issuer}/userinfo");
        draft.oidc_jwks_uri = format!("{issuer}/jwks");
        draft.oidc_end_session_endpoint = format!("{issuer}/logout");
        draft.oidc_client_id = env.settings.oidc_client_id.clone();
        draft.oidc_client_secret = env.settings.oidc_client_secret.clone();
        draft.saml_idp_entity_id = format!("{}/saml/{slug}/metadata", base.trim_end_matches('/'));
        draft.saml_sso_url = format!("{}/saml/{slug}/sso", base.trim_end_matches('/'));
        draft.saml_slo_url = format!("{}/saml/{slug}/slo", base.trim_end_matches('/'));
        if let Ok(key) = self.store.active_signing_key(&env.id) {
            draft.saml_idp_certificate_pem = key.stored.certificate_pem;
        }
        self.reverse_rp.selected_id = None;
        self.reverse_rp.load_draft(draft);
        self.flash(format!(
            "Pre-filled Reverse RP/SP profile from {} — click Save Profile to activate callbacks",
            env.name
        ));
    }

    fn clone_reverse_rp_as_local_env(&mut self) {
        let Some(idp_id) = self.reverse_rp.selected_id.clone() else {
            self.fail("Save the External IdP profile before cloning it".into());
            return;
        };
        let store = self.store.clone();
        let base = self.effective_base_url();
        self.background(
            move || -> Result<
                (
                    scimtest_core::model::Environment,
                    Vec<scimtest_core::model::Directory>,
                ),
                scimtest_core::Error,
            > {
                let env = store.clone_external_idp_to_local_env(&idp_id, &base)?;
                let snap = store.snapshot()?;
                Ok((env, snap))
            },
            |view, res| match res {
                Ok((env, snap)) => {
                    let env_id = env.id.clone();
                    let name = env.name.clone();
                    let persona = env.settings.persona.clone();
                    view.replace_snapshot(snap);
                    view.select_environment(env_id);
                    view.flash(format!(
                        "Cloned local twin \"{name}\" (persona: {persona}) with Greendale sample users"
                    ));
                }
                Err(err) => view.fail(err.to_string()),
            },
        );
    }

    /// Persistent top-of-page banner whenever any live flow is paused at a breakpoint.
    pub(super) fn breakpoint_banner(&self, ui: &Ui) -> Option<El> {
        let count = self.breakpoints.snapshot.paused.len();
        if count == 0 {
            return None;
        }
        let first = &self.breakpoints.snapshot.paused[0];
        let p = ui.p;
        let k = &ui.k;
        let summary = if count == 1 {
            format!(
                "Paused live flow: {} {} ({})",
                first.method,
                first.path,
                first.stage.label()
            )
        } else {
            format!(
                "{count} live flows paused (oldest: {} {})",
                first.method, first.path
            )
        };
        Some(
            row()
                .key("breakpoint-banner")
                .w_full()
                .mb(12.0)
                .px(14.0)
                .py(10.0)
                .gap(10.0)
                .center_y()
                .radius(10.0)
                .fill(p.warn_soft)
                .border(1.0, p.warn)
                .child(badge_pill("PAUSED", p.warn, p.canvas, None, ui))
                .child(font_text(summary, 13.0, SEMIBOLD, p.strong, ui).grow(1.0))
                .child(
                    Button::new("Inspect & Edit")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut Workspace| s.show_tab(Tab::Breakpoints))
                        .build(k)
                        .key("breakpoint-banner-inspect"),
                )
                .child(
                    Button::new("Resume All")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut Workspace| {
                            s.identity.intercept().resume_all();
                            s.refresh_breakpoints();
                            s.flash("Resumed all paused flows".into());
                        })
                        .build(k)
                        .key("breakpoint-banner-resume-all"),
                ),
        )
    }

    pub(super) fn breakpoints_page(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let snap = &self.breakpoints.snapshot;

        let controls = row()
            .key("bp-controls")
            .w_full()
            .padding(16.0)
            .gap(16.0)
            .flex_wrap()
            .center_y()
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row().gap(10.0).center_y().child(
                    Switch::new(snap.enabled)
                        .label(if snap.enabled {
                            "Breakpoints Armed"
                        } else {
                            "Arm Live Breakpoints"
                        })
                        .on_toggle(|s: &mut Workspace| {
                            let on = !s.breakpoints.snapshot.enabled;
                            s.identity.intercept().set_enabled(on);
                            s.refresh_breakpoints();
                            s.flash(if on {
                                "Live breakpoints armed (OIDC/SAML/Mock SCIM)".into()
                            } else {
                                "Live breakpoints disarmed; released any paused flows".into()
                            });
                        })
                        .build(k)
                        .key("bp-master-switch"),
                ),
            )
            .child(
                row()
                    .gap(6.0)
                    .center_y()
                    .child(font_text("Timeout (s):", 12.0, MEDIUM, p.muted, ui))
                    .child(
                        TextInput::new(&self.breakpoints.timeout_input)
                            .label("Pause timeout seconds")
                            .width(Some(72.0))
                            .on_edit(|s: &mut Workspace| &mut s.breakpoints.timeout_input)
                            .build(k)
                            .key("bp-timeout-input"),
                    )
                    .child(
                        Button::new("Apply")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut Workspace| {
                                let secs = s
                                    .breakpoints
                                    .timeout_input
                                    .text
                                    .trim()
                                    .parse::<u64>()
                                    .unwrap_or(60);
                                s.identity.intercept().set_timeout_secs(secs);
                                s.refresh_breakpoints();
                                s.flash(format!(
                                    "Pause timeout set to {}s (tunneled capped at 90s)",
                                    s.breakpoints.snapshot.timeout_secs
                                ));
                            })
                            .build(k)
                            .key("bp-timeout-apply"),
                    ),
            )
            .child(el().grow(1.0))
            .child(badge_pill(
                "Lock-free · Tunneled max 90s / 4 slots",
                p.soft,
                p.muted,
                Some(p.line),
                ui,
            ))
            .child(
                Button::new(format!("Resume All ({})", snap.paused.len()))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(snap.paused.is_empty())
                    .on_press(|s: &mut Workspace| {
                        s.identity.intercept().resume_all();
                        s.refresh_breakpoints();
                    })
                    .build(k)
                    .key("bp-resume-all"),
            );

        // Stage rules row
        let mut rules_row = row().w_full().gap(10.0).flex_wrap().center_y();
        for stage in BreakpointStage::ALL {
            let matching = snap.rules.iter().find(|r| r.stage == *stage);
            let enabled = matching.is_some_and(|r| r.enabled);
            let rule_id = matching
                .map(|r| r.id.clone())
                .unwrap_or_else(|| format!("bp_{stage:?}"));
            let stage_val = *stage;
            rules_row = rules_row.child(
                row()
                    .px(12.0)
                    .py(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(8.0)
                    .border(1.0, if enabled { p.accent } else { p.line })
                    .fill(if enabled {
                        p.accent.alpha(0.10)
                    } else {
                        p.soft
                    })
                    .child(
                        Checkbox::new(enabled)
                            .label(stage.label())
                            .on_toggle(move |s: &mut Workspace| {
                                let exists = s
                                    .identity
                                    .intercept()
                                    .snapshot()
                                    .rules
                                    .iter()
                                    .any(|r| r.id == rule_id);
                                if exists {
                                    s.identity.intercept().toggle_rule(&rule_id);
                                } else {
                                    s.identity.intercept().upsert_rule(
                                        scimtest_core::intercept::BreakpointRule {
                                            id: rule_id.clone(),
                                            enabled: true,
                                            stage: stage_val,
                                            env_slug: String::new(),
                                            path_contains: String::new(),
                                        },
                                    );
                                }
                                s.refresh_breakpoints();
                            })
                            .build(k)
                            .key(format!("bp-rule-{stage:?}")),
                    ),
            );
        }
        let rules_card = col()
            .key("bp-rules-card")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "Pause Stages (matches local & tunneled protocol responses before sending)",
                12.5,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(rules_row);

        let paused_section = if snap.paused.is_empty() {
            empty_card(
                "bp-empty",
                if snap.enabled {
                    "Listening for matching protocol flows…"
                } else {
                    "No flows paused"
                },
                "Arm breakpoints above, then run an OIDC login, SAML SSO, or Inbound Mock SCIM write. Live responses pause here so you can inspect, mutate, or abort them before the client receives them.",
                None,
                ui,
            )
        } else {
            let mut queue_row = row().w_full().gap(8.0).flex_wrap();
            for ex in &snap.paused {
                let selected = self.breakpoints.selected_paused_id.as_deref() == Some(&ex.id);
                let ex_clone = ex.clone();
                queue_row = queue_row.child(
                    Button::new(format!("{} {}", ex.method, ex.path))
                        .variant(if selected {
                            ButtonVariant::Contrast
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut Workspace| s.select_paused_exchange(&ex_clone))
                        .build(k)
                        .key(format!("bp-paused-{}", ex.id)),
                );
            }

            let active = self
                .breakpoints
                .selected_paused_id
                .as_deref()
                .and_then(|id| snap.paused.iter().find(|p| p.id == id))
                .or_else(|| snap.paused.first());

            let mut editor_card = col()
                .key("bp-editor-card")
                .w_full()
                .padding(16.0)
                .gap(12.0)
                .radius(10.0)
                .border(1.0, p.warn)
                .fill(p.card)
                .child(queue_row);

            if let Some(ex) = active {
                let id_orig = ex.id.clone();
                let id_edit = ex.id.clone();
                let id_abort = ex.id.clone();
                let body_for_lab = self.breakpoints.edit_body.text.clone();

                editor_card = editor_card
                    .child(rule(p))
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .flex_wrap()
                            .child(badge_pill(ex.stage.label(), p.warn_soft, p.warn, None, ui))
                            .child(mono_text(
                                format!("{} {}", ex.method, ex.path),
                                12.5,
                                p.strong,
                                ui,
                            ))
                            .child(if ex.tunneled {
                                badge_pill("Tunneled", p.danger_soft, p.danger, None, ui)
                            } else {
                                badge_pill("Loopback", p.soft, p.muted, Some(p.line), ui)
                            })
                            .child(el().grow(1.0))
                            .child(font_text("HTTP Status:", 12.0, MEDIUM, p.muted, ui))
                            .child(
                                TextInput::new(&self.breakpoints.edit_status)
                                    .label("Edited HTTP status")
                                    .width(Some(68.0))
                                    .on_edit(|s: &mut Workspace| &mut s.breakpoints.edit_status)
                                    .build(k)
                                    .key("bp-edit-status"),
                            ),
                    )
                    .child(
                        TextArea::new(&self.breakpoints.edit_body)
                            .width(None)
                            .label("Intercepted response payload")
                            .auto_grow(6, 14)
                            .on_edit(|s: &mut Workspace| &mut s.breakpoints.edit_body)
                            .build(k)
                            .key("bp-edit-body"),
                    )
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .flex_wrap()
                            .center_y()
                            .child(
                                Button::new("Resume Edited")
                                    .variant(ButtonVariant::Contrast)
                                    .control_size(ControlSize::Regular)
                                    .on_press(move |s: &mut Workspace| {
                                        let status = s
                                            .breakpoints
                                            .edit_status
                                            .text
                                            .trim()
                                            .parse::<u16>()
                                            .ok();
                                        let body = s.breakpoints.edit_body.text.clone();
                                        s.identity.intercept().resolve(
                                            &id_edit,
                                            InterceptAction::ResumeEdited { status, body },
                                        );
                                        s.refresh_breakpoints();
                                        s.flash("Resumed flow with edited response".into());
                                    })
                                    .build(k)
                                    .key("bp-resume-edited"),
                            )
                            .child(
                                Button::new("Resume Original")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Regular)
                                    .on_press(move |s: &mut Workspace| {
                                        s.identity
                                            .intercept()
                                            .resolve(&id_orig, InterceptAction::ResumeOriginal);
                                        s.refresh_breakpoints();
                                        s.flash("Resumed original response untouched".into());
                                    })
                                    .build(k)
                                    .key("bp-resume-original"),
                            )
                            .child(
                                Button::new("Abort (500)")
                                    .variant(ButtonVariant::Danger)
                                    .control_size(ControlSize::Regular)
                                    .on_press(move |s: &mut Workspace| {
                                        s.identity.intercept().resolve(
                                            &id_abort,
                                            InterceptAction::Abort {
                                                status: 500,
                                                message: "Aborted by scimtest breakpoint".into(),
                                            },
                                        );
                                        s.refresh_breakpoints();
                                        s.flash("Aborted paused flow with HTTP 500".into());
                                    })
                                    .build(k)
                                    .key("bp-abort"),
                            )
                            .child(el().grow(1.0))
                            .child(
                                Button::new("Inspect in Lab")
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut Workspace| {
                                        s.open_in_lab(body_for_lab.clone());
                                    })
                                    .build(k)
                                    .key("bp-open-lab"),
                            ),
                    );
            }
            editor_card
        };

        col()
            .key("bp-scroll")
            .w_full()
            .h_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(
                col()
                    .w_full()
                    .gap(14.0)
                    .pb(20.0)
                    .child(controls)
                    .child(rules_card)
                    .child(paused_section),
            )
            .scroll_bar(k)
    }

    pub(super) fn mock_scim_page(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let Some(dir) = self.directory() else {
            return empty_card(
                "mock-scim-no-env",
                "Select an environment",
                "Choose an environment to configure its Inbound Mock SCIM 2.0 Server.",
                None,
                ui,
            );
        };
        let env = &dir.environment;
        let cfg = &self.mock_scim.config;
        let metrics = &self.mock_scim.metrics;
        let base_url = format!(
            "{}/scim/v2/{}",
            self.effective_base_url().trim_end_matches('/'),
            env.slug
        );

        let cfg_toggle = cfg.clone();
        let cfg_tunnel = cfg.clone();
        let cfg_etag = cfg.clone();
        let cfg_save = cfg.clone();

        let preset_choices: Vec<Choice> = ScimServerPreset::ALL
            .iter()
            .map(|&preset| {
                let mut next = cfg.clone();
                next.preset = preset;
                Choice::new(preset.label(), move |s: &mut Workspace| {
                    s.save_mock_scim_config(next.clone());
                })
                .checked(cfg.preset == preset)
            })
            .collect();

        let header_card = col()
            .key("mock-scim-config-card")
            .w_full()
            .padding(16.0)
            .gap(12.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        Switch::new(cfg.enabled)
                            .label(if cfg.enabled {
                                "Inbound Mock SCIM 2.0 Server Active"
                            } else {
                                "Enable Inbound Mock SCIM 2.0 Server"
                            })
                            .on_toggle(move |s: &mut Workspace| {
                                let mut next = cfg_toggle.clone();
                                next.enabled = !next.enabled;
                                s.save_mock_scim_config(next);
                            })
                            .build(k)
                            .key("mock-scim-enable-switch"),
                    )
                    .child(el().grow(1.0))
                    .child(badge_pill(
                        if cfg.tunnel_exposed {
                            "Public Tunnel Opt-In"
                        } else {
                            "Loopback Only"
                        },
                        if cfg.tunnel_exposed {
                            p.warn_soft
                        } else {
                            p.soft
                        },
                        if cfg.tunnel_exposed { p.warn } else { p.muted },
                        Some(p.line),
                        ui,
                    )),
            )
            .child(rule(p))
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(font_text("SCIM 2.0 Endpoint:", 12.0, SEMIBOLD, p.muted, ui))
                    .child(mono_text(base_url.clone(), 12.5, p.strong, ui).grow(1.0))
                    .child(copy_button("mock-scim-copy-url", "Copy URL", base_url, ui)),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(4.0)
                            .child(font_text(
                                "Bearer Token (required for public tunnel; optional on 127.0.0.1)",
                                12.0,
                                MEDIUM,
                                p.muted,
                                ui,
                            ))
                            .child(
                                TextInput::new(&self.mock_scim.bearer_input)
                                    .width(None)
                                    .label("Mock SCIM bearer token")
                                    .placeholder("Leave blank for open loopback, or set a strong Bearer token")
                                    .on_edit(|s: &mut Workspace| &mut s.mock_scim.bearer_input)
                                    .build(k)
                                    .key("mock-scim-token-input"),
                            ),
                    )
                    .child(
                        Button::new("Generate")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut Workspace| {
                                let token = scimtest_core::scim::server::generate_bearer_token();
                                s.mock_scim.bearer_input = TextEdit::new(&token);
                                let next = s.mock_scim.config.clone();
                                s.save_mock_scim_config(next);
                            })
                            .build(k)
                            .key("mock-scim-gen-token"),
                    )
                    .child(copy_secret_button(
                        "mock-scim-copy-token",
                        "Copy Token",
                        self.mock_scim.bearer_input.text.clone(),
                        ui,
                    )),
            )
            .child(
                row()
                    .w_full()
                    .gap(16.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        Switch::new(cfg.tunnel_exposed)
                            .label("Expose over Public Tunnel (requires Bearer token)")
                            .on_toggle(move |s: &mut Workspace| {
                                let mut next = cfg_tunnel.clone();
                                next.tunnel_exposed = !next.tunnel_exposed;
                                s.save_mock_scim_config(next);
                            })
                            .build(k)
                            .key("mock-scim-tunnel-switch"),
                    )
                    .child(
                        Checkbox::new(cfg.require_etag)
                            .label("Enforce ETag If-Match (412 on stale writes)")
                            .on_toggle(move |s: &mut Workspace| {
                                let mut next = cfg_etag.clone();
                                next.require_etag = !next.require_etag;
                                s.save_mock_scim_config(next);
                            })
                            .build(k)
                            .key("mock-scim-etag-check"),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .center_y()
                    .child(font_text("Quirk Preset:", 12.0, SEMIBOLD, p.muted, ui))
                    .child(dropdown(
                        self,
                        "mock-scim-preset",
                        cfg.preset.label(),
                        Some(220.0),
                        false,
                        preset_choices,
                        ui,
                        layer,
                    ))
                    .child(font_text("Latency (ms):", 12.0, MEDIUM, p.muted, ui))
                    .child(
                        TextInput::new(&self.mock_scim.latency_input)
                            .label("Artificial latency milliseconds")
                            .width(Some(72.0))
                            .on_edit(|s: &mut Workspace| &mut s.mock_scim.latency_input)
                            .build(k)
                            .key("mock-scim-latency"),
                    )
                    .child(font_text("429 every N:", 12.0, MEDIUM, p.muted, ui))
                    .child(
                        TextInput::new(&self.mock_scim.fail_every_input)
                            .label("Periodic 429 failure cadence")
                            .width(Some(64.0))
                            .on_edit(|s: &mut Workspace| &mut s.mock_scim.fail_every_input)
                            .build(k)
                            .key("mock-scim-fail-every"),
                    )
                    .child(el().grow(1.0))
                    .child(
                        Button::new("Save Settings")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(move |s: &mut Workspace| {
                                s.save_mock_scim_config(cfg_save.clone());
                            })
                            .build(k)
                            .key("mock-scim-save"),
                    ),
            );

        // One-shot chaos controls
        let mut chaos_row = row().w_full().gap(8.0).flex_wrap().center_y();
        for (code, label) in [
            (429u16, "Arm Next 429"),
            (500, "Arm Next 500"),
            (503, "Arm Next 503"),
            (0, "Clear One-Shot"),
        ] {
            let mut next = cfg.clone();
            next.next_error_status = code;
            let active = code > 0 && cfg.next_error_status == code;
            chaos_row = chaos_row.child(
                Button::new(label)
                    .variant(if active {
                        ButtonVariant::Danger
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut Workspace| s.save_mock_scim_config(next.clone()))
                    .build(k)
                    .key(format!("mock-scim-oneshot-{code}")),
            );
        }

        let mut telemetry_card = col()
            .key("mock-scim-telemetry-card")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .center_y()
                    .child(font_text(
                        format!(
                            "Live Telemetry · {} inbound requests · {} users · {} groups in SQLite",
                            metrics.request_count,
                            dir.users.iter().filter(|u| !u.deleted).count(),
                            dir.groups.iter().filter(|g| !g.deleted).count(),
                        ),
                        13.0,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    ))
                    .child(el().grow(1.0))
                    .child(
                        Button::new("View SCIM Traffic")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut Workspace| s.show_tab(Tab::Traffic))
                            .build(k)
                            .key("mock-scim-open-traffic"),
                    ),
            )
            .child(chaos_row);

        if !metrics.warnings.is_empty() {
            telemetry_card = telemetry_card.child(rule(p)).child(font_text(
                format!("Non-RFC Client Quirk Warnings ({})", metrics.warnings.len()),
                12.0,
                SEMIBOLD,
                p.warn,
                ui,
            ));
            for w in metrics.warnings.iter().rev().take(8) {
                telemetry_card =
                    telemetry_card.child(font_text(format!("• {w}"), 12.0, 400.0, p.text, ui));
            }
        }

        col()
            .key("mock-scim-scroll")
            .w_full()
            .h_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(
                col()
                    .w_full()
                    .gap(14.0)
                    .pb(20.0)
                    .child(header_card)
                    .child(telemetry_card),
            )
            .scroll_bar(k)
    }

    pub(super) fn reverse_rp_page(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let rp = &self.reverse_rp;
        let base = self.effective_base_url();
        let preview_draft = rp.collect_draft();
        let oidc_cb = preview_draft.oidc_callback_url(&base);
        let saml_meta = preview_draft.saml_metadata_url(&base);
        let saml_acs = preview_draft.saml_acs_url(&base);

        // Top profile selector bar
        let mut profiles_bar = row()
            .key("rp-profiles-bar")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y();
        for idp in &rp.idps {
            let selected = rp.selected_id.as_deref() == Some(&idp.id);
            let idp_c = idp.clone();
            profiles_bar = profiles_bar.child(
                Button::new(idp.name.clone())
                    .variant(if selected {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut Workspace| {
                        s.reverse_rp.selected_id = Some(idp_c.id.clone());
                        s.reverse_rp.load_draft(idp_c.clone());
                        s.refresh_reverse_rp();
                    })
                    .build(k)
                    .key(format!("rp-select-{}", idp.id)),
            );
        }
        profiles_bar = profiles_bar
            .child(
                Button::new("+ New External IdP")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut Workspace| {
                        s.reverse_rp.selected_id = None;
                        s.reverse_rp
                            .load_draft(ExternalIdp::new_draft("Okta / Entra External"));
                    })
                    .build(k)
                    .key("rp-new-profile"),
            )
            .child(
                Button::new("Point at Active Local Env (Self-Loop)")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut Workspace| s.point_reverse_rp_at_active_env())
                    .build(k)
                    .key("rp-point-local"),
            );

        let proto_choices: Vec<Choice> = [
            ("oidc", "OIDC RP"),
            ("saml", "SAML SP"),
            ("both", "OIDC + SAML"),
        ]
        .into_iter()
        .map(|(val, label)| {
            Choice::new(label, move |s: &mut Workspace| {
                s.reverse_rp.draft.protocol = val.into();
            })
            .checked(rp.draft.protocol == val)
        })
        .collect();

        let proto_label = match rp.draft.protocol.as_str() {
            "saml" => "SAML SP",
            "both" => "OIDC + SAML",
            _ => "OIDC RP",
        };

        let inferred = infer_persona(&preview_draft);

        let form_card = col()
            .key("rp-form-card")
            .w_full()
            .padding(16.0)
            .gap(12.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(180.0)
                            .gap(4.0)
                            .child(font_text("External IdP Name", 11.5, MEDIUM, p.muted, ui))
                            .child(
                                TextInput::new(&rp.name_edit)
                                    .width(None)
                                    .label("External IdP name")
                                    .placeholder("Okta Staging / Entra Tenant")
                                    .on_edit(|s: &mut Workspace| &mut s.reverse_rp.name_edit)
                                    .build(k)
                                    .key("rp-name-input"),
                            ),
                    )
                    .child(
                        col()
                            .w(180.0)
                            .gap(4.0)
                            .child(font_text("Callback Slug", 11.5, MEDIUM, p.muted, ui))
                            .child(
                                TextInput::new(&rp.slug_edit)
                                    .width(None)
                                    .label("External IdP slug")
                                    .placeholder("okta-staging")
                                    .on_edit(|s: &mut Workspace| &mut s.reverse_rp.slug_edit)
                                    .build(k)
                                    .key("rp-slug-input"),
                            ),
                    )
                    .child(
                        col()
                            .gap(4.0)
                            .child(font_text("Protocol", 11.5, MEDIUM, p.muted, ui))
                            .child(dropdown(
                                self,
                                "rp-protocol-select",
                                proto_label,
                                Some(140.0),
                                false,
                                proto_choices,
                                ui,
                                layer,
                            )),
                    )
                    .child(
                        row().pt(16.0).center_y().child(
                            Switch::new(rp.draft.tunnel_exposed)
                                .label("Tunnel opt-in")
                                .on_toggle(|s: &mut Workspace| {
                                    s.reverse_rp.draft.tunnel_exposed =
                                        !s.reverse_rp.draft.tunnel_exposed;
                                })
                                .build(k)
                                .key("rp-tunnel-switch"),
                        ),
                    ),
            )
            .child(rule(p))
            // Auto-importers
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        col().grow(1.0).min_w(0.0).child(
                            TextInput::new(&rp.discovery_url_edit)
                                .width(None)
                                .label("OIDC discovery URL")
                                .placeholder(
                                    "https://issuer.example.com/.well-known/openid-configuration",
                                )
                                .on_edit(|s: &mut Workspace| &mut s.reverse_rp.discovery_url_edit)
                                .build(k)
                                .key("rp-discovery-url"),
                        ),
                    )
                    .child(
                        Button::new("Fetch OIDC Discovery")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut Workspace| s.fetch_reverse_rp_discovery())
                            .build(k)
                            .key("rp-fetch-discovery"),
                    )
                    .child(
                        Button::new("Import SAML Metadata…")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(|_: &mut Workspace, tx: &mut Tx| {
                                let opts = FileDialogOptions {
                                    title: "Import SAML IdP Metadata XML".into(),
                                    ..Default::default()
                                }
                                .filter("XML", &["xml"]);
                                tx.open_file(
                                    opts,
                                    |s: &mut Workspace, result: FileDialogResult, _: &mut Tx| {
                                        if let Ok(Some(path)) = result {
                                            match std::fs::read_to_string(&path) {
                                                Ok(xml) => s.import_reverse_rp_saml_metadata(xml),
                                                Err(err) => s.fail(format!("Read failed: {err}")),
                                            }
                                        }
                                    },
                                );
                            })
                            .build(k)
                            .key("rp-import-saml-xml"),
                    ),
            )
            // OIDC credentials
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(180.0)
                            .gap(4.0)
                            .child(font_text("OIDC Client ID", 11.5, MEDIUM, p.muted, ui))
                            .child(
                                TextInput::new(&rp.oidc_client_id_edit)
                                    .width(None)
                                    .label("OIDC client ID")
                                    .placeholder("client-id")
                                    .on_edit(|s: &mut Workspace| {
                                        &mut s.reverse_rp.oidc_client_id_edit
                                    })
                                    .build(k)
                                    .key("rp-oidc-client-id"),
                            ),
                    )
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(180.0)
                            .gap(4.0)
                            .child(font_text("OIDC Client Secret", 11.5, MEDIUM, p.muted, ui))
                            .child(
                                TextInput::new(&rp.oidc_client_secret_edit)
                                    .width(None)
                                    .label("OIDC client secret")
                                    .placeholder("(optional for public PKCE clients)")
                                    .on_edit(|s: &mut Workspace| {
                                        &mut s.reverse_rp.oidc_client_secret_edit
                                    })
                                    .build(k)
                                    .key("rp-oidc-client-secret"),
                            ),
                    )
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(180.0)
                            .gap(4.0)
                            .child(font_text("SAML IdP SSO URL", 11.5, MEDIUM, p.muted, ui))
                            .child(
                                TextInput::new(&rp.saml_sso_edit)
                                    .width(None)
                                    .label("SAML IdP SSO URL")
                                    .placeholder("https://idp.example.com/saml/sso")
                                    .on_edit(|s: &mut Workspace| &mut s.reverse_rp.saml_sso_edit)
                                    .build(k)
                                    .key("rp-saml-sso-url"),
                            ),
                    ),
            )
            // Copyable RP / SP callback URLs
            .child(
                col()
                    .w_full()
                    .padding(10.0)
                    .gap(6.0)
                    .radius(8.0)
                    .fill(p.soft)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(font_text("OIDC Redirect URI:", 11.5, SEMIBOLD, p.muted, ui))
                            .child(mono_text(oidc_cb.clone(), 11.5, p.strong, ui).grow(1.0))
                            .child(copy_button("rp-copy-oidc-cb", "Copy", oidc_cb, ui)),
                    )
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(font_text("SAML SP Metadata:", 11.5, SEMIBOLD, p.muted, ui))
                            .child(mono_text(saml_meta.clone(), 11.5, p.strong, ui).grow(1.0))
                            .child(copy_button("rp-copy-saml-meta", "Copy", saml_meta, ui)),
                    )
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(font_text("SAML ACS URL:", 11.5, SEMIBOLD, p.muted, ui))
                            .child(mono_text(saml_acs.clone(), 11.5, p.strong, ui).grow(1.0))
                            .child(copy_button("rp-copy-saml-acs", "Copy", saml_acs, ui)),
                    ),
            )
            // Actions
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        Button::new("Save Profile")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut Workspace| s.save_reverse_rp_draft())
                            .build(k)
                            .key("rp-save-profile"),
                    )
                    .child(
                        Button::new("Launch OIDC Sign-In")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .disabled(rp.selected_id.is_none() || !preview_draft.supports_oidc())
                            .on_press_tx(|s: &mut Workspace, tx: &mut Tx| {
                                let base = s.effective_base_url();
                                let idp = s.reverse_rp.collect_draft();
                                match s.identity.rp().start_oidc_login(&idp, &base) {
                                    Ok((url, _)) => {
                                        let _ = tx.open_url(&url);
                                        s.flash("Opened external OIDC sign-in in browser".into());
                                    }
                                    Err(err) => s.fail(err.to_string()),
                                }
                            })
                            .build(k)
                            .key("rp-launch-oidc"),
                    )
                    .child(
                        Button::new("Launch SAML Sign-In")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .disabled(rp.selected_id.is_none() || !preview_draft.supports_saml())
                            .on_press_tx(|s: &mut Workspace, tx: &mut Tx| {
                                let base = s.effective_base_url();
                                let idp = s.reverse_rp.collect_draft();
                                match s.identity.rp().start_saml_login(&idp, &base) {
                                    Ok((url, _)) => {
                                        let _ = tx.open_url(&url);
                                        s.flash("Opened external SAML SSO in browser".into());
                                    }
                                    Err(err) => s.fail(err.to_string()),
                                }
                            })
                            .build(k)
                            .key("rp-launch-saml"),
                    )
                    .child(el().grow(1.0))
                    .child(
                        Button::new(format!("Clone as Local Twin ({inferred})"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .disabled(rp.selected_id.is_none())
                            .on_press(|s: &mut Workspace| s.clone_reverse_rp_as_local_env())
                            .build(k)
                            .key("rp-clone-twin"),
                    )
                    .child(
                        Button::new("Delete")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(rp.selected_id.is_none())
                            .on_press(|s: &mut Workspace| {
                                if let Some(id) = s.reverse_rp.selected_id.clone() {
                                    let _ = s.store.delete_external_idp(&id);
                                    s.reverse_rp.selected_id = None;
                                    s.reverse_rp
                                        .load_draft(ExternalIdp::new_draft("External IdP"));
                                    s.refresh_reverse_rp();
                                    s.flash("Deleted External IdP profile".into());
                                }
                            })
                            .build(k)
                            .key("rp-delete-profile"),
                    ),
            );

        // Captures list (auto-dissected with Pillar 2 Expert Info!)
        let captures_section = if rp.captures.is_empty() {
            empty_card(
                "rp-captures-empty",
                "No captured responses yet",
                "Save an External IdP profile and launch an OIDC or SAML sign-in (or point it at your active local environment to self-loop). Responses are automatically verified and dissected with Pillar 2 Expert Info.",
                None,
                ui,
            )
        } else {
            let mut list = col()
                .key("rp-captures-card")
                .w_full()
                .padding(16.0)
                .gap(10.0)
                .radius(10.0)
                .border(1.0, p.line)
                .fill(p.card)
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .child(font_text(
                            format!("Captured Responses ({})", rp.captures.len()),
                            13.0,
                            SEMIBOLD,
                            p.strong,
                            ui,
                        ))
                        .child(el().grow(1.0))
                        .child(
                            Button::new("Clear")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut Workspace| {
                                    s.identity
                                        .rp()
                                        .clear_captures(s.reverse_rp.selected_id.as_deref());
                                    s.refresh_reverse_rp();
                                })
                                .build(k)
                                .key("rp-clear-captures"),
                        ),
                );
            for cap in &rp.captures {
                let (v_bg, v_fg, v_label) = match cap.dissect.as_ref().map(|d| d.verification.state)
                {
                    Some(VerificationState::VerifiedTrusted) => {
                        (p.success_soft, p.success, "Verified (Trusted)")
                    }
                    Some(VerificationState::VerifiedEmbeddedOnly) => {
                        (p.warn_soft, p.warn, "Embedded Cert Only")
                    }
                    Some(VerificationState::InvalidSignature) => {
                        (p.danger_soft, p.danger, "Invalid Signature")
                    }
                    _ if cap.error.is_some() => (p.danger_soft, p.danger, "Error"),
                    _ => (p.soft, p.muted, "Captured"),
                };
                let findings_count = cap.dissect.as_ref().map_or(0, |d| d.findings.len());
                let raw_for_lab = cap.raw_artifact.clone();
                list = list.child(rule(p)).child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .child(badge_pill(
                            &cap.protocol,
                            p.accent.alpha(0.14),
                            p.accent,
                            None,
                            ui,
                        ))
                        .child(badge_pill(v_label, v_bg, v_fg, None, ui))
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(font_text(
                                    if !cap.subject.is_empty() {
                                        cap.subject.clone()
                                    } else if let Some(err) = &cap.error {
                                        err.clone()
                                    } else {
                                        cap.idp_name.clone()
                                    },
                                    13.0,
                                    SEMIBOLD,
                                    p.strong,
                                    ui,
                                ))
                                .child(font_text(
                                    format!("{} · {} findings", cap.flow_note, findings_count),
                                    11.5,
                                    400.0,
                                    p.muted,
                                    ui,
                                )),
                        )
                        .child(
                            Button::new("Inspect in Lab")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(raw_for_lab.is_empty())
                                .on_press(move |s: &mut Workspace| {
                                    s.open_in_lab(raw_for_lab.clone());
                                })
                                .build(k)
                                .key(format!("rp-capture-lab-{}", cap.id)),
                        ),
                );
            }
            list
        };

        col()
            .key("rp-scroll")
            .w_full()
            .h_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(
                col()
                    .w_full()
                    .gap(14.0)
                    .pb(20.0)
                    .child(profiles_bar)
                    .child(form_card)
                    .child(captures_section),
            )
            .scroll_bar(k)
    }
}
