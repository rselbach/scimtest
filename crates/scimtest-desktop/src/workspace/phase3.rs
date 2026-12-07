use rune::{El, ScrollSpec, TextEdit, col, el, row};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, ScrollBar, TextInput};
use scimtest_core::{
    ldap::{LdapEntry, LdapService, LdapStatus},
    protocols::{
        DcrClient, DeviceGrant, DeviceGrantStatus, McpProbeReport, TokenExchangeRecord,
        probe_mcp_server,
    },
    ssf::{SecurityEventRecord, SsfConfig, SsfEventType, deliver_push},
};

use super::{
    Workspace,
    view::{Choice, badge_pill, copy_button, dropdown, empty_card, font_text, rule},
    workbench::copy_secret_button,
};
use crate::theme::{MEDIUM, SEMIBOLD, Ui};

fn mono_text(content: impl Into<String>, size: f32, color: rune::Color, ui: &Ui) -> El {
    font_text(content, size, 400.0, color, ui).font(ui.k.ty.mono)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtocolsSubtab {
    #[default]
    Mcp,
    Device,
    Exchange,
    Ssf,
}

pub(super) struct ProtocolsState {
    pub subtab: ProtocolsSubtab,
    pub dcr_clients: Vec<DcrClient>,
    pub probe_url: TextEdit,
    pub probe_report: Option<McpProbeReport>,
    pub device_grants: Vec<DeviceGrant>,
    pub selected_device_user: Option<String>,
    pub exchanges: Vec<TokenExchangeRecord>,
    pub ssf_config: SsfConfig,
    pub ssf_push_url: TextEdit,
    pub ssf_push_token: TextEdit,
    pub ssf_event_type: SsfEventType,
    pub ssf_selected_user: Option<String>,
    pub ssf_events: Vec<SecurityEventRecord>,
}

impl Default for ProtocolsState {
    fn default() -> Self {
        Self {
            subtab: ProtocolsSubtab::Mcp,
            dcr_clients: Vec::new(),
            probe_url: TextEdit::new(""),
            probe_report: None,
            device_grants: Vec::new(),
            selected_device_user: None,
            exchanges: Vec::new(),
            ssf_config: SsfConfig::default_for(""),
            ssf_push_url: TextEdit::new(""),
            ssf_push_token: TextEdit::new(""),
            ssf_event_type: SsfEventType::SessionRevoked,
            ssf_selected_user: None,
            ssf_events: Vec::new(),
        }
    }
}

pub(super) struct LdapUiState {
    pub status: LdapStatus,
    pub port_input: TextEdit,
    pub bind_password: TextEdit,
    pub dit_entries: Vec<LdapEntry>,
}

impl Default for LdapUiState {
    fn default() -> Self {
        Self {
            status: LdapStatus::default(),
            port_input: TextEdit::new("1389"),
            bind_password: TextEdit::new("greendale-ldap"),
            dit_entries: Vec::new(),
        }
    }
}

impl Workspace {
    pub(super) fn refresh_protocols(&mut self) {
        let Some(env_id) = self.selected.clone() else {
            return;
        };
        self.protocols.dcr_clients = self.store.dcr_clients(&env_id).unwrap_or_default();
        self.protocols.device_grants = self.identity.protocols().device_grants(Some(&env_id));
        self.protocols.exchanges = self.identity.protocols().exchanges(Some(&env_id));
        self.protocols.ssf_events = self.identity.ssf().events(&env_id);
        let cfg = self
            .store
            .ssf_config(&env_id)
            .unwrap_or_else(|_| SsfConfig::default_for(&env_id));
        if self.protocols.ssf_config.environment_id != env_id || self.protocols.ssf_config != cfg {
            self.protocols.ssf_push_url = TextEdit::new(&cfg.push_url);
            self.protocols.ssf_push_token = TextEdit::new(&cfg.push_bearer_token);
        }
        self.protocols.ssf_config = cfg;
    }

    pub(super) fn refresh_ldap(&mut self) {
        self.ldap_ui.status = self.identity.ldap().status();
        self.ldap_ui.dit_entries = self
            .directory()
            .map(LdapService::project_dit)
            .unwrap_or_default();
    }

    fn run_mcp_probe(&mut self) {
        let url = self.protocols.probe_url.text.trim().to_owned();
        if url.is_empty() {
            self.fail("Enter an MCP server URL to probe".into());
            return;
        }
        let handle = self.executor.clone();
        self.background(
            move || handle.block_on(probe_mcp_server(&url)),
            |view, res| match res {
                Ok(report) => {
                    view.protocols.probe_report = Some(report);
                    view.flash("Completed MCP OAuth discovery probe".into());
                }
                Err(err) => view.fail(err.to_string()),
            },
        );
    }

    fn save_ssf_config(&mut self, mut cfg: SsfConfig) {
        let Some(env_id) = self.selected.clone() else {
            return;
        };
        cfg.environment_id = env_id;
        cfg.push_url = self.protocols.ssf_push_url.text.trim().to_owned();
        cfg.push_bearer_token = self.protocols.ssf_push_token.text.trim().to_owned();
        let store = self.store.clone();
        self.background(
            move || store.save_ssf_config(&cfg),
            |view, res| match res {
                Ok(saved) => {
                    view.protocols.ssf_config = saved;
                    view.flash("Saved SSF / CAEP settings".into());
                }
                Err(err) => view.fail(err.to_string()),
            },
        );
    }

    fn emit_ssf_event(&mut self) {
        let Some(dir) = self.directory().cloned() else {
            return;
        };
        let env_id = dir.environment.id.clone();
        let email = self
            .protocols
            .ssf_selected_user
            .as_deref()
            .and_then(|uid| dir.users.iter().find(|u| u.id == uid))
            .or_else(|| dir.users.iter().find(|u| !u.deleted))
            .map(|u| u.fields.email.clone())
            .unwrap_or_else(|| "troy@greendale.edu".into());
        let issuer = format!(
            "{}/oidc/{}",
            self.effective_base_url().trim_end_matches('/'),
            dir.environment.slug
        );
        let ev = self.protocols.ssf_event_type;
        let cfg = self.protocols.ssf_config.clone();
        let store = self.store.clone();
        let ssf = self.identity.ssf();
        let handle = self.executor.clone();

        self.background(
            move || -> Result<SecurityEventRecord, scimtest_core::Error> {
                let mut rec = ssf.emit(
                    &store,
                    &env_id,
                    &issuer,
                    ev,
                    &email,
                    "Manual trigger from scimtest Desktop",
                )?;
                if !cfg.push_url.trim().is_empty() {
                    let status = handle.block_on(deliver_push(&cfg, &rec.set_jwt));
                    ssf.update_push_status(&env_id, &rec.jti, status.clone());
                    rec.push_status = status;
                }
                Ok(rec)
            },
            |view, res| match res {
                Ok(rec) => {
                    view.refresh_protocols();
                    view.flash(format!(
                        "Emitted {} for {} ({})",
                        rec.event_type.label(),
                        rec.subject_email,
                        rec.push_status
                    ));
                }
                Err(err) => view.fail(err.to_string()),
            },
        );
    }

    pub(super) fn protocols_page(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let Some(dir) = self.directory() else {
            return empty_card(
                "proto-no-env",
                "Select an environment",
                "Choose an environment to explore MCP OAuth, Device Flow, Token Exchange, and SSF/CAEP.",
                None,
                ui,
            );
        };

        let subtabs = row()
            .key("proto-subtabs")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(subtab_btn(
                "proto-tab-mcp",
                "MCP OAuth & DCR",
                self.protocols.subtab == ProtocolsSubtab::Mcp,
                ProtocolsSubtab::Mcp,
                ui,
            ))
            .child(subtab_btn(
                "proto-tab-device",
                &format!(
                    "Device Flow ({})",
                    self.protocols
                        .device_grants
                        .iter()
                        .filter(|g| matches!(
                            g.status,
                            DeviceGrantStatus::Pending | DeviceGrantStatus::SlowDown
                        ))
                        .count()
                ),
                self.protocols.subtab == ProtocolsSubtab::Device,
                ProtocolsSubtab::Device,
                ui,
            ))
            .child(subtab_btn(
                "proto-tab-exchange",
                "Token Exchange & DPoP",
                self.protocols.subtab == ProtocolsSubtab::Exchange,
                ProtocolsSubtab::Exchange,
                ui,
            ))
            .child(subtab_btn(
                "proto-tab-ssf",
                &format!("SSF / CAEP ({})", self.protocols.ssf_events.len()),
                self.protocols.subtab == ProtocolsSubtab::Ssf,
                ProtocolsSubtab::Ssf,
                ui,
            ))
            .child(el().grow(1.0))
            .child(badge_pill(
                "RFC 7591 · 8628 · 8693 · 8935/36 · 9126 · 9449 · 9728",
                p.soft,
                p.muted,
                Some(p.line),
                ui,
            ));

        let body = match self.protocols.subtab {
            ProtocolsSubtab::Mcp => self.protocols_mcp_subtab(dir, ui),
            ProtocolsSubtab::Device => self.protocols_device_subtab(dir, ui, layer),
            ProtocolsSubtab::Exchange => self.protocols_exchange_subtab(dir, ui),
            ProtocolsSubtab::Ssf => self.protocols_ssf_subtab(dir, ui, layer),
        };

        col()
            .key("proto-scroll")
            .w_full()
            .h_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(col().w_full().gap(14.0).pb(20.0).child(subtabs).child(body))
            .scroll_bar(k)
    }

    fn protocols_mcp_subtab(&self, dir: &scimtest_core::model::Directory, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let base = self.effective_base_url();
        let slug = &dir.environment.slug;
        let issuer = format!("{}/oidc/{slug}", base.trim_end_matches('/'));
        let as_meta = format!("{issuer}/.well-known/oauth-authorization-server");
        let prm = format!("{issuer}/.well-known/oauth-protected-resource");
        let cimd = format!("{issuer}/cimd.json");
        let dcr = format!("{issuer}/register");

        let endpoints_card = col()
            .key("proto-mcp-endpoints")
            .w_full()
            .padding(16.0)
            .gap(8.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "MCP OAuth 2.1 & CIMD Endpoints",
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(endpoint_row(
                "AS Metadata (RFC 8414)",
                as_meta,
                "mcp-copy-as",
                ui,
            ))
            .child(endpoint_row(
                "Protected Resource (RFC 9728)",
                prm,
                "mcp-copy-prm",
                ui,
            ))
            .child(endpoint_row("Hosted CIMD JSON", cimd, "mcp-copy-cimd", ui))
            .child(endpoint_row(
                "Dynamic Client Reg (RFC 7591)",
                dcr,
                "mcp-copy-dcr",
                ui,
            ));

        let mut probe_card = col()
            .key("proto-mcp-probe-card")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "Interactive MCP Server OAuth Probe",
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        col().grow(1.0).min_w(0.0).child(
                            TextInput::new(&self.protocols.probe_url)
                                .width(None)
                                .label("MCP server URL to probe")
                                .placeholder("https://your-mcp-server.example/mcp")
                                .on_edit(|s: &mut Workspace| &mut s.protocols.probe_url)
                                .build(k)
                                .key("mcp-probe-url"),
                        ),
                    )
                    .child(
                        Button::new("Probe MCP Server")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut Workspace| s.run_mcp_probe())
                            .build(k)
                            .key("mcp-probe-run"),
                    ),
            );

        if let Some(report) = &self.protocols.probe_report {
            probe_card = probe_card.child(rule(p));
            for chk in &report.checks {
                let (bg, fg) = match chk.status.as_str() {
                    "pass" => (p.success_soft, p.success),
                    "warn" => (p.warn_soft, p.warn),
                    _ => (p.danger_soft, p.danger),
                };
                probe_card = probe_card.child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .child(badge_pill(chk.status.to_uppercase(), bg, fg, None, ui))
                        .child(font_text(chk.name.clone(), 12.5, SEMIBOLD, p.strong, ui))
                        .child(font_text(chk.detail.clone(), 12.0, 400.0, p.muted, ui).grow(1.0)),
                );
            }
        }

        let mut dcr_card = col()
            .key("proto-dcr-card")
            .w_full()
            .padding(16.0)
            .gap(8.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                format!(
                    "Dynamically Registered Clients ({})",
                    self.protocols.dcr_clients.len()
                ),
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ));

        if self.protocols.dcr_clients.is_empty() {
            dcr_card = dcr_card.child(font_text(
                "POST to /register to persist RFC 7591 dynamic clients in SQLite v11.",
                12.0,
                400.0,
                p.muted,
                ui,
            ));
        } else {
            for c in &self.protocols.dcr_clients {
                let cid = c.client_id.clone();
                dcr_card = dcr_card.child(rule(p)).child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .child(badge_pill("DCR", p.accent.alpha(0.14), p.accent, None, ui))
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(font_text(
                                    c.client_name.clone(),
                                    12.5,
                                    SEMIBOLD,
                                    p.strong,
                                    ui,
                                ))
                                .child(mono_text(c.client_id.clone(), 11.5, p.muted, ui)),
                        )
                        .child(
                            Button::new("Delete")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut Workspace| {
                                    let _ = s.store.delete_dcr_client(&cid);
                                    s.refresh_protocols();
                                })
                                .build(k)
                                .key(format!("dcr-del-{}", c.client_id)),
                        ),
                );
            }
        }

        col()
            .w_full()
            .gap(14.0)
            .child(endpoints_card)
            .child(probe_card)
            .child(dcr_card)
    }

    fn protocols_device_subtab(
        &self,
        dir: &scimtest_core::model::Directory,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let p = ui.p;
        let k = &ui.k;
        let base = self.effective_base_url();
        let endpoint = format!(
            "{}/oidc/{}/device_authorization",
            base.trim_end_matches('/'),
            dir.environment.slug
        );

        let users: Vec<_> = dir
            .users
            .iter()
            .filter(|u| !u.deleted && u.fields.active)
            .collect();
        let chosen_user = self
            .protocols
            .selected_device_user
            .as_deref()
            .and_then(|id| users.iter().find(|u| u.id == id))
            .or_else(|| users.first())
            .copied();

        let user_choices: Vec<Choice> = users
            .iter()
            .map(|u| {
                let uid = u.id.clone();
                let label = format!(
                    "{} {} ({})",
                    u.fields.given_name, u.fields.family_name, u.fields.email
                );
                Choice::new(label, move |s: &mut Workspace| {
                    s.protocols.selected_device_user = Some(uid.clone());
                })
                .checked(chosen_user.is_some_and(|c| c.id == u.id))
            })
            .collect();
        let chosen_label = chosen_user
            .map(|u| format!("{} {}", u.fields.given_name, u.fields.family_name))
            .unwrap_or_else(|| "Select active user".into());

        let header_card = col()
            .key("proto-device-header")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(endpoint_row(
                "Device Authorization Endpoint",
                endpoint,
                "dev-copy-ep",
                ui,
            ))
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .center_y()
                    .child(font_text("Approve as:", 12.0, SEMIBOLD, p.muted, ui))
                    .child(dropdown(
                        self,
                        "dev-approve-user",
                        chosen_label,
                        Some(220.0),
                        users.is_empty(),
                        user_choices,
                        ui,
                        layer,
                    ))
                    .child(el().grow(1.0))
                    .child(
                        Button::new("Start Test Device Grant")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut Workspace| {
                                if let Some(d) = s.directory().cloned() {
                                    let cid = if d.environment.settings.oidc_client_id.is_empty() {
                                        "device-cli".into()
                                    } else {
                                        d.environment.settings.oidc_client_id.clone()
                                    };
                                    let g = s.identity.protocols().start_device_grant(
                                        &d.environment.id,
                                        &d.environment.slug,
                                        &cid,
                                        "openid profile email",
                                        "",
                                    );
                                    s.refresh_protocols();
                                    s.flash(format!(
                                        "Created Device Grant user_code {}",
                                        g.user_code
                                    ));
                                }
                            })
                            .build(k)
                            .key("dev-start-test"),
                    ),
            );

        if self.protocols.device_grants.is_empty() {
            return col().w_full().gap(14.0).child(header_card).child(empty_card(
                "proto-device-empty",
                "No pending Device Authorization requests",
                "POST to /device_authorization from a CLI/TV/IoT app (or click Start Test Device Grant above) to approve, deny, or throttle device codes directly in-app.",
                None,
                ui,
            ));
        }

        let mut list = col().w_full().gap(10.0);
        for grant in &self.protocols.device_grants {
            let uc_approve = grant.user_code.clone();
            let uc_slow = grant.user_code.clone();
            let uc_deny = grant.user_code.clone();
            let uc_expire = grant.user_code.clone();
            let target_uid = chosen_user.map(|u| u.id.clone()).unwrap_or_default();
            let target_name = chosen_user
                .map(|u| format!("{} {}", u.fields.given_name, u.fields.family_name))
                .unwrap_or_else(|| "User".into());

            let (st_bg, st_fg, st_lbl) = match &grant.status {
                DeviceGrantStatus::Pending => (p.warn_soft, p.warn, "Pending"),
                DeviceGrantStatus::SlowDown => (p.warn_soft, p.warn, "Slow Down Armed"),
                DeviceGrantStatus::Approved { .. } => (p.success_soft, p.success, "Approved"),
                DeviceGrantStatus::Denied => (p.danger_soft, p.danger, "Denied"),
                DeviceGrantStatus::Expired => (p.soft, p.muted, "Expired"),
            };

            list = list.child(
                row()
                    .key(format!("dev-card-{}", grant.user_code))
                    .w_full()
                    .padding(14.0)
                    .gap(12.0)
                    .center_y()
                    .flex_wrap()
                    .radius(10.0)
                    .border(1.0, p.line)
                    .fill(p.card)
                    .child(mono_text(grant.user_code.clone(), 16.0, p.strong, ui))
                    .child(badge_pill(st_lbl, st_bg, st_fg, None, ui))
                    .child(
                        font_text(
                            format!("client: {} · scope: {}", grant.client_id, grant.scope),
                            12.0,
                            400.0,
                            p.muted,
                            ui,
                        )
                        .grow(1.0),
                    )
                    .child(
                        Button::new(format!("Approve as {target_name}"))
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .disabled(target_uid.is_empty())
                            .on_press(move |s: &mut Workspace| {
                                s.identity.protocols().set_device_status(
                                    &uc_approve,
                                    DeviceGrantStatus::Approved {
                                        user_id: target_uid.clone(),
                                        user_label: target_name.clone(),
                                    },
                                );
                                s.refresh_protocols();
                            })
                            .build(k)
                            .key(format!("dev-approve-{}", grant.user_code)),
                    )
                    .child(
                        Button::new("Force slow_down")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| {
                                s.identity
                                    .protocols()
                                    .set_device_status(&uc_slow, DeviceGrantStatus::SlowDown);
                                s.refresh_protocols();
                            })
                            .build(k)
                            .key(format!("dev-slow-{}", grant.user_code)),
                    )
                    .child(
                        Button::new("Deny")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| {
                                s.identity
                                    .protocols()
                                    .set_device_status(&uc_deny, DeviceGrantStatus::Denied);
                                s.refresh_protocols();
                            })
                            .build(k)
                            .key(format!("dev-deny-{}", grant.user_code)),
                    )
                    .child(
                        Button::new("Expire")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| {
                                s.identity
                                    .protocols()
                                    .set_device_status(&uc_expire, DeviceGrantStatus::Expired);
                                s.refresh_protocols();
                            })
                            .build(k)
                            .key(format!("dev-expire-{}", grant.user_code)),
                    ),
            );
        }

        col().w_full().gap(14.0).child(header_card).child(list)
    }

    fn protocols_exchange_subtab(&self, dir: &scimtest_core::model::Directory, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let base = self.effective_base_url();
        let issuer = format!(
            "{}/oidc/{}",
            base.trim_end_matches('/'),
            dir.environment.slug
        );
        let par_url = format!("{issuer}/par");
        let token_url = format!("{issuer}/token");

        let info_card = col()
            .key("proto-ex-info")
            .w_full()
            .padding(16.0)
            .gap(8.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "FAPI 2.0 PAR (RFC 9126), DPoP (RFC 9449), & Token Exchange (RFC 8693 / ID-JAG)",
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(endpoint_row("PAR Endpoint", par_url, "ex-copy-par", ui))
            .child(endpoint_row(
                "Token / Exchange Endpoint",
                token_url,
                "ex-copy-tok",
                ui,
            ));

        if self.protocols.exchanges.is_empty() {
            return col().w_full().gap(14.0).child(info_card).child(empty_card(
                "proto-ex-empty",
                "No Token Exchanges recorded yet",
                "POST grant_type=urn:ietf:params:oauth:grant-type:token-exchange to /token (with optional DPoP proof header or requested_token_type=urn:ietf:params:oauth:token-type:id-jag) to visualize recursive `act` actor chains here.",
                None,
                ui,
            ));
        }

        let mut list = col().w_full().gap(10.0);
        for ex in &self.protocols.exchanges {
            let jwt = ex.issued_jwt.clone();
            let chain = if ex.actor_chain.is_empty() {
                "direct".to_owned()
            } else {
                ex.actor_chain.join(" → ")
            };
            list = list.child(
                row()
                    .w_full()
                    .padding(14.0)
                    .gap(10.0)
                    .center_y()
                    .radius(10.0)
                    .border(1.0, p.line)
                    .fill(p.card)
                    .child(badge_pill(
                        if ex.issued_token_type.contains("id-jag") {
                            "ID-JAG"
                        } else {
                            "at+jwt"
                        },
                        p.accent.alpha(0.14),
                        p.accent,
                        None,
                        ui,
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(font_text(
                                format!("sub: {} · act: {chain}", ex.subject),
                                12.5,
                                SEMIBOLD,
                                p.strong,
                                ui,
                            ))
                            .child(font_text(
                                format!(
                                    "aud: {} · DPoP jkt: {}",
                                    ex.audience,
                                    ex.dpop_jkt.as_deref().unwrap_or("none")
                                ),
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
                            .on_press(move |s: &mut Workspace| s.open_in_lab(jwt.clone()))
                            .build(k)
                            .key(format!("ex-lab-{}", ex.id)),
                    ),
            );
        }

        col().w_full().gap(14.0).child(info_card).child(list)
    }

    fn protocols_ssf_subtab(
        &self,
        dir: &scimtest_core::model::Directory,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let p = ui.p;
        let k = &ui.k;
        let base = self.effective_base_url();
        let issuer = format!(
            "{}/oidc/{}",
            base.trim_end_matches('/'),
            dir.environment.slug
        );
        let cfg_url = format!("{issuer}/.well-known/ssf-configuration");
        let poll_url = format!("{issuer}/ssf/poll");

        let users: Vec<_> = dir.users.iter().filter(|u| !u.deleted).collect();
        let chosen_user = self
            .protocols
            .ssf_selected_user
            .as_deref()
            .and_then(|id| users.iter().find(|u| u.id == id))
            .or_else(|| users.first())
            .copied();

        let user_choices: Vec<Choice> = users
            .iter()
            .map(|u| {
                let uid = u.id.clone();
                Choice::new(u.fields.email.clone(), move |s: &mut Workspace| {
                    s.protocols.ssf_selected_user = Some(uid.clone());
                })
                .checked(chosen_user.is_some_and(|c| c.id == u.id))
            })
            .collect();

        let event_choices: Vec<Choice> = SsfEventType::ALL
            .iter()
            .map(|&ev| {
                Choice::new(ev.label(), move |s: &mut Workspace| {
                    s.protocols.ssf_event_type = ev;
                })
                .checked(self.protocols.ssf_event_type == ev)
            })
            .collect();

        let cfg_auto = self.protocols.ssf_config.clone();
        let cfg_save = self.protocols.ssf_config.clone();

        let config_card = col()
            .key("proto-ssf-config")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "Shared Signals Framework (SSF / CAEP & RISC Transmitter)",
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(endpoint_row("SSF Discovery", cfg_url, "ssf-copy-cfg", ui))
            .child(endpoint_row("RFC 8936 Poll Endpoint", poll_url, "ssf-copy-poll", ui))
            .child(rule(p))
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        col().grow(1.0).min_w(200.0).child(
                            TextInput::new(&self.protocols.ssf_push_url)
                                .width(None)
                                .label("SSF RFC 8935 Push receiver URL")
                                .placeholder("Optional RFC 8935 Push URL (leave blank for Poll-only)")
                                .on_edit(|s: &mut Workspace| &mut s.protocols.ssf_push_url)
                                .build(k)
                                .key("ssf-push-url"),
                        ),
                    )
                    .child(
                        col().w(220.0).child(
                            TextInput::new(&self.protocols.ssf_push_token)
                                .width(None)
                                .label("SSF push bearer token")
                                .placeholder("Optional Push Bearer token")
                                .on_edit(|s: &mut Workspace| &mut s.protocols.ssf_push_token)
                                .build(k)
                                .key("ssf-push-token"),
                        ),
                    )
                    .child(
                        Button::new("Save SSF")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .on_press(move |s: &mut Workspace| s.save_ssf_config(cfg_save.clone()))
                            .build(k)
                            .key("ssf-save-config"),
                    ),
            )
            .child(
                Checkbox::new(self.protocols.ssf_config.auto_emit_on_leaver)
                    .label("Automatically emit session-revoked + account-disabled SETs on Lifecycle Leaver runs")
                    .on_toggle(move |s: &mut Workspace| {
                        let mut next = cfg_auto.clone();
                        next.auto_emit_on_leaver = !next.auto_emit_on_leaver;
                        s.save_ssf_config(next);
                    })
                    .build(k)
                    .key("ssf-auto-leaver"),
            );

        let emit_card = row()
            .key("proto-ssf-emit")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .flex_wrap()
            .center_y()
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(dropdown(
                self,
                "ssf-event-select",
                self.protocols.ssf_event_type.label(),
                Some(235.0),
                false,
                event_choices,
                ui,
                layer,
            ))
            .child(dropdown(
                self,
                "ssf-user-select",
                chosen_user
                    .map(|u| u.fields.email.clone())
                    .unwrap_or_else(|| "Select subject".into()),
                Some(220.0),
                users.is_empty(),
                user_choices,
                ui,
                layer,
            ))
            .child(el().grow(1.0))
            .child(
                Button::new("Emit Signed SET")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .on_press(|s: &mut Workspace| s.emit_ssf_event())
                    .build(k)
                    .key("ssf-emit-btn"),
            );

        let mut events_list = col().w_full().gap(8.0);
        if self.protocols.ssf_events.is_empty() {
            events_list = events_list.child(empty_card(
                "ssf-events-empty",
                "No Security Event Tokens emitted yet",
                "Emit a CAEP or RISC event above, or run a Lifecycle Leaver scenario, to mint signed secevent+jwt tokens for Poll or Push receivers.",
                None,
                ui,
            ));
        } else {
            for ev in &self.protocols.ssf_events {
                let jwt = ev.set_jwt.clone();
                events_list = events_list.child(
                    row()
                        .w_full()
                        .padding(12.0)
                        .gap(10.0)
                        .center_y()
                        .radius(8.0)
                        .border(1.0, p.line)
                        .fill(p.card)
                        .child(badge_pill(
                            ev.event_type.label(),
                            p.accent.alpha(0.14),
                            p.accent,
                            None,
                            ui,
                        ))
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(font_text(
                                    ev.subject_email.clone(),
                                    12.5,
                                    SEMIBOLD,
                                    p.strong,
                                    ui,
                                ))
                                .child(font_text(
                                    format!(
                                        "{} · {}",
                                        if ev.acknowledged {
                                            "Acked via Poll"
                                        } else {
                                            &ev.push_status
                                        },
                                        ev.reason
                                    ),
                                    11.5,
                                    400.0,
                                    p.muted,
                                    ui,
                                )),
                        )
                        .child(
                            Button::new("Inspect SET")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut Workspace| s.open_in_lab(jwt.clone()))
                                .build(k)
                                .key(format!("ssf-inspect-{}", ev.jti)),
                        ),
                );
            }
        }

        col()
            .w_full()
            .gap(14.0)
            .child(config_card)
            .child(emit_card)
            .child(events_list)
    }

    pub(super) fn ldap_page(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let Some(dir) = self.directory() else {
            return empty_card(
                "ldap-no-env",
                "Select an environment",
                "Choose an environment to project its live SQLite directory over localhost LDAPv3.",
                None,
                ui,
            );
        };
        let status = &self.ldap_ui.status;
        let base_dn = if status.running {
            status.base_dn.clone()
        } else {
            LdapService::base_dn_for_slug(&dir.environment.slug)
        };
        let bind_dn = format!("cn=admin,{base_dn}");
        let active_port = if status.running {
            status.port
        } else {
            self.ldap_ui
                .port_input
                .text
                .trim()
                .parse::<u16>()
                .unwrap_or(1389)
        };
        let cli_cmd = format!(
            "ldapsearch -x -H ldap://127.0.0.1:{active_port} -D \"{bind_dn}\" -w \"{}\" -b \"{base_dn}\" \"(objectClass=person)\"",
            self.ldap_ui.bind_password.text.trim()
        );

        let control_card = col()
            .key("ldap-control-card")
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
                    .center_y()
                    .flex_wrap()
                    .child(badge_pill(
                        if status.running {
                            format!("Listening on 127.0.0.1:{}", status.port)
                        } else {
                            "Stopped".into()
                        },
                        if status.running {
                            p.success_soft
                        } else {
                            p.soft
                        },
                        if status.running { p.success } else { p.muted },
                        Some(p.line),
                        ui,
                    ))
                    .child(badge_pill(
                        "127.0.0.1 Only · Read-Only · Never Tunneled",
                        p.soft,
                        p.muted,
                        Some(p.line),
                        ui,
                    ))
                    .child(el().grow(1.0))
                    .child(
                        Button::new(if status.running {
                            "Stop LDAPv3 Server"
                        } else {
                            "Start LDAPv3 Server"
                        })
                        .variant(if status.running {
                            ButtonVariant::Danger
                        } else {
                            ButtonVariant::Contrast
                        })
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut Workspace| {
                            if s.identity.ldap().status().running {
                                s.identity.ldap().stop();
                                s.refresh_ldap();
                                s.flash("Stopped localhost LDAPv3 facade".into());
                            } else if let Some(env_id) = s.selected.clone() {
                                let port = s
                                    .ldap_ui
                                    .port_input
                                    .text
                                    .trim()
                                    .parse::<u16>()
                                    .unwrap_or(1389);
                                let pwd = s.ldap_ui.bind_password.text.trim().to_owned();
                                match s.identity.ldap().start(
                                    s.store.clone(),
                                    env_id,
                                    port,
                                    pwd,
                                    &s.executor,
                                ) {
                                    Ok(st) => {
                                        s.refresh_ldap();
                                        s.flash(format!(
                                            "Started read-only LDAPv3 server on 127.0.0.1:{}",
                                            st.port
                                        ));
                                    }
                                    Err(err) => s.fail(err.to_string()),
                                }
                            }
                        })
                        .build(k)
                        .key("ldap-toggle-btn"),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .center_y()
                    .child(font_text("Loopback Port:", 12.0, MEDIUM, p.muted, ui))
                    .child(
                        TextInput::new(&self.ldap_ui.port_input)
                            .label("LDAP loopback port")
                            .width(Some(88.0))
                            .on_edit(|s: &mut Workspace| &mut s.ldap_ui.port_input)
                            .build(k)
                            .key("ldap-port-input"),
                    )
                    .child(font_text("Bind Password:", 12.0, MEDIUM, p.muted, ui))
                    .child(
                        col().grow(1.0).min_w(180.0).child(
                            TextInput::new(&self.ldap_ui.bind_password)
                                .width(None)
                                .label("LDAP bind password")
                                .placeholder("Optional simple-bind password")
                                .on_edit(|s: &mut Workspace| &mut s.ldap_ui.bind_password)
                                .build(k)
                                .key("ldap-pwd-input"),
                        ),
                    )
                    .child(copy_secret_button(
                        "ldap-copy-pwd",
                        "Copy Password",
                        self.ldap_ui.bind_password.text.clone(),
                        ui,
                    )),
            )
            .child(rule(p))
            .child(endpoint_row("Base DN", base_dn, "ldap-copy-base", ui))
            .child(endpoint_row("Admin Bind DN", bind_dn, "ldap-copy-bind", ui))
            .child(endpoint_row(
                "ldapsearch Command",
                cli_cmd,
                "ldap-copy-cli",
                ui,
            ));

        // Live DIT Tree Browser
        let mut dit_card = col()
            .key("ldap-dit-card")
            .w_full()
            .padding(16.0)
            .gap(6.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                format!(
                    "Live SQLite DIT Projection ({} entries)",
                    self.ldap_ui.dit_entries.len()
                ),
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ));

        for entry in self.ldap_ui.dit_entries.iter().take(20) {
            let summary = entry
                .attributes
                .iter()
                .filter(|(k, _)| {
                    matches!(
                        k.as_str(),
                        "mail" | "userAccountControl" | "memberOf" | "member"
                    )
                })
                .map(|(k, v)| format!("{k}={}", v.join(", ")))
                .collect::<Vec<_>>()
                .join(" · ");
            dit_card = dit_card.child(
                row()
                    .w_full()
                    .px(8.0)
                    .py(5.0)
                    .gap(10.0)
                    .radius(6.0)
                    .fill(p.soft)
                    .child(mono_text(entry.dn.clone(), 11.5, p.strong, ui))
                    .child(
                        font_text(summary, 11.0, 400.0, p.muted, ui)
                            .grow(1.0)
                            .truncate(),
                    ),
            );
        }

        // Live Query Log
        let mut log_card = col()
            .key("ldap-log-card")
            .w_full()
            .padding(16.0)
            .gap(6.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(font_text(
                        format!("LDAP Query Log ({})", status.query_log.len()),
                        13.0,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    ))
                    .child(el().grow(1.0))
                    .child(
                        Button::new("Refresh")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut Workspace| s.refresh_ldap())
                            .build(k)
                            .key("ldap-refresh-btn"),
                    ),
            );
        if status.query_log.is_empty() {
            log_card = log_card.child(font_text(
                "No LDAP queries recorded yet. Start the server and run `ldapsearch` against 127.0.0.1.",
                12.0,
                400.0,
                p.muted,
                ui,
            ));
        } else {
            for q in status.query_log.iter().take(15) {
                log_card = log_card.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(badge_pill(&q.op, p.accent.alpha(0.14), p.accent, None, ui))
                        .child(
                            mono_text(
                                format!(
                                    "{} {} (entries={}, rc={})",
                                    q.base_dn, q.filter, q.entries_returned, q.result_code
                                ),
                                11.5,
                                p.text,
                                ui,
                            )
                            .grow(1.0),
                        ),
                );
            }
        }

        col()
            .key("ldap-scroll")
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
                    .child(control_card)
                    .child(dit_card)
                    .child(log_card),
            )
            .scroll_bar(k)
    }
}

fn subtab_btn(
    key: &'static str,
    label: &str,
    active: bool,
    target: ProtocolsSubtab,
    ui: &Ui,
) -> El {
    Button::new(label)
        .variant(if active {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut Workspace| {
            s.protocols.subtab = target;
            s.refresh_protocols();
        })
        .build(&ui.k)
        .key(key)
}

fn endpoint_row(label: &'static str, url: String, key: &'static str, ui: &Ui) -> El {
    let p = ui.p;
    row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(font_text(format!("{label}:"), 11.5, SEMIBOLD, p.muted, ui))
        .child(
            mono_text(url.clone(), 11.5, p.strong, ui)
                .grow(1.0)
                .truncate(),
        )
        .child(copy_button(key, "Copy", url, ui))
}
