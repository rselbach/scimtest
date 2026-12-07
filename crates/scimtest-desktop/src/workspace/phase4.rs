use rune::{El, FileDialogOptions, FileDialogResult, ScrollSpec, TextEdit, Tx, col, el, row};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, ScrollBar, Switch,
    TextInput,
};
use scimtest_core::{
    assurance::{
        AssuranceScorecard, CheckOutcome, CheckTier, ConformancePack, export_markdown, export_pdf,
        export_sarif, run_42_probe_security_gauntlet, run_conformance_pack,
    },
    mcp::{AgentBridgeSnapshot, MCP_TOOLS},
    project::SanitizedProject,
};

use super::{
    Workspace,
    view::{Choice, badge_pill, copy_button, dropdown, empty_card, font_text, rule},
};
use crate::{
    icons,
    theme::{MEDIUM, SEMIBOLD, Ui},
};

fn mono_text(content: impl Into<String>, size: f32, color: rune::Color, ui: &Ui) -> El {
    font_text(content, size, 400.0, color, ui).font(ui.k.ty.mono)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AssuranceSubtab {
    #[default]
    Conformance,
    Gauntlet,
    Projects,
}

pub(super) struct AssuranceState {
    pub subtab: AssuranceSubtab,
    pub pack: ConformancePack,
    pub target_url: TextEdit,
    pub bearer_token: TextEdit,
    pub bearer_token_revealed: bool,
    pub allow_non_loopback: bool,
    pub highlight_non_loopback: bool,
    pub running: bool,
    pub conformance_card: Option<AssuranceScorecard>,
    pub gauntlet_card: Option<AssuranceScorecard>,
}

impl Default for AssuranceState {
    fn default() -> Self {
        Self {
            subtab: AssuranceSubtab::Conformance,
            pack: ConformancePack::ScimCore,
            target_url: TextEdit::new(""),
            bearer_token: TextEdit::new("").secure(),
            bearer_token_revealed: false,
            allow_non_loopback: false,
            highlight_non_loopback: false,
            running: false,
            conformance_card: None,
            gauntlet_card: None,
        }
    }
}

#[derive(Default)]
pub(super) struct AgentBridgeUiState {
    pub snapshot: AgentBridgeSnapshot,
}

impl Workspace {
    pub(super) fn refresh_assurance_defaults(&mut self) {
        let Some(dir) = self.directory().cloned() else {
            return;
        };
        if self.assurance.target_url.text.trim().is_empty() {
            let base = self.effective_base_url();
            let url = match self.assurance.pack {
                ConformancePack::OidcSamlMcp => {
                    format!(
                        "{}/oidc/{}",
                        base.trim_end_matches('/'),
                        dir.environment.slug
                    )
                }
                _ => {
                    if dir.environment.settings.scim_enabled
                        && !dir.environment.settings.scim_base_url.trim().is_empty()
                    {
                        dir.environment.settings.scim_base_url.clone()
                    } else {
                        format!(
                            "{}/scim/v2/{}",
                            base.trim_end_matches('/'),
                            dir.environment.slug
                        )
                    }
                }
            };
            self.assurance.target_url = TextEdit::new(url);
        }
        if self.assurance.bearer_token.text.trim().is_empty() {
            if !dir.environment.settings.scim_bearer_token.is_empty() {
                self.assurance.bearer_token =
                    TextEdit::new(&dir.environment.settings.scim_bearer_token).secure();
            } else if let Ok(mcfg) = self.store.scim_server_config(&dir.environment.id)
                && !mcfg.bearer_token.is_empty()
            {
                self.assurance.bearer_token = TextEdit::new(&mcfg.bearer_token).secure();
            }
        }
    }

    pub(super) fn refresh_agent_bridge(&mut self) {
        self.agent_bridge.snapshot = self.identity.agent_bridge().snapshot();
    }

    fn run_conformance_ui(&mut self) {
        self.assurance.highlight_non_loopback = false;
        let pack = self.assurance.pack;
        let target = self.assurance.target_url.text.trim().to_owned();
        let token = self.assurance.bearer_token.text.trim().to_owned();
        let allow_non_loopback = self.assurance.allow_non_loopback;
        if target.is_empty() {
            self.fail("Enter a target URL to run the conformance suite".into());
            return;
        }
        self.assurance.running = true;
        let handle = self.executor.clone();
        self.background(
            move || {
                handle.block_on(run_conformance_pack(
                    pack,
                    &target,
                    &token,
                    allow_non_loopback,
                ))
            },
            |view, res| {
                view.assurance.running = false;
                match res {
                    Ok(card) => {
                        view.assurance.highlight_non_loopback = false;
                        let summary = format!(
                            "{} finished: Grade {} ({}% — {} passed, {} failed)",
                            card.suite_name,
                            card.grade,
                            card.score_percent,
                            card.passed,
                            card.failed
                        );
                        view.assurance.conformance_card = Some(card);
                        view.flash(summary);
                    }
                    Err(scimtest_core::Error::NonLoopbackConfirmationRequired(host)) => {
                        view.assurance.highlight_non_loopback = true;
                        view.fail(format!(
                            "Target host `{host}` is non-loopback. Check \"Authorize non-loopback target\" below to confirm authorized testing before sending probes."
                        ));
                    }
                    Err(err) => {
                        view.assurance.highlight_non_loopback = false;
                        view.fail(err.to_string());
                    }
                }
            },
        );
    }

    fn run_gauntlet_ui(&mut self) {
        let Some(env_id) = self.selected.clone() else {
            self.fail("Select an environment first".into());
            return;
        };
        let store = self.store.clone();
        let base = self.api_url.clone();
        let handle = self.executor.clone();
        self.assurance.running = true;
        self.background(
            move || {
                handle.block_on(run_42_probe_security_gauntlet(
                    &store, &env_id, &base, false,
                ))
            },
            |view, res| {
                view.assurance.running = false;
                match res {
                    Ok(card) => {
                        let summary = format!(
                            "42-Probe Security Gauntlet: Grade {} ({}% — {} passed, {} failed)",
                            card.grade, card.score_percent, card.passed, card.failed
                        );
                        view.assurance.gauntlet_card = Some(card);
                        view.flash(summary);
                    }
                    Err(err) => view.fail(err.to_string()),
                }
            },
        );
    }

    fn export_sanitized_project_dialog(&mut self, tx: &mut Tx) {
        let Some(dir) = self.directory().cloned() else {
            self.fail("Select an environment to export".into());
            return;
        };
        match self.store.export_sanitized_project(&dir.environment.id) {
            Ok(bundle) => {
                let json = serde_json::to_string_pretty(&bundle).unwrap_or_default();
                let opts = FileDialogOptions {
                    title: "Export Sanitized .scimtest Project (0 Plaintext Secrets)".into(),
                    file_name: Some(format!("{}.scimtest.json", dir.environment.slug)),
                    ..Default::default()
                }
                .filter("JSON", &["json"]);
                tx.save_file(
                    opts,
                    move |s: &mut Workspace, result: FileDialogResult, _: &mut Tx| {
                        if let Ok(Some(path)) = result {
                            match std::fs::write(&path, &json) {
                                Ok(()) => s.flash(format!(
                                    "Exported sanitized project to {} (0 plaintext secrets)",
                                    path.display()
                                )),
                                Err(err) => s.fail(format!("Save failed: {err}")),
                            }
                        }
                    },
                );
            }
            Err(err) => self.fail(err.to_string()),
        }
    }

    fn import_sanitized_project_dialog(&mut self, tx: &mut Tx) {
        let opts = FileDialogOptions {
            title: "Import Sanitized .scimtest.json Project".into(),
            ..Default::default()
        }
        .filter("JSON", &["json"]);
        tx.open_file(
            opts,
            |s: &mut Workspace, result: FileDialogResult, _: &mut Tx| {
                if let Ok(Some(path)) = result {
                    let raw = match std::fs::read_to_string(&path) {
                        Ok(r) => r,
                        Err(err) => {
                            s.fail(format!("Read failed: {err}"));
                            return;
                        }
                    };
                    let parsed: SanitizedProject = match serde_json::from_str(&raw) {
                        Ok(p) => p,
                        Err(err) => {
                            s.fail(format!("Invalid .scimtest.json bundle: {err}"));
                            return;
                        }
                    };
                    let store = s.store.clone();
                    s.background(
                        move || -> Result<
                            (
                                scimtest_core::model::Environment,
                                Vec<scimtest_core::model::Directory>,
                            ),
                            scimtest_core::Error,
                        > {
                            let env = store.import_sanitized_project(&parsed)?;
                            let snap = store.snapshot()?;
                            Ok((env, snap))
                        },
                        |view, res| match res {
                            Ok((env, snap)) => {
                                let name = env.name.clone();
                                let id = env.id.clone();
                                view.replace_snapshot(snap);
                                view.select_environment(id);
                                view.flash(format!("Imported .scimtest workspace \"{name}\""));
                            }
                            Err(err) => view.fail(err.to_string()),
                        },
                    );
                }
            },
        );
    }

    pub(super) fn assurance_page(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;

        let subtabs = row()
            .key("assurance-subtabs")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(assurance_subtab_btn(
                "assurance-tab-conformance",
                "Conformance Suites",
                self.assurance.subtab == AssuranceSubtab::Conformance,
                AssuranceSubtab::Conformance,
                ui,
            ))
            .child(assurance_subtab_btn(
                "assurance-tab-gauntlet",
                "42-Probe Security Gauntlet",
                self.assurance.subtab == AssuranceSubtab::Gauntlet,
                AssuranceSubtab::Gauntlet,
                ui,
            ))
            .child(assurance_subtab_btn(
                "assurance-tab-projects",
                ".scimtest Git Workspaces",
                self.assurance.subtab == AssuranceSubtab::Projects,
                AssuranceSubtab::Projects,
                ui,
            ))
            .child(el().grow(1.0))
            .child(badge_pill(
                "Ed25519 Attested · PDF / SARIF / MD / JSON",
                p.soft,
                p.muted,
                Some(p.line),
                ui,
            ));

        let body = match self.assurance.subtab {
            AssuranceSubtab::Conformance => self.conformance_subtab(ui, layer),
            AssuranceSubtab::Gauntlet => self.gauntlet_subtab(ui),
            AssuranceSubtab::Projects => self.projects_subtab(ui),
        };

        col()
            .key("assurance-scroll")
            .w_full()
            .h_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(col().w_full().gap(14.0).pb(20.0).child(subtabs).child(body))
            .scroll_bar(k)
    }

    fn conformance_subtab(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;

        let pack_choices: Vec<Choice> = ConformancePack::ALL
            .iter()
            .map(|&pack| {
                Choice::new(pack.label(), move |s: &mut Workspace| {
                    s.assurance.pack = pack;
                    s.assurance.target_url = TextEdit::new("");
                    s.assurance.highlight_non_loopback = false;
                    s.refresh_assurance_defaults();
                })
                .checked(self.assurance.pack == pack)
            })
            .collect();

        let token_revealed = self.assurance.bearer_token_revealed;
        let highlight_remote =
            self.assurance.highlight_non_loopback && !self.assurance.allow_non_loopback;
        let mut highlighted_kit;
        let checkbox_kit = if highlight_remote {
            highlighted_kit = k.clone();
            highlighted_kit.c.border_weak = p.danger;
            highlighted_kit.c.border_hover = p.danger;
            highlighted_kit.c.std_text = p.danger;
            &highlighted_kit
        } else {
            k
        };

        let controls = col()
            .key("conformance-controls")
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
                    .flex_wrap()
                    .center_y()
                    .child(dropdown(
                        self,
                        "conformance-pack-select",
                        self.assurance.pack.label(),
                        Some(260.0),
                        self.assurance.running,
                        pack_choices,
                        ui,
                        layer,
                    ))
                    .child(
                        col().grow(1.0).min_w(220.0).child(
                            TextInput::new(&self.assurance.target_url)
                                .width(None)
                                .label("Conformance target URL")
                                .placeholder("http://127.0.0.1:8080/scim/v2/greendale")
                                .on_edit(|s: &mut Workspace| &mut s.assurance.target_url)
                                .on_change(|s: &mut Workspace, _| {
                                    s.assurance.highlight_non_loopback = false;
                                })
                                .build(k)
                                .key("conformance-target-url"),
                        ),
                    )
                    .child(
                        Button::new(if self.assurance.running {
                            "Running…"
                        } else {
                            "Run Conformance Pack"
                        })
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .disabled(self.assurance.running)
                        .on_press(|s: &mut Workspace| s.run_conformance_ui())
                        .build(k)
                        .key("conformance-run-btn"),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        col().grow(1.0).min_w(200.0).child(
                            TextInput::new(&self.assurance.bearer_token)
                                .width(None)
                                .label("Optional Bearer token")
                                .placeholder("Optional Bearer token for SCIM targets")
                                .secure()
                                .revealed(token_revealed)
                                .trailing(
                                    IconButton::new(&icons::EYE)
                                        .variant(IconButtonVariant::Ghost)
                                        .label(if token_revealed {
                                            "Hide Bearer token"
                                        } else {
                                            "Show Bearer token"
                                        })
                                        .on_press(|s: &mut Workspace| {
                                            s.assurance.bearer_token_revealed =
                                                !s.assurance.bearer_token_revealed;
                                        })
                                        .build(k)
                                        .key("reveal")
                                        .checked(token_revealed),
                                )
                                .on_edit(|s: &mut Workspace| &mut s.assurance.bearer_token)
                                .build(k)
                                .key("conformance-token"),
                        ),
                    )
                    .child(
                        Checkbox::new(self.assurance.allow_non_loopback)
                            .label(
                                "Authorize non-loopback target (SSRF metadata IPs always blocked)",
                            )
                            .on_toggle(|s: &mut Workspace| {
                                s.assurance.allow_non_loopback = !s.assurance.allow_non_loopback;
                                if s.assurance.allow_non_loopback {
                                    s.assurance.highlight_non_loopback = false;
                                }
                            })
                            .build(checkbox_kit)
                            .px(10.0)
                            .py(4.0)
                            .radius(8.0)
                            .border(
                                1.0,
                                if highlight_remote {
                                    p.danger
                                } else {
                                    rune::Color::TRANSPARENT
                                },
                            )
                            .fill(if highlight_remote {
                                p.danger_soft
                            } else {
                                rune::Color::TRANSPARENT
                            })
                            .token_motion(k.motion.control)
                            .invalid(highlight_remote)
                            .key("conformance-allow-remote"),
                    ),
            );

        let result_el = match &self.assurance.conformance_card {
            Some(card) => render_scorecard("conformance-scorecard", card, ui),
            None => empty_card(
                "conformance-empty",
                "Ready to run automated conformance checks",
                "Select a SCIM 2.0 (Core, Entra Gallery, Okta CRUD) or OIDC/SAML/MCP pack above. Synthetic SCIM users and groups are guaranteed to tear down automatically.",
                None,
                ui,
            ),
        };

        col().w_full().gap(14.0).child(controls).child(result_el)
    }

    fn gauntlet_subtab(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;

        let launcher = row()
            .key("gauntlet-launcher")
            .w_full()
            .padding(16.0)
            .gap(12.0)
            .flex_wrap()
            .center_y()
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                col()
                    .grow(1.0)
                    .min_w(220.0)
                    .gap(3.0)
                    .child(font_text(
                        "42-Probe Auth Security Gauntlet (Identity Red-Team Studio)",
                        13.5,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    ))
                    .child(
                        font_text(
                            "16 SAML (XSW 1–8, NameID comments, XXE canary) · 18 OIDC/OAuth/DPoP (alg:none, HS256, jwk/jku/kid, PKCE, DPoP replay) · 8 SCIM probes",
                            12.0,
                            400.0,
                            p.muted,
                            ui,
                        )
                        .wrap(),
                    ),
            )
            .child(
                Button::new(if self.assurance.running {
                    "Running 42 Probes…"
                } else {
                    "Run 42-Probe Gauntlet"
                })
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .disabled(self.assurance.running || self.selected.is_none())
                .on_press(|s: &mut Workspace| s.run_gauntlet_ui())
                .build(k)
                .key("gauntlet-run-btn"),
            );

        let result_el = match &self.assurance.gauntlet_card {
            Some(card) => render_scorecard("gauntlet-scorecard", card, ui),
            None => empty_card(
                "gauntlet-empty",
                "No Security Gauntlet run yet",
                "Run the 42-probe Identity Red-Team Gauntlet to generate an Ed25519-attested A–F security scorecard exportable to PDF, SARIF v2.1.0, Markdown, and JSON.",
                None,
                ui,
            ),
        };

        col().w_full().gap(14.0).child(launcher).child(result_el)
    }

    fn projects_subtab(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        col()
            .key("projects-card")
            .w_full()
            .padding(18.0)
            .gap(12.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "Sanitized Git-Committable `.scimtest.json` Workspaces",
                14.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(
                font_text(
                    "Export any environment's protocol settings, users, groups, and Mock SCIM presets to commit into Git. Plaintext OIDC client secrets, SCIM bearer tokens, and private signing keys are automatically scrubbed and replaced with ${ENV_VAR} or ephemeral:auto references.",
                    12.5,
                    400.0,
                    p.muted,
                    ui,
                )
                .wrap(),
            )
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .child(
                        Button::new("Export Sanitized .scimtest.json…")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .disabled(self.selected.is_none())
                            .on_press_tx(|s: &mut Workspace, tx: &mut Tx| {
                                s.export_sanitized_project_dialog(tx);
                            })
                            .build(k)
                            .key("project-export-btn"),
                    )
                    .child(
                        Button::new("Import .scimtest.json…")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .on_press_tx(|s: &mut Workspace, tx: &mut Tx| {
                                s.import_sanitized_project_dialog(tx);
                            })
                            .build(k)
                            .key("project-import-btn"),
                    ),
            )
    }

    pub(super) fn agent_bridge_page(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let snap = &self.agent_bridge.snapshot;
        let mcp_url = format!("{}/mcp", self.api_url.trim_end_matches('/'));
        let mcp_snippet = format!(
            r#"{{"mcpServers":{{"scimtest":{{"type":"http","url":"{mcp_url}","headers":{{"Authorization":"Bearer <api-token>"}}}}}}}}"#
        );

        let header_card = col()
            .key("agent-bridge-header")
            .w_full()
            .padding(16.0)
            .gap(12.0)
            .radius(10.0)
            .border(1.0, if snap.read_only_lock { p.warn } else { p.line })
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        Switch::new(snap.read_only_lock)
                            .label(if snap.read_only_lock {
                                "Read-Only Lock Active (Agent Mutations Blocked)"
                            } else {
                                "Read-Only Lock Off (Agents Can Mutate Directory & Faults)"
                            })
                            .on_toggle(|s: &mut Workspace| {
                                let next = !s.identity.agent_bridge().is_read_only_locked();
                                s.identity.agent_bridge().set_read_only_lock(next);
                                s.refresh_agent_bridge();
                                s.flash(if next {
                                    "Engaged Agent Read-Only Lock — mutating MCP calls will be blocked"
                                        .into()
                                } else {
                                    "Released Agent Read-Only Lock".into()
                                });
                            })
                            .build(k)
                            .key("agent-readonly-switch"),
                    )
                    .child(el().grow(1.0))
                    .child(badge_pill(
                        "Localhost Only · Never Tunneled · 14 Tools",
                        p.soft,
                        p.muted,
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
                    .child(font_text("Local MCP Endpoint:", 12.0, SEMIBOLD, p.muted, ui))
                    .child(mono_text(mcp_url.clone(), 12.5, p.strong, ui).grow(1.0))
                    .child(copy_button("mcp-copy-url", "Copy URL", mcp_url, ui))
                    .child(copy_button(
                        "mcp-copy-snippet",
                        "Copy Client JSON",
                        mcp_snippet,
                        ui,
                    )),
            );

        // 14-tool manifest grid
        let mut tool_pills = row().w_full().gap(6.0).flex_wrap();
        for spec in MCP_TOOLS {
            let (bg, fg) = if spec.mutating {
                (p.warn_soft, p.warn)
            } else {
                (p.accent.alpha(0.14), p.accent)
            };
            tool_pills = tool_pills.child(badge_pill(
                format!(
                    "{} ({})",
                    spec.name,
                    if spec.mutating { "write" } else { "read" }
                ),
                bg,
                fg,
                None,
                ui,
            ));
        }
        let manifest_card = col()
            .key("agent-manifest-card")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                format!(
                    "Curated 14-Tool MCP Surface ({} calls · {} blocked)",
                    snap.total_calls, snap.blocked_calls
                ),
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(tool_pills);

        // Live Agent Activity Drawer
        let mut activity_card = col()
            .key("agent-activity-card")
            .w_full()
            .padding(16.0)
            .gap(8.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(font_text(
                        format!("Live Agent Activity Log ({})", snap.activity.len()),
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
                            .disabled(snap.activity.is_empty())
                            .on_press(|s: &mut Workspace| {
                                s.identity.agent_bridge().clear_activity();
                                s.refresh_agent_bridge();
                            })
                            .build(k)
                            .key("agent-activity-clear"),
                    ),
            );

        if snap.activity.is_empty() {
            activity_card = activity_card.child(font_text(
                "No MCP tool calls recorded yet. Point Claude Code, Cursor, or T3 Code at POST /mcp above.",
                12.0,
                400.0,
                p.muted,
                ui,
            ));
        } else {
            for entry in snap.activity.iter().take(25) {
                let (bg, fg, lbl) = if entry.allowed {
                    (p.success_soft, p.success, "ALLOWED")
                } else {
                    (p.danger_soft, p.danger, "BLOCKED")
                };
                activity_card = activity_card.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(mono_text(entry.timestamp.clone(), 11.0, p.muted, ui))
                        .child(badge_pill(lbl, bg, fg, None, ui))
                        .child(mono_text(entry.tool.clone(), 12.0, p.strong, ui))
                        .child(font_text(entry.summary.clone(), 12.0, 400.0, p.text, ui).grow(1.0)),
                );
            }
        }

        col()
            .key("agent-bridge-scroll")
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
                    .child(manifest_card)
                    .child(activity_card),
            )
            .scroll_bar(k)
    }
}

fn assurance_subtab_btn(
    key: &'static str,
    label: &str,
    active: bool,
    target: AssuranceSubtab,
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
            s.assurance.subtab = target;
            s.refresh_assurance_defaults();
        })
        .build(&ui.k)
        .key(key)
}

fn render_scorecard(key: &'static str, card: &AssuranceScorecard, ui: &Ui) -> El {
    let p = ui.p;
    let k = &ui.k;
    let (g_bg, g_fg) = match card.grade.as_str() {
        "A" | "B" => (p.success_soft, p.success),
        "C" | "D" => (p.warn_soft, p.warn),
        _ => (p.danger_soft, p.danger),
    };

    let card_pdf = card.clone();
    let card_sarif = card.clone();
    let card_md = card.clone();
    let card_json = card.clone();

    let mut box_el = col()
        .key(key)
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
                .flex_wrap()
                .center_y()
                .child(badge_pill(
                    format!("Grade {} ({}%)", card.grade, card.score_percent),
                    g_bg,
                    g_fg,
                    None,
                    ui,
                ))
                .child(font_text(
                    format!(
                        "{} passed · {} warned · {} failed · {} browser-assisted",
                        card.passed, card.warned, card.failed, card.browser_assisted
                    ),
                    12.5,
                    SEMIBOLD,
                    p.strong,
                    ui,
                ))
                .child(el().grow(1.0))
                .child(
                    Button::new("Export PDF")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |_: &mut Workspace, tx: &mut Tx| {
                            let bytes = export_pdf(&card_pdf);
                            let opts = FileDialogOptions {
                                title: "Save Attested PDF Scorecard".into(),
                                file_name: Some("scimtest-scorecard.pdf".into()),
                                ..Default::default()
                            }
                            .filter("PDF", &["pdf"]);
                            tx.save_file(
                                opts,
                                move |s: &mut Workspace, res: FileDialogResult, _| {
                                    if let Ok(Some(path)) = res {
                                        match std::fs::write(&path, &bytes) {
                                            Ok(()) => {
                                                s.flash(format!("Saved PDF to {}", path.display()))
                                            }
                                            Err(e) => s.fail(format!("Save PDF failed: {e}")),
                                        }
                                    }
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{key}-pdf")),
                )
                .child(
                    Button::new("Export SARIF")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |_: &mut Workspace, tx: &mut Tx| {
                            let text = export_sarif(&card_sarif).unwrap_or_default();
                            let opts = FileDialogOptions {
                                title: "Save SARIF v2.1.0 Report".into(),
                                file_name: Some("scimtest-report.sarif.json".into()),
                                ..Default::default()
                            }
                            .filter("SARIF JSON", &["json", "sarif"]);
                            tx.save_file(
                                opts,
                                move |s: &mut Workspace, res: FileDialogResult, _| {
                                    if let Ok(Some(path)) = res {
                                        match std::fs::write(&path, &text) {
                                            Ok(()) => s.flash(format!(
                                                "Saved SARIF to {}",
                                                path.display()
                                            )),
                                            Err(e) => s.fail(format!("Save SARIF failed: {e}")),
                                        }
                                    }
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{key}-sarif")),
                )
                .child(
                    Button::new("Export MD")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |_: &mut Workspace, tx: &mut Tx| {
                            let text = export_markdown(&card_md);
                            let opts = FileDialogOptions {
                                title: "Save Markdown Report".into(),
                                file_name: Some("scimtest-report.md".into()),
                                ..Default::default()
                            }
                            .filter("Markdown", &["md"]);
                            tx.save_file(
                                opts,
                                move |s: &mut Workspace, res: FileDialogResult, _| {
                                    if let Ok(Some(path)) = res {
                                        let _ = std::fs::write(&path, &text);
                                        s.flash(format!("Saved Markdown to {}", path.display()));
                                    }
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{key}-md")),
                )
                .child(
                    Button::new("Export JSON")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |_: &mut Workspace, tx: &mut Tx| {
                            let text = serde_json::to_string_pretty(&card_json).unwrap_or_default();
                            let opts = FileDialogOptions {
                                title: "Save Attested JSON Scorecard".into(),
                                file_name: Some("scimtest-scorecard.json".into()),
                                ..Default::default()
                            }
                            .filter("JSON", &["json"]);
                            tx.save_file(
                                opts,
                                move |s: &mut Workspace, res: FileDialogResult, _| {
                                    if let Ok(Some(path)) = res {
                                        let _ = std::fs::write(&path, &text);
                                        s.flash(format!("Saved JSON to {}", path.display()));
                                    }
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{key}-json")),
                ),
        )
        .child(mono_text(
            format!(
                "Ed25519 Attestation SHA-256: {}",
                card.attestation.payload_sha256
            ),
            11.0,
            p.muted,
            ui,
        ))
        .child(rule(p));

    for f in &card.findings {
        let (obg, ofg, olbl) = match f.outcome {
            CheckOutcome::Pass => (p.success_soft, p.success, "PASS"),
            CheckOutcome::Warn => (p.warn_soft, p.warn, "WARN"),
            CheckOutcome::Fail => (p.danger_soft, p.danger, "FAIL"),
            CheckOutcome::Skipped => (p.soft, p.muted, "ASSISTED"),
        };
        let tier_tag = match f.tier {
            CheckTier::Automated => "",
            CheckTier::CanaryAuto => " · Canary",
            CheckTier::BrowserAssisted => " · Browser",
        };
        box_el = box_el.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(badge_pill(olbl, obg, ofg, None, ui))
                .child(mono_text(f.id.clone(), 11.5, p.muted, ui))
                .child(font_text(
                    format!("{}{tier_tag}", f.title),
                    12.0,
                    MEDIUM,
                    p.strong,
                    ui,
                ))
                .child(
                    font_text(f.detail.clone(), 11.5, 400.0, p.muted, ui)
                        .grow(1.0)
                        .truncate(),
                ),
        );
    }

    box_el
}
