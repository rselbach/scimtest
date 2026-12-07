use std::collections::BTreeMap;

use rune::{Color, El, ScrollSpec, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};
use scimtest_core::oidc::{Faults, ResiliencePreset, ResilienceRun};

use super::{
    Tab, Workspace, WorkspacePanel, faults,
    view::{
        Choice, card, disclosure_section, dropdown, empty_card, font_text, rule, status_pill,
        vertical_rule,
    },
};
use crate::theme::{BOLD, SEMIBOLD, Ui};

#[derive(Default)]
pub(super) struct Inspector {
    pub presets: Vec<ResiliencePreset>,
    pub run: Option<ResilienceRun>,
    pub manual: Faults,
    /// Failed-request counts chosen per preset, keyed by preset id.
    pub counts: BTreeMap<&'static str, i32>,
    pub(super) custom_faults: faults::Form,
    pub(super) fault_error: Option<String>,
}

fn capitalize(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

impl Workspace {
    pub(super) fn resilience_active(&self) -> bool {
        self.resilience
            .run
            .as_ref()
            .is_some_and(ResilienceRun::active)
    }

    pub(super) fn disarm_resilience(&mut self) {
        self.identity_command(|identity, id| {
            identity.disarm_resilience(&id)?;
            Ok("Fault injection scenario disarmed".into())
        });
    }

    fn arm_resilience(&mut self, preset: &'static str, count: i32) {
        self.identity_command(move |identity, id| {
            let run = identity.arm_resilience(&id, preset, count)?;
            identity.disarm_faults(&id)?;
            Ok(format!("Armed {}", run.name))
        });
    }

    fn open_saml_test(&mut self) {
        let Some(directory) = self.directory() else {
            return;
        };
        let slug = directory.environment.slug.clone();
        let tunnel = self.tunnel_service.clone();
        let local_base = self.api_url.clone();
        self.task(
            self.executor.spawn_blocking(move || {
                let base = tunnel.effective_base(&local_base)?;
                Ok::<_, scimtest_core::Error>(format!("{base}/saml/{slug}/sso"))
            }),
            |view, result, tx| match result {
                Ok(Ok(url)) => {
                    if let Err(error) = tx.open_url(&url) {
                        view.fail(error.to_string());
                    }
                }
                Ok(Err(error)) => view.fail(error.to_string()),
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn resilience_inspector(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let Some(directory) = self.directory() else {
            return col().w_full().min_h(0.0).child(empty_card(
                "resilience-empty",
                "Select an environment",
                "Choose an environment before running fault injection scenarios.",
                None,
                ui,
            ));
        };
        let settings = &directory.environment.settings;
        let oidc = settings.supports_oidc();
        let saml = settings.supports_saml();
        if !oidc && !saml {
            return col().w_full().min_h(0.0).child(empty_card(
                "resilience-empty",
                "OIDC or SAML is required",
                "Set up an identity protocol for this environment before running fault injection scenarios.",
                Some(
                    Button::new("Set up this environment")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Large)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| {
                            s.open_panel(WorkspacePanel::EnvironmentSetup)
                        })
                        .build(&ui.k)
                        .key("resilience-setup"),
                ),
                ui,
            ));
        }

        let p = ui.p;
        let playground_ready = oidc
            && !settings.oidc_client_id.trim().is_empty()
            && (settings.oidc_public_client || !settings.oidc_client_secret.trim().is_empty());
        let saml_ready = saml && !settings.saml_acs_url.trim().is_empty();

        let mut body = col().key("resilience-body").w_full().gap(20.0).pb(20.0);

        if let Some(run) = &self.resilience.run {
            body =
                body.child(self.resilience_run_card(run, oidc, playground_ready, saml_ready, ui));
        }

        if !self.resilience_active() {
            let mut section = col()
                .key("resilience-choose")
                .w_full()
                .gap(12.0)
                .child(
                    row()
                        .w_full()
                        .gap(16.0)
                        .center_y()
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(3.0)
                                .child(
                                    font_text("Choose a failure", 18.0, BOLD, p.strong, ui)
                                        .role("heading")
                                        .level(2),
                                )
                                .child(
                                    font_text(
                                        "Each scenario applies only to the next matching flow or endpoint requests.",
                                        13.0,
                                        400.0,
                                        p.muted,
                                        ui,
                                    )
                                    .wrap(),
                                ),
                        )
                        .child(status_pill("Healthy", p.success, ui)),
                );
            for presets in self.resilience.presets.chunks(3) {
                let mut grid = row().w_full().equal_columns(3).gap(12.0);
                for preset in presets {
                    grid = grid.child(self.preset_card(preset, ui, layer));
                }
                for _ in presets.len()..3 {
                    grid = grid.child(el().min_w(0.0));
                }
                section = section.child(grid);
            }
            body = body.child(section);
        }

        body = body.child(self.custom_faults_card(oidc, saml, ui, layer));
        body = body.child(self.inspector_links_bar(oidc, saml, ui));

        col()
            .key("resilience-scroll")
            .w_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(&ui.k)
    }

    fn resilience_run_card(
        &self,
        run: &ResilienceRun,
        oidc: bool,
        playground_ready: bool,
        saml_ready: bool,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let k = &ui.k;
        let active = run.active();
        let state_color = match run.state.as_str() {
            "armed" | "running" => p.warn,
            "completed" => p.success,
            _ => p.muted,
        };
        let behavior = self
            .resilience
            .presets
            .iter()
            .find(|preset| preset.id == run.preset_id)
            .map(|preset| preset.behavior.clone())
            .unwrap_or_else(|| run.protocol.to_uppercase());
        let progress = if run.in_flight > 0 {
            format!("{} ({} in progress)", run.progress(), run.in_flight)
        } else {
            run.progress()
        };

        let mut facts = col()
            .w_full()
            .radius(8.0)
            .border(1.0, p.line)
            .clip_rounded(8.0)
            .child(
                row()
                    .w_full()
                    .child(fact_cell("BEHAVIOR", behavior, false, ui))
                    .child(vertical_rule(p))
                    .child(fact_cell("PROGRESS", progress, false, ui)),
            )
            .child(rule(p))
            .child({
                let armed_at = run.armed_at.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                let mut bottom = row().w_full().child(fact_cell("ARMED", armed_at, true, ui));
                if active {
                    let expires_at = run.expires_at.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                    bottom = bottom.child(vertical_rule(p)).child(fact_cell(
                        "SAFETY TIMEOUT",
                        expires_at,
                        true,
                        ui,
                    ));
                } else {
                    bottom = bottom
                        .child(vertical_rule(p))
                        .child(el().grow(1.0).min_w(0.0));
                }
                bottom
            });
        facts = facts.role("group").label("Scenario details");

        let mut run_body = col()
            .grow(1.0)
            .min_w(0.0)
            .padding(20.0)
            .gap(16.0)
            .child(
                row()
                    .w_full()
                    .gap(18.0)
                    .items_start()
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(3.0)
                            .child(font_text(
                                if active {
                                    "ACTIVE SCENARIO"
                                } else {
                                    "LAST SCENARIO"
                                },
                                10.5,
                                BOLD,
                                p.accent,
                                ui,
                            ))
                            .child(
                                font_text(run.name.clone(), 18.0, BOLD, p.strong, ui)
                                    .role("heading")
                                    .level(2)
                                    .wrap(),
                            )
                            .child(font_text(run.summary.clone(), 13.0, 400.0, p.muted, ui).wrap()),
                    )
                    .child(status_pill(capitalize(&run.state), state_color, ui)),
            )
            .child(facts);

        if active {
            let mut actions = row().gap(8.0).center_y().flex_wrap();
            if playground_ready {
                actions = actions.child(
                    Button::new("Open built-in RP")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| s.open_panel(WorkspacePanel::OidcPlayground))
                        .build(k)
                        .key("resilience-open-rp"),
                );
            } else if oidc {
                actions = actions.child(
                    Button::new("Finish OIDC setup")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| {
                            s.open_panel(WorkspacePanel::EnvironmentSetup)
                        })
                        .build(k)
                        .key("resilience-finish-oidc"),
                );
            }
            if saml_ready {
                actions = actions.child(
                    Button::new("Test SAML sign-in")
                        .variant(if playground_ready {
                            ButtonVariant::Outline
                        } else {
                            ButtonVariant::Contrast
                        })
                        .control_size(ControlSize::Regular)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| s.open_saml_test())
                        .build(k)
                        .key("resilience-test-saml"),
                );
            }
            actions = actions.child(
                Button::new("Disarm")
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy)
                    .on_press(|s: &mut Workspace| s.disarm_resilience())
                    .build(k)
                    .key("resilience-disarm"),
            );

            run_body = run_body.child(
                row()
                    .key("resilience-waiting")
                    .w_full()
                    .px(14.0)
                    .py(13.0)
                    .gap(16.0)
                    .center_y()
                    .radius(8.0)
                    .border(1.0, p.warn_border)
                    .fill(p.warn_soft)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(font_text(
                                "Waiting for your application",
                                13.0,
                                SEMIBOLD,
                                p.strong,
                                ui,
                            ))
                            .child(
                                font_text(
                                    "Start an RP or SP initiated sign-in. This page updates when the fault is applied.",
                                    12.0,
                                    400.0,
                                    p.warn,
                                    ui,
                                )
                                .wrap(),
                            ),
                    )
                    .child(actions),
            );
        }

        if !run.decisions.is_empty() {
            let mut list = col()
                .w_full()
                .radius(8.0)
                .border(1.0, p.line)
                .clip_rounded(8.0);
            for (index, decision) in run.decisions.iter().enumerate().rev() {
                if index + 1 < run.decisions.len() {
                    list = list.child(rule(p));
                }
                let time_text = decision.time.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                list = list.child(
                    row()
                        .key(format!("decision-{index}"))
                        .role("group")
                        .label(format!(
                            "{} {}: {}. {}",
                            time_text, decision.phase, decision.outcome, decision.detail
                        ))
                        .w_full()
                        .px(12.0)
                        .py(8.0)
                        .gap(10.0)
                        .center_y()
                        .fill(p.soft)
                        .child(
                            text(time_text)
                                .font(ui.mono(11.5, 400.0))
                                .color(p.muted)
                                .w(170.0),
                        )
                        .child(
                            font_text(capitalize(&decision.outcome), 11.5, SEMIBOLD, p.accent, ui)
                                .w(80.0),
                        )
                        .child(
                            font_text(
                                format!("{} · {}", decision.phase, decision.detail),
                                12.5,
                                400.0,
                                p.text,
                                ui,
                            )
                            .grow(1.0)
                            .min_w(0.0)
                            .wrap(),
                        ),
                );
            }
            run_body = run_body.child(
                col()
                    .w_full()
                    .gap(8.0)
                    .child(font_text("Run activity", 13.0, SEMIBOLD, p.strong, ui))
                    .child(list),
            );
        }

        row()
            .key("resilience-run")
            .role("group")
            .label(format!(
                "{}: {}. {}. {}",
                run.name,
                run.state,
                run.progress(),
                run.summary
            ))
            .w_full()
            .radius(11.0)
            .continuous_corners()
            .border(1.0, p.line)
            .fill(p.card)
            .clip_rounded(11.0)
            .shadow(
                1.0,
                3.0,
                Color::BLACK.alpha(if ui.dark { 0.22 } else { 0.05 }),
            )
            .child(
                el().w(4.0)
                    .h_full()
                    .fill(if active { p.warn } else { p.muted_2 })
                    .a11y_hidden(),
            )
            .child(run_body)
    }

    fn preset_card(&self, preset: &ResiliencePreset, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let id = preset.id;
        let count = self
            .resilience
            .counts
            .get(id)
            .copied()
            .unwrap_or(preset.count);
        let arm_count = if preset.allow_count { count } else { 0 };
        let disabled = self.busy || self.resilience_active();
        let mut preset_card = card(
            format!("preset-{id}"),
            format!(
                "{}: {}. {}. {}",
                preset.name, preset.summary, preset.protocol, preset.behavior
            ),
            ui,
        )
        .min_w(0.0)
        .gap(10.0)
        .child(font_text(
            preset.protocol.to_uppercase(),
            10.5,
            BOLD,
            p.accent,
            ui,
        ))
        .child(font_text(preset.name, 15.0, BOLD, p.strong, ui).wrap())
        .child(
            font_text(preset.summary, 12.5, 400.0, p.muted, ui)
                .wrap()
                .grow(1.0),
        )
        .child(rule(p))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .py(2.0)
                .child(font_text("Inject", 11.5, 400.0, p.muted, ui).w(48.0))
                .child(
                    font_text(preset.behavior.clone(), 12.0, SEMIBOLD, p.strong, ui)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                ),
        )
        .child(rule(p));

        if preset.allow_count {
            let choices = (1..=20)
                .map(|choice| {
                    Choice::new(choice.to_string(), move |s: &mut Workspace| {
                        s.resilience.counts.insert(id, choice);
                    })
                    .checked(choice == count)
                })
                .collect();
            preset_card = preset_card.child(
                col()
                    .w_full()
                    .gap(6.0)
                    .child(font_text(
                        "Failed requests before recovery",
                        12.0,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    ))
                    .child(
                        dropdown(
                            self,
                            &format!("count-{id}"),
                            count.to_string(),
                            None,
                            disabled,
                            choices,
                            ui,
                            layer,
                        )
                        .label(format!("Failed requests for {}: {count}", preset.name)),
                    ),
            );
        }

        preset_card.child(
            row().w_full().pt(2.0).child(
                Button::new("Arm scenario")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .disabled(disabled)
                    .on_press(move |s: &mut Workspace| s.arm_resilience(id, arm_count))
                    .build(&ui.k)
                    .key(format!("arm-{id}"))
                    .label(format!("Arm {}", preset.name)),
            ),
        )
    }

    fn custom_faults_card(&self, oidc: bool, saml: bool, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let armed = self.resilience.manual.active();
        let open = self.disclosures.contains("custom-fault-disclosure") || armed;
        let mut content = card("custom-faults-card", "Custom one-shot fault", ui).gap(12.0);
        if armed {
            let label = format!(
                "Faults armed for the next flow: {}",
                self.resilience.manual.describe()
            );
            content = content.child(
                row()
                    .key("manual-fault")
                    .role("alert")
                    .label(label.clone())
                    .w_full()
                    .gap(12.0)
                    .px(14.0)
                    .py(10.0)
                    .center_y()
                    .radius(7.0)
                    .border(1.0, p.danger.alpha(0.30))
                    .fill(p.danger_soft)
                    .child(
                        font_text(label, 12.5, 400.0, p.danger, ui)
                            .grow(1.0)
                            .min_w(0.0)
                            .wrap(),
                    )
                    .child(
                        Button::new("Disarm")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(self.busy)
                            .on_press(|s: &mut Workspace| {
                                s.resilience.fault_error = None;
                                s.identity_command(|identity, id| {
                                    identity.disarm_faults(&id)?;
                                    Ok("Armed faults cleared".into())
                                });
                            })
                            .build(k)
                            .key("clear-manual-fault"),
                    ),
            );
        }
        let body = self.resilience.custom_faults.inline_fields(
            self,
            oidc,
            saml,
            self.resilience.fault_error.as_deref(),
            ui,
            layer,
        );
        content.child(disclosure_section(
            "custom-fault-disclosure",
            "Custom one-shot fault",
            open,
            Some(body),
            ui,
        ))
    }

    fn inspector_links_bar(&self, oidc: bool, saml: bool, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let mut actions = row().gap(8.0).center_y();
        if oidc {
            actions = actions.child(
                Button::new("OIDC Inspector")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy)
                    .on_press(|s: &mut Workspace| s.show_tab(Tab::Oidc))
                    .build(k)
                    .key("resilience-oidc-inspector"),
            );
        }
        if saml {
            actions = actions.child(
                Button::new("SAML Inspector")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy)
                    .on_press(|s: &mut Workspace| s.show_tab(Tab::Saml))
                    .build(k)
                    .key("resilience-saml-inspector"),
            );
        }
        row()
            .key("resilience-inspector-links")
            .w_full()
            .px(16.0)
            .py(14.0)
            .gap(16.0)
            .center_y()
            .radius(11.0)
            .border(1.0, p.line)
            .fill(p.soft)
            .child(
                row()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(font_text(
                        "Inspect captured flows",
                        12.5,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    ))
                    .child(
                        font_text(
                            "Check issued tokens, assertions, and hop-by-hop activity after triggering a scenario or fault.",
                            12.0,
                            400.0,
                            p.muted,
                            ui,
                        )
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                    ),
            )
            .child(actions)
    }
}

fn fact_cell(label: &str, value: String, mono: bool, ui: &Ui) -> El {
    let p = ui.p;
    col()
        .grow(1.0)
        .min_w(0.0)
        .px(13.0)
        .py(11.0)
        .gap(3.0)
        .child(font_text(label, 11.0, SEMIBOLD, p.muted, ui))
        .child(
            text(value)
                .font(if mono {
                    ui.mono(12.5, 400.0)
                } else {
                    ui.font(13.0, 400.0)
                })
                .color(p.strong)
                .wrap_anywhere(),
        )
}
