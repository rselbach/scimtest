use std::collections::{BTreeMap, BTreeSet};

use rune::{Color, Cursor, El, ScrollSpec, TextEdit, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};
use scimtest_core::{
    model::{Group, User},
    oidc::{JoinerInput, LifecycleRun, MoverInput},
};

use super::{
    Editor, Workspace,
    faults::pill_checkbox,
    view::{
        Choice, card, code_block, dropdown, empty_card, font_text, inline_error, rule, status_pill,
    },
};
use crate::{
    icons,
    theme::{BOLD, MEDIUM, Palette, SEMIBOLD, Ui},
};

mod form;
pub(super) use form::Form;
use form::user_label;

pub(super) struct Inspector {
    pub runs: Vec<LifecycleRun>,
    expanded: BTreeSet<String>,
    joiner_fields: [TextEdit; 4],
    joiner_groups: BTreeSet<String>,
    mover_user: String,
    mover_add_groups: BTreeSet<String>,
    mover_remove_groups: BTreeSet<String>,
    leaver_user: String,
    logout_bindings: BTreeMap<String, &'static str>,
    error: Option<String>,
}

impl Default for Inspector {
    fn default() -> Self {
        Self {
            runs: Vec::new(),
            expanded: BTreeSet::new(),
            joiner_fields: std::array::from_fn(|_| TextEdit::new("")),
            joiner_groups: BTreeSet::new(),
            mover_user: String::new(),
            mover_add_groups: BTreeSet::new(),
            mover_remove_groups: BTreeSet::new(),
            leaver_user: String::new(),
            logout_bindings: BTreeMap::new(),
            error: None,
        }
    }
}

impl Workspace {
    pub(super) fn edit_lifecycle(&mut self, kind: &'static str) {
        let Some(directory) = self.directory() else {
            return;
        };
        let user = directory
            .projected_users()
            .into_iter()
            .filter(|user| !user.deleted && (kind == "leaver" || user.fields.active))
            .min_by_key(|user| !user.fields.active)
            .map(|user| user.id)
            .unwrap_or_default();
        self.open_editor(Editor::Lifecycle(Box::new(Form::new(kind, user))));
        self.failed = false;
    }

    pub(super) fn save_lifecycle(&mut self) {
        let Some(Editor::Lifecycle(form)) = &self.editor else {
            return;
        };
        let kind = form.kind;
        let fields = form.values();
        let user = form.user.clone();
        let added = form.added.iter().cloned().collect();
        let removed = form.removed.iter().cloned().collect();
        if kind != "joiner" && user.is_empty() {
            self.fail("Choose a user for this scenario".into());
            return;
        }
        let base = self.effective_base_url();
        let scim = self.scim_service.clone();
        self.identity_command(move |identity, id| {
            let [given_name, family_name, email, username] = fields;
            let run = match kind {
                "joiner" => identity.start_joiner(
                    &id,
                    JoinerInput {
                        given_name,
                        family_name,
                        email,
                        username,
                        group_ids: added,
                    },
                    scim,
                ),
                "mover" => identity.start_mover(
                    &id,
                    MoverInput {
                        user_id: user,
                        add_group_ids: added,
                        remove_group_ids: removed,
                    },
                    scim,
                ),
                _ => identity.start_leaver_with_base(&id, &user, scim, &base),
            }?;
            Ok(format!("{} scenario started for {}", run.kind, run.user))
        });
    }

    fn run_inline_joiner(&mut self) {
        let [given_name, family_name, email, username] = self
            .lifecycle
            .joiner_fields
            .each_ref()
            .map(|field| field.text.clone());
        if given_name.trim().is_empty() || email.trim().is_empty() {
            let message = "Given name and email are required for a joiner".to_owned();
            self.lifecycle.error = Some(message.clone());
            self.fail(message);
            return;
        }
        self.lifecycle.error = None;
        let group_ids = self.lifecycle.joiner_groups.iter().cloned().collect();
        let scim = self.scim_service.clone();
        self.identity_command(move |identity, id| {
            let run = identity.start_joiner(
                &id,
                JoinerInput {
                    given_name,
                    family_name,
                    email,
                    username,
                    group_ids,
                },
                scim,
            )?;
            Ok(format!("{} scenario started for {}", run.kind, run.user))
        });
    }

    fn run_inline_mover(&mut self) {
        let user_id = self.resolved_mover_user();
        if user_id.is_empty() {
            let message = "Choose an active user for a mover".to_owned();
            self.lifecycle.error = Some(message.clone());
            self.fail(message);
            return;
        }
        self.lifecycle.error = None;
        let add_group_ids = self.lifecycle.mover_add_groups.iter().cloned().collect();
        let remove_group_ids = self.lifecycle.mover_remove_groups.iter().cloned().collect();
        let scim = self.scim_service.clone();
        self.identity_command(move |identity, id| {
            let run = identity.start_mover(
                &id,
                MoverInput {
                    user_id,
                    add_group_ids,
                    remove_group_ids,
                },
                scim,
            )?;
            Ok(format!("{} scenario started for {}", run.kind, run.user))
        });
    }

    fn run_inline_leaver(&mut self) {
        let user_id = self.resolved_leaver_user();
        if user_id.is_empty() {
            let message = "Choose a user for a leaver".to_owned();
            self.lifecycle.error = Some(message.clone());
            self.fail(message);
            return;
        }
        self.lifecycle.error = None;
        let base = self.effective_base_url();
        let scim = self.scim_service.clone();
        self.identity_command(move |identity, id| {
            let run = identity.start_leaver_with_base(&id, &user_id, scim, &base)?;
            Ok(format!("{} scenario started for {}", run.kind, run.user))
        });
    }

    fn directory_users_and_groups(&self) -> (Vec<User>, Vec<User>, Vec<Group>) {
        let Some(directory) = self.directory() else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let all_users: Vec<User> = directory
            .projected_users()
            .into_iter()
            .filter(|user| !user.deleted)
            .collect();
        let active_users: Vec<User> = all_users
            .iter()
            .filter(|user| user.fields.active)
            .cloned()
            .collect();
        let groups: Vec<Group> = directory
            .projected_groups()
            .into_iter()
            .filter(|group| !group.deleted)
            .collect();
        (all_users, active_users, groups)
    }

    fn resolved_mover_user(&self) -> String {
        let (_, active_users, _) = self.directory_users_and_groups();
        if active_users
            .iter()
            .any(|user| user.id == self.lifecycle.mover_user)
        {
            self.lifecycle.mover_user.clone()
        } else {
            active_users
                .first()
                .map(|user| user.id.clone())
                .unwrap_or_default()
        }
    }

    fn resolved_leaver_user(&self) -> String {
        let (all_users, _, _) = self.directory_users_and_groups();
        if all_users
            .iter()
            .any(|user| user.id == self.lifecycle.leaver_user)
        {
            self.lifecycle.leaver_user.clone()
        } else {
            all_users
                .first()
                .map(|user| user.id.clone())
                .unwrap_or_default()
        }
    }

    pub(super) fn lifecycle_inspector(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let Some(directory) = self.directory() else {
            return col().w_full().min_h(0.0).child(empty_card(
                "lifecycle-empty",
                "Select an environment",
                "Lifecycle scenarios run against one environment.",
                None,
                ui,
            ));
        };
        let p = ui.p;
        let env_name = &directory.environment.name;
        let (all_users, active_users, groups) = self.directory_users_and_groups();

        let mut body = col().key("lifecycle-body").w_full().gap(20.0).pb(20.0);

        if let Some(error) = &self.lifecycle.error {
            body = body.child(inline_error(
                "lifecycle-error",
                "Could not run scenario",
                std::slice::from_ref(error),
                ui,
            ));
        }

        let scenarios = row()
            .w_full()
            .equal_columns(3)
            .gap(12.0)
            .child(self.joiner_card(&groups, ui))
            .child(self.mover_card(&active_users, &groups, ui, layer))
            .child(self.leaver_card(&all_users, ui, layer));

        body = body.child(
            col()
                .w_full()
                .gap(12.0)
                .child(
                    col()
                        .w_full()
                        .gap(3.0)
                        .child(
                            font_text("Run a scenario", 18.0, BOLD, p.strong, ui)
                                .role("heading")
                                .level(2),
                        )
                        .child(
                            font_text(
                                format!(
                                    "Each scenario changes the directory, sends every message the change calls for, and records how {env_name} answered. Steps for protocols this environment does not use are skipped."
                                ),
                                13.0,
                                400.0,
                                p.muted,
                                ui,
                            )
                            .wrap(),
                        ),
                )
                .child(scenarios),
        );

        if self.lifecycle.runs.is_empty() {
            body = body.child(empty_card(
                "lifecycle-empty",
                "No scenario has run yet",
                "Run a joiner, mover, or leaver above. Runs live in memory and reset when scimtest restarts.",
                None,
                ui,
            ));
        } else {
            for run in &self.lifecycle.runs {
                body = body.child(self.lifecycle_run(run, ui, layer));
            }
        }

        col()
            .key("lifecycle-scroll")
            .w_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(&ui.k)
    }

    fn joiner_card(&self, groups: &[Group], ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let disabled = self.busy || self.selected.is_none();
        let input = |index: usize, label: &'static str, placeholder: &'static str| {
            col()
                .key(format!("joiner-field-{index}"))
                .w_full()
                .gap(5.0)
                .child(font_text(label, 12.0, SEMIBOLD, p.strong, ui).a11y_hidden())
                .child(
                    TextInput::new(&self.lifecycle.joiner_fields[index])
                        .label(label)
                        .placeholder(placeholder)
                        .width(None)
                        .on_edit(move |s: &mut Workspace| &mut s.lifecycle.joiner_fields[index])
                        .build(k)
                        .key("input"),
                )
        };

        let mut scenario = card(
            "scenario-joiner",
            "Create and provision a user. Creates the user, adds them to groups, and pushes them through SCIM.",
            ui,
        )
        .min_w(0.0)
        .gap(12.0)
        .child(font_text("JOINER", 10.5, BOLD, p.accent, ui))
        .child(font_text("Create and provision a user", 15.0, BOLD, p.strong, ui).wrap())
        .child(
            font_text(
                "Creates the user, adds them to groups, and pushes them through SCIM.",
                12.5,
                400.0,
                p.muted,
                ui,
            )
            .wrap(),
        )
        .child(input(0, "Given name", ""))
        .child(input(1, "Family name", ""))
        .child(input(2, "Email", ""))
        .child(input(3, "Username", "Defaults to the email"));

        if !groups.is_empty() {
            let mut group_row = row().w_full().flex_wrap().gap(6.0);
            for group in groups {
                let id = group.id.clone();
                group_row = group_row.child(pill_checkbox(
                    format!("joiner-group-{id}"),
                    &group.fields.display_name,
                    self.lifecycle.joiner_groups.contains(&id),
                    disabled,
                    move |s: &mut Workspace| {
                        if !s.lifecycle.joiner_groups.remove(&id) {
                            s.lifecycle.joiner_groups.insert(id.clone());
                        }
                    },
                    ui,
                ));
            }
            scenario = scenario.child(
                col()
                    .w_full()
                    .gap(6.0)
                    .child(font_text("Groups", 12.0, SEMIBOLD, p.strong, ui))
                    .child(group_row),
            );
        }

        scenario.child(el().grow(1.0)).child(
            row().w_full().child(
                Button::new("Run joiner")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .disabled(disabled)
                    .on_press(|s: &mut Workspace| s.run_inline_joiner())
                    .build(k)
                    .key("run-joiner"),
            ),
        )
    }

    fn mover_card(
        &self,
        active_users: &[User],
        groups: &[Group],
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let p = ui.p;
        let k = &ui.k;
        let disabled = self.busy || self.selected.is_none();
        let scenario = card(
            "scenario-mover",
            "Change a user's groups. Pushes each changed group through SCIM, then checks that the next ID token, userinfo response, and SAML assertion carry the new groups.",
            ui,
        )
        .min_w(0.0)
        .gap(12.0)
        .child(font_text("MOVER", 10.5, BOLD, p.accent, ui))
        .child(font_text("Change a user's groups", 15.0, BOLD, p.strong, ui).wrap())
        .child(
            font_text(
                "Pushes each changed group through SCIM, then checks that the next ID token, userinfo response, and SAML assertion carry the new groups.",
                12.5,
                400.0,
                p.muted,
                ui,
            )
            .wrap(),
        );

        if groups.is_empty() {
            return scenario.child(
                font_text(
                    "Create a group before running a mover.",
                    12.5,
                    400.0,
                    p.muted,
                    ui,
                )
                .wrap(),
            );
        }
        if active_users.is_empty() {
            return scenario.child(
                font_text(
                    "Create or activate a user before running a mover.",
                    12.5,
                    400.0,
                    p.muted,
                    ui,
                )
                .wrap(),
            );
        }

        let selected_id = self.resolved_mover_user();
        let label = active_users
            .iter()
            .find(|user| user.id == selected_id)
            .map(user_label)
            .unwrap_or_else(|| "Choose a user".into());
        let choices = active_users
            .iter()
            .map(|user| {
                let id = user.id.clone();
                Choice::new(user_label(user), move |s: &mut Workspace| {
                    s.lifecycle.mover_user = id.clone();
                })
                .checked(user.id == selected_id)
            })
            .collect();

        let mut add_row = row().w_full().flex_wrap().gap(6.0);
        let mut remove_row = row().w_full().flex_wrap().gap(6.0);
        for group in groups {
            let add_id = group.id.clone();
            add_row = add_row.child(pill_checkbox(
                format!("mover-add-group-{add_id}"),
                &group.fields.display_name,
                self.lifecycle.mover_add_groups.contains(&add_id),
                disabled,
                move |s: &mut Workspace| {
                    if !s.lifecycle.mover_add_groups.remove(&add_id) {
                        s.lifecycle.mover_add_groups.insert(add_id.clone());
                    }
                },
                ui,
            ));
            let remove_id = group.id.clone();
            remove_row = remove_row.child(pill_checkbox(
                format!("mover-remove-group-{remove_id}"),
                &group.fields.display_name,
                self.lifecycle.mover_remove_groups.contains(&remove_id),
                disabled,
                move |s: &mut Workspace| {
                    if !s.lifecycle.mover_remove_groups.remove(&remove_id) {
                        s.lifecycle.mover_remove_groups.insert(remove_id.clone());
                    }
                },
                ui,
            ));
        }

        scenario
            .child(
                col()
                    .w_full()
                    .gap(5.0)
                    .child(font_text("User", 12.0, SEMIBOLD, p.strong, ui).a11y_hidden())
                    .child(
                        dropdown(
                            self,
                            "mover-user",
                            label.clone(),
                            None,
                            disabled,
                            choices,
                            ui,
                            layer,
                        )
                        .label(format!("Mover user: {label}")),
                    ),
            )
            .child(
                col()
                    .w_full()
                    .gap(6.0)
                    .child(font_text("Add to groups", 12.0, SEMIBOLD, p.strong, ui))
                    .child(add_row),
            )
            .child(
                col()
                    .w_full()
                    .gap(6.0)
                    .child(font_text(
                        "Remove from groups",
                        12.0,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    ))
                    .child(remove_row),
            )
            .child(el().grow(1.0))
            .child(
                row().w_full().child(
                    Button::new("Run mover")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .disabled(disabled)
                        .on_press(|s: &mut Workspace| s.run_inline_mover())
                        .build(k)
                        .key("run-mover"),
                ),
            )
    }

    fn leaver_card(&self, all_users: &[User], ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let disabled = self.busy || self.selected.is_none();
        let scenario = card(
            "scenario-leaver",
            "Offboard a user everywhere. Deactivates the user, ends their IdP sessions with back-channel logout and SAML Single Logout, revokes their tokens, and pushes active=false through SCIM.",
            ui,
        )
        .min_w(0.0)
        .gap(12.0)
        .child(font_text("LEAVER", 10.5, BOLD, p.accent, ui))
        .child(font_text("Offboard a user everywhere", 15.0, BOLD, p.strong, ui).wrap())
        .child(
            font_text(
                "Deactivates the user, ends their IdP sessions with back-channel logout and SAML Single Logout, revokes their tokens, and pushes active=false through SCIM.",
                12.5,
                400.0,
                p.muted,
                ui,
            )
            .wrap(),
        );

        if all_users.is_empty() {
            return scenario.child(
                font_text(
                    "Create a user before running a leaver.",
                    12.5,
                    400.0,
                    p.muted,
                    ui,
                )
                .wrap(),
            );
        }

        let selected_id = self.resolved_leaver_user();
        let label = all_users
            .iter()
            .find(|user| user.id == selected_id)
            .map(user_label)
            .unwrap_or_else(|| "Choose a user".into());
        let choices = all_users
            .iter()
            .map(|user| {
                let id = user.id.clone();
                Choice::new(user_label(user), move |s: &mut Workspace| {
                    s.lifecycle.leaver_user = id.clone();
                })
                .checked(user.id == selected_id)
            })
            .collect();

        scenario
            .child(
                col()
                    .w_full()
                    .gap(5.0)
                    .child(font_text("User", 12.0, SEMIBOLD, p.strong, ui).a11y_hidden())
                    .child(
                        dropdown(
                            self,
                            "leaver-user",
                            label.clone(),
                            None,
                            disabled,
                            choices,
                            ui,
                            layer,
                        )
                        .label(format!("Leaver user: {label}")),
                    ),
            )
            .child(el().grow(1.0))
            .child(
                row().w_full().child(
                    Button::new("Run leaver")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .disabled(disabled)
                        .on_press(|s: &mut Workspace| s.run_inline_leaver())
                        .build(k)
                        .key("run-leaver"),
                ),
            )
    }

    fn lifecycle_run(&self, run: &LifecycleRun, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;

        let mut table = col()
            .w_full()
            .radius(8.0)
            .border(1.0, p.line)
            .clip_rounded(8.0)
            .child(
                row()
                    .w_full()
                    .px(12.0)
                    .py(9.0)
                    .gap(12.0)
                    .fill(p.soft)
                    .child(font_text("Step", 11.5, SEMIBOLD, p.muted, ui).w_frac(0.24))
                    .child(font_text("Protocol", 11.5, SEMIBOLD, p.muted, ui).w_frac(0.11))
                    .child(font_text("Status", 11.5, SEMIBOLD, p.muted, ui).w_frac(0.13))
                    .child(
                        font_text("What happened", 11.5, SEMIBOLD, p.muted, ui)
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );

        for step in &run.steps {
            let mut details = col().grow(1.0).min_w(0.0).gap(8.0);
            if !step.detail.is_empty() {
                details = details.child(
                    font_text(step.detail.clone(), 12.5, 400.0, p.text, ui)
                        .w_full()
                        .wrap(),
                );
            }

            if !step.messages.is_empty() {
                let mut messages = col().w_full().gap(6.0);
                for (index, message) in step.messages.iter().enumerate() {
                    let msg_key = format!("msg-body-{}-{}-{index}", run.id, step.id);
                    let open = self.lifecycle.expanded.contains(&msg_key);
                    let mut summary = format!("{}. {} {}", index + 1, message.at, message.sent);
                    if !message.to.is_empty() {
                        summary.push_str(&format!(" to {}", message.to));
                    }
                    if !message.response.is_empty() {
                        summary.push_str(&format!(": {}", message.response));
                    }
                    let mut entry = col()
                        .key(format!("message-{index}"))
                        .w_full()
                        .gap(4.0)
                        .child(
                            font_text(summary, 12.0, 400.0, p.text, ui)
                                .w_full()
                                .wrap_anywhere()
                                .selectable(true),
                        );
                    if !message.body.is_empty() {
                        let toggle_key = msg_key.clone();
                        entry = entry.child(
                            row()
                                .key(msg_key)
                                .role("button")
                                .label(format!("Body for message {}", index + 1))
                                .expanded(open)
                                .focusable(true)
                                .gap(5.0)
                                .py(2.0)
                                .center_y()
                                .cursor(Cursor::Pointer)
                                .child(
                                    icon(
                                        if open {
                                            &icons::CHEVRON_DOWN
                                        } else {
                                            &icons::CHEVRON_RIGHT
                                        },
                                        11.0,
                                    )
                                    .color(p.accent),
                                )
                                .child(
                                    font_text("Body", 12.0, SEMIBOLD, p.accent, ui).a11y_hidden(),
                                )
                                .on_press(move |s: &mut Workspace| {
                                    if !s.lifecycle.expanded.remove(&toggle_key) {
                                        s.lifecycle.expanded.insert(toggle_key.clone());
                                    }
                                }),
                        );
                        if open {
                            entry = entry.child(code_block(
                                format!("msg-payload-{}-{}-{index}", run.id, step.id),
                                message.body.clone(),
                                ui,
                            ));
                        }
                    }
                    messages = messages.child(entry);
                }
                details = details.child(messages);
            }

            if step.can_send_logout() {
                let step_key = format!("{}-{}", run.id, step.id);
                let binding = self
                    .lifecycle
                    .logout_bindings
                    .get(&step_key)
                    .copied()
                    .unwrap_or("redirect");
                let binding_label = if binding == "post" {
                    "HTTP-POST"
                } else {
                    "HTTP-Redirect"
                };
                let choices = [("redirect", "HTTP-Redirect"), ("post", "HTTP-POST")]
                    .into_iter()
                    .map(|(value, label)| {
                        let key = step_key.clone();
                        Choice::new(label, move |s: &mut Workspace| {
                            s.lifecycle.logout_bindings.insert(key.clone(), value);
                        })
                        .checked(binding == value)
                    })
                    .collect();
                let run_id = run.id.clone();
                let step_id = step.id.clone();
                details = details.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            dropdown(
                                self,
                                &format!("logout-binding-{step_key}"),
                                binding_label,
                                Some(150.0),
                                self.busy,
                                choices,
                                ui,
                                layer,
                            )
                            .label(format!("Binding for {}", step.title)),
                        )
                        .child(
                            Button::new("Send LogoutRequest")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(self.busy)
                                .on_press(move |s: &mut Workspace| {
                                    let (run, step) = (run_id.clone(), step_id.clone());
                                    s.saml_browser_request(move |identity, id, base| {
                                        identity
                                            .lifecycle_saml_logout(id, &run, &step, binding, base)
                                    });
                                })
                                .build(k)
                                .key(format!("send-logout-{step_key}"))
                                .label(format!("Send LogoutRequest for {}", step.title)),
                        ),
                );
            }

            table = table.child(rule(p)).child(
                row()
                    .key(step.id.clone())
                    .role("group")
                    .label(format!(
                        "{}: {}. {}. {}",
                        step.title,
                        status_label(&step.status),
                        step.protocol,
                        step.detail
                    ))
                    .w_full()
                    .px(12.0)
                    .py(10.0)
                    .gap(12.0)
                    .items_start()
                    .child(
                        font_text(step.title.clone(), 12.5, MEDIUM, p.strong, ui)
                            .w_frac(0.24)
                            .wrap(),
                    )
                    .child(
                        text(step.protocol.clone())
                            .font(ui.mono(12.0, 400.0))
                            .color(p.text)
                            .w_frac(0.11),
                    )
                    .child(el().w_frac(0.13).child(status_pill(
                        status_label(&step.status),
                        status_color(&step.status, p),
                        ui,
                    )))
                    .child(details),
            );
        }

        card(
            run.id.clone(),
            format!(
                "{} for {}: {}. {}",
                kind_label(&run.kind),
                run.user,
                status_label(&run.status),
                run.started_at
            ),
            ui,
        )
        .gap(14.0)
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
                        .child(
                            font_text(
                                format!("{}: {}", kind_label(&run.kind), run.user),
                                16.0,
                                BOLD,
                                p.strong,
                                ui,
                            )
                            .key("run-title")
                            .wrap(),
                        )
                        .child(
                            row()
                                .gap(5.0)
                                .center_y()
                                .child(font_text("Started", 12.0, 400.0, p.muted, ui))
                                .child(
                                    text(run.started_at.clone())
                                        .font(ui.mono(12.0, 400.0))
                                        .color(p.muted),
                                ),
                        ),
                )
                .child(
                    status_pill(status_label(&run.status), status_color(&run.status, p), ui)
                        .key("run-status"),
                ),
        )
        .child(table)
    }
}

fn status_color(status: &str, p: Palette) -> Color {
    match status {
        "ok" => p.success,
        "failed" => p.danger,
        "running" | "waiting" | "needs_browser" => p.accent,
        _ => p.muted,
    }
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        "joiner" => "Joiner",
        "mover" => "Mover",
        _ => "Leaver",
    }
}

fn status_label(status: &str) -> &'static str {
    match status {
        "ok" => "OK",
        "failed" => "Failed",
        "running" => "Running",
        "waiting" => "Waiting",
        "needs_browser" => "Needs browser",
        _ => "Skipped",
    }
}
