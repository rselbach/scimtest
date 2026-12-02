use std::collections::BTreeSet;

use rune::{Cursor, El, Icon, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant};
use scimtest_core::{
    configuration::{EnvironmentSettings, random_secret},
    model::*,
};

use super::{
    DeleteTarget, Editor, Tab, Workspace, WorkspacePanel,
    table::cell,
    view::{font_text, rule, status_pill},
};
use crate::{
    icons,
    theme::{BOLD, SEMIBOLD, Ui},
};

fn row_frame(key: String, name: &str, min_height: f32, ui: &Ui) -> El {
    row()
        .key(key)
        .role("row")
        .label(name.to_owned())
        .w_full()
        .min_h(min_height)
        .px(14.0)
        .py(4.0)
        .gap(14.0)
        .center_y()
        .hover(ui.p.hover_row)
}

fn icon_action(
    key: String,
    glyph: &'static Icon,
    label: String,
    help: &'static str,
    disabled: bool,
    press: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    IconButton::new(glyph)
        .variant(IconButtonVariant::Ghost)
        .control_size(ControlSize::Regular)
        .label(label)
        .help(help)
        .disabled(disabled)
        .on_press(press)
        .build(&ui.k)
        .key(key)
}

fn row_btn(
    key: String,
    label: &'static str,
    variant: ButtonVariant,
    disabled: bool,
    press: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    Button::new(label)
        .variant(variant)
        .control_size(ControlSize::Small)
        .disabled(disabled)
        .on_press(press)
        .build(&ui.k)
        .key(key)
}

fn encode_query(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_encoded(&mut out, k);
        out.push('=');
        push_encoded(&mut out, v);
    }
    out
}

fn push_encoded(out: &mut String, input: &str) {
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(b"0123456789ABCDEF"[(b >> 4) as usize]));
            out.push(char::from(b"0123456789ABCDEF"[(b & 0x0f) as usize]));
        }
    }
}

fn open_url(s: &mut Workspace, tx: &mut Tx, url: &str) {
    if let Err(error) = tx.open_url(url) {
        s.fail(error.to_string());
    }
}

fn protocol_status(settings: &EnvironmentSettings) -> ((bool, bool), (bool, bool), (bool, bool)) {
    let oidc_started = settings.supports_oidc()
        || !settings.oidc_client_id.trim().is_empty()
        || !settings.oidc_client_secret.trim().is_empty()
        || !settings.oidc_redirect_uris.is_empty()
        || settings.oidc_public_client
        || settings.allow_any_oidc_redirect;
    let oidc_configured = settings.supports_oidc()
        && !settings.oidc_client_id.trim().is_empty()
        && (!settings.oidc_redirect_uris.is_empty() || settings.allow_any_oidc_redirect)
        && (settings.oidc_public_client || !settings.oidc_client_secret.trim().is_empty());

    let saml_started = settings.supports_saml()
        || !settings.saml_entity_id.trim().is_empty()
        || !settings.saml_acs_url.trim().is_empty()
        || !settings.saml_audience.trim().is_empty();
    let saml_configured = settings.supports_saml() && !settings.saml_acs_url.trim().is_empty();

    let scim_started = settings.scim_enabled
        || !settings.scim_base_url.trim().is_empty()
        || !settings.scim_bearer_token.trim().is_empty();
    let scim_configured = settings.scim_enabled
        && !settings.scim_base_url.trim().is_empty()
        && !settings.scim_bearer_token.trim().is_empty();

    (
        (oidc_started, oidc_configured),
        (saml_started, saml_configured),
        (scim_started, scim_configured),
    )
}

fn detail_section(title: &'static str, links: Vec<El>, ui: &Ui) -> El {
    col()
        .grow(1.0)
        .min_w(0.0)
        .gap(8.0)
        .child(font_text(title, 10.5, BOLD, ui.p.muted, ui))
        .child(row().w_full().flex_wrap().gap(6.0).children(links))
}

fn detail_link(
    key: String,
    label: &'static str,
    press: impl Fn(&mut Workspace, &mut Tx) + 'static,
    ui: &Ui,
) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(press)
        .build(&ui.k)
        .key(key)
}

pub(super) fn actions_width(scim_enabled: bool, tracks_scim: bool) -> f32 {
    match (scim_enabled, tracks_scim) {
        (true, _) => 232.0,
        (false, true) => 176.0,
        (false, false) => 118.0,
    }
}

impl Workspace {
    fn open_resource_history(&mut self, target: DeleteTarget, id: &str, name: String) {
        let entries = self
            .directory()
            .and_then(|directory| match target {
                DeleteTarget::User => directory.user_operations.get(id),
                _ => directory.group_operations.get(id),
            })
            .cloned()
            .unwrap_or_default();
        self.open_editor(Editor::History {
            noun: match target {
                DeleteTarget::User => "User",
                _ => "Group",
            },
            name,
            entries,
            expanded: BTreeSet::new(),
        });
    }

    fn toggle_user_active(&mut self, id: String, next_active: bool) {
        let Some(environment) = self.selected.clone() else {
            return;
        };
        self.command(move |store| {
            store.update_user(
                &environment,
                &id,
                UserPatch {
                    active: Some(next_active),
                    ..Default::default()
                },
            )?;
            Ok((
                if next_active {
                    "User activated".into()
                } else {
                    "User deactivated".into()
                },
                None,
            ))
        });
    }

    fn scim_status_cells(
        &self,
        target: DeleteTarget,
        id: &str,
        name: &str,
        sync: &ResourceSyncState,
        ui: &Ui,
    ) -> (El, El) {
        let p = ui.p;
        let status = sync.status();
        let has_error = !sync.last_error.is_empty();
        let remote_id = sync.remote_id.clone();
        let color = match status.as_str() {
            "synced" => p.success,
            "sync error" => p.danger,
            "deleted" => p.muted_2,
            _ => p.warn,
        };
        let mut pill = status_pill(status.clone(), color, ui);
        if has_error {
            let id = id.to_owned();
            let shown = name.to_owned();
            pill =
                pill.focusable(true)
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut Workspace| {
                        s.open_resource_history(target, &id, shown.clone());
                    });
        }
        let status_cell = el()
            .key("status")
            .role("cell")
            .label(status)
            .w(116.0)
            .child(pill);
        let remote_cell = text(remote_id.clone())
            .key("remote-id")
            .role("cell")
            .label(remote_id)
            .font(ui.mono(12.0, 400.0))
            .color(p.muted)
            .w(124.0)
            .truncate();
        (status_cell, remote_cell)
    }

    #[allow(clippy::too_many_arguments)]
    fn resource_actions(
        &self,
        target: DeleteTarget,
        id: &str,
        name: &str,
        deleted: bool,
        scim_enabled: bool,
        tracks_scim: bool,
        on_edit: impl Fn(&mut Workspace) + 'static,
        ui: &Ui,
    ) -> El {
        let locked = self.busy || self.scim_running();
        let mut bar = row()
            .w(actions_width(scim_enabled, tracks_scim))
            .gap(4.0)
            .justify_end()
            .center_y();
        if scim_enabled && !deleted {
            let resource_type = match target {
                DeleteTarget::User => "user",
                _ => "group",
            };
            let push_id = id.to_owned();
            bar = bar.child(row_btn(
                format!("push-{id}"),
                "Push",
                ButtonVariant::Outline,
                locked,
                move |s: &mut Workspace| {
                    s.scim_action("push", Some((resource_type.into(), push_id.clone())))
                },
                ui,
            ));
        }
        bar = bar.child(row_btn(
            format!("edit-{id}"),
            "Edit",
            ButtonVariant::Outline,
            locked || deleted,
            on_edit,
            ui,
        ));
        if tracks_scim {
            bar = bar.child(self.history_button(target, id, name, ui));
        }
        bar.child(self.remove_button(target, id, name, deleted, tracks_scim, ui))
    }

    pub(super) fn user_row(
        &self,
        user: &User,
        scim_enabled: bool,
        tracks_scim: bool,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let name = format!("{} {}", user.fields.given_name, user.fields.family_name);
        let edited = user.clone();
        let open = user.clone();
        let toggle_id = user.id.clone();
        let active = user.fields.active;
        let active_label = if active { "active" } else { "inactive" };
        let active_fg = if active { p.success } else { p.muted };
        let active_bg = if active { p.success_soft } else { p.soft };
        let active_border = if active {
            p.success.alpha(0.35)
        } else {
            p.line_strong
        };
        let mut active_pill = row()
            .key(format!("toggle-active-{}", user.id))
            .role(if user.deleted { "status" } else { "button" })
            .label(active_label)
            .focusable(!user.deleted && !self.busy && !self.scim_running())
            .min_w(68.0)
            .px(10.0)
            .py(3.0)
            .center()
            .radius(6.0)
            .border(1.0, active_border)
            .fill(active_bg)
            .cursor(if user.deleted || self.busy || self.scim_running() {
                Cursor::Default
            } else {
                Cursor::Pointer
            })
            .child(font_text(active_label, 11.5, SEMIBOLD, active_fg, ui).a11y_hidden());
        if user.deleted {
            active_pill = active_pill.dim(0.65);
        } else if !self.busy && !self.scim_running() {
            active_pill = active_pill.on_press(move |s: &mut Workspace| {
                s.toggle_user_active(toggle_id.clone(), !active)
            });
        }

        let name_color = if user.deleted { p.muted } else { p.strong };
        let mut body = row_frame(user.id.clone(), &name, 36.0, ui)
            .child(self.selection_checkbox(&user.id, &name, user.deleted, ui))
            .child(
                cell("name", name.clone(), ui)
                    .font(ui.font(13.0, if user.deleted { 400.0 } else { SEMIBOLD }))
                    .color(name_color)
                    .grow(1.2),
            )
            .child(cell("username", user.fields.username.clone(), ui).grow(1.0))
            .child(cell("email", user.fields.email.clone(), ui).grow(1.5))
            .child(
                el().key("active")
                    .role("cell")
                    .label(if active { "Active" } else { "Inactive" })
                    .w(92.0)
                    .child(active_pill),
            );
        if scim_enabled {
            let sync = user.sync_state();
            let (status_cell, remote_cell) =
                self.scim_status_cells(DeleteTarget::User, &user.id, &name, &sync, ui);
            body = body.child(status_cell).child(remote_cell);
        }
        body = body.child(self.resource_actions(
            DeleteTarget::User,
            &user.id,
            &name,
            user.deleted,
            scim_enabled,
            tracks_scim,
            move |s: &mut Workspace| s.edit_user(Some(&edited)),
            ui,
        ));
        if !self.busy && !self.scim_running() && !user.deleted {
            body = body.on_double_press(move |s: &mut Workspace| s.edit_user(Some(&open)));
        }
        body
    }

    pub(super) fn group_row(
        &self,
        group: &Group,
        scim_enabled: bool,
        tracks_scim: bool,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let name = group.fields.display_name.clone();
        let edited = group.clone();
        let open = group.clone();
        let members = group.fields.member_ids.len().to_string();
        let name_color = if group.deleted { p.muted } else { p.strong };
        let mut body = row_frame(group.id.clone(), &name, 36.0, ui)
            .child(self.selection_checkbox(&group.id, &name, group.deleted, ui))
            .child(
                cell("name", name.clone(), ui)
                    .font(ui.font(13.0, if group.deleted { 400.0 } else { SEMIBOLD }))
                    .color(name_color)
                    .grow(1.5),
            )
            .child(
                font_text(members.clone(), 13.0, 400.0, p.text, ui)
                    .key("members")
                    .role("cell")
                    .label(members)
                    .w(120.0),
            );
        if scim_enabled {
            let sync = group.sync_state();
            let (status_cell, remote_cell) =
                self.scim_status_cells(DeleteTarget::Group, &group.id, &name, &sync, ui);
            body = body.child(status_cell).child(remote_cell);
        }
        body = body.child(self.resource_actions(
            DeleteTarget::Group,
            &group.id,
            &name,
            group.deleted,
            scim_enabled,
            tracks_scim,
            move |s: &mut Workspace| s.edit_group(Some(&edited)),
            ui,
        ));
        if !self.busy && !self.scim_running() && !group.deleted {
            body = body.on_double_press(move |s: &mut Workspace| s.edit_group(Some(&open)));
        }
        body
    }

    pub(super) fn environment_row(&self, directory: &Directory, ui: &Ui) -> El {
        let p = ui.p;
        let environment = &directory.environment;
        let active = self.selected.as_deref() == Some(environment.id.as_str());
        let expanded = self.scim_view.expanded_envs.contains(&environment.id);
        let settings = &environment.settings;
        let ((oidc_started, oidc_cfg), (saml_started, saml_cfg), (scim_started, scim_cfg)) =
            protocol_status(settings);

        let mut protocols = row().gap(6.0).flex_wrap().center_y();
        for (name, started, configured) in [
            ("OIDC", oidc_started, oidc_cfg),
            ("SAML", saml_started, saml_cfg),
            ("SCIM", scim_started, scim_cfg),
        ] {
            if started {
                let label = if configured {
                    format!("{name} ✓")
                } else {
                    name.into()
                };
                protocols = protocols.child(status_pill(
                    label,
                    if configured { p.success } else { p.warn },
                    ui,
                ));
            }
        }
        if !oidc_started && !saml_started && !scim_started {
            protocols = protocols.child(status_pill("Not set up", p.muted, ui));
        }

        let toggle_id = environment.id.clone();
        let mut identity = row()
            .key("name")
            .role("cell")
            .label(environment.name.clone())
            .grow(1.0)
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(icon_action(
                format!("env-disclosure-{}", environment.id),
                if expanded {
                    &icons::CHEVRON_DOWN
                } else {
                    &icons::CHEVRON_RIGHT
                },
                format!("Show options for {}", environment.name),
                "Show protocol links",
                false,
                move |s: &mut Workspace| {
                    if !s.scim_view.expanded_envs.remove(&toggle_id) {
                        s.scim_view.expanded_envs.insert(toggle_id.clone());
                    }
                },
                ui,
            ))
            .child(
                font_text(environment.name.clone(), 13.0, SEMIBOLD, p.strong, ui)
                    .truncate()
                    .shrink(),
            );
        if active {
            identity = identity.child(status_pill("Active", p.success, ui));
        }

        let id = environment.id.clone();
        let edited = environment.clone();
        let deleted = (environment.id.clone(), environment.name.clone());
        let mut select_btn = icon_action(
            format!("activate-{}", environment.id),
            &icons::CIRCLE_CHECK,
            format!("Use {} as active", environment.name),
            if active {
                "Selected environment"
            } else {
                "Use as active environment"
            },
            self.busy || active,
            move |s: &mut Workspace| s.select_environment(id.clone()),
            ui,
        );
        if active {
            select_btn = select_btn
                .radius(6.0)
                .fill(p.success_soft)
                .border(1.0, p.success.alpha(0.35));
        }

        let summary = row_frame(environment.id.clone(), &environment.name, 58.0, ui)
            .child(identity)
            .child(
                el().key("protocol")
                    .role("cell")
                    .grow(1.4)
                    .min_w(0.0)
                    .child(protocols),
            )
            .child(
                row()
                    .w(112.0)
                    .gap(4.0)
                    .justify_end()
                    .center_y()
                    .child(select_btn)
                    .child(icon_action(
                        format!("edit-{}", environment.id),
                        &icons::EDIT,
                        format!("Edit {}", environment.name),
                        "Set up environment",
                        self.busy,
                        move |s: &mut Workspace| s.edit_environment(Some(&edited)),
                        ui,
                    ))
                    .child(icon_action(
                        format!("delete-{}", environment.id),
                        &icons::TRASH,
                        format!("Delete {}", environment.name),
                        "Delete environment",
                        self.busy,
                        move |s: &mut Workspace| {
                            s.open_editor(Editor::Delete {
                                target: DeleteTarget::Environment,
                                id: deleted.0.clone(),
                                name: deleted.1.clone(),
                            })
                        },
                        ui,
                    )),
            );

        let mut entry = col()
            .key(format!("env-entry-{}", environment.id))
            .w_full()
            .child(summary);
        if expanded {
            entry = entry.child(self.environment_details(environment, oidc_cfg, saml_cfg, ui));
        }
        entry
    }

    fn environment_details(
        &self,
        environment: &Environment,
        oidc_configured: bool,
        saml_configured: bool,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let slug = environment.slug.clone();
        let env_id = environment.id.clone();
        let settings = &environment.settings;
        let base = self
            .tunnel_service
            .effective_base(&self.api_url)
            .unwrap_or_else(|_| self.api_url.clone());

        let mut columns = Vec::new();
        if oidc_configured {
            let discovery = format!("{base}/oidc/{slug}/.well-known/openid-configuration");
            let mut links = vec![detail_link(
                format!("env-oidc-discovery-{env_id}"),
                "Discovery JSON",
                move |s, tx| open_url(s, tx, &discovery),
                ui,
            )];
            if settings.oidc_public_client {
                let id_for_test = env_id.clone();
                links.push(detail_link(
                    format!("env-oidc-test-{env_id}"),
                    "Test sign-in",
                    move |s, _| {
                        s.select_environment(id_for_test.clone());
                        s.open_panel(WorkspacePanel::OidcPlayground);
                    },
                    ui,
                ));
            } else if let Some(redirect) = settings.oidc_redirect_uris.first() {
                let state = random_secret(12);
                let nonce = random_secret(12);
                let query = encode_query(&[
                    ("response_type", "code"),
                    ("client_id", settings.oidc_client_id.as_str()),
                    ("redirect_uri", redirect.as_str()),
                    ("scope", "openid profile email groups"),
                    ("state", &state),
                    ("nonce", &nonce),
                ]);
                let test_url = format!("{base}/oidc/{slug}/authorize?{query}");
                links.push(detail_link(
                    format!("env-oidc-test-{env_id}"),
                    "Test sign-in",
                    move |s, tx| open_url(s, tx, &test_url),
                    ui,
                ));
            }
            let id_for_rp = env_id.clone();
            links.push(detail_link(
                format!("env-oidc-rp-{env_id}"),
                "Test with built-in RP",
                move |s, _| {
                    s.select_environment(id_for_rp.clone());
                    s.open_panel(WorkspacePanel::OidcPlayground);
                },
                ui,
            ));
            let id_for_inspect = env_id.clone();
            links.push(detail_link(
                format!("env-oidc-inspect-{env_id}"),
                "Inspect flow",
                move |s, _| {
                    s.select_environment(id_for_inspect.clone());
                    s.show_tab(Tab::Oidc);
                },
                ui,
            ));
            columns.push(detail_section("OIDC", links, ui));
        }

        if saml_configured {
            let metadata = format!("{base}/saml/{slug}/metadata");
            let sso = format!("{base}/saml/{slug}/sso");
            let id_for_inspect = env_id.clone();
            columns.push(detail_section(
                "SAML",
                vec![
                    detail_link(
                        format!("env-saml-metadata-{env_id}"),
                        "Metadata XML",
                        move |s, tx| open_url(s, tx, &metadata),
                        ui,
                    ),
                    detail_link(
                        format!("env-saml-test-{env_id}"),
                        "Test sign-in",
                        move |s, tx| open_url(s, tx, &sso),
                        ui,
                    ),
                    detail_link(
                        format!("env-saml-inspect-{env_id}"),
                        "Inspect flow",
                        move |s, _| {
                            s.select_environment(id_for_inspect.clone());
                            s.show_tab(Tab::Saml);
                        },
                        ui,
                    ),
                ],
                ui,
            ));
        }

        if oidc_configured || saml_configured {
            let id_for_faults = env_id.clone();
            columns.push(detail_section(
                "FAILURE TESTING",
                vec![detail_link(
                    format!("env-faults-{env_id}"),
                    "Fault Injection",
                    move |s, _| {
                        s.select_environment(id_for_faults.clone());
                        s.show_tab(Tab::Resilience);
                    },
                    ui,
                )],
                ui,
            ));
        }

        let body = if columns.is_empty() {
            font_text(
                "No protocol test links are available yet.",
                12.5,
                400.0,
                p.muted,
                ui,
            )
        } else {
            row().w_full().gap(18.0).items_start().children(columns)
        };

        col()
            .key(format!("env-details-{env_id}"))
            .w_full()
            .fill(p.soft)
            .child(rule(p))
            .child(
                el().w_full()
                    .pl(50.0)
                    .pr(14.0)
                    .pt(14.0)
                    .pb(16.0)
                    .child(body),
            )
    }

    fn selection_checkbox(&self, id: &str, name: &str, deleted: bool, ui: &Ui) -> El {
        let checked = self.selected_rows.contains(id);
        let key = format!("select-{id}");
        let id = id.to_owned();
        el().w(20.0).child(
            Checkbox::new(checked)
                .label(format!("Select {name}"))
                .hide_label()
                .disabled(self.busy || self.scim_running() || deleted)
                .on_toggle(move |s: &mut Workspace| {
                    if !s.selected_rows.remove(&id) {
                        s.selected_rows.insert(id.clone());
                    }
                })
                .build(&ui.k)
                .key(key),
        )
    }

    fn history_button(&self, target: DeleteTarget, id: &str, name: &str, ui: &Ui) -> El {
        let key = format!("history-{id}");
        let id = id.to_owned();
        let shown = name.to_owned();
        row_btn(
            key,
            "History",
            ButtonVariant::Outline,
            self.busy,
            move |s: &mut Workspace| s.open_resource_history(target, &id, shown.clone()),
            ui,
        )
    }

    /// Deletes a live entry, or restores it when it is already deleted.
    fn remove_button(
        &self,
        target: DeleteTarget,
        id: &str,
        name: &str,
        deleted: bool,
        tracks_scim: bool,
        ui: &Ui,
    ) -> El {
        let key = format!("remove-{id}");
        let id = id.to_owned();
        let shown = name.to_owned();
        let locked = self.busy || self.scim_running();
        if deleted {
            if !tracks_scim {
                return el();
            }
            return row_btn(
                key,
                "Restore",
                ButtonVariant::Outline,
                locked,
                move |s: &mut Workspace| {
                    let environment = s.selected.clone().unwrap_or_default();
                    let id = id.clone();
                    s.command(move |store| {
                        match target {
                            DeleteTarget::User => {
                                store.restore_user(&environment, &id)?;
                            }
                            _ => {
                                store.restore_group(&environment, &id)?;
                            }
                        }
                        Ok(("Restored".into(), None))
                    });
                },
                ui,
            );
        }
        row_btn(
            key,
            "Delete",
            ButtonVariant::Danger,
            locked,
            move |s: &mut Workspace| {
                s.open_editor(Editor::Delete {
                    target,
                    id: id.clone(),
                    name: shown.clone(),
                })
            },
            ui,
        )
    }
}
