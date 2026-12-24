use rune::{El, TextEdit, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, TextInput};

use super::{
    Editor, Workspace, edit,
    environment::Section,
    view::{caption, code_block, disclosure_section, font_text, inline_error},
};
use crate::theme::{MEDIUM, SEMIBOLD, Ui};

fn tools_count(s: &mut Workspace) -> &mut TextEdit {
    match &mut s.editor {
        Some(Editor::Tools { count, .. }) => count,
        _ => &mut s.scratch,
    }
}

fn tools_domain(s: &mut Workspace) -> &mut TextEdit {
    match &mut s.editor {
        Some(Editor::Tools { domain, .. }) => domain,
        _ => &mut s.scratch,
    }
}

fn idp_base_url(s: &mut Workspace) -> &mut TextEdit {
    match &mut s.editor {
        Some(Editor::Idp { base_url, .. }) => base_url,
        _ => &mut s.scratch,
    }
}

impl Workspace {
    pub(super) fn open_tools(&mut self) {
        if self.busy || self.selected.is_none() {
            return;
        }
        let mut count = edit("10");
        count.focused = true;
        self.open_editor(Editor::Tools {
            count,
            domain: edit("greendale.edu"),
        });
        self.failed = false;
    }

    pub(super) fn open_idp(&mut self) {
        if self.busy {
            return;
        }
        let config = match self.store.global_config() {
            Ok(config) => config,
            Err(error) => {
                self.fail(error.to_string());
                return;
            }
        };
        let mut base_url = edit(&config.idp_base_url);
        let mut pairing = edit("");
        pairing.focused = self.tunnel_snapshot.connected && self.selected.is_some();
        base_url.focused = !self.tunnel_snapshot.connected;
        self.open_editor(Editor::Idp {
            pairing,
            pairing_status: String::new(),
            base_url,
            trust_proxy: config.trust_forwarded_headers,
        });
        self.failed = false;
    }

    /// Switches the environment wizard to the step at `index`.
    pub(super) fn set_environment_step(&mut self, index: usize) {
        if index >= Section::STEPS.len() {
            return;
        }
        // Moving forward requires every step being left to be valid.
        let blocked = match &self.editor {
            Some(Editor::Environment { name, settings, .. })
                if index > settings.section.index() =>
            {
                Section::STEPS[settings.section.index()..index]
                    .iter()
                    .find_map(|(section, _)| {
                        settings
                            .section_error(name, *section)
                            .map(|message| (*section, message))
                    })
            }
            _ => None,
        };
        if let Some((section, message)) = blocked {
            self.show_environment_error(section, message);
            return;
        }
        if let Some(Editor::Environment { settings, .. }) = &mut self.editor {
            settings.section = Section::STEPS[index].0;
        }
        self.message.clear();
        self.failed = false;
    }

    pub(super) fn tools_body(&self, count: &TextEdit, domain: &TextEdit, ui: &Ui) -> El {
        let k = &ui.k;
        let disabled = self.busy || self.selected.is_none();
        let directory = self.directory();
        let has_local_users = directory.is_some_and(|dir| dir.users.iter().any(|u| !u.deleted));
        let scim_enabled = directory.is_some_and(|dir| dir.environment.settings.scim_enabled);
        let env_name = directory
            .map(|dir| dir.environment.name.as_str())
            .unwrap_or("this environment");

        let button = |key: &'static str,
                      label: &'static str,
                      variant: ButtonVariant,
                      press: fn(&mut Workspace, &mut Tx)| {
            Button::new(label)
                .variant(variant)
                .disabled(disabled)
                .on_press_tx(press)
                .build(k)
                .key(key)
        };

        let seed_card = tool_card(
            "tool-seed",
            "Greendale sample",
            "Load a small realistic directory: 10 named users (one inactive) and 3 overlapping groups. Loading twice adds nothing.",
            row().w_full().justify_end().child(button(
                "seed",
                "Load Greendale sample",
                if has_local_users {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Contrast
                },
                |s, _| s.seed_sample(),
            )),
            ui,
        );

        let create_description = if scim_enabled {
            "Generate active test users ready for the next SCIM sync."
        } else {
            "Generate active test users in this environment."
        };
        let create_card = tool_card(
            "tool-create",
            "Create users",
            create_description,
            col()
                .w_full()
                .gap(12.0)
                .child(labeled_input(
                    "tool-count",
                    "Number",
                    "10",
                    count,
                    tools_count,
                    ui,
                ))
                .child(labeled_input(
                    "tool-domain",
                    "Email domain",
                    "greendale.edu",
                    domain,
                    tools_domain,
                    ui,
                ))
                .child(row().w_full().justify_end().child(button(
                    "create-users",
                    "Create users",
                    ButtonVariant::Contrast,
                    |s, _| s.create_users(),
                ))),
            ui,
        );

        let bulk_description = if scim_enabled {
            "Delete all queues SCIM deletions; Clear local directory wipes local users, groups, and history without contacting SCIM."
                .to_owned()
        } else {
            format!("Apply the same state change across every user in {env_name}.")
        };
        let bulk_card = tool_card(
            "tool-bulk",
            "Bulk user actions",
            &bulk_description,
            row()
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(button(
                    "activate-all",
                    "Activate all",
                    ButtonVariant::Outline,
                    |s, _| {
                        s.open_editor(Editor::ConfirmTool {
                            action: "activate-all",
                        })
                    },
                ))
                .child(button(
                    "deactivate-all",
                    "Deactivate all",
                    ButtonVariant::Outline,
                    |s, _| {
                        s.open_editor(Editor::ConfirmTool {
                            action: "deactivate-all",
                        })
                    },
                ))
                .child(button(
                    "delete-all",
                    "Delete all users",
                    ButtonVariant::Danger,
                    |s, _| {
                        s.open_editor(Editor::ConfirmTool {
                            action: "delete-all",
                        })
                    },
                ))
                .child(button(
                    "clear-local",
                    "Clear local directory",
                    ButtonVariant::Danger,
                    |s, _| {
                        s.open_editor(Editor::ConfirmTool {
                            action: "clear-local",
                        })
                    },
                )),
            ui,
        );

        let backup_card = tool_card(
            "tool-backup",
            "Backup and restore",
            "Backups contain client secrets, SCIM bearer tokens, signing keys, users, and operation history. Store them securely.",
            row()
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(button(
                    "backup",
                    "Download backup",
                    ButtonVariant::Outline,
                    |s, tx| s.export_backup(tx),
                ))
                .child(button(
                    "restore",
                    "Restore backup…",
                    ButtonVariant::Danger,
                    |s, tx| s.import_backup(tx),
                )),
            ui,
        );

        col()
            .key("tools")
            .w_full()
            .gap(14.0)
            .child(
                row()
                    .w_full()
                    .gap(14.0)
                    .items_stretch()
                    .child(seed_card)
                    .child(create_card),
            )
            .child(
                row()
                    .w_full()
                    .gap(14.0)
                    .items_stretch()
                    .child(bulk_card)
                    .child(backup_card),
            )
    }

    fn seed_sample(&mut self) {
        let Some(environment) = self.selected.clone() else {
            return;
        };
        self.command(move |store| {
            let result = store.seed_sample(&environment)?;
            Ok((
                format!(
                    "Added {} users and {} groups",
                    result.users_added, result.groups_added
                ),
                None,
            ))
        });
    }

    fn create_users(&mut self) {
        let Some(environment) = self.selected.clone() else {
            return;
        };
        let Some(Editor::Tools { count, domain }) = &self.editor else {
            return;
        };
        let count = count.text.clone();
        let domain = domain.text.clone();
        self.command(move |store| {
            let count = count.trim().parse().map_err(|_| {
                scimtest_core::Error::Validation(
                    "Number of users must be between 1 and 10000".into(),
                )
            })?;
            let result = store.create_users(&environment, count, &domain)?;
            Ok((format!("Created {} users", result.users_changed), None))
        });
    }

    fn pair_browser(&mut self) {
        let (
            Some(environment),
            Some(Editor::Idp {
                pairing,
                pairing_status,
                ..
            }),
        ) = (&self.selected, &mut self.editor)
        else {
            return;
        };
        match self.tunnel_service.pair_browser(environment, &pairing.text) {
            Ok(()) => {
                *pairing = edit("");
                *pairing_status = "Approved. Return to your browser to continue.".into();
            }
            Err(error) => *pairing_status = error.to_string(),
        }
    }

    fn pairing_controls(&self, pairing: &TextEdit, status: &str, ui: &Ui) -> El {
        let Some(directory) = self.directory() else {
            return caption("Select an environment to pair a browser.", ui);
        };
        let environment = &directory.environment;
        let mut controls = col().key("browser-pairing").w_full().gap(8.0)
            .child(font_text(format!("Pair a browser · {}", environment.name), 13.0, SEMIBOLD, ui.p.strong, ui).wrap())
            .child(caption("Only enter a code from your own browser. Pairing lets it sign in as any active user in this environment until you quit scimtest.", ui).w_full().wrap())
            .child(row().w_full().center_y().gap(10.0)
                .child(TextInput::new(pairing).label("Code from your browser").placeholder("000 000")
                    .width(None)
                    .on_edit(|s: &mut Workspace| match &mut s.editor {
                        Some(Editor::Idp { pairing, .. }) => pairing,
                        _ => &mut s.scratch,
                    })
                    .on_change(|s: &mut Workspace, _| {
                        if let Some(Editor::Idp { pairing_status, .. }) = &mut s.editor {
                            pairing_status.clear();
                        }
                    })
                    .on_submit(|s: &mut Workspace, _| s.pair_browser())
                    .build(&ui.k).key("pairing-code").min_w(0.0).grow(1.0))
                .child(Button::new("Pair browser").variant(ButtonVariant::Contrast)
                    .disabled(pairing.text.trim().is_empty())
                    .on_press(|s: &mut Workspace| s.pair_browser())
                    .build(&ui.k).key("pair-browser")));
        if !status.is_empty() {
            controls = controls.child(caption(status, ui).role("status").w_full().wrap());
        }
        let browsers = match self.tunnel_service.paired_browsers(&environment.id) {
            Ok(browsers) => browsers,
            Err(error) => return controls.child(caption(error.to_string(), ui)),
        };
        if !browsers.is_empty() {
            controls = controls.child(font_text("Paired browsers", 12.0, SEMIBOLD, ui.p.text, ui));
        }
        for browser in browsers {
            let id = browser.id;
            controls = controls.child(row().key(format!("paired-{id}")).w_full().center_y().justify_between()
                .child(caption(browser.label, ui))
                .child(Button::new("Revoke access").variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut Workspace| {
                        let result = s.tunnel_service.revoke_browser(&id);
                        if let Some(Editor::Idp { pairing_status, .. }) = &mut s.editor {
                            *pairing_status = match result {
                                Ok(()) => "Pairing revoked. Existing sessions in the app stay signed in.".into(),
                                Err(error) => error.to_string(),
                            };
                        }
                    }).build(&ui.k).key("revoke")));
        }
        controls
    }

    pub(super) fn idp_body(
        &self,
        base_url: &TextEdit,
        trust_proxy: bool,
        pairing: &TextEdit,
        pairing_status: &str,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let k = &ui.k;
        let snapshot = &self.tunnel_snapshot;
        let mut status = col().key("tunnel-status").w_full().gap(6.0);

        match snapshot.state() {
            "connected" => {
                status = status.child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .child(font_text("Tunnel connected:", 12.5, MEDIUM, p.success, ui))
                        .child(
                            text(snapshot.public_url.clone().unwrap_or_default())
                                .font(ui.mono(12.5, 400.0))
                                .color(p.text)
                                .selectable(true),
                        ),
                );
                if let Some(ip) = &snapshot.client_ip
                    && !ip.is_empty()
                {
                    status = status.child(
                        caption(
                            format!("Sign-in chooser is limited to your public IP {ip}."),
                            ui,
                        )
                        .w_full()
                        .wrap(),
                    );
                } else {
                    status = status.child(
                        caption(
                            "Sign-in chooser is limited to the network where scimtest is running.",
                            ui,
                        )
                        .w_full()
                        .wrap(),
                    );
                }
                status = status.child(self.pairing_controls(pairing, pairing_status, ui));
            }
            "unavailable" => {
                status = status
                    .child(
                        row()
                            .gap(6.0)
                            .center_y()
                            .child(font_text(
                                "Automatic tunnel:",
                                12.5,
                                MEDIUM,
                                p.success,
                                ui,
                            ))
                            .child(font_text(
                                "unavailable in this build",
                                12.5,
                                400.0,
                                p.muted,
                                ui,
                            )),
                    )
                    .child(
                        caption(
                            "Public tunnels require a release build with an application profile. Source builds serve OIDC and SAML on this machine only.",
                            ui,
                        )
                        .w_full()
                        .wrap(),
                    );
            }
            "failed" => {
                let summary = snapshot.account_error(self.tunnel_service.required());
                status = status
                    .child(
                        row()
                            .gap(6.0)
                            .center_y()
                            .child(font_text("Automatic tunnel:", 12.5, MEDIUM, p.danger, ui))
                            .child(font_text("connection failed", 12.5, 400.0, p.muted, ui)),
                    )
                    .child(inline_error("tunnel-error", summary.clone(), &[], ui));
                if !snapshot.error.is_empty() && snapshot.error != summary {
                    status = status.child(disclosure_section(
                        "tunnel-error-detail",
                        "Error detail",
                        self.disclosures.contains("tunnel-error-detail"),
                        Some(code_block(
                            "tunnel-error-detail-code",
                            snapshot.error.clone(),
                            ui,
                        )),
                        ui,
                    ));
                }
                if snapshot.retry_available {
                    status = status.child(
                        row().child(
                            Button::new("Retry")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(self.busy)
                                .on_press(|s: &mut Workspace| {
                                    if let Err(error) = s.tunnel_service.retry() {
                                        s.fail(error.to_string());
                                    }
                                })
                                .build(k)
                                .key("retry-tunnel"),
                        ),
                    );
                }
            }
            "authorizing" => {
                status = status.child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(font_text("Automatic tunnel:", 12.5, MEDIUM, p.warn, ui))
                        .child(font_text(
                            "GitHub authorization required",
                            12.5,
                            400.0,
                            p.muted,
                            ui,
                        )),
                );
                if !snapshot.enrollment_url.is_empty() {
                    status = status.child(
                        row().child(
                            Button::new("Authorize installation with GitHub")
                                .variant(ButtonVariant::Contrast)
                                .control_size(ControlSize::Small)
                                .disabled(self.busy)
                                .on_press_tx(|s: &mut Workspace, tx: &mut Tx| {
                                    match s.tunnel_service.authorization_url() {
                                        Ok(url) => {
                                            if let Err(error) = tx.open_url(&url) {
                                                s.fail(error.to_string());
                                            }
                                        }
                                        Err(error) => s.fail(error.to_string()),
                                    }
                                })
                                .build(k)
                                .key("authorize-tunnel"),
                        ),
                    );
                }
                if !snapshot.enrollment_code.is_empty() {
                    status = status.child(
                        caption(
                            format!(
                                "Verify that the authorization page shows code {} before continuing to GitHub.",
                                snapshot.enrollment_code
                            ),
                            ui,
                        )
                        .w_full()
                        .wrap(),
                    );
                }
                status = status.child(
                    caption("This is required once for each scimtest installation.", ui)
                        .w_full()
                        .wrap(),
                );
            }
            _ => {
                status = status.child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(font_text("Automatic tunnel:", 12.5, MEDIUM, p.muted, ui))
                        .child(font_text(
                            "waiting for connection",
                            12.5,
                            400.0,
                            p.muted,
                            ui,
                        )),
                );
            }
        }

        col()
            .key("idp")
            .w_full()
            .gap(16.0)
            .child(
                font_text("Global IDP and tunnel settings", 13.0, SEMIBOLD, p.strong, ui)
                    .role("heading"),
            )
            .child(status)
            .child(
                col()
                    .key("idp-base-url")
                    .w_full()
                    .gap(8.0)
                    .child(font_text("IDP base URL", 12.0, SEMIBOLD, p.text, ui).a11y_hidden())
                    .child(
                        TextInput::new(base_url)
                            .width(None)
                            .label("IDP base URL")
                            .placeholder(self.api_url.clone())
                            .disabled(self.busy || snapshot.connected)
                            .on_edit(idp_base_url)
                            .on_change(|s: &mut Workspace, _: &mut Tx| s.editor_dirty = true)
                            .build(k)
                            .key("input"),
                    )
                    .child(
                        caption(
                            "Set this only when OIDC/SAML clients need a public issuer URL different from the current request host.",
                            ui,
                        )
                        .w_full()
                        .wrap(),
                    ),
            )
            .child(
                col()
                    .w_full()
                    .gap(8.0)
                    .child(font_text("Reverse proxy", 12.0, SEMIBOLD, p.text, ui))
                    .child(
                        row()
                            .w_full()
                            .padding(12.0)
                            .radius(6.0)
                            .border(1.0, p.line)
                            .fill(p.soft)
                            .child(
                                Checkbox::new(trust_proxy)
                                    .label("Trust X-Forwarded-Proto from a local reverse proxy")
                                    .disabled(self.busy)
                                    .on_toggle(|s: &mut Workspace| {
                                        if let Some(Editor::Idp { trust_proxy, .. }) =
                                            &mut s.editor
                                        {
                                            *trust_proxy = !*trust_proxy;
                                            s.editor_dirty = true;
                                        }
                                    })
                                    .build(k)
                                    .key("trust-forwarded-headers"),
                            ),
                    ),
            )
    }
}

fn tool_card(
    key: &'static str,
    title: &'static str,
    description: &str,
    controls: El,
    ui: &Ui,
) -> El {
    col()
        .key(key)
        .role("group")
        .label(title)
        .grow(1.0)
        .min_w(0.0)
        .gap(12.0)
        .padding(16.0)
        .radius(11.0)
        .continuous_corners()
        .border(1.0, ui.p.line)
        .fill(ui.p.soft)
        .child(font_text(title, 14.0, SEMIBOLD, ui.p.strong, ui))
        .child(caption(description.to_owned(), ui).w_full().wrap())
        .child(el().grow(1.0))
        .child(controls)
}

fn labeled_input(
    key: &'static str,
    label: &'static str,
    placeholder: &'static str,
    edit: &TextEdit,
    access: fn(&mut Workspace) -> &mut TextEdit,
    ui: &Ui,
) -> El {
    col()
        .key(key)
        .w_full()
        .gap(6.0)
        .child(font_text(label, 12.0, SEMIBOLD, ui.p.text, ui).a11y_hidden())
        .child(
            TextInput::new(edit)
                .width(None)
                .label(label)
                .placeholder(placeholder)
                .on_edit(access)
                .on_change(|s: &mut Workspace, _: &mut Tx| s.editor_dirty = true)
                .build(&ui.k)
                .key("input"),
        )
}
