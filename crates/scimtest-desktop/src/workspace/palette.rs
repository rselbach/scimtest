use rune::{Cursor, El, Key, KeyEvent, Mods, ScrollSpec, Tx, col, el, row};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, ScrollBar, TextInput, search::Fold};

use super::{
    Tab, Workspace, WorkspacePanel,
    view::{badge_pill, font_text, rule},
    workbench::ProtocolDocKind,
};
use crate::theme::{MEDIUM, SEMIBOLD, Ui};

type PaletteAction = Box<dyn Fn(&mut Workspace, &mut Tx) + 'static>;

struct PaletteEntry {
    id: String,
    category: &'static str,
    title: String,
    subtitle: String,
    shortcut: &'static str,
    run: PaletteAction,
}

impl Workspace {
    pub(crate) fn open_palette(&mut self) {
        if self.account_locked() || self.account_open {
            return;
        }
        self.open_menu = None;
        self.update_popover_open = false;
        self.palette_open = true;
        self.palette_query.text.clear();
        self.palette_query.focused = true;
        self.palette_selected = 0;
    }

    pub(crate) fn close_palette(&mut self) {
        self.palette_open = false;
        self.palette_query.focused = false;
        self.palette_selected = 0;
    }

    fn palette_entries(&self) -> Vec<PaletteEntry> {
        let mut entries = Vec::new();
        let active_env = self.directory();

        // Pages / Navigation
        let pages: &[(&str, &str, Tab, bool)] = &[
            ("Users", "Manage directory users", Tab::Users, true),
            (
                "Groups",
                "Manage directory groups & memberships",
                Tab::Groups,
                true,
            ),
            (
                "OIDC Inspector",
                "Inspect ID tokens, sessions, keys & sequence",
                Tab::Oidc,
                active_env.is_some_and(|d| d.environment.settings.supports_oidc()),
            ),
            (
                "SAML Inspector",
                "Inspect SAML responses, SLO & sequence",
                Tab::Saml,
                active_env.is_some_and(|d| d.environment.settings.supports_saml()),
            ),
            (
                "Fault Injection",
                "Arm failure presets and custom tamper faults",
                Tab::Resilience,
                active_env.is_some_and(|d| {
                    d.environment.settings.supports_oidc() || d.environment.settings.supports_saml()
                }),
            ),
            (
                "Lifecycle",
                "Run Joiner, Mover, and Leaver cross-protocol checks",
                Tab::Lifecycle,
                true,
            ),
            (
                "Inspector & Lab",
                "Air-gapped JWT/SAML/X.509 decoder, Semantic Diff, Mutator & PKI",
                Tab::Lab,
                true,
            ),
            (
                "Breakpoints",
                "Pause, inspect, and edit live OIDC, SAML, and SCIM flows in-flight",
                Tab::Breakpoints,
                true,
            ),
            (
                "Mock SCIM Server",
                "Configure inbound Mock SCIM 2.0 receiver, quirk presets & chaos",
                Tab::MockScim,
                active_env.is_some(),
            ),
            (
                "Reverse RP / SP",
                "Test external Okta/Entra/SAML IdPs and clone local twin environments",
                Tab::ReverseRp,
                true,
            ),
            (
                "Modern Auth",
                "MCP OAuth & Probe, Device Flow Verification, Token Exchange/DPoP & SSF/CAEP",
                Tab::Protocols,
                active_env.is_some(),
            ),
            (
                "LDAP Facade",
                "Start localhost read-only LDAPv3 server & browse live SQLite DIT",
                Tab::Ldap,
                active_env.is_some(),
            ),
            (
                "Conformance & Gauntlet",
                "Run SCIM/OIDC conformance suites, 42-probe Security Gauntlet & .scimtest bundles",
                Tab::Assurance,
                active_env.is_some(),
            ),
            (
                "Agent MCP Bridge",
                "Inspect local 14-tool MCP server activity and toggle Read-Only Lock",
                Tab::AgentBridge,
                true,
            ),
            (
                "Traffic",
                "Live OIDC, SAML, and SCIM transcripts",
                Tab::Traffic,
                true,
            ),
            (
                "Environments",
                "Manage test applications and endpoints",
                Tab::Environments,
                true,
            ),
        ];

        for (title, subtitle, tab, enabled) in pages {
            if !*enabled {
                continue;
            }
            let tab = *tab;
            entries.push(PaletteEntry {
                id: format!("page-{tab:?}"),
                category: "Go to",
                title: (*title).into(),
                subtitle: (*subtitle).into(),
                shortcut: "",
                run: Box::new(move |s, _| {
                    s.close_palette();
                    s.show_tab(tab);
                }),
            });
        }

        // Workbench Actions
        entries.push(PaletteEntry {
            id: "action-inspect-lab-decode".into(),
            category: "Lab",
            title: "Open Air-Gapped Inspector & Crypto Lab".into(),
            subtitle: "Decode JWT, SAML, X.509, JWKS, Discovery or HAR locally (0 bytes sent)"
                .into(),
            shortcut: "",
            run: Box::new(|s, _| {
                s.close_palette();
                s.show_tab(Tab::Lab);
            }),
        });
        entries.push(PaletteEntry {
            id: "action-lab-diff".into(),
            category: "Lab",
            title: "Open Semantic Artifact Diff".into(),
            subtitle: "Compare two JWTs, SAML assertions, or metadata docs side by side".into(),
            shortcut: "",
            run: Box::new(|s, _| {
                s.close_palette();
                s.lab.subtab = super::lab::LabSubtab::Diff;
                s.show_tab(Tab::Lab);
            }),
        });
        entries.push(PaletteEntry {
            id: "action-lab-pki".into(),
            category: "Lab",
            title: "Open Local PKI & Keys".into(),
            subtitle: "Generate Root CAs, RSA/Ed25519 certs, negative presets & JWKs".into(),
            shortcut: "",
            run: Box::new(|s, _| {
                s.close_palette();
                s.lab.subtab = super::lab::LabSubtab::Pki;
                s.show_tab(Tab::Lab);
            }),
        });

        if let Some(dir) = active_env {
            let settings = &dir.environment.settings;
            if settings.supports_oidc() {
                entries.push(PaletteEntry {
                    id: "action-doc-discovery".into(),
                    category: "Inspect",
                    title: "Open OIDC Discovery JSON (in-app)".into(),
                    subtitle: format!(
                        "View /.well-known/openid-configuration for {}",
                        dir.environment.name
                    ),
                    shortcut: "",
                    run: Box::new(|s, _| {
                        s.close_palette();
                        s.open_protocol_doc(ProtocolDocKind::OidcDiscovery);
                    }),
                });
                entries.push(PaletteEntry {
                    id: "action-doc-jwks".into(),
                    category: "Inspect",
                    title: "Open OIDC JWKS JSON (in-app)".into(),
                    subtitle: format!("View published public keys for {}", dir.environment.name),
                    shortcut: "",
                    run: Box::new(|s, _| {
                        s.close_palette();
                        s.open_protocol_doc(ProtocolDocKind::OidcJwks);
                    }),
                });
                entries.push(PaletteEntry {
                    id: "action-oidc-playground".into(),
                    category: "Action",
                    title: "Run OIDC built-in RP sign-in".into(),
                    subtitle: format!(
                        "Execute authorization-code exchange for {}",
                        dir.environment.name
                    ),
                    shortcut: "",
                    run: Box::new(|s, _| {
                        s.close_palette();
                        s.run_oidc();
                    }),
                });
            }
            if settings.supports_saml() {
                entries.push(PaletteEntry {
                    id: "action-doc-metadata".into(),
                    category: "Inspect",
                    title: "Open SAML Metadata XML (in-app)".into(),
                    subtitle: format!("View IdP EntityDescriptor XML for {}", dir.environment.name),
                    shortcut: "",
                    run: Box::new(|s, _| {
                        s.close_palette();
                        s.open_protocol_doc(ProtocolDocKind::SamlMetadata);
                    }),
                });
            }
            if settings.scim_enabled {
                entries.push(PaletteEntry {
                    id: "action-scim-sync".into(),
                    category: "SCIM",
                    title: "Sync pending SCIM changes".into(),
                    subtitle: format!("Push dirty users & groups to {}", settings.scim_base_url),
                    shortcut: "",
                    run: Box::new(|s, _| {
                        s.close_palette();
                        s.scim_action("sync", None);
                    }),
                });
                entries.push(PaletteEntry {
                    id: "action-scim-preview".into(),
                    category: "SCIM",
                    title: "Preview remote SCIM import (with DiffView)".into(),
                    subtitle: "Fetch remote users & groups and inspect field-level diff".into(),
                    shortcut: "",
                    run: Box::new(|s, _| {
                        s.close_palette();
                        s.scim_action("preview", None);
                    }),
                });
                if self.scim_view.preview.is_some() {
                    entries.push(PaletteEntry {
                        id: "action-scim-diff".into(),
                        category: "SCIM",
                        title: "Review SCIM import diff".into(),
                        subtitle: "Open split/unified diff of pending remote import".into(),
                        shortcut: "",
                        run: Box::new(|s, _| {
                            s.close_palette();
                            s.open_scim_import_diff();
                        }),
                    });
                }
            }
            if self.any_fault_armed() {
                entries.push(PaletteEntry {
                    id: "action-disarm".into(),
                    category: "Faults",
                    title: "Disarm all armed faults".into(),
                    subtitle: "Clear active resilience scenarios and one-shot faults".into(),
                    shortcut: "",
                    run: Box::new(|s, _| {
                        s.close_palette();
                        s.disarm_all_faults();
                    }),
                });
            }
            entries.push(PaletteEntry {
                id: "action-env-setup".into(),
                category: "Action",
                title: "Set up active environment".into(),
                subtitle: format!(
                    "Configure OIDC, SAML, and SCIM for {}",
                    dir.environment.name
                ),
                shortcut: "",
                run: Box::new(|s, _| {
                    s.close_palette();
                    s.open_panel(WorkspacePanel::EnvironmentSetup);
                }),
            });
            entries.push(PaletteEntry {
                id: "action-bulk-tools".into(),
                category: "Action",
                title: "Open Bulk tools & backups".into(),
                subtitle: "Seed Greendale sample, generate users, or backup/restore".into(),
                shortcut: "",
                run: Box::new(|s, _| {
                    s.close_palette();
                    s.open_panel(WorkspacePanel::BulkTools);
                }),
            });
        }

        let bp_armed = self.breakpoints.snapshot.enabled;
        entries.push(PaletteEntry {
            id: "action-toggle-breakpoints".into(),
            category: "Breakpoints",
            title: if bp_armed {
                "Disarm live breakpoints".into()
            } else {
                "Arm live breakpoints".into()
            },
            subtitle: "Toggle lock-free async interception for OIDC, SAML, and Mock SCIM".into(),
            shortcut: "",
            run: Box::new(move |s, _| {
                s.close_palette();
                s.identity.intercept().set_enabled(!bp_armed);
                s.refresh_breakpoints();
                s.show_tab(Tab::Breakpoints);
            }),
        });
        if !self.breakpoints.snapshot.paused.is_empty() {
            entries.push(PaletteEntry {
                id: "action-resume-all-breakpoints".into(),
                category: "Breakpoints",
                title: format!(
                    "Resume all paused flows ({})",
                    self.breakpoints.snapshot.paused.len()
                ),
                subtitle: "Release every flow paused at a breakpoint".into(),
                shortcut: "",
                run: Box::new(|s, _| {
                    s.close_palette();
                    s.identity.intercept().resume_all();
                    s.refresh_breakpoints();
                }),
            });
        }
        let base_url = self.effective_base_url();
        entries.push(PaletteEntry {
            id: "action-copy-base".into(),
            category: "Action",
            title: "Copy effective IDP base URL".into(),
            subtitle: base_url.clone(),
            shortcut: "",
            run: Box::new(move |s, tx| {
                tx.copy(base_url.clone());
                s.close_palette();
                s.flash(format!("Copied {base_url}"));
            }),
        });
        entries.push(PaletteEntry {
            id: "action-settings".into(),
            category: "Action",
            title: "Settings…".into(),
            subtitle: "Theme, color scheme, and surface appearance".into(),
            shortcut: if cfg!(target_os = "macos") {
                "⌘,"
            } else {
                "Ctrl+,"
            },
            run: Box::new(|s, _| {
                s.close_palette();
                s.open_settings();
            }),
        });

        // Switch environments
        for dir in &self.directories {
            let env_id = dir.environment.id.clone();
            let active = self.selected.as_deref() == Some(env_id.as_str());
            if active {
                continue;
            }
            entries.push(PaletteEntry {
                id: format!("env-{env_id}"),
                category: "Env",
                title: format!("Switch to {}", dir.environment.name),
                subtitle: format!("Slug: {}", dir.environment.slug),
                shortcut: "",
                run: Box::new(move |s, _| {
                    s.close_palette();
                    s.select_environment(env_id.clone());
                }),
            });
        }

        // Users & groups in active directory (up to 40 when searching)
        let query = self.palette_query.text.trim();
        if !query.is_empty()
            && let Some(dir) = active_env
        {
            for user in dir.projected_users().into_iter().filter(|u| !u.deleted) {
                let uid = user.id.clone();
                let name = format!("{} {}", user.fields.given_name, user.fields.family_name)
                    .trim()
                    .to_owned();
                entries.push(PaletteEntry {
                    id: format!("user-{uid}"),
                    category: "User",
                    title: if name.is_empty() {
                        user.fields.email.clone()
                    } else {
                        name
                    },
                    subtitle: user.fields.email.clone(),
                    shortcut: "",
                    run: Box::new(move |s, _| {
                        s.close_palette();
                        s.show_tab(Tab::Users);
                        let found = s
                            .directory()
                            .and_then(|d| d.projected_users().into_iter().find(|u| u.id == uid));
                        s.edit_user(found.as_ref());
                    }),
                });
            }
            for group in dir.projected_groups().into_iter().filter(|g| !g.deleted) {
                let gid = group.id.clone();
                entries.push(PaletteEntry {
                    id: format!("group-{gid}"),
                    category: "Group",
                    title: group.fields.display_name.clone(),
                    subtitle: format!("{} members", group.fields.member_ids.len()),
                    shortcut: "",
                    run: Box::new(move |s, _| {
                        s.close_palette();
                        s.show_tab(Tab::Groups);
                        let found = s
                            .directory()
                            .and_then(|d| d.projected_groups().into_iter().find(|g| g.id == gid));
                        s.edit_group(found.as_ref());
                    }),
                });
            }
        }

        entries
    }

    fn filtered_palette_entries(&self) -> Vec<PaletteEntry> {
        let query = self.palette_query.text.trim();
        let fold = Fold::default();
        self.palette_entries()
            .into_iter()
            .filter(|entry| {
                fold.contains(&entry.title, query)
                    || fold.contains(&entry.subtitle, query)
                    || fold.contains(entry.category, query)
            })
            .take(24)
            .collect()
    }

    pub(super) fn move_palette_selection(&mut self, delta: isize, tx: &mut Tx) {
        let matches = self.filtered_palette_entries();
        if matches.is_empty() {
            self.palette_selected = 0;
            return;
        }
        let len = matches.len();
        let current = self.palette_selected.min(len - 1);
        let next = (current as isize + delta).rem_euclid(len as isize) as usize;
        self.palette_selected = next;
        tx.scroll_into_view_in(
            "palette-scroll",
            format!("palette-item-{}", matches[next].id),
        );
    }

    pub(super) fn run_selected_palette_match(&mut self, tx: &mut Tx) {
        let matches = self.filtered_palette_entries();
        if matches.is_empty() {
            return;
        }
        let idx = self.palette_selected.min(matches.len() - 1);
        if let Some(entry) = matches.into_iter().nth(idx) {
            (entry.run)(self, tx);
        }
    }

    pub(super) fn command_palette_dialog(&self, ui: &Ui, layer: &mut Vec<El>) {
        if !self.palette_open {
            return;
        }
        let p = ui.p;
        let k = &ui.k;
        let matches = self.filtered_palette_entries();
        let selected_idx = if matches.is_empty() {
            0
        } else {
            self.palette_selected.min(matches.len() - 1)
        };
        let active_key = matches
            .get(selected_idx)
            .map(|entry| format!("palette-item-{}", entry.id));

        let search_box = col().w_full().px(16.0).py(12.0).child(
            TextInput::new(&self.palette_query)
                .width(None)
                .label("Command palette search")
                .placeholder("Jump to page, environment, user, or workbench action…")
                .active_descendant(active_key)
                .on_edit(|s: &mut Workspace| &mut s.palette_query)
                .on_change(|s: &mut Workspace, _| {
                    s.palette_selected = 0;
                })
                .on_submit(|s: &mut Workspace, tx: &mut Tx| s.run_selected_palette_match(tx))
                .build(k)
                .key("palette-search"),
        );

        let mut list = col().key("palette-results").w_full().gap(4.0).padding(10.0);
        if matches.is_empty() {
            list = list.child(row().w_full().py(24.0).justify_center().child(font_text(
                "No matching commands",
                13.0,
                MEDIUM,
                p.muted,
                ui,
            )));
        } else {
            for (idx, entry) in matches.into_iter().enumerate() {
                let run = entry.run;
                let is_selected = idx == selected_idx;
                let mut row_el = row()
                    .key(format!("palette-item-{}", entry.id))
                    .role("button")
                    .label(entry.title.clone())
                    .checked(is_selected)
                    .focusable(true)
                    .w_full()
                    .px(10.0)
                    .py(8.0)
                    .gap(10.0)
                    .center_y()
                    .radius(8.0)
                    .border(
                        1.0,
                        if is_selected {
                            p.accent.alpha(0.35)
                        } else {
                            rune::Color::TRANSPARENT
                        },
                    )
                    .fill(if is_selected {
                        p.accent.alpha(0.12)
                    } else {
                        rune::Color::TRANSPARENT
                    })
                    .cursor(Cursor::Pointer)
                    .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| run(s, tx))
                    .child(badge_pill(
                        entry.category,
                        p.soft,
                        p.muted,
                        Some(p.line),
                        ui,
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(font_text(entry.title, 13.0, SEMIBOLD, p.strong, ui).truncate())
                            .child(font_text(entry.subtitle, 11.5, 400.0, p.muted, ui).truncate()),
                    );
                if !is_selected {
                    row_el = row_el.hover(p.fill_subtle);
                }
                if !entry.shortcut.is_empty() {
                    row_el = row_el.child(badge_pill(
                        entry.shortcut,
                        p.soft,
                        p.muted,
                        Some(p.line),
                        ui,
                    ));
                }
                list = list.child(row_el);
            }
        }

        let scroll = col()
            .key("palette-scroll")
            .w_full()
            .max_h(360.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list)
            .scroll_bar(k);

        let footer = row()
            .w_full()
            .px(16.0)
            .py(10.0)
            .gap(12.0)
            .center_y()
            .child(font_text(
                "↑↓ to navigate · Enter to run · Esc to close",
                11.5,
                400.0,
                p.muted,
                ui,
            ))
            .child(el().grow(1.0))
            .child(
                Button::new("Close")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut Workspace| s.close_palette())
                    .build(k)
                    .key("palette-close"),
            );

        let body = col()
            .w_full()
            .on_key_preview(|s: &mut Workspace, ev: &KeyEvent, tx: &mut Tx| {
                if ev.mods != Mods::default() {
                    return false;
                }
                match ev.key {
                    Key::Down => {
                        s.move_palette_selection(1, tx);
                        true
                    }
                    Key::Up => {
                        s.move_palette_selection(-1, tx);
                        true
                    }
                    _ => false,
                }
            })
            .child(rule(p))
            .child(search_box)
            .child(rule(p))
            .child(scroll)
            .child(rule(p))
            .child(footer);

        Dialog::new("command-palette", "Command Palette")
            .open(self.palette_open)
            .description("Quickly navigate or run any desktop workbench action.")
            .width(560.0)
            .fit()
            .on_close(|s: &mut Workspace| s.close_palette())
            .child(body)
            .build(k, layer);
    }
}
