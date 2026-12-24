use rune::{Color, Cursor, El, Icon, ScrollSpec, col, icon, row, text};
use rune_kit::ScrollBar;
use scimtest_core::model::Directory;

use super::{badge_pill, chrome_overlay_tint, font_text, rule, system_material_for};
use crate::{
    icons,
    theme::{MEDIUM, SEMIBOLD, Ui},
    workspace::{Editor, SidebarGroup, Tab, Workspace, WorkspacePanel, phase4::AssuranceSubtab},
};

const SIDEBAR_WIDTH: f32 = 224.0;

fn sidebar_count_badge(count: usize, dirty: usize, selected: bool, ui: &Ui) -> El {
    let p = ui.p;
    let label = if dirty > 0 {
        format!("{count}·{dirty}")
    } else {
        count.to_string()
    };
    let (bg, fg) = if dirty > 0 {
        (p.warn_soft, p.warn)
    } else if selected {
        (p.accent.alpha(0.16), p.accent)
    } else {
        (p.fill_subtle, p.muted)
    };
    font_text(label, 11.0, SEMIBOLD, fg, ui)
        .px(6.0)
        .py(1.0)
        .radius(999.0)
        .fill(bg)
}

struct SidebarRow {
    key: String,
    role: &'static str,
    label: &'static str,
    glyph: &'static Icon,
    badge: Option<El>,
    selected: bool,
}

fn sidebar_row(
    spec: SidebarRow,
    disabled: bool,
    action: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let mut item = row()
        .key(spec.key)
        .role(spec.role)
        .label(spec.label)
        .checked(spec.selected)
        .focusable(!disabled)
        .disabled(disabled)
        .w_full()
        .h(22.0)
        .px(8.0)
        .gap(8.0)
        .center_y()
        .radius(6.0)
        .fill(if spec.selected {
            p.selected
        } else {
            Color::TRANSPARENT
        })
        .cursor(if disabled {
            Cursor::Default
        } else {
            Cursor::Pointer
        })
        .child(
            icon(spec.glyph, 16.0)
                .color(if spec.selected {
                    p.accent_strong
                } else {
                    p.muted
                })
                .a11y_hidden(),
        )
        .child(
            font_text(
                spec.label,
                13.0,
                if spec.selected { SEMIBOLD } else { 400.0 },
                if spec.selected {
                    p.accent_strong
                } else {
                    p.text
                },
                ui,
            )
            .grow(1.0)
            .truncate(),
        );
    if !spec.selected && !disabled {
        item = item.hover(p.fill_subtle);
    }
    if let Some(badge) = spec.badge {
        item = item.child(badge);
    }
    if disabled {
        item.dim(0.5)
    } else {
        item.on_press(action)
    }
}

fn directory_counts(directory: &Directory) -> (usize, usize, usize, usize) {
    let scim = directory.environment.settings.scim_enabled;
    let users = directory.projected_users();
    let groups = directory.projected_groups();
    let user_count = users.iter().filter(|u| scim || !u.deleted).count();
    let dirty_users = if scim {
        users.iter().filter(|u| u.dirty).count()
    } else {
        0
    };
    let group_count = groups.iter().filter(|g| scim || !g.deleted).count();
    let dirty_groups = if scim {
        groups.iter().filter(|g| g.dirty).count()
    } else {
        0
    };
    (user_count, dirty_users, group_count, dirty_groups)
}

impl Workspace {
    fn sidebar_heading(
        &self,
        group: SidebarGroup,
        current: bool,
        badge: Option<El>,
        ui: &Ui,
    ) -> El {
        let (key, label) = match group {
            SidebarGroup::Directory => ("directory", "Directory"),
            SidebarGroup::Protocols => ("protocols", "Protocols"),
            SidebarGroup::Debug => ("debug", "Debug & Faults"),
            SidebarGroup::Assurance => ("assurance", "Assurance"),
        };
        let open = !self.collapsed_groups.contains(&group);
        let ink = if current && !open {
            ui.p.accent_strong
        } else {
            ui.p.muted
        };
        let mut heading = row()
            .key(format!("sidebar-{key}"))
            .role("button")
            .label(label)
            .expanded(open)
            .focusable(true)
            .cursor(Cursor::Pointer)
            .w_full()
            .h(25.0)
            .px(8.0)
            .gap(6.0)
            .radius(6.0)
            .hover(ui.p.fill_subtle)
            .center_y()
            .on_press(move |s: &mut Workspace| {
                if !s.collapsed_groups.remove(&group) {
                    s.collapsed_groups.insert(group);
                }
            })
            .child(
                font_text(label.to_uppercase(), 10.5, SEMIBOLD, ink, ui)
                    .grow(1.0)
                    .a11y_hidden(),
            );
        if let Some(badge) = badge {
            heading = heading.child(badge);
        }
        heading.child(
            icon(
                if open {
                    &icons::CHEVRON_DOWN
                } else {
                    &icons::CHEVRON_RIGHT
                },
                13.0,
            )
            .color(ink)
            .a11y_hidden(),
        )
    }

    fn sidebar_groups(&self, selected: Option<Tab>, ui: &Ui) -> El {
        let p = ui.p;
        let panel = self.active_panel();
        let current = match panel {
            Some(WorkspacePanel::EnvironmentSetup | WorkspacePanel::BulkTools) => {
                Some(SidebarGroup::Directory)
            }
            _ => selected.and_then(SidebarGroup::for_tab),
        };
        let counts = self.directory().map(directory_counts);
        let live = || badge_pill("Live", p.success_soft, p.success, None, ui);
        let warning = |label| badge_pill(label, p.warn_soft, p.warn, None, ui);
        let faults = self.any_fault_armed();
        let armed = || badge_pill("Armed", p.danger_soft, p.danger, None, ui);
        let bp = &self.breakpoints.snapshot;

        let mut list = col().w_full();
        for group in [
            SidebarGroup::Directory,
            SidebarGroup::Protocols,
            SidebarGroup::Debug,
            SidebarGroup::Assurance,
        ] {
            let collapsed = self.collapsed_groups.contains(&group);
            let badge = if collapsed {
                match group {
                    SidebarGroup::Directory if counts.is_some_and(|(_, u, _, g)| u + g > 0) => {
                        Some(warning("Pending"))
                    }
                    SidebarGroup::Protocols
                        if self.mock_scim.config.enabled || self.ldap_ui.status.running =>
                    {
                        Some(live())
                    }
                    SidebarGroup::Debug if faults => Some(armed()),
                    SidebarGroup::Debug if !bp.paused.is_empty() => Some(warning("Paused")),
                    SidebarGroup::Debug if bp.enabled => Some(warning("Armed")),
                    _ => None,
                }
            } else {
                None
            };
            list = list.child(self.sidebar_heading(group, current == Some(group), badge, ui));
            if collapsed {
                continue;
            }
            let page = |tab, label: &'static str, glyph: &'static Icon, badge| {
                sidebar_row(
                    SidebarRow {
                        key: format!("nav-{label}"),
                        role: "tab",
                        label,
                        glyph,
                        badge,
                        selected: selected == Some(tab),
                    },
                    self.busy,
                    move |s| s.show_tab(tab),
                    ui,
                )
            };
            match group {
                SidebarGroup::Directory => {
                    if let Some((users, dirty_users, groups, dirty_groups)) = counts {
                        list = list
                            .child(page(
                                Tab::Users,
                                "Users",
                                &icons::USER,
                                Some(sidebar_count_badge(
                                    users,
                                    dirty_users,
                                    selected == Some(Tab::Users),
                                    ui,
                                )),
                            ))
                            .child(page(
                                Tab::Groups,
                                "Groups",
                                &icons::USERS,
                                Some(sidebar_count_badge(
                                    groups,
                                    dirty_groups,
                                    selected == Some(Tab::Groups),
                                    ui,
                                )),
                            ))
                            .child(page(Tab::Lifecycle, "Lifecycle", &icons::LIFECYCLE, None))
                            .child(sidebar_row(
                                SidebarRow {
                                    key: "bulk-tools".into(),
                                    role: "button",
                                    label: "Bulk tools",
                                    glyph: &icons::LAYERS,
                                    badge: None,
                                    selected: panel == Some(WorkspacePanel::BulkTools),
                                },
                                self.busy,
                                |s| s.open_panel(WorkspacePanel::BulkTools),
                                ui,
                            ));
                    }
                    list = list.child(sidebar_row(
                        SidebarRow {
                            key: "environment-settings".into(),
                            role: "button",
                            label: "Set up environment",
                            glyph: &icons::SLIDERS,
                            badge: None,
                            selected: panel == Some(WorkspacePanel::EnvironmentSetup),
                        },
                        self.busy,
                        |s| s.open_panel(WorkspacePanel::EnvironmentSetup),
                        ui,
                    ));
                }
                SidebarGroup::Protocols => {
                    if self.tab_available(Tab::Oidc) {
                        list = list.child(page(Tab::Oidc, "OIDC Inspector", &icons::ID_CARD, None));
                    }
                    if self.tab_available(Tab::Saml) {
                        list =
                            list.child(page(Tab::Saml, "SAML Inspector", &icons::SAML_DOC, None));
                    }
                    list = list.child(page(Tab::Protocols, "Modern Auth", &icons::KEY, None));
                    if self.directory().is_some() {
                        list = list
                            .child(page(
                                Tab::MockScim,
                                "Mock SCIM",
                                &icons::SERVER,
                                self.mock_scim.config.enabled.then(live),
                            ))
                            .child(page(
                                Tab::Ldap,
                                "LDAP Facade",
                                &icons::TREE_BRANCH,
                                self.ldap_ui.status.running.then(live),
                            ));
                    }
                    list = list.child(page(
                        Tab::ReverseRp,
                        "Reverse RP / SP",
                        &icons::ARROWS_REVERSE,
                        None,
                    ));
                }
                SidebarGroup::Debug => {
                    list = list.child(page(Tab::Traffic, "Traffic", &icons::PULSE, None));
                    if self.tab_available(Tab::Resilience) {
                        list = list.child(page(
                            Tab::Resilience,
                            "Fault Injection",
                            &icons::SHIELD,
                            faults.then(armed),
                        ));
                    }
                    let badge = if bp.paused.is_empty() {
                        bp.enabled.then(|| warning("Armed"))
                    } else {
                        Some(badge_pill(
                            bp.paused.len().to_string(),
                            p.warn_soft,
                            p.warn,
                            None,
                            ui,
                        ))
                    };
                    list = list
                        .child(page(
                            Tab::Breakpoints,
                            "Breakpoints",
                            &icons::PAUSE_CIRCLE,
                            badge,
                        ))
                        .child(page(Tab::Lab, "Inspector & Lab", &icons::FLASK, None));
                }
                SidebarGroup::Assurance => {
                    for (label, glyph, subtab) in [
                        (
                            "Conformance",
                            &icons::CIRCLE_CHECK,
                            AssuranceSubtab::Conformance,
                        ),
                        (
                            "42-Probe Gauntlet",
                            &icons::CHECK_SHIELD,
                            AssuranceSubtab::Gauntlet,
                        ),
                        (
                            ".scimtest Projects",
                            &icons::FOLDER,
                            AssuranceSubtab::Projects,
                        ),
                    ] {
                        list = list.child(sidebar_row(
                            SidebarRow {
                                key: format!("nav-{label}"),
                                role: "tab",
                                label,
                                glyph,
                                badge: None,
                                selected: selected == Some(Tab::Assurance)
                                    && self.assurance.subtab == subtab,
                            },
                            self.busy,
                            move |s| {
                                s.assurance.subtab = subtab;
                                s.show_tab(Tab::Assurance);
                            },
                            ui,
                        ));
                    }
                }
            }
        }
        list
    }

    fn sidebar_utilities(&self, selected: Option<Tab>, ui: &Ui) -> El {
        let p = ui.p;
        let locked = self
            .agent_bridge
            .snapshot
            .read_only_lock
            .then(|| badge_pill("Locked", p.warn_soft, p.warn, None, ui));
        col()
            .w_full()
            .px(8.0)
            .pb(8.0)
            .gap(6.0)
            .child(
                font_text("WORKSPACE", 10.5, SEMIBOLD, p.muted, ui)
                    .role("heading")
                    .pl(8.0)
                    .pt(8.0)
                    .pb(4.0),
            )
            .child(sidebar_row(
                SidebarRow {
                    key: "nav-Environments".into(),
                    role: "tab",
                    label: "Environments",
                    glyph: &icons::ENVIRONMENTS,
                    badge: None,
                    selected: selected == Some(Tab::Environments),
                },
                self.busy,
                |s| s.show_tab(Tab::Environments),
                ui,
            ))
            .child(sidebar_row(
                SidebarRow {
                    key: "idp-tunnel".into(),
                    role: "button",
                    label: "IdP & Tunnel",
                    glyph: &icons::GLOBE,
                    badge: self.tunnel_badge(ui, true),
                    selected: matches!(self.editor, Some(Editor::Idp { .. })),
                },
                self.busy,
                Workspace::open_idp,
                ui,
            ))
            .child(sidebar_row(
                SidebarRow {
                    key: "nav-Agent Bridge".into(),
                    role: "tab",
                    label: "Agent Bridge",
                    glyph: &icons::ROBOT,
                    badge: locked,
                    selected: selected == Some(Tab::AgentBridge),
                },
                self.busy,
                |s| s.show_tab(Tab::AgentBridge),
                ui,
            ))
            .child(sidebar_row(
                SidebarRow {
                    key: "settings".into(),
                    role: "button",
                    label: "Settings",
                    glyph: &icons::SETTINGS,
                    badge: None,
                    selected: self.settings_open,
                },
                self.busy,
                Workspace::open_settings,
                ui,
            ))
    }

    pub(super) fn sidebar(&self, height: f32, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let selected = match self.active_panel() {
            _ if self.settings_open || matches!(self.editor, Some(Editor::Idp { .. })) => None,
            Some(WorkspacePanel::OidcPlayground) => Some(Tab::Oidc),
            Some(
                WorkspacePanel::EnvironmentSetup
                | WorkspacePanel::BulkTools
                | WorkspacePanel::ResourceHistory
                | WorkspacePanel::SyncTrace,
            ) => None,
            _ => Some(self.tab),
        };
        let shortcut = if cfg!(target_os = "macos") {
            "⌘K"
        } else {
            "Ctrl+K"
        };
        let jump = row()
            .key("sidebar-command-palette")
            .role("button")
            .label(format!("Jump anywhere ({shortcut})"))
            .focusable(!self.busy)
            .disabled(self.busy)
            .cursor(if self.busy {
                Cursor::Default
            } else {
                Cursor::Pointer
            })
            .w_full()
            .h(30.0)
            .px(8.0)
            .gap(6.0)
            .center_y()
            .radius(7.0)
            .border(1.0, p.line)
            .fill(p.card.alpha(0.6))
            .hover(p.card)
            .child(icon(&icons::SEARCH, 15.0).color(p.muted).a11y_hidden())
            .child(
                font_text("Jump anywhere", 12.5, 400.0, p.muted, ui)
                    .grow(1.0)
                    .truncate(),
            )
            .child(text(shortcut).font(ui.mono(11.0, MEDIUM)).color(p.muted))
            .on_press(|s: &mut Workspace| s.open_palette());

        // At the default window height all 22 rows fit. Give them more space in taller windows.
        let gap = ((height - 788.0) / 21.0).clamp(0.0, 4.0);
        let mut inner = col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(col().w_full().px(11.0).pt(12.0).pb(4.0).child(jump))
            .child(
                col()
                    .key("sidebar-scroll")
                    .role("navigation")
                    .label("Pages")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .px(8.0)
                    .pb(8.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(self.sidebar_groups(selected, ui).gap(gap))
                    .scroll_bar(&ui.k),
            )
            .child(rule(p))
            .child(self.sidebar_utilities(selected, ui));
        if self.updates.show_pill() {
            inner = inner
                .child(rule(p))
                .child(
                    col()
                        .w_full()
                        .padding(10.0)
                        .child(self.updates.sidebar_card(
                            self.update_popover_open,
                            self.busy,
                            self.scim_running(),
                            self.app_icon.as_ref(),
                            ui,
                            layer,
                        )),
                );
        }
        let mut sidebar = col()
            .key("sidebar")
            .w(SIDEBAR_WIDTH)
            .h_full()
            .min_h(0.0)
            .fill(p.sidebar);
        if let Some(material) = system_material_for(ui.surface) {
            if let Some(tint) = chrome_overlay_tint(ui) {
                inner = inner.fill(tint);
            }
            sidebar = sidebar.system_material(material).child(inner);
        } else {
            sidebar = sidebar.child(inner);
        }
        sidebar
    }
}
