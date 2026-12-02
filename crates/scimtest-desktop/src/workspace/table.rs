use rune::{Cursor, El, ScrollSpec, Tx, col, el, row};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, ScrollBar, TextInput};
use scimtest_core::model::{Directory, Group, User};

use super::{
    DeleteTarget, Editor, Tab, Workspace,
    rows::actions_width,
    view::{Choice, caption, dropdown, font_text, rule},
};
use crate::theme::{BOLD, MEDIUM, SEMIBOLD, Ui};

const SORT_OPTIONS: [&str; 2] = ["Name A–Z", "Name Z–A"];
const PAGE_SIZES: [usize; 4] = [15, 25, 50, 100];

/// A table cell that takes an equal share of the row.
pub(super) fn cell(key: &'static str, value: impl Into<String>, ui: &Ui) -> El {
    let value = value.into();
    font_text(value.clone(), 13.0, 400.0, ui.p.text, ui)
        .key(key)
        .role("cell")
        .label(value)
        .grow(1.0)
        .min_w(0.0)
        .truncate()
}

fn header(key: &'static str, label: &'static str, width: Option<f32>, ui: &Ui) -> El {
    let header = font_text(label, 11.5, SEMIBOLD, ui.p.muted, ui)
        .key(key)
        .role("columnheader")
        .label(label);
    match width {
        Some(width) => header.w(width),
        None => header.grow(1.0).min_w(0.0),
    }
}

fn matches_filter(filter: &str, deleted: bool, dirty: bool, error: &str, remote: &str) -> bool {
    match filter {
        "Deleted" => deleted,
        "Error" => !error.is_empty(),
        "Pending" => dirty && !deleted,
        "Synced" => !deleted && !dirty && error.is_empty() && !remote.is_empty(),
        _ => true,
    }
}

fn step_link(
    key: &'static str,
    label: &'static str,
    done: bool,
    press: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let color = if done { ui.p.success } else { ui.p.accent };
    row()
        .key(key)
        .role("link")
        .label(label)
        .focusable(true)
        .cursor(Cursor::Pointer)
        .child(font_text(label, 12.5, SEMIBOLD, color, ui))
        .on_press(press)
}

fn step_card(index: usize, done: bool, heading: El, description: impl Into<String>, ui: &Ui) -> El {
    let p = ui.p;
    let marker = el()
        .size(24.0, 24.0)
        .radius(12.0)
        .center()
        .fill(if done { p.success } else { p.accent })
        .a11y_hidden()
        .child(font_text(
            if done {
                "✓".to_owned()
            } else {
                index.to_string()
            },
            12.0,
            BOLD,
            rune::Color::WHITE,
            ui,
        ));
    row()
        .key(format!("setup-step-{index}"))
        .grow(1.0)
        .min_w(0.0)
        .gap(10.0)
        .padding(12.0)
        .items_start()
        .radius(6.0)
        .border(1.0, p.line)
        .fill(p.card)
        .child(marker)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(heading)
                .child(font_text(description, 12.0, 400.0, p.muted, ui).wrap()),
        )
}

impl Workspace {
    fn seed_sample_from_directory(&mut self) {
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

    /// The users matching the search and status filter, in the chosen order.
    pub(super) fn visible_users(&self) -> Vec<User> {
        let query = self.search.text.to_lowercase();
        let mut users = self
            .directory()
            .map(Directory::projected_users)
            .unwrap_or_default();
        users.retain(|user| {
            let text = format!(
                "{} {} {} {} {} {}",
                user.fields.given_name,
                user.fields.family_name,
                user.fields.email,
                user.fields.username,
                user.fields.department,
                user.fields.organization
            )
            .to_lowercase();
            text.contains(&query)
                && match self.status_filter {
                    "Active" => user.fields.active && !user.deleted,
                    "Inactive" => !user.fields.active && !user.deleted,
                    value => matches_filter(
                        value,
                        user.deleted,
                        user.dirty,
                        &user.last_error,
                        &user.remote_id,
                    ),
                }
        });
        users.sort_by_key(|user| {
            format!("{} {}", user.fields.given_name, user.fields.family_name).to_lowercase()
        });
        if self.sort_descending {
            users.reverse();
        }
        users
    }

    /// The groups matching the search and status filter, in the chosen order.
    pub(super) fn visible_groups(&self) -> Vec<Group> {
        let query = self.search.text.to_lowercase();
        let mut groups = self
            .directory()
            .map(Directory::projected_groups)
            .unwrap_or_default();
        groups.retain(|group| {
            group.fields.display_name.to_lowercase().contains(&query)
                && matches_filter(
                    self.status_filter,
                    group.deleted,
                    group.dirty,
                    &group.last_error,
                    &group.remote_id,
                )
        });
        groups.sort_by_key(|group| group.fields.display_name.to_lowercase());
        if self.sort_descending {
            groups.reverse();
        }
        groups
    }

    /// 3-step "Start here" onboarding card shown when no environment or local users exist yet.
    pub(super) fn setup_guide(&self, ui: &Ui) -> Option<El> {
        if !matches!(self.tab, Tab::Users | Tab::Groups | Tab::Environments) {
            return None;
        }
        let has_apps = !self.directories.is_empty();
        let has_local_users = self
            .directory()
            .is_some_and(|directory| !directory.users.is_empty());
        if has_apps && has_local_users {
            return None;
        }
        let p = ui.p;
        let scim_enabled = self
            .directory()
            .is_some_and(|directory| directory.environment.settings.scim_enabled);
        let env_name = self
            .directory()
            .map(|directory| directory.environment.name.clone())
            .unwrap_or_default();

        let step2_heading = if has_apps {
            let mut links = row().gap(6.0).flex_wrap().center_y().child(step_link(
                "setup-add-user",
                "Add a test user",
                has_local_users,
                |s: &mut Workspace| s.edit_user(None),
                ui,
            ));
            if !has_local_users {
                links = links.child(step_link(
                    "setup-seed-sample",
                    "or load Greendale sample",
                    false,
                    |s: &mut Workspace| s.seed_sample_from_directory(),
                    ui,
                ));
            }
            links
        } else {
            font_text("Add a test user", 12.5, SEMIBOLD, p.strong, ui)
        };

        let step3_desc = if scim_enabled {
            format!("Open Users and choose Sync to send pending changes to {env_name}.")
        } else if has_apps {
            "Open Environments and choose Test sign-in for the protocol you configured.".into()
        } else {
            "Once the first two steps are complete, scimtest will show the actions for your protocol.".into()
        };

        Some(
            col()
                .key("setup-guide")
                .role("region")
                .label("Getting started")
                .w_full()
                .gap(12.0)
                .padding(16.0)
                .radius(11.0)
                .continuous_corners()
                .border(1.0, p.accent.alpha(0.25))
                .gradient(p.accent.alpha(0.11), p.accent.alpha(0.025))
                .child(
                    col()
                        .w_full()
                        .gap(3.0)
                        .child(font_text("START HERE", 10.5, BOLD, p.accent, ui))
                        .child(font_text(
                            "Set up your first identity test",
                            17.0,
                            BOLD,
                            p.strong,
                            ui,
                        ))
                        .child(
                            font_text(
                                "scimtest plays the identity provider or SCIM client. Your app keeps behaving like it does in production.",
                                13.0,
                                400.0,
                                p.muted,
                                ui,
                            )
                            .wrap(),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .items_stretch()
                        .child(step_card(
                            1,
                            has_apps,
                            step_link(
                                "setup-create-env",
                                "Create a test environment",
                                has_apps,
                                |s: &mut Workspace| s.edit_environment(None),
                                ui,
                            ),
                            "Configure OIDC, SAML, or SCIM independently for the app you want to test.",
                            ui,
                        ))
                        .child(step_card(
                            2,
                            has_local_users,
                            step2_heading,
                            "This person belongs to the active environment and can sign in with OIDC or SAML or be provisioned with SCIM.",
                            ui,
                        ))
                        .child(step_card(
                            3,
                            false,
                            font_text("Run the test", 12.5, SEMIBOLD, p.strong, ui),
                            step3_desc,
                            ui,
                        )),
                )
                .child(
                    col()
                        .w_full()
                        .gap(12.0)
                        .child(el().w_full().h(1.0).fill(p.accent.alpha(0.18)).a11y_hidden())
                        .child(
                            font_text(
                                "The admin UI and saved configuration stay on this computer. Use the public tunnel when your app requires trusted HTTPS or cannot reach localhost.",
                                12.0,
                                400.0,
                                p.muted,
                                ui,
                            )
                            .wrap(),
                        ),
                ),
        )
    }

    pub(super) fn table(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let scim_enabled = self
            .directory()
            .is_some_and(|directory| directory.environment.settings.scim_enabled);
        let tracks_scim = self
            .directory()
            .is_some_and(|directory| directory.tracks_scim());
        let users = self.visible_users();
        let groups = self.visible_groups();
        let (count, noun) = match self.tab {
            Tab::Users => (users.len(), "user"),
            Tab::Groups => (groups.len(), "group"),
            _ => (self.directories.len(), "environment"),
        };
        let paged = self.tab != Tab::Environments;
        let last_page = count.saturating_sub(1) / self.page_size;
        let page = self.page.min(last_page);
        let start = if paged { page * self.page_size } else { 0 };
        let end = if paged {
            (start + self.page_size).min(count)
        } else {
            count
        };
        let ids = match self.tab {
            Tab::Users => users[start..end]
                .iter()
                .filter(|user| !user.deleted)
                .map(|user| user.id.clone())
                .collect::<Vec<_>>(),
            Tab::Groups => groups[start..end]
                .iter()
                .filter(|group| !group.deleted)
                .map(|group| group.id.clone())
                .collect(),
            _ => Vec::new(),
        };

        let mut heading = row()
            .key("table-heading")
            .role("row")
            .w_full()
            .h(34.0)
            .px(14.0)
            .gap(14.0)
            .center_y()
            .fill(p.fill_subtle);
        if paged {
            let checked = !ids.is_empty() && ids.iter().all(|id| self.selected_rows.contains(id));
            heading = heading.child(
                el().w(20.0).child(
                    Checkbox::new(checked)
                        .label("Select all on this page")
                        .hide_label()
                        .disabled(self.busy || self.scim_running() || ids.is_empty())
                        .on_toggle(move |s: &mut Workspace| {
                            for id in &ids {
                                if checked {
                                    s.selected_rows.remove(id);
                                } else {
                                    s.selected_rows.insert(id.clone());
                                }
                            }
                        })
                        .build(&ui.k)
                        .key("select-page"),
                ),
            );
        }

        let act_w = actions_width(scim_enabled, tracks_scim);
        heading = match self.tab {
            Tab::Users => {
                let mut h = heading
                    .child(header("name", "Name", None, ui).grow(1.2))
                    .child(header("username", "Username", None, ui).grow(1.0))
                    .child(header("email", "Email", None, ui).grow(1.5))
                    .child(header("active", "Active", Some(92.0), ui));
                if scim_enabled {
                    h = h
                        .child(header("status", "Status", Some(116.0), ui))
                        .child(header("remote-id", "Remote ID", Some(124.0), ui));
                }
                h.child(header("actions", "Actions", Some(act_w), ui).align(rune::Align::End))
            }
            Tab::Groups => {
                let mut h = heading
                    .child(header("name", "Group", None, ui).grow(1.5))
                    .child(header("members", "Members", Some(120.0), ui));
                if scim_enabled {
                    h = h
                        .child(header("status", "Status", Some(116.0), ui))
                        .child(header("remote-id", "Remote ID", Some(124.0), ui));
                }
                h.child(header("actions", "Actions", Some(act_w), ui).align(rune::Align::End))
            }
            _ => heading
                .child(header("name", "Environment", None, ui).grow(1.0))
                .child(header("protocol", "Protocol", None, ui).grow(1.4))
                .child(header("actions", "Actions", Some(112.0), ui).align(rune::Align::End)),
        };

        let mut rows = col().key("directory-rows").w_full();
        let row_els: Vec<El> = match self.tab {
            Tab::Users => users[start..end]
                .iter()
                .map(|user| self.user_row(user, scim_enabled, tracks_scim, ui))
                .collect(),
            Tab::Groups => groups[start..end]
                .iter()
                .map(|group| self.group_row(group, scim_enabled, tracks_scim, ui))
                .collect(),
            _ => self
                .directories
                .iter()
                .map(|directory| self.environment_row(directory, ui))
                .collect(),
        };
        let row_count = row_els.len();
        for (index, item) in row_els.into_iter().enumerate() {
            rows = rows.child(item);
            if index + 1 < row_count {
                rows = rows.child(rule(p));
            }
        }
        if count == 0 {
            rows = rows.child(self.empty_table_state(noun, scim_enabled, ui));
        }

        let mut card = col()
            .key("directory")
            .w_full()
            .min_h(0.0)
            .shrink()
            .radius(11.0)
            .continuous_corners()
            .border(1.0, p.line)
            .fill(p.card)
            .clip_rounded(11.0)
            .shadow(
                1.0,
                3.0,
                rune::Color::BLACK.alpha(if ui.dark { 0.22 } else { 0.05 }),
            );
        if paged && !self.selected_rows.is_empty() {
            card = card.child(self.selection_bar(noun, ui)).child(rule(p));
        }
        if paged {
            card = card
                .child(self.table_toolbar(scim_enabled, ui, layer))
                .child(rule(p));
        }
        card = card.child(
            col()
                .key("directory-table")
                .role("table")
                .label(format!("{noun}s"))
                .w_full()
                .min_h(0.0)
                .shrink()
                .child(heading)
                .child(rule(p))
                .child(
                    col()
                        .key("directory-scroll")
                        .w_full()
                        .min_h(0.0)
                        .shrink()
                        .scroll(ScrollSpec {
                            stick_bottom: false,
                        })
                        .child(rows)
                        .scroll_bar(&ui.k),
                ),
        );
        if paged {
            card = card
                .child(rule(p))
                .child(self.table_footer(count, start, end, page, last_page, ui, layer));
        }

        let mut page_col = col().key("directory-page").w_full().min_h(0.0).gap(14.0);
        if let Some(guide) = self.setup_guide(ui) {
            page_col = page_col.child(guide);
        }
        if let Some(scim_bar) = self.scim_actionbar(ui, layer) {
            page_col = page_col.child(scim_bar);
        }
        page_col.child(card)
    }

    fn empty_table_state(&self, noun: &'static str, scim_enabled: bool, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let filters_active = !self.search.text.is_empty() || self.status_filter != "All";
        let env_name = self
            .directory()
            .map(|directory| directory.environment.name.clone())
            .unwrap_or_default();

        let (title, desc) = if self.tab == Tab::Environments {
            (
                "No environments yet".to_owned(),
                "Add an environment to configure OIDC, SAML, or SCIM.".to_owned(),
            )
        } else if filters_active {
            (
                format!("No {noun}s match the filters"),
                "Try different search or status filters.".to_owned(),
            )
        } else if self.selected.is_none() {
            (
                format!("No {noun}s yet"),
                "Create an environment first.".to_owned(),
            )
        } else if scim_enabled {
            (
                format!("No {noun}s yet"),
                format!("Add one with the button above, or import from {env_name}."),
            )
        } else {
            (
                format!("No {noun}s yet"),
                "Add one with the button above.".to_owned(),
            )
        };

        let mut empty = col()
            .key("empty")
            .w_full()
            .px(24.0)
            .py(18.0)
            .gap(6.0)
            .center()
            .child(font_text(title, 14.0, SEMIBOLD, p.strong, ui).key("empty-title"))
            .child(
                font_text(desc, 13.0, 400.0, p.muted, ui)
                    .key("empty-description")
                    .wrap(),
            );

        if self.tab != Tab::Environments && self.selected.is_some() && !filters_active {
            let mut actions = row().mt(8.0).gap(8.0).center().child(
                Button::new("Load Greendale sample")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(self.busy || self.scim_running())
                    .on_press(|s: &mut Workspace| s.seed_sample_from_directory())
                    .build(k)
                    .key("empty-seed-sample"),
            );
            if scim_enabled {
                actions = actions.child(
                    Button::new("Preview remote import")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(self.busy || self.scim_running())
                        .on_press(|s: &mut Workspace| s.scim_action("preview", None))
                        .build(k)
                        .key("empty-preview-import"),
                );
            }
            empty = empty.child(actions);
        }
        empty
    }

    fn selection_bar(&self, noun: &'static str, ui: &Ui) -> El {
        let p = ui.p;
        let selected = self.selected_rows.len();
        row()
            .key("selection-bar")
            .w_full()
            .min_h(46.0)
            .px(14.0)
            .py(8.0)
            .gap(12.0)
            .justify_between()
            .center_y()
            .fill(p.accent.alpha(0.08))
            .child(
                row()
                    .gap(10.0)
                    .center_y()
                    .child(
                        font_text(
                            format!(
                                "{selected} {noun}{} selected",
                                if selected == 1 { "" } else { "s" }
                            ),
                            12.5,
                            SEMIBOLD,
                            p.strong,
                            ui,
                        )
                        .key("selection-count"),
                    )
                    .child(
                        row()
                            .key("bulk-clear")
                            .role("button")
                            .label("Clear selection")
                            .focusable(true)
                            .cursor(Cursor::Pointer)
                            .child(font_text("Clear", 12.5, MEDIUM, p.accent, ui))
                            .on_press(|s: &mut Workspace| s.selected_rows.clear()),
                    ),
            )
            .child(
                Button::new("Delete selected")
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(self.busy || self.scim_running() || self.selected_rows.is_empty())
                    .on_press(|s: &mut Workspace| {
                        let target = if s.tab == Tab::Users {
                            DeleteTarget::User
                        } else {
                            DeleteTarget::Group
                        };
                        let ids = s.selected_rows.iter().cloned().collect();
                        s.open_editor(Editor::BulkDelete { target, ids });
                    })
                    .build(&ui.k)
                    .key("delete-selected"),
            )
    }

    fn table_toolbar(&self, scim_enabled: bool, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let placeholder = if self.tab == Tab::Groups {
            "group name"
        } else {
            "name, username, email"
        };
        let status_label = if self.status_filter == "All" {
            "All statuses"
        } else {
            self.status_filter
        };
        let filters: &[&'static str] = match (self.tab, scim_enabled) {
            (Tab::Users, true) => &[
                "All", "Active", "Inactive", "Pending", "Synced", "Error", "Deleted",
            ],
            (Tab::Users, false) => &["All", "Active", "Inactive"],
            (Tab::Groups, true) => &["All", "Pending", "Synced", "Error", "Deleted"],
            _ => &["All"],
        };
        let filter_choices: Vec<Choice> = filters
            .iter()
            .map(|&filter| {
                Choice::new(
                    if filter == "All" {
                        "All statuses"
                    } else {
                        filter
                    },
                    move |s: &mut Workspace| {
                        s.status_filter = filter;
                        s.page = 0;
                    },
                )
                .checked(self.status_filter == filter)
            })
            .collect();

        let sort_choices = SORT_OPTIONS
            .iter()
            .enumerate()
            .map(|(index, option)| {
                Choice::new(*option, move |s: &mut Workspace| {
                    s.sort_descending = index == 1;
                    s.page = 0;
                })
                .checked(usize::from(self.sort_descending) == index)
            })
            .collect();
        let sort_label = SORT_OPTIONS[usize::from(self.sort_descending)];

        let mut bar = row()
            .key("table-toolbar")
            .w_full()
            .px(14.0)
            .py(10.0)
            .gap(10.0)
            .flex_wrap()
            .center_y()
            .fill(p.soft)
            .child(caption("Search", ui))
            .child(
                TextInput::new(&self.search)
                    .label("Search directory")
                    .placeholder(placeholder)
                    .width(Some(185.0))
                    .on_edit(|s: &mut Workspace| &mut s.search)
                    .on_change(|s: &mut Workspace, _: &mut Tx| s.page = 0)
                    .build(k)
                    .key("directory-search"),
            );
        if filters.len() > 1 {
            bar = bar.child(caption("Status", ui)).child(
                dropdown(
                    self,
                    "status-filter",
                    status_label,
                    None,
                    false,
                    filter_choices,
                    ui,
                    layer,
                )
                .label(format!("Status filter: {status_label}")),
            );
        }
        bar.child(caption("Sort", ui)).child(
            dropdown(
                self,
                "sort-order",
                sort_label,
                None,
                false,
                sort_choices,
                ui,
                layer,
            )
            .label(format!("Sort: {sort_label}")),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn table_footer(
        &self,
        count: usize,
        start: usize,
        end: usize,
        page: usize,
        last_page: usize,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let p = ui.p;
        let k = &ui.k;
        let range = if count == 0 {
            "Showing 0 of 0".to_owned()
        } else {
            format!("Showing {}–{} of {count}", start + 1, end)
        };
        let size_choices = PAGE_SIZES
            .iter()
            .map(|&size| {
                Choice::new(size.to_string(), move |s: &mut Workspace| {
                    s.page_size = size;
                    s.page = 0;
                })
                .checked(self.page_size == size)
            })
            .collect();

        row()
            .key("table-footer")
            .w_full()
            .px(14.0)
            .py(10.0)
            .gap(12.0)
            .justify_between()
            .center_y()
            .fill(p.soft)
            .child(font_text(range, 12.5, 400.0, p.muted, ui).key("table-range"))
            .child(
                row()
                    .gap(8.0)
                    .center_y()
                    .child(caption("Rows", ui))
                    .child(
                        dropdown(
                            self,
                            "page-size",
                            self.page_size.to_string(),
                            None,
                            false,
                            size_choices,
                            ui,
                            layer,
                        )
                        .label(format!("Rows per page: {}", self.page_size)),
                    )
                    .child(
                        Button::new("Previous")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(page == 0)
                            .on_press(move |s: &mut Workspace| s.page = page.saturating_sub(1))
                            .build(k)
                            .key("previous-page"),
                    )
                    .child(
                        Button::new("Next")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(page >= last_page)
                            .on_press(move |s: &mut Workspace| s.page = page + 1)
                            .build(k)
                            .key("next-page"),
                    ),
            )
    }
}
