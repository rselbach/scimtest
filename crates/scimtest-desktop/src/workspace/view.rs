use std::collections::BTreeSet;

use rune::{Color, Cursor, Cx, El, Icon, LiveRegion, ScrollSpec, Tx, col, el, icon, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Menu, MenuItem, ScrollBar,
};
use scimtest_core::model::{Directory, OperationLog};

use super::{Editor, Tab, Workspace, WorkspacePanel};
use crate::{
    icons,
    theme::{BOLD, MEDIUM, Palette, SEMIBOLD, Ui},
};

/// The toolbar doubles as the window's titlebar, so its height places the macOS window buttons.
pub(crate) const TOOLBAR_HEIGHT: f32 = 52.0;

/// Sidebar width matching `03b3360` (`grid-template-columns: 224px minmax(0, 1fr)`).
const SIDEBAR_WIDTH: f32 = 224.0;

fn hex(value: u32) -> Color {
    rune::color::hex(&format!("#{value:06x}")).unwrap_or(Color::BLACK)
}

/// One choice in a dropdown menu.
pub(crate) struct Choice {
    label: String,
    checked: bool,
    action: Box<dyn Fn(&mut Workspace)>,
}

impl Choice {
    pub(crate) fn new(label: impl Into<String>, action: impl Fn(&mut Workspace) + 'static) -> Self {
        Self {
            label: label.into(),
            checked: false,
            action: Box::new(action),
        }
    }

    pub(crate) fn checked(mut self, checked: bool) -> Self {
        self.checked = checked;
        self
    }
}

/// A button that opens a menu of `choices`; picking one closes the menu and runs it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dropdown(
    s: &Workspace,
    key: &str,
    label: impl Into<String>,
    width: Option<f32>,
    disabled: bool,
    choices: Vec<Choice>,
    ui: &Ui,
    layer: &mut Vec<El>,
) -> El {
    let label = label.into();
    let toggle = key.to_owned();
    let open = s.open_menu.as_deref() == Some(key);
    let trigger = Button::new(label.clone())
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Large)
        .label_with({
            let label = label.clone();
            move |font, ink| {
                row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(label)
                            .font(font)
                            .color(ink)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(icon(&icons::CHEVRON_DOWN, 12.0).color(ink))
            }
        })
        .disabled(disabled)
        .expanded(open)
        .on_press(move |s: &mut Workspace| {
            s.update_popover_open = false;
            s.open_menu = if s.open_menu.as_deref() == Some(toggle.as_str()) {
                None
            } else {
                Some(toggle.clone())
            };
        })
        .build(&ui.k)
        .key(key.to_owned());
    let trigger = match width {
        Some(width) => trigger.w(width),
        None => trigger,
    };
    let mut menu = Menu::new(format!("{key}-menu"))
        .trigger(trigger)
        .open(open && !disabled)
        .on_close(|s: &mut Workspace| s.open_menu = None);
    for choice in choices {
        let action = choice.action;
        let mut item = MenuItem::new(choice.label).on_select(move |s: &mut Workspace| {
            s.open_menu = None;
            action(s);
        });
        if choice.checked {
            item = item.checked(true);
        }
        menu = menu.item(item);
    }
    menu.build(&ui.k, layer)
}

pub(crate) fn font_text(
    value: impl Into<String>,
    size: f32,
    weight: f32,
    color: Color,
    ui: &Ui,
) -> El {
    text(value.into()).font(ui.font(size, weight)).color(color)
}

/// Muted 11 pt text, the app's captions.
pub(crate) fn caption(value: impl Into<String>, ui: &Ui) -> El {
    font_text(value, 11.0, 400.0, ui.p.muted, ui)
}

/// A one-pixel rule across its parent.
pub(crate) fn rule(p: Palette) -> El {
    el().w_full().h(1.0).fill(p.line).a11y_hidden()
}

/// A one-pixel rule down its parent.
pub(crate) fn vertical_rule(p: Palette) -> El {
    el().w(1.0).h_full().fill(p.line).a11y_hidden()
}

/// Small pill for a status such as "Recording" or "Healthy".
pub(crate) fn status_pill(label: impl Into<String>, color: Color, ui: &Ui) -> El {
    let label = label.into();
    row()
        .label(label.clone())
        .gap(6.0)
        .px(10.0)
        .py(3.0)
        .center_y()
        .radius(999.0)
        .fill(color.alpha(0.14))
        .child(el().size(6.0, 6.0).radius(3.0).fill(color).a11y_hidden())
        .child(font_text(label, 11.5, MEDIUM, color, ui).a11y_hidden())
}

/// Compact pill badge with optional border (used for armed/dirty/status tags).
#[allow(dead_code)]
pub(crate) fn badge_pill(
    label: impl Into<String>,
    bg: Color,
    fg: Color,
    border: Option<Color>,
    ui: &Ui,
) -> El {
    let label = label.into();
    let e = row()
        .role("status")
        .label(label.clone())
        .px(7.0)
        .py(2.0)
        .center()
        .radius(999.0)
        .fill(bg)
        .child(font_text(label, 11.0, SEMIBOLD, fg, ui).a11y_hidden());
    match border {
        Some(border) => e.border(1.0, border),
        None => e,
    }
}

/// Standard `03b3360` page header: blue 42×42 rounded icon tile, 24pt bold H1, 13pt muted lede, right actions.
#[allow(dead_code)]
pub(crate) fn page_header(
    title: impl Into<String>,
    lede: impl Into<String>,
    glyph: &'static Icon,
    actions: El,
    ui: &Ui,
) -> El {
    let p = ui.p;
    row()
        .key("page-header")
        .w_full()
        .gap(14.0)
        .mb(20.0)
        .center_y()
        .child(
            el().size(42.0, 42.0)
                .center()
                .radius(10.0)
                .continuous_corners()
                .gradient(hex(0x3797ff), hex(0x0878ed))
                .shadow(4.0, 12.0, p.accent.alpha(0.22))
                .a11y_hidden()
                .child(icon(glyph, 21.0).color(Color::WHITE)),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    font_text(title, 24.0, BOLD, p.strong, ui)
                        .key("page-title")
                        .role("heading")
                        .level(1),
                )
                .child(font_text(lede, 13.0, 400.0, p.muted, ui).wrap()),
        )
        .child(actions)
}

/// Standard `03b3360` card container (`1pt` border, `11pt` radius, subtle shadow).
#[allow(dead_code)]
pub(crate) fn card(key: impl Into<String>, label: impl Into<String>, ui: &Ui) -> El {
    let p = ui.p;
    col()
        .key(key.into())
        .role("group")
        .label(label.into())
        .w_full()
        .padding(18.0)
        .radius(11.0)
        .continuous_corners()
        .border(1.0, p.line)
        .fill(p.card)
        .shadow(
            1.0,
            3.0,
            Color::BLACK.alpha(if ui.dark { 0.22 } else { 0.05 }),
        )
}

/// In-shell workspace panel container (`.card.workspace-panel` with `.workspace-header` and `Back` button).
#[allow(clippy::too_many_arguments)]
pub(crate) fn workspace_panel(
    key: impl Into<String>,
    title: impl Into<String>,
    lede: impl Into<String>,
    header_actions: Option<El>,
    on_back: fn(&mut Workspace),
    body: El,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let title = title.into();
    let lede = lede.into();
    let mut actions = row().gap(8.0).center_y();
    if let Some(extra) = header_actions {
        actions = actions.child(extra);
    }
    actions = actions.child(
        Button::new("Back")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Regular)
            .on_press(on_back)
            .build(&ui.k)
            .key("workspace-back"),
    );

    col()
        .key(key.into())
        .role("region")
        .label(title.clone())
        .w_full()
        .shrink()
        .min_h(0.0)
        .radius(11.0)
        .continuous_corners()
        .border(1.0, p.line)
        .fill(p.card)
        .shadow(
            1.0,
            4.0,
            Color::BLACK.alpha(if ui.dark { 0.22 } else { 0.06 }),
        )
        .on_escape(|s: &mut Workspace, _| {
            if !s.discarding {
                s.close_panel();
            }
        })
        .child(
            row()
                .key("workspace-header")
                .w_full()
                .px(20.0)
                .py(18.0)
                .gap(14.0)
                .items_start()
                .corners([11.0, 11.0, 0.0, 0.0])
                .fill(p.soft)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            font_text(title, 20.0, BOLD, p.strong, ui)
                                .key("workspace-panel-title")
                                .role("heading")
                                .level(1),
                        )
                        .child(font_text(lede, 13.0, 400.0, p.muted, ui).wrap()),
                )
                .child(actions),
        )
        .child(rule(p))
        .child(
            col()
                .key("workspace-body")
                .w_full()
                .shrink()
                .min_h(0.0)
                .child(body),
        )
}

/// A labelled copyable value row (`copy_field`).
#[allow(dead_code)]
pub(crate) fn copy_field(
    key: impl Into<String>,
    label: impl Into<String>,
    value: impl Into<String>,
    mono: bool,
    ui: &Ui,
) -> El {
    let key = key.into();
    let label = label.into();
    let value = value.into();
    let copy_value = value.clone();
    let copy_key = format!("{key}-copy");
    let p = ui.p;
    col()
        .key(key)
        .w_full()
        .gap(5.0)
        .child(font_text(label, 12.0, SEMIBOLD, p.strong, ui))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .px(10.0)
                .py(7.0)
                .center_y()
                .radius(7.0)
                .border(1.0, p.line)
                .fill(p.soft)
                .child(
                    text(value)
                        .font(if mono {
                            ui.mono(12.0, 400.0)
                        } else {
                            ui.font(12.5, 400.0)
                        })
                        .color(p.text)
                        .selectable(true)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(
                    Button::new("Copy")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                            tx.copy(copy_value.clone());
                            s.message = "Copied to clipboard".into();
                            s.failed = false;
                        })
                        .build(&ui.k)
                        .key(copy_key),
                ),
        )
}

/// Monospace code/payload block (`--code-bg` + `1pt` border + `7pt` radius).
#[allow(dead_code)]
pub(crate) fn code_block(key: impl Into<String>, content: impl Into<String>, ui: &Ui) -> El {
    let p = ui.p;
    el().key(key.into())
        .w_full()
        .padding(14.0)
        .radius(7.0)
        .border(1.0, p.line)
        .fill(p.code_bg)
        .child(
            text(content.into())
                .font(ui.mono(12.0, 400.0).lh(18.0))
                .color(p.code_text)
                .selectable(true)
                .w_full()
                .wrap(),
        )
}

/// Reusable collapsible section header + conditional body.
#[allow(dead_code)]
pub(crate) fn disclosure_section(
    key: &'static str,
    label: &'static str,
    open: bool,
    body: Option<El>,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let trigger = row()
        .key(key)
        .role("button")
        .label(label)
        .expanded(open)
        .focusable(true)
        .gap(6.0)
        .py(4.0)
        .center_y()
        .cursor(Cursor::Pointer)
        .child(
            icon(
                if open {
                    &icons::CHEVRON_DOWN
                } else {
                    &icons::CHEVRON_RIGHT
                },
                12.0,
            )
            .color(p.accent),
        )
        .child(font_text(label, 12.0, SEMIBOLD, p.accent, ui).a11y_hidden())
        .on_press(move |s: &mut Workspace| {
            if !s.disclosures.remove(key) {
                s.disclosures.insert(key);
            }
        });
    let mut section = col().w_full().gap(10.0).child(trigger);
    if open && let Some(body) = body {
        section = section.child(body);
    }
    section
}

/// Inline validation/error alert box.
#[allow(dead_code)]
pub(crate) fn inline_error(
    key: impl Into<String>,
    title: impl Into<String>,
    items: &[String],
    ui: &Ui,
) -> El {
    let p = ui.p;
    let mut box_el = col()
        .key(key.into())
        .role("alert")
        .w_full()
        .gap(4.0)
        .px(14.0)
        .py(10.0)
        .radius(7.0)
        .border(1.0, p.danger.alpha(0.30))
        .fill(p.danger_soft)
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(el().size(7.0, 7.0).radius(3.5).fill(p.danger).a11y_hidden())
                .child(font_text(title, 12.5, SEMIBOLD, p.danger, ui)),
        );
    for item in items {
        box_el = box_el.child(
            font_text(format!("• {item}"), 12.5, 400.0, p.text, ui)
                .pl(12.0)
                .wrap(),
        );
    }
    box_el
}

/// Centered empty-state card (`.card-empty`).
#[allow(dead_code)]
pub(crate) fn empty_card(
    key: impl Into<String>,
    title: impl Into<String>,
    description: impl Into<String>,
    actions: Option<El>,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let mut empty_el = col()
        .key(key.into())
        .w_full()
        .px(16.0)
        .py(40.0)
        .items_center()
        .gap(4.0)
        .radius(11.0)
        .border(1.0, p.line)
        .fill(p.card)
        .child(font_text(title, 14.0, SEMIBOLD, p.strong, ui))
        .child(font_text(description, 13.0, 400.0, p.muted, ui).wrap());
    if let Some(actions) = actions {
        empty_el = empty_el.child(row().mt(10.0).gap(8.0).center().child(actions));
    }
    empty_el
}

/// A muted line saying a list has nothing in it yet.
pub(crate) fn empty(message: &str, ui: &Ui) -> El {
    font_text(message, 13.0, 400.0, ui.p.muted, ui)
        .py(12.0)
        .wrap()
}

/// A button that copies `value`.
pub(crate) fn copy_button(key: impl Into<String>, label: &str, value: String, ui: &Ui) -> El {
    Button::new(label.to_owned())
        .variant(ButtonVariant::Ghost)
        .on_press_tx(move |_: &mut Workspace, tx: &mut Tx| tx.copy(value.clone()))
        .build(&ui.k)
        .key(key.into())
}

/// The status line: announced politely, or assertively when it reports a failure.
pub(crate) fn status_text(key: &str, message: &str, failed: bool, ui: &Ui) -> El {
    text(message.to_owned())
        .key(key.to_owned())
        .role(if failed { "alert" } else { "status" })
        .live_region(if message.is_empty() {
            LiveRegion::Off
        } else if failed {
            LiveRegion::Assertive
        } else {
            LiveRegion::Polite
        })
        .font(ui.font(11.5, 400.0))
        .color(if failed { ui.p.danger } else { ui.p.muted })
        .truncate()
}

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

fn section_heading(label: impl Into<String>, ui: &Ui) -> El {
    font_text(label, 11.0, SEMIBOLD, ui.p.muted, ui)
        .px(9.0)
        .py(5.0)
        .truncate()
}

/// A sidebar button that is not a page tab, laid out like a navigation item.
fn sidebar_action(
    key: &'static str,
    label: &'static str,
    glyph: &'static Icon,
    selected: bool,
    disabled: bool,
    action: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let mut item = row()
        .key(key)
        .role("button")
        .label(label)
        .checked(selected)
        .focusable(!disabled)
        .disabled(disabled)
        .w_full()
        .min_h(30.0)
        .px(9.0)
        .py(5.0)
        .gap(9.0)
        .center_y()
        .radius(6.0)
        .fill(if selected {
            p.selected
        } else {
            Color::TRANSPARENT
        })
        .cursor(if disabled {
            Cursor::Default
        } else {
            Cursor::Pointer
        })
        .child(icon(glyph, 16.0).color(if selected { p.accent } else { p.muted }))
        .child(
            font_text(
                label,
                13.0,
                if selected { SEMIBOLD } else { 400.0 },
                if selected { p.strong } else { p.text },
                ui,
            )
            .grow(1.0)
            .truncate(),
        );
    if !selected && !disabled {
        item = item.hover(p.fill_subtle);
    }
    if disabled {
        item = item.dim(0.5);
    } else {
        item = item.on_press(action);
    }
    item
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
    fn navigation_item(
        &self,
        tab: Tab,
        label: &'static str,
        glyph: &'static Icon,
        badge: Option<El>,
        selected: bool,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let mut item = row()
            .key(format!("nav-{label}"))
            .role("tab")
            .label(label)
            .checked(selected)
            .focusable(!self.busy)
            .disabled(self.busy)
            .w_full()
            .min_h(30.0)
            .px(9.0)
            .py(5.0)
            .gap(9.0)
            .center_y()
            .radius(6.0)
            .fill(if selected {
                p.selected
            } else {
                Color::TRANSPARENT
            })
            .cursor(if self.busy {
                Cursor::Default
            } else {
                Cursor::Pointer
            })
            .child(icon(glyph, 16.0).color(if selected { p.accent } else { p.muted }))
            .child(
                font_text(
                    label,
                    13.0,
                    if selected { SEMIBOLD } else { 400.0 },
                    if selected { p.strong } else { p.text },
                    ui,
                )
                .grow(1.0)
                .truncate(),
            );
        if !selected && !self.busy {
            item = item.hover(p.fill_subtle);
        }
        if let Some(badge) = badge {
            item = item.child(badge);
        }
        if self.busy {
            item.dim(0.5)
        } else {
            item.on_press(move |s: &mut Workspace| s.show_tab(tab))
        }
    }

    fn sidebar(&self, ui: &Ui) -> El {
        let p = ui.p;
        let active_panel = self.active_panel();
        let settings_open = active_panel == Some(WorkspacePanel::EnvironmentSetup);
        let tools_open = active_panel == Some(WorkspacePanel::BulkTools);
        let in_tab = !settings_open
            && !tools_open
            && !matches!(
                active_panel,
                Some(WorkspacePanel::ResourceHistory | WorkspacePanel::SyncTrace)
            );
        let mut sidebar = col()
            .key("sidebar")
            .role("tablist")
            .label("Pages")
            .w(SIDEBAR_WIDTH)
            .h_full()
            .min_h(0.0)
            .fill(p.sidebar)
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .px(9.0)
                    .pt(16.0)
                    .pb(24.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(self.sidebar_sections(
                        active_panel,
                        settings_open,
                        tools_open,
                        in_tab,
                        ui,
                    ))
                    .scroll_bar(&ui.k),
            );
        sidebar = sidebar.role("tablist");
        sidebar
    }

    fn sidebar_sections(
        &self,
        active_panel: Option<WorkspacePanel>,
        settings_open: bool,
        tools_open: bool,
        in_tab: bool,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let mut content = col().w_full().gap(2.0);
        if let Some(directory) = self.directory() {
            let settings = &directory.environment.settings;
            let (users, dirty_users, groups, dirty_groups) = directory_counts(directory);
            let armed = self.any_fault_armed();
            content = content
                .child(section_heading(directory.environment.name.clone(), ui))
                .child(self.navigation_item(
                    Tab::Users,
                    "Users",
                    &icons::USER,
                    Some(sidebar_count_badge(
                        users,
                        dirty_users,
                        in_tab && self.tab == Tab::Users,
                        ui,
                    )),
                    in_tab && self.tab == Tab::Users,
                    ui,
                ))
                .child(self.navigation_item(
                    Tab::Groups,
                    "Groups",
                    &icons::USERS,
                    Some(sidebar_count_badge(
                        groups,
                        dirty_groups,
                        in_tab && self.tab == Tab::Groups,
                        ui,
                    )),
                    in_tab && self.tab == Tab::Groups,
                    ui,
                ));
            if settings.supports_oidc() {
                let selected = (in_tab && self.tab == Tab::Oidc)
                    || active_panel == Some(WorkspacePanel::OidcPlayground);
                content = content.child(self.navigation_item(
                    Tab::Oidc,
                    "OIDC Inspector",
                    &icons::ID_CARD,
                    None,
                    selected,
                    ui,
                ));
            }
            if settings.supports_saml() {
                content = content.child(self.navigation_item(
                    Tab::Saml,
                    "SAML Inspector",
                    &icons::SAML_DOC,
                    None,
                    in_tab && self.tab == Tab::Saml,
                    ui,
                ));
            }
            if settings.supports_oidc() || settings.supports_saml() {
                let armed_badge = armed.then(|| {
                    badge_pill(
                        "Armed",
                        p.danger_soft,
                        p.danger,
                        Some(p.danger.alpha(0.30)),
                        ui,
                    )
                });
                content = content.child(self.navigation_item(
                    Tab::Resilience,
                    "Fault Injection",
                    &icons::SHIELD,
                    armed_badge,
                    in_tab && self.tab == Tab::Resilience,
                    ui,
                ));
            }
            content = content
                .child(self.navigation_item(
                    Tab::Lifecycle,
                    "Lifecycle",
                    &icons::LIFECYCLE,
                    None,
                    in_tab && self.tab == Tab::Lifecycle,
                    ui,
                ))
                .child(sidebar_action(
                    "environment-settings",
                    "Set up this environment",
                    &icons::ENVIRONMENTS,
                    settings_open,
                    self.busy,
                    |s: &mut Workspace| s.open_panel(WorkspacePanel::EnvironmentSetup),
                    ui,
                ))
                .child(sidebar_action(
                    "bulk-tools",
                    "Bulk tools",
                    &icons::TOOLS,
                    tools_open,
                    self.busy,
                    |s: &mut Workspace| s.open_panel(WorkspacePanel::BulkTools),
                    ui,
                ));
        }

        let env_selected = (in_tab && self.tab == Tab::Environments)
            || (settings_open && self.directory().is_none());
        let mut global = col().w_full().gap(2.0);
        if self.directory().is_some() {
            global = global.mt(20.0);
        }
        global = global
            .child(section_heading("Global", ui))
            .child(self.navigation_item(
                Tab::Environments,
                "Environments",
                &icons::ENVIRONMENTS,
                Some(sidebar_count_badge(
                    self.directories.len(),
                    0,
                    env_selected,
                    ui,
                )),
                env_selected,
                ui,
            ))
            .child(sidebar_action(
                "idp-tunnel",
                "IDP & tunnel",
                &icons::GLOBE,
                false,
                self.busy,
                |s: &mut Workspace| s.open_idp(),
                ui,
            ))
            .child(self.navigation_item(
                Tab::Traffic,
                "Traffic",
                &icons::PULSE,
                None,
                in_tab && self.tab == Tab::Traffic,
                ui,
            ));

        content.child(global)
    }

    /// The window's titlebar (`52pt`): `inset` clears the macOS window buttons at its leading edge.
    fn toolbar(&self, ui: &Ui, inset: f32, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let selected_name = self
            .directory()
            .map(|directory| directory.environment.name.clone())
            .unwrap_or_else(|| "No environments".into());
        let signed_in =
            self.tunnel_snapshot.connected && !self.tunnel_snapshot.github_login.is_empty();
        let choices = self
            .directories
            .iter()
            .map(|directory| {
                let id = directory.environment.id.clone();
                Choice::new(
                    directory.environment.name.clone(),
                    move |s: &mut Workspace| s.select_environment(id.clone()),
                )
                .checked(self.selected.as_deref() == Some(directory.environment.id.as_str()))
            })
            .collect();
        let mut logo = el()
            .key("app-icon")
            .size(24.0, 24.0)
            .radius(6.0)
            .shadow(1.0, 2.0, Color::BLACK.alpha(0.16))
            .a11y_hidden();
        if let Some(image) = &self.app_icon {
            logo = logo.pixels(image.pixels());
        }
        let mut toolbar = row()
            .key("toolbar")
            .w_full()
            .h(TOOLBAR_HEIGHT)
            .pl(if inset > 0.0 { inset + 12.0 } else { 18.0 })
            .pr(18.0)
            .gap(10.0)
            .window_drag()
            .center_y()
            .fill(p.toolbar)
            .child(logo)
            .child(font_text("scimtest", 13.5, SEMIBOLD, p.topbar_fg, ui))
            .child(el().grow(1.0))
            .child(font_text("Active environment", 12.0, MEDIUM, p.muted, ui))
            .child(
                dropdown(
                    self,
                    "environment-picker",
                    selected_name.clone(),
                    Some(200.0),
                    self.busy || self.directories.is_empty(),
                    choices,
                    ui,
                    layer,
                )
                .label(format!("Active environment: {selected_name}")),
            );
        if self.updates.show_pill() {
            toolbar = toolbar.child(self.updates.control(
                self.update_popover_open,
                self.busy,
                self.scim_running(),
                self.app_icon.as_ref(),
                ui,
                layer,
            ));
        }
        if signed_in {
            let login_label = format!("Signed in as @{}", self.tunnel_snapshot.github_login);
            toolbar = toolbar
                .child(
                    row()
                        .key("account-settings")
                        .role("button")
                        .label(login_label.clone())
                        .focusable(true)
                        .gap(5.0)
                        .px(6.0)
                        .py(4.0)
                        .radius(6.0)
                        .center_y()
                        .hover(p.fill_subtle)
                        .cursor(Cursor::Pointer)
                        .child(icon(&icons::GITHUB, 15.0).color(p.muted))
                        .child(font_text(login_label, 12.0, 400.0, p.muted, ui).a11y_hidden())
                        .on_press(|s: &mut Workspace| {
                            s.account_open = true;
                            s.message.clear();
                            s.failed = false;
                        }),
                )
                .child(
                    Button::new("Log out")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .disabled(self.busy || self.account_busy)
                        .on_press(|s: &mut Workspace| s.sign_out_account())
                        .build(k)
                        .key("sign-out"),
                );
        }
        toolbar
    }

    fn fault_banner(&self, ui: &Ui) -> Option<El> {
        let summary = self.directory().and_then(|_| self.armed_fault_summary())?;
        let p = ui.p;
        let k = &ui.k;
        Some(
            row()
                .key("fault-banner")
                .role("alert")
                .w_full()
                .mb(16.0)
                .px(14.0)
                .py(10.0)
                .gap(12.0)
                .center_y()
                .radius(11.0)
                .border(1.0, p.warn_border)
                .fill(p.warn_soft)
                .child(
                    row()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(badge_pill(
                            "Fault armed",
                            p.danger_soft,
                            p.danger,
                            Some(p.danger.alpha(0.30)),
                            ui,
                        ))
                        .child(
                            font_text(summary, 12.5, 400.0, p.strong, ui)
                                .grow(1.0)
                                .min_w(0.0)
                                .wrap(),
                        ),
                )
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(
                            Button::new("Fault Injection")
                                .variant(ButtonVariant::Neutral)
                                .control_size(ControlSize::Regular)
                                .disabled(self.busy)
                                .on_press(|s: &mut Workspace| s.show_tab(Tab::Resilience))
                                .build(k)
                                .key("fault-banner-configure"),
                        )
                        .child(
                            Button::new("Disarm")
                                .variant(ButtonVariant::Neutral)
                                .control_size(ControlSize::Regular)
                                .disabled(self.busy)
                                .on_press(|s: &mut Workspace| s.disarm_all_faults())
                                .build(k)
                                .key("fault-banner-disarm"),
                        ),
                ),
        )
    }

    fn flash_banner(&self, ui: &Ui) -> Option<El> {
        if self.is_in_shell_editor() {
            return None;
        }
        let (message, failed) = self.visible_flash()?;
        let p = ui.p;
        let (bg, fg, border) = if failed {
            (p.danger_soft, p.danger, p.danger.alpha(0.35))
        } else {
            (p.success_soft, p.success, p.success.alpha(0.35))
        };
        Some(
            row()
                .key("flash-banner")
                .role(if failed { "alert" } else { "status" })
                .live_region(if failed {
                    LiveRegion::Assertive
                } else {
                    LiveRegion::Polite
                })
                .w_full()
                .mb(14.0)
                .px(14.0)
                .py(9.0)
                .gap(10.0)
                .center_y()
                .radius(10.0)
                .border(1.0, border)
                .fill(bg)
                .child(
                    font_text(message, 13.0, MEDIUM, fg, ui)
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap(),
                )
                .child(
                    IconButton::new(&icons::CLOSE)
                        .variant(IconButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .label("Dismiss message")
                        .on_press(|s: &mut Workspace| s.dismiss_flash())
                        .build(&ui.k)
                        .key("flash-dismiss"),
                ),
        )
    }

    fn sync_errors_banner(&self, ui: &Ui) -> Option<El> {
        if self.active_panel().is_some() || !matches!(self.tab, Tab::Users | Tab::Groups) {
            return None;
        }
        let directory = self.directory()?;
        if !directory.environment.settings.scim_enabled {
            return None;
        }
        let mut items = Vec::new();
        for user in directory.projected_users() {
            if !user.last_error.is_empty() {
                let name = if user.fields.username.is_empty() {
                    user.fields.email
                } else {
                    user.fields.username
                };
                items.push(format!("User {name}: {}", user.last_error));
            }
        }
        for group in directory.projected_groups() {
            if !group.last_error.is_empty() {
                items.push(format!(
                    "Group {}: {}",
                    group.fields.display_name, group.last_error
                ));
            }
        }
        if items.is_empty() {
            return None;
        }
        let title = format!(
            "Sync error{} ({})",
            if items.len() == 1 { "" } else { "s" },
            items.len()
        );
        Some(inline_error("sync-errors", title, &items, ui).mb(14.0))
    }

    fn page_header(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let environment = self
            .directory()
            .map(|directory| directory.environment.name.clone())
            .unwrap_or_default();
        let (title, glyph, subtitle): (&str, &'static Icon, String) = match self.tab {
            Tab::Lifecycle => (
                "Lifecycle",
                &icons::LIFECYCLE,
                format!(
                    "Run joiner, mover, and leaver scenarios against {environment} and see what it did with each message."
                ),
            ),
            Tab::Users => (
                "Users",
                &icons::USER,
                self.directory()
                    .map(|directory| format!("Users in {}.", directory.environment.name))
                    .unwrap_or_else(|| "Create an environment before adding users.".into()),
            ),
            Tab::Groups => (
                "Groups",
                &icons::USERS,
                self.directory()
                    .map(|directory| format!("Groups in {}.", directory.environment.name))
                    .unwrap_or_else(|| "Create an environment before adding groups.".into()),
            ),
            Tab::Scim => (
                "SCIM provisioning",
                &icons::ENVIRONMENTS,
                "Provision directory changes, reconcile remote state, and inspect requests.".into(),
            ),
            Tab::Oidc => (
                "OIDC Inspector",
                &icons::ID_CARD,
                format!("Authorization, token, and userinfo activity for {environment}."),
            ),
            Tab::Saml => (
                "SAML Inspector",
                &icons::SAML_DOC,
                "Inspect assertions, exercise validation, and test single logout.".into(),
            ),
            Tab::Environments => (
                "Environments",
                &icons::ENVIRONMENTS,
                "Each environment is one app you are testing. Use Test sign-in to run a flow, Inspect flow to debug it, or Set up to find connection values.".into(),
            ),
            Tab::Resilience => (
                "Fault Injection",
                &icons::SHIELD,
                format!("Test how {environment} handles identity infrastructure failures."),
            ),
            Tab::Traffic => (
                "Traffic",
                &icons::PULSE,
                "Live OIDC and SAML request and response transcripts for debugging sign-in flows."
                    .into(),
            ),
        };
        page_header(title, subtitle, glyph, self.header_actions(ui, layer), ui)
    }

    fn header_actions(&self, ui: &Ui, _layer: &mut Vec<El>) -> El {
        let k = &ui.k;
        let p = ui.p;
        let no_environment = self.selected.is_none();
        let primary = |label: &'static str, disabled: bool, action: fn(&mut Workspace)| {
            Button::new(label)
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Large)
                .disabled(disabled)
                .on_press(action)
                .build(k)
                .key("add-entry")
        };
        match self.tab {
            Tab::Users => primary("+ Add user", self.busy || no_environment, |s| {
                s.edit_user(None)
            }),
            Tab::Groups => primary("+ Add group", self.busy || no_environment, |s| {
                s.edit_group(None)
            }),
            Tab::Environments => {
                primary("+ Add environment", self.busy, |s| s.edit_environment(None))
            }
            Tab::Oidc => row()
                .gap(8.0)
                .child(
                    Button::new("Test with built-in RP")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Large)
                        .disabled(self.busy || no_environment)
                        .on_press(|s: &mut Workspace| s.run_oidc())
                        .build(k)
                        .key("run-oidc"),
                )
                .child(
                    Button::new("Fault Injection")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Large)
                        .disabled(self.busy || no_environment)
                        .on_press(|s: &mut Workspace| {
                            s.tab = Tab::Resilience;
                            s.refresh_identity();
                        })
                        .build(k)
                        .key("open-faults"),
                ),
            Tab::Saml => primary("Run sign-in", self.busy || no_environment, |s| s.run_saml()),
            Tab::Scim => primary(
                "Sync changes",
                self.busy || self.scim_running() || no_environment,
                |s| s.scim_action("sync", None),
            ),
            Tab::Resilience => {
                let active = self.resilience_active();
                let mut actions = row().gap(8.0).center_y();
                if active {
                    actions = actions.child(
                        Button::new("Disarm scenario")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Large)
                            .disabled(self.busy)
                            .on_press(|s: &mut Workspace| s.disarm_resilience())
                            .build(k)
                            .key("add-entry"),
                    );
                }
                actions.child(if active {
                    status_pill("Scenario armed", p.accent, ui)
                } else {
                    status_pill("Healthy", p.success, ui)
                })
            }
            Tab::Traffic => {
                if self.traffic.snapshot.record {
                    status_pill("Recording", p.success, ui)
                } else {
                    status_pill("Not recording", p.muted, ui)
                }
            }
            Tab::Lifecycle => el(),
        }
    }

    fn page(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        match self.tab {
            Tab::Lifecycle => self.lifecycle_inspector(ui, layer),
            Tab::Resilience => self.resilience_inspector(ui, layer),
            Tab::Traffic => self.traffic_inspector(ui, layer),
            Tab::Scim => self.scim_inspector(ui, layer),
            Tab::Oidc => self.oidc_inspector(ui, layer),
            Tab::Saml => self.saml_inspector(ui, layer),
            Tab::Users | Tab::Groups | Tab::Environments => self.table(ui, layer),
        }
    }

    fn in_shell_panel(&self, panel: WorkspacePanel, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        match (&self.editor, panel) {
            (
                Some(Editor::Environment {
                    id,
                    name,
                    slug,
                    settings,
                }),
                WorkspacePanel::EnvironmentSetup,
            ) => {
                let title = if id.is_some() {
                    "Set up environment"
                } else {
                    "Add environment"
                };
                let lede = "The authentication and provisioning context used while testing.";
                let mut content = col().w_full().gap(18.0).padding(20.0).child(settings.body(
                    self,
                    name,
                    slug,
                    id.as_deref(),
                    ui,
                    layer,
                ));
                if self.failed && !self.message.is_empty() {
                    content = content.child(status_text("editor-error", &self.message, true, ui));
                }
                let footer = row()
                    .key("editor-footer")
                    .w_full()
                    .gap(8.0)
                    .pt(14.0)
                    .center_y()
                    .child(
                        Button::new("Cancel")
                            .variant(ButtonVariant::Ghost)
                            .disabled(self.busy)
                            .on_press(|s: &mut Workspace| s.close_panel())
                            .build(k)
                            .key("cancel"),
                    )
                    .child(el().grow(1.0))
                    .child(settings.nav(self, ui))
                    .child(
                        Button::new(if self.busy {
                            "Saving…"
                        } else {
                            "Save environment"
                        })
                        .variant(ButtonVariant::Contrast)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| s.save())
                        .build(k)
                        .key("save")
                        .default_button(),
                    );
                content = content.child(rule(p)).child(footer);
                let scroll = col()
                    .key("editor-content")
                    .w_full()
                    .shrink()
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(content)
                    .scroll_bar(k);
                workspace_panel(
                    "environment-setup-panel",
                    title,
                    lede,
                    None,
                    |s| s.close_panel(),
                    scroll,
                    ui,
                )
            }
            (Some(Editor::Tools { count, domain }), WorkspacePanel::BulkTools) => {
                let mut content = col()
                    .w_full()
                    .gap(18.0)
                    .padding(20.0)
                    .child(self.tools_body(count, domain, ui));
                if self.failed && !self.message.is_empty() {
                    content = content.child(status_text("editor-error", &self.message, true, ui));
                }
                let scroll = col()
                    .key("editor-content")
                    .w_full()
                    .shrink()
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(content)
                    .scroll_bar(k);
                workspace_panel(
                    "bulk-tools-panel",
                    "Bulk tools",
                    "Create or update many test users at once.",
                    None,
                    |s| s.close_panel(),
                    scroll,
                    ui,
                )
            }
            (
                Some(Editor::History {
                    noun,
                    name,
                    entries,
                    expanded,
                }),
                WorkspacePanel::ResourceHistory | WorkspacePanel::SyncTrace,
            ) => {
                let title = if noun.is_empty() {
                    name.clone()
                } else {
                    format!("{noun} History: {name}")
                };
                let scroll = col()
                    .key("editor-content")
                    .w_full()
                    .shrink()
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        col()
                            .w_full()
                            .padding(20.0)
                            .child(history_list(entries, expanded, ui)),
                    )
                    .scroll_bar(k);
                workspace_panel(
                    if noun.is_empty() {
                        "sync-trace-panel"
                    } else {
                        "resource-history-panel"
                    },
                    title,
                    "Newest first",
                    None,
                    |s| s.close_panel(),
                    scroll,
                    ui,
                )
            }
            (_, WorkspacePanel::OidcPlayground) => workspace_panel(
                "oidc-playground-panel",
                "OIDC Playground",
                "Exercise authorization code, token, and userinfo flows against this environment.",
                None,
                |s| s.close_panel(),
                col()
                    .w_full()
                    .padding(20.0)
                    .child(empty("Select a user on OIDC Inspector to run a flow.", ui)),
                ui,
            ),
            _ => workspace_panel(
                "workspace-panel",
                "Panel",
                "",
                None,
                |s| s.close_panel(),
                col()
                    .w_full()
                    .padding(20.0)
                    .child(empty("No data loaded for this panel yet.", ui)),
                ui,
            ),
        }
    }

    fn status_bar(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let idp_base = self
            .tunnel_snapshot
            .public_url
            .clone()
            .unwrap_or_else(|| self.api_url.clone());

        let mut bar = row()
            .key("status-bar")
            .w_full()
            .min_h(34.0)
            .px(24.0)
            .py(7.0)
            .gap(12.0)
            .center_y()
            .fill(p.toolbar)
            .child(
                row()
                    .gap(6.0)
                    .center_y()
                    .child(
                        el().size(8.0, 8.0)
                            .radius(4.0)
                            .fill(p.success)
                            .a11y_hidden(),
                    )
                    .child(font_text("scimtest", 12.0, SEMIBOLD, p.strong, ui)),
            );

        if let Some(directory) = self.directory() {
            let protocols = self.active_protocols_label();
            let mut env_row = row()
                .gap(6.0)
                .center_y()
                .child(font_text(
                    directory.environment.name.clone(),
                    12.0,
                    SEMIBOLD,
                    p.strong,
                    ui,
                ))
                .child(font_text("·", 12.0, 400.0, p.muted_2, ui));
            if protocols.is_empty() {
                env_row = env_row.child(
                    row()
                        .key("footer-configure-protocols")
                        .role("link")
                        .label("No protocols configured")
                        .focusable(true)
                        .cursor(Cursor::Pointer)
                        .child(font_text(
                            "No protocols configured",
                            12.0,
                            400.0,
                            p.accent,
                            ui,
                        ))
                        .on_press(|s: &mut Workspace| {
                            s.open_panel(WorkspacePanel::EnvironmentSetup);
                        }),
                );
            } else {
                env_row = env_row.child(font_text(protocols, 12.0, 400.0, p.muted, ui));
            }
            bar = bar.child(env_row);
        } else {
            bar = bar.child(font_text("No active environment", 12.0, 400.0, p.muted, ui));
        }

        if self.any_fault_armed() {
            bar = bar.child(
                row()
                    .key("footer-faults-armed")
                    .role("link")
                    .label("Faults: Armed")
                    .focusable(true)
                    .px(8.0)
                    .py(1.0)
                    .radius(999.0)
                    .fill(p.danger_soft)
                    .cursor(Cursor::Pointer)
                    .child(font_text("Faults: Armed", 11.5, SEMIBOLD, p.danger, ui))
                    .on_press(|s: &mut Workspace| s.show_tab(Tab::Resilience)),
            );
        }

        if let Some((label, kind)) = self.tunnel_footer_badge() {
            let (bg, fg) = match kind {
                "synced" => (p.success_soft, p.success),
                "pending" => (p.warn_soft, p.warn),
                _ => (p.danger_soft, p.danger),
            };
            bar = bar.child(
                row()
                    .key("footer-tunnel-status")
                    .role("button")
                    .label(label)
                    .focusable(true)
                    .px(8.0)
                    .py(1.0)
                    .radius(999.0)
                    .fill(bg)
                    .cursor(Cursor::Pointer)
                    .child(font_text(label, 11.5, SEMIBOLD, fg, ui))
                    .on_press(|s: &mut Workspace| s.open_idp()),
            );
        }

        bar = bar.child(
            status_text(
                "workspace-status",
                &self.message,
                self.failed && !self.message.is_empty(),
                ui,
            )
            .grow(1.0)
            .min_w(0.0),
        );

        let mut meta = row().gap(8.0).center_y();
        if let Some(directory) = self.directory()
            && directory.environment.settings.scim_enabled
            && !directory.environment.settings.scim_base_url.is_empty()
        {
            meta = meta
                .child(
                    row()
                        .gap(4.0)
                        .center_y()
                        .child(font_text("SCIM:", 12.0, 400.0, p.muted, ui))
                        .child(
                            text(directory.environment.settings.scim_base_url.clone())
                                .font(ui.mono(11.5, 400.0))
                                .color(p.muted),
                        ),
                )
                .child(font_text("·", 12.0, 400.0, p.muted_2, ui));
        }
        let copy_base = idp_base.clone();
        meta = meta
            .child(
                row()
                    .gap(4.0)
                    .center_y()
                    .child(font_text("IDP base:", 12.0, 400.0, p.muted, ui))
                    .child(text(idp_base).font(ui.mono(11.5, 400.0)).color(p.muted)),
            )
            .child(
                Button::new("Copy")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                        tx.copy(copy_base.clone());
                        s.message = "IDP base URL copied".into();
                        s.failed = false;
                    })
                    .build(k)
                    .key("copy-idp-base"),
            );

        bar.child(meta)
    }
}

fn history_list(entries: &[OperationLog], expanded: &BTreeSet<usize>, ui: &Ui) -> El {
    let p = ui.p;
    if entries.is_empty() {
        return empty("No SCIM operations recorded yet.", ui);
    }
    let mut list = col().key("history-entries").w_full().gap(10.0);
    for (index, entry) in entries.iter().enumerate() {
        let is_open = expanded.contains(&index);
        let ok = entry.err.is_empty();
        let mut item = col()
            .key(format!("history-entry-{index}"))
            .w_full()
            .padding(14.0)
            .gap(8.0)
            .radius(9.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .center_y()
                    .child(badge_pill(
                        if entry.method.is_empty() {
                            entry.operation.clone()
                        } else {
                            entry.method.clone()
                        },
                        if ok { p.success_soft } else { p.danger_soft },
                        if ok { p.success } else { p.danger },
                        None,
                        ui,
                    ))
                    .child(
                        text(if entry.path.is_empty() {
                            entry.summary.clone()
                        } else {
                            entry.path.clone()
                        })
                        .font(ui.mono(12.0, SEMIBOLD))
                        .color(p.strong)
                        .grow(1.0)
                        .min_w(0.0)
                        .truncate(),
                    )
                    .child(caption(entry.status.clone(), ui))
                    .child(caption(entry.created_at.clone(), ui))
                    .child(
                        Button::new(if is_open { "Hide" } else { "Details" })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| {
                                if let Some(Editor::History { expanded, .. }) = &mut s.editor
                                    && !expanded.remove(&index)
                                {
                                    expanded.insert(index);
                                }
                            })
                            .build(&ui.k)
                            .key(format!("history-toggle-{index}")),
                    ),
            );
        if !entry.summary.is_empty() && !entry.path.is_empty() {
            item = item.child(font_text(entry.summary.clone(), 12.5, 400.0, p.muted, ui).wrap());
        }
        if !entry.err.is_empty() {
            item = item.child(font_text(entry.err.clone(), 12.5, MEDIUM, p.danger, ui).wrap());
        }
        if is_open {
            if !entry.request_body.is_empty() {
                item = item.child(caption("Request body", ui)).child(code_block(
                    format!("history-req-{index}"),
                    entry.request_body.clone(),
                    ui,
                ));
            }
            if !entry.response_body.is_empty() {
                item = item.child(caption("Response body", ui)).child(code_block(
                    format!("history-resp-{index}"),
                    entry.response_body.clone(),
                    ui,
                ));
            }
        }
        list = list.child(item);
    }
    list
}

pub fn view(s: &Workspace, cx: &mut Cx<Workspace>) -> El {
    let ui = Ui::new(cx.system_dark());
    let p = ui.p;
    let mut layer = Vec::new();
    let inset = cx.titlebar_inset();
    let body = if s.account_locked() || s.account_open {
        s.account_screen(&ui, inset, &mut layer)
    } else {
        let mut page = col()
            .key("page")
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .min_h(0.0)
            .px(32.0)
            .pt(26.0)
            .pb(28.0);
        if let Some(banner) = s.fault_banner(&ui) {
            page = page.child(banner);
        }
        if let Some(flash) = s.flash_banner(&ui) {
            page = page.child(flash);
        }
        if let Some(errors) = s.sync_errors_banner(&ui) {
            page = page.child(errors);
        }
        if let Some(panel) = s.active_panel() {
            page = page.child(s.in_shell_panel(panel, &ui, &mut layer));
        } else {
            page = page
                .child(s.page_header(&ui, &mut layer))
                .child(s.page(&ui, &mut layer).grow(1.0).min_h(0.0));
        }

        col()
            .key("workspace")
            .w_full()
            .h_full()
            .fill(p.canvas)
            .child(s.toolbar(&ui, inset, &mut layer))
            .child(rule(p))
            .child(
                row()
                    .key("main")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .child(s.sidebar(&ui))
                    .child(vertical_rule(p))
                    .child(page),
            )
            .child(rule(p))
            .child(s.status_bar(&ui))
    };
    if !s.is_in_shell_editor() {
        s.editor(&ui, &mut layer);
    }
    s.discard_confirmation(&ui, &mut layer);
    rune_kit::root(body.font(ui.k.ty.ui).color(p.text), layer)
}
