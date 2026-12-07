use std::collections::BTreeSet;

use rune::{
    Color, ColorScheme, Cursor, Cx, El, Icon, LiveRegion, ScrollSpec, SystemMaterial, Tx, col, el,
    icon, row, text,
};
use rune_kit::{
    Button, ButtonVariant, ControlSize, Dialog, IconButton, IconButtonVariant, Menu, MenuItem,
    Placement, ScrollBar, Switch,
};
use scimtest_core::model::{Directory, OperationLog};

use super::{Editor, SidebarMode, Tab, Workspace, WorkspacePanel, phase4::AssuranceSubtab};
use crate::{
    icons,
    theme::{
        AppearancePreferences, BOLD, MEDIUM, Palette, SEMIBOLD, SurfaceStyle, ThemePreset, Ui,
    },
};

/// The toolbar doubles as the window's titlebar, so its height places the macOS window buttons.
pub(crate) const TOOLBAR_HEIGHT: f32 = 52.0;

/// Sidebar width matching `03b3360` (`grid-template-columns: 224px minmax(0, 1fr)`).
const SIDEBAR_WIDTH: f32 = 224.0;

fn hex(value: u32) -> Color {
    rune::color::hex(&format!("#{value:06x}")).unwrap_or(Color::BLACK)
}

fn chrome_overlay_tint(ui: &Ui) -> Option<Color> {
    match ui.surface {
        SurfaceStyle::Flat => None,
        SurfaceStyle::Glass => Some(if ui.tint_with_theme {
            ui.p.sidebar.alpha(if ui.dark { 0.36 } else { 0.44 })
        } else if ui.dark {
            Color::BLACK.alpha(0.24)
        } else {
            Color::WHITE.alpha(0.32)
        }),
        SurfaceStyle::Vibrancy => (ui.tint_with_theme && ui.theme != ThemePreset::Default)
            .then(|| ui.p.sidebar.alpha(if ui.dark { 0.24 } else { 0.30 })),
    }
}

fn system_material_for(surface: SurfaceStyle) -> Option<SystemMaterial> {
    match surface {
        SurfaceStyle::Flat => None,
        SurfaceStyle::Vibrancy => Some(SystemMaterial::Sidebar),
        SurfaceStyle::Glass => Some(SystemMaterial::Glass),
    }
}

fn wallpaper_tile(content: El) -> El {
    el().size(84.0, 58.0)
        .radius(10.0)
        .continuous_corners()
        .clip_rounded(10.0)
        .linear_gradient(
            std::f32::consts::PI * 0.78,
            [
                (0.0, hex(0x29a4ff)),
                (0.52, hex(0x0974f1)),
                (1.0, hex(0x0048b8)),
            ],
        )
        .child(
            el().absolute(-18.0, -14.0)
                .size(72.0, 86.0)
                .rotate(-0.42)
                .linear_gradient(
                    std::f32::consts::PI * 0.65,
                    [
                        (0.0, Color::WHITE.alpha(0.24)),
                        (1.0, hex(0x4fc3ff).alpha(0.0)),
                    ],
                )
                .a11y_hidden(),
        )
        .child(
            el().absolute(36.0, 6.0)
                .size(64.0, 74.0)
                .rotate(0.36)
                .linear_gradient(
                    std::f32::consts::PI * 0.85,
                    [
                        (0.0, hex(0x70d6ff).alpha(0.22)),
                        (1.0, Color::BLACK.alpha(0.16)),
                    ],
                )
                .a11y_hidden(),
        )
        .child(el().w_full().h_full().center().child(content))
}

fn thumbnail_option(
    key: &str,
    label: &str,
    selected: bool,
    tile: El,
    on_press: impl Fn(&mut Workspace, &mut Tx) + 'static,
    ui: &Ui,
) -> El {
    let p = ui.p;
    col()
        .key(key.to_owned())
        .role("radio")
        .label(label.to_owned())
        .focusable(true)
        .cursor(Cursor::Pointer)
        .items_center()
        .gap(6.0)
        .on_press_tx(on_press)
        .child(
            el().padding(2.0)
                .radius(12.0)
                .continuous_corners()
                .border(
                    2.0,
                    if selected {
                        p.strong
                    } else {
                        Color::TRANSPARENT
                    },
                )
                .child(tile),
        )
        .child(
            font_text(
                label,
                12.0,
                if selected { SEMIBOLD } else { 400.0 },
                if selected { p.strong } else { p.muted },
                ui,
            )
            .a11y_hidden(),
        )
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

struct ContextRowSpec {
    key: String,
    role: &'static str,
    label: String,
    badge: Option<El>,
    selected: bool,
}

fn context_row(
    spec: ContextRowSpec,
    disabled: bool,
    action: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let mut item = row()
        .key(spec.key)
        .role(spec.role)
        .label(spec.label.clone())
        .checked(spec.selected)
        .focusable(!disabled)
        .disabled(disabled)
        .w_full()
        .min_h(30.0)
        .px(9.0)
        .py(5.0)
        .gap(6.0)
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
            font_text(
                spec.label,
                13.0,
                if spec.selected { SEMIBOLD } else { 400.0 },
                if spec.selected { p.strong } else { p.text },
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

struct RailButtonSpec {
    key: &'static str,
    role: &'static str,
    tooltip: String,
    glyph: &'static Icon,
    active: bool,
    status_dot: Option<Color>,
}

fn rail_button(
    spec: RailButtonSpec,
    disabled: bool,
    action: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let mut item =
        el().key(spec.key)
            .role(spec.role)
            .label(spec.tooltip.clone())
            .help(spec.tooltip)
            .checked(spec.active)
            .focusable(!disabled)
            .disabled(disabled)
            .size(32.0, 32.0)
            .radius(7.0)
            .fill(if spec.active {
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
                el().w_full().h_full().center().child(
                    icon(spec.glyph, 16.0).color(if spec.active { p.accent } else { p.muted }),
                ),
            );
    if let Some(dot_color) = spec.status_dot {
        item = item.child(
            el().absolute(22.0, 3.0)
                .size(7.0, 7.0)
                .radius(3.5)
                .border(1.5, p.sidebar)
                .fill(dot_color)
                .a11y_hidden(),
        );
    }
    if !spec.active && !disabled {
        item = item.hover(p.fill_subtle);
    }
    if disabled {
        item.dim(0.5)
    } else {
        item.on_press(action)
    }
}

struct SidebarContext {
    active_panel: Option<WorkspacePanel>,
    settings_open: bool,
    tools_open: bool,
    in_tab: bool,
    dir_counts: Option<(usize, usize, usize, usize)>,
    armed: bool,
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
    fn context_nav_item(
        &self,
        tab: Tab,
        label: &'static str,
        badge: Option<El>,
        selected: bool,
        ui: &Ui,
    ) -> El {
        context_row(
            ContextRowSpec {
                key: format!("nav-{label}"),
                role: "tab",
                label: label.to_owned(),
                badge,
                selected,
            },
            self.busy,
            move |s: &mut Workspace| s.show_tab(tab),
            ui,
        )
    }

    fn sidebar(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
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
        let agent_bridge_active = in_tab && self.tab == Tab::AgentBridge;
        let env_selected = (in_tab && self.tab == Tab::Environments)
            || (settings_open && self.directory().is_none());
        let utility_active = agent_bridge_active || self.settings_open;

        let dir_counts = self.directory().map(directory_counts);
        let dir_dot = dir_counts
            .is_some_and(|(_, dirty_users, _, dirty_groups)| dirty_users + dirty_groups > 0)
            .then_some(p.warn);
        let proto_dot =
            (self.mock_scim.config.enabled || self.ldap_ui.status.running).then_some(p.success);
        let armed = self.any_fault_armed();
        let debug_dot = if armed {
            Some(p.danger)
        } else if !self.breakpoints.snapshot.paused.is_empty() || self.breakpoints.snapshot.enabled
        {
            Some(p.warn)
        } else {
            None
        };
        let tunnel_dot = self.tunnel_footer_badge().map(|(_, kind)| match kind {
            "synced" => p.success,
            "pending" => p.warn,
            _ => p.danger,
        });
        let agent_dot = self.agent_bridge.snapshot.read_only_lock.then_some(p.warn);

        let rail_tint = Color::BLACK.alpha(if ui.dark { 0.16 } else { 0.035 });
        let rail = col()
            .key("sidebar-rail")
            .w(44.0)
            .h_full()
            .py(10.0)
            .items_center()
            .fill(rail_tint)
            .child(
                col()
                    .gap(4.0)
                    .items_center()
                    .child(rail_button(
                        RailButtonSpec {
                            key: "rail-directory",
                            role: "tab",
                            tooltip: "Directory".into(),
                            glyph: &icons::USERS,
                            active: !utility_active && self.sidebar_mode == SidebarMode::Directory,
                            status_dot: dir_dot,
                        },
                        self.busy,
                        |s: &mut Workspace| s.select_sidebar_mode(SidebarMode::Directory),
                        ui,
                    ))
                    .child(rail_button(
                        RailButtonSpec {
                            key: "rail-protocols",
                            role: "tab",
                            tooltip: if proto_dot.is_some() {
                                "Protocols · Live"
                            } else {
                                "Protocols"
                            }
                            .into(),
                            glyph: &icons::LAYERS,
                            active: !utility_active && self.sidebar_mode == SidebarMode::Protocols,
                            status_dot: proto_dot,
                        },
                        self.busy,
                        |s: &mut Workspace| s.select_sidebar_mode(SidebarMode::Protocols),
                        ui,
                    ))
                    .child(rail_button(
                        RailButtonSpec {
                            key: "rail-debug",
                            role: "tab",
                            tooltip: if armed {
                                "Debug & Faults · Armed"
                            } else if debug_dot.is_some() {
                                "Debug & Faults · Breakpoints"
                            } else {
                                "Debug & Faults"
                            }
                            .into(),
                            glyph: &icons::SHIELD,
                            active: !utility_active && self.sidebar_mode == SidebarMode::Debug,
                            status_dot: debug_dot,
                        },
                        self.busy,
                        |s: &mut Workspace| s.select_sidebar_mode(SidebarMode::Debug),
                        ui,
                    ))
                    .child(rail_button(
                        RailButtonSpec {
                            key: "rail-assurance",
                            role: "tab",
                            tooltip: "Assurance".into(),
                            glyph: &icons::CHECK_SHIELD,
                            active: !utility_active && self.sidebar_mode == SidebarMode::Assurance,
                            status_dot: None,
                        },
                        self.busy,
                        |s: &mut Workspace| s.select_sidebar_mode(SidebarMode::Assurance),
                        ui,
                    )),
            )
            .child(el().grow(1.0))
            .child(
                col()
                    .gap(4.0)
                    .items_center()
                    .child(el().w(22.0).h(1.0).my(4.0).fill(p.line_soft).a11y_hidden())
                    .child(rail_button(
                        RailButtonSpec {
                            key: "nav-Environments",
                            role: "tab",
                            tooltip: format!("Environments ({})", self.directories.len()),
                            glyph: &icons::ENVIRONMENTS,
                            active: !utility_active && env_selected,
                            status_dot: None,
                        },
                        self.busy,
                        |s: &mut Workspace| s.select_sidebar_mode(SidebarMode::Environments),
                        ui,
                    ))
                    .child(rail_button(
                        RailButtonSpec {
                            key: "idp-tunnel",
                            role: "button",
                            tooltip: self
                                .tunnel_footer_badge()
                                .map(|(label, _)| label)
                                .unwrap_or("IDP & Tunnel")
                                .into(),
                            glyph: &icons::GLOBE,
                            active: false,
                            status_dot: tunnel_dot,
                        },
                        self.busy,
                        |s: &mut Workspace| s.open_idp(),
                        ui,
                    ))
                    .child(rail_button(
                        RailButtonSpec {
                            key: "nav-Agent Bridge",
                            role: "tab",
                            tooltip: if self.agent_bridge.snapshot.read_only_lock {
                                "Agent Bridge · Locked"
                            } else {
                                "Agent Bridge"
                            }
                            .into(),
                            glyph: &icons::ROBOT,
                            active: agent_bridge_active,
                            status_dot: agent_dot,
                        },
                        self.busy,
                        |s: &mut Workspace| s.show_tab(Tab::AgentBridge),
                        ui,
                    ))
                    .child(rail_button(
                        RailButtonSpec {
                            key: "settings",
                            role: "button",
                            tooltip: "Settings".into(),
                            glyph: &icons::SETTINGS,
                            active: self.settings_open,
                            status_dot: None,
                        },
                        self.busy,
                        |s: &mut Workspace| s.open_settings(),
                        ui,
                    )),
            );

        let pane_title = match self.sidebar_mode {
            SidebarMode::Directory => "Directory",
            SidebarMode::Protocols => "Protocols",
            SidebarMode::Debug => "Debug & Faults",
            SidebarMode::Assurance => "Assurance",
            SidebarMode::Environments => "Environments",
        };
        let mut pane_head = row().w_full().px(10.0).py(10.0).gap(6.0).center_y().child(
            font_text(pane_title, 12.0, SEMIBOLD, p.strong, ui)
                .grow(1.0)
                .truncate(),
        );
        if self.sidebar_mode == SidebarMode::Environments {
            pane_head = pane_head.child(sidebar_count_badge(
                self.directories.len(),
                0,
                env_selected,
                ui,
            ));
        } else if let Some(directory) = self.directory() {
            pane_head = pane_head.child(
                font_text(
                    directory.environment.name.clone(),
                    10.5,
                    SEMIBOLD,
                    p.muted,
                    ui,
                )
                .px(6.0)
                .py(1.0)
                .radius(999.0)
                .fill(p.fill_subtle)
                .max_w(72.0)
                .truncate(),
            );
        }

        let shortcut_label = if cfg!(target_os = "macos") {
            "⌘K"
        } else {
            "Ctrl+K"
        };
        let mut palette_hint = row()
            .key("sidebar-command-palette")
            .role("button")
            .label(format!("Jump anywhere ({shortcut_label})"))
            .focusable(!self.busy)
            .disabled(self.busy)
            .w_full()
            .px(10.0)
            .py(8.0)
            .gap(6.0)
            .center_y()
            .fill(rail_tint)
            .cursor(if self.busy {
                Cursor::Default
            } else {
                Cursor::Pointer
            })
            .child(
                font_text("Jump anywhere", 11.5, 400.0, p.muted, ui)
                    .grow(1.0)
                    .truncate(),
            )
            .child(
                text(shortcut_label)
                    .font(ui.mono(10.5, MEDIUM))
                    .color(p.muted)
                    .px(5.0)
                    .py(1.0)
                    .radius(4.0)
                    .border(1.0, p.line)
                    .fill(p.fill_subtle),
            );
        if self.busy {
            palette_hint = palette_hint.dim(0.5);
        } else {
            palette_hint = palette_hint
                .hover(p.fill_subtle)
                .on_press(|s: &mut Workspace| s.open_palette());
        }

        let ctx = SidebarContext {
            active_panel,
            settings_open,
            tools_open,
            in_tab,
            dir_counts,
            armed,
        };
        let pane = col()
            .key("sidebar-pane")
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .min_h(0.0)
            .child(pane_head)
            .child(rule(p))
            .child(
                col()
                    .role("tablist")
                    .label("Pages")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .px(6.0)
                    .py(8.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(self.sidebar_context_list(&ctx, ui))
                    .scroll_bar(&ui.k),
            )
            .child(rule(p))
            .child(palette_hint);

        let mut inner = col().w_full().grow(1.0).min_h(0.0).child(
            row()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .child(rail)
                .child(el().w(1.0).h_full().fill(p.line_soft).a11y_hidden())
                .child(pane),
        );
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

    fn sidebar_context_list(&self, ctx: &SidebarContext, ui: &Ui) -> El {
        let p = ui.p;
        let mut list = col().w_full().gap(2.0);
        let directory = self.directory();
        let active_panel = ctx.active_panel;
        let settings_open = ctx.settings_open;
        let tools_open = ctx.tools_open;
        let in_tab = ctx.in_tab;
        let dir_counts = ctx.dir_counts;
        let armed = ctx.armed;
        match self.sidebar_mode {
            SidebarMode::Directory => {
                if let Some((users, dirty_users, groups, dirty_groups)) = dir_counts {
                    list = list
                        .child(self.context_nav_item(
                            Tab::Users,
                            "Users",
                            Some(sidebar_count_badge(
                                users,
                                dirty_users,
                                in_tab && self.tab == Tab::Users,
                                ui,
                            )),
                            in_tab && self.tab == Tab::Users,
                            ui,
                        ))
                        .child(self.context_nav_item(
                            Tab::Groups,
                            "Groups",
                            Some(sidebar_count_badge(
                                groups,
                                dirty_groups,
                                in_tab && self.tab == Tab::Groups,
                                ui,
                            )),
                            in_tab && self.tab == Tab::Groups,
                            ui,
                        ))
                        .child(self.context_nav_item(
                            Tab::Lifecycle,
                            "Lifecycle",
                            None,
                            in_tab && self.tab == Tab::Lifecycle,
                            ui,
                        ))
                        .child(el().w_full().h(1.0).my(4.0).fill(p.line_soft).a11y_hidden())
                        .child(context_row(
                            ContextRowSpec {
                                key: "bulk-tools".into(),
                                role: "button",
                                label: "Bulk tools".into(),
                                badge: None,
                                selected: tools_open,
                            },
                            self.busy,
                            |s: &mut Workspace| s.open_panel(WorkspacePanel::BulkTools),
                            ui,
                        ))
                        .child(context_row(
                            ContextRowSpec {
                                key: "environment-settings".into(),
                                role: "button",
                                label: "Set up environment".into(),
                                badge: None,
                                selected: settings_open,
                            },
                            self.busy,
                            |s: &mut Workspace| s.open_panel(WorkspacePanel::EnvironmentSetup),
                            ui,
                        ));
                } else {
                    list = list.child(context_row(
                        ContextRowSpec {
                            key: "environment-settings".into(),
                            role: "button",
                            label: "Set up environment".into(),
                            badge: None,
                            selected: settings_open,
                        },
                        self.busy,
                        |s: &mut Workspace| s.open_panel(WorkspacePanel::EnvironmentSetup),
                        ui,
                    ));
                }
            }
            SidebarMode::Protocols => {
                if directory.is_some_and(|d| d.environment.settings.supports_oidc()) {
                    let selected = (in_tab && self.tab == Tab::Oidc)
                        || active_panel == Some(WorkspacePanel::OidcPlayground);
                    list = list.child(self.context_nav_item(
                        Tab::Oidc,
                        "OIDC Inspector",
                        None,
                        selected,
                        ui,
                    ));
                }
                if directory.is_some_and(|d| d.environment.settings.supports_saml()) {
                    list = list.child(self.context_nav_item(
                        Tab::Saml,
                        "SAML Inspector",
                        None,
                        in_tab && self.tab == Tab::Saml,
                        ui,
                    ));
                }
                list = list.child(self.context_nav_item(
                    Tab::Protocols,
                    "Modern Auth",
                    None,
                    in_tab && self.tab == Tab::Protocols,
                    ui,
                ));
                if directory.is_some() {
                    list = list
                        .child(
                            self.context_nav_item(
                                Tab::MockScim,
                                "Mock SCIM",
                                self.mock_scim.config.enabled.then(|| {
                                    badge_pill("Live", p.success_soft, p.success, None, ui)
                                }),
                                in_tab && self.tab == Tab::MockScim,
                                ui,
                            ),
                        )
                        .child(
                            self.context_nav_item(
                                Tab::Ldap,
                                "LDAP Facade",
                                self.ldap_ui.status.running.then(|| {
                                    badge_pill("Live", p.success_soft, p.success, None, ui)
                                }),
                                in_tab && self.tab == Tab::Ldap,
                                ui,
                            ),
                        );
                }
                list = list.child(self.context_nav_item(
                    Tab::ReverseRp,
                    "Reverse RP / SP",
                    None,
                    in_tab && self.tab == Tab::ReverseRp,
                    ui,
                ));
            }
            SidebarMode::Debug => {
                list = list.child(self.context_nav_item(
                    Tab::Traffic,
                    "Traffic",
                    None,
                    in_tab && self.tab == Tab::Traffic,
                    ui,
                ));
                if directory.is_some_and(|d| {
                    d.environment.settings.supports_oidc() || d.environment.settings.supports_saml()
                }) {
                    let armed_badge = armed.then(|| {
                        badge_pill(
                            "Armed",
                            p.danger_soft,
                            p.danger,
                            Some(p.danger.alpha(0.30)),
                            ui,
                        )
                    });
                    list = list.child(self.context_nav_item(
                        Tab::Resilience,
                        "Fault Injection",
                        armed_badge,
                        in_tab && self.tab == Tab::Resilience,
                        ui,
                    ));
                }
                let bp_badge = if !self.breakpoints.snapshot.paused.is_empty() {
                    Some(badge_pill(
                        format!("{}", self.breakpoints.snapshot.paused.len()),
                        p.warn,
                        p.canvas,
                        None,
                        ui,
                    ))
                } else if self.breakpoints.snapshot.enabled {
                    Some(badge_pill("Armed", p.warn_soft, p.warn, None, ui))
                } else {
                    None
                };
                list = list
                    .child(self.context_nav_item(
                        Tab::Breakpoints,
                        "Breakpoints",
                        bp_badge,
                        in_tab && self.tab == Tab::Breakpoints,
                        ui,
                    ))
                    .child(self.context_nav_item(
                        Tab::Lab,
                        "Inspector & Lab",
                        None,
                        in_tab && self.tab == Tab::Lab,
                        ui,
                    ));
            }
            SidebarMode::Assurance => {
                let items = [
                    ("Conformance", AssuranceSubtab::Conformance),
                    ("42-Probe Gauntlet", AssuranceSubtab::Gauntlet),
                    (".scimtest Projects", AssuranceSubtab::Projects),
                ];
                for (label, subtab) in items {
                    let selected =
                        in_tab && self.tab == Tab::Assurance && self.assurance.subtab == subtab;
                    list = list.child(context_row(
                        ContextRowSpec {
                            key: format!("nav-{label}"),
                            role: "tab",
                            label: label.into(),
                            badge: None,
                            selected,
                        },
                        self.busy,
                        move |s: &mut Workspace| {
                            s.assurance.subtab = subtab;
                            s.show_tab(Tab::Assurance);
                        },
                        ui,
                    ));
                }
            }
            SidebarMode::Environments => {
                for dir in &self.directories {
                    let id = dir.environment.id.clone();
                    let active = self.selected.as_deref() == Some(id.as_str());
                    list = list.child(context_row(
                        ContextRowSpec {
                            key: format!("sidebar-env-{id}"),
                            role: "button",
                            label: dir.environment.name.clone(),
                            badge: active
                                .then(|| badge_pill("Active", p.success_soft, p.success, None, ui)),
                            selected: active,
                        },
                        self.busy,
                        move |s: &mut Workspace| s.select_environment(id.clone()),
                        ui,
                    ));
                }
            }
        }
        list
    }

    /// Primary application menu button shown in the toolbar on platforms without a native menu bar.
    pub(super) fn app_menu_button(&self, in_workspace: bool, ui: &Ui, layer: &mut Vec<El>) -> El {
        const APP_MENU_KEY: &str = "app-menu";
        let open = self.open_menu.as_deref() == Some(APP_MENU_KEY);
        let trigger = IconButton::new(&icons::MENU)
            .variant(IconButtonVariant::Ghost)
            .control_size(ControlSize::Regular)
            .label("Menu")
            .expanded(open)
            .on_press(|s: &mut Workspace| {
                s.update_popover_open = false;
                s.open_menu = if s.open_menu.as_deref() == Some(APP_MENU_KEY) {
                    None
                } else {
                    Some(APP_MENU_KEY.to_owned())
                };
            })
            .build(&ui.k)
            .key(APP_MENU_KEY);
        let mut menu = Menu::new("app-menu-popup")
            .label("Application menu")
            .trigger(trigger)
            .open(open)
            .placement(Placement::BottomEnd)
            .min_width(220.0)
            .on_close(|s: &mut Workspace| s.open_menu = None);
        if in_workspace {
            menu = menu
                .item(
                    MenuItem::new("Refresh")
                        .key("app-menu-refresh")
                        .shortcut("Ctrl+R")
                        .disabled(self.busy)
                        .on_select(|s: &mut Workspace| {
                            s.open_menu = None;
                            s.refresh();
                        }),
                )
                .item(
                    MenuItem::new("Command Palette…")
                        .key("app-menu-palette")
                        .shortcut("Ctrl+K")
                        .on_select(|s: &mut Workspace| {
                            s.open_menu = None;
                            s.open_palette();
                        }),
                )
                .item(
                    MenuItem::new("Search Directory")
                        .key("app-menu-search")
                        .shortcut("Ctrl+F")
                        .disabled(self.busy)
                        .on_select(|s: &mut Workspace| {
                            s.open_menu = None;
                            s.focus_search();
                        }),
                )
                .separator()
                .item(
                    MenuItem::new("Settings…")
                        .key("app-menu-settings")
                        .shortcut("Ctrl+,")
                        .disabled(self.busy)
                        .on_select(|s: &mut Workspace| {
                            s.open_menu = None;
                            s.open_settings();
                        }),
                )
                .separator();
        }
        if self.updates.available() {
            menu = menu.item(
                MenuItem::new(self.updates.menu_label())
                    .key("app-menu-update")
                    .disabled(self.busy)
                    .on_select(|s: &mut Workspace| {
                        s.open_menu = None;
                        s.update_action();
                    }),
            );
        }
        menu.item(
            MenuItem::new("What's New in scimtest")
                .key("app-menu-release-notes")
                .on_select_tx(|s: &mut Workspace, tx: &mut Tx| {
                    s.open_menu = None;
                    crate::menus::show_release_notes(s, tx);
                }),
        )
        .item(
            MenuItem::new("scimtest Help")
                .key("app-menu-help")
                .shortcut("Ctrl+Shift+/")
                .on_select_tx(|s: &mut Workspace, tx: &mut Tx| {
                    s.open_menu = None;
                    crate::menus::open_help(s, tx);
                }),
        )
        .item(
            MenuItem::new("About scimtest")
                .key("app-menu-about")
                .on_select_tx(|s: &mut Workspace, tx: &mut Tx| {
                    s.open_menu = None;
                    crate::menus::show_about(s, tx);
                }),
        )
        .separator()
        .item(
            MenuItem::new("Quit scimtest")
                .key("app-menu-quit")
                .shortcut("Ctrl+Q")
                .on_select_tx(|s: &mut Workspace, tx: &mut Tx| {
                    s.open_menu = None;
                    tx.quit();
                }),
        )
        .build(&ui.k, layer)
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
        let mut toolbar_row = row()
            .w_full()
            .pl(if inset > 0.0 { inset + 12.0 } else { 18.0 })
            .pr(18.0)
            .gap(10.0)
            .window_drag()
            .center_y()
            .child(logo)
            .child(font_text("scimtest", 13.5, SEMIBOLD, p.topbar_fg, ui))
            .child(el().grow(1.0))
            .child(
                Button::new(if cfg!(target_os = "macos") {
                    "Command Palette  ⌘K"
                } else {
                    "Command Palette  Ctrl+K"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut Workspace| s.open_palette())
                .build(k)
                .key("command-palette-trigger"),
            )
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
        if signed_in {
            let login_label = format!("Signed in as @{}", self.tunnel_snapshot.github_login);
            toolbar_row = toolbar_row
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
        if !cfg!(target_os = "macos") {
            toolbar_row = toolbar_row.child(self.app_menu_button(true, ui, layer));
        }
        if let Some(material) = system_material_for(ui.surface) {
            let mut inner = col()
                .w_full()
                .h_full()
                .window_drag()
                .child(toolbar_row.h(TOOLBAR_HEIGHT - 1.0))
                .child(rule(p));
            if let Some(tint) = chrome_overlay_tint(ui) {
                inner = inner.fill(tint);
            }
            col()
                .key("toolbar")
                .w_full()
                .h(TOOLBAR_HEIGHT)
                .window_drag()
                .fill(p.toolbar)
                .system_material(material)
                .child(inner)
        } else {
            toolbar_row.key("toolbar").h(TOOLBAR_HEIGHT).fill(p.toolbar)
        }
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
                "Live OIDC, SAML, and SCIM request and response transcripts for debugging flows."
                    .into(),
            ),
            Tab::Lab => (
                "Inspector & Lab",
                &icons::FLASK,
                "Air-gapped JWT/SAML/X.509 decoder, semantic diff, clone-and-tamper re-signer, and local PKI."
                    .into(),
            ),
            Tab::Breakpoints => (
                "Live Breakpoints",
                &icons::PAUSE_CIRCLE,
                "Pause live OIDC, SAML, and Inbound Mock SCIM responses to inspect, mutate, or abort them in-flight."
                    .into(),
            ),
            Tab::MockScim => (
                "Mock SCIM 2.0 Server",
                &icons::SERVER,
                format!("Inbound SCIM 2.0 receiver backed live by {environment}'s SQLite directory, with quirk & chaos presets."),
            ),
            Tab::ReverseRp => (
                "Reverse OIDC RP & SAML SP",
                &icons::ARROWS_REVERSE,
                "Test external IdPs (Okta, Entra, Auth0, Keycloak, or local self-loop), auto-dissect responses, and clone local twins."
                    .into(),
            ),
            Tab::Protocols => (
                "Modern Auth",
                &icons::LAYERS,
                format!("MCP OAuth & CIMD, Device Flow Verification, RFC 8693 Token Exchange & DPoP, and SSF/CAEP for {environment}."),
            ),
            Tab::Ldap => (
                "Read-Only LDAPv3 Facade",
                &icons::TREE_BRANCH,
                format!("Localhost-only (127.0.0.1) LDAPv3 server projecting {environment}'s live SQLite users & groups."),
            ),
            Tab::Assurance => (
                "Conformance & Security Gauntlet",
                &icons::CHECK_SHIELD,
                "Automated SCIM/OIDC conformance suites, 42-probe Red-Team Gauntlet, Ed25519-attested exports, and .scimtest Git bundles."
                    .into(),
            ),
            Tab::AgentBridge => (
                "Local Agent MCP Bridge",
                &icons::ROBOT,
                "Curated 14-tool localhost MCP server (POST /mcp) with live activity log and 1-click Read-Only Lock."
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
                            s.show_tab(Tab::Resilience);
                        })
                        .build(k)
                        .key("open-faults"),
                ),
            Tab::Saml => primary("Run sign-in", self.busy || no_environment, |s| s.run_saml()),
            Tab::Resilience => {
                if self.resilience_active() {
                    Button::new("Disarm scenario")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Large)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| s.disarm_resilience())
                        .build(k)
                        .key("add-entry")
                } else {
                    el()
                }
            }
            Tab::Traffic => {
                if self.traffic.snapshot.record {
                    status_pill("Recording", p.success, ui)
                } else {
                    status_pill("Not recording", p.muted, ui)
                }
            }
            Tab::Lifecycle
            | Tab::Lab
            | Tab::Breakpoints
            | Tab::MockScim
            | Tab::ReverseRp
            | Tab::Protocols
            | Tab::Ldap
            | Tab::Assurance
            | Tab::AgentBridge => el(),
        }
    }

    fn page(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        match self.tab {
            Tab::Lifecycle => self.lifecycle_inspector(ui, layer),
            Tab::Resilience => self.resilience_inspector(ui, layer),
            Tab::Traffic => self.traffic_inspector(ui, layer),
            Tab::Oidc => self.oidc_inspector(ui, layer),
            Tab::Saml => self.saml_inspector(ui, layer),
            Tab::Lab => self.lab_inspector(ui, layer),
            Tab::Breakpoints => self.breakpoints_page(ui),
            Tab::MockScim => self.mock_scim_page(ui, layer),
            Tab::ReverseRp => self.reverse_rp_page(ui, layer),
            Tab::Protocols => self.protocols_page(ui, layer),
            Tab::Ldap => self.ldap_page(ui),
            Tab::Assurance => self.assurance_page(ui, layer),
            Tab::AgentBridge => self.agent_bridge_page(ui),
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
                WorkspacePanel::ResourceHistory,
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
                    "resource-history-panel",
                    title,
                    "Newest first",
                    None,
                    |s| s.close_panel(),
                    scroll,
                    ui,
                )
            }
            (_, WorkspacePanel::SyncTrace) => {
                let env_name = self
                    .directory()
                    .map(|directory| directory.environment.name.clone())
                    .unwrap_or_default();
                workspace_panel(
                    "sync-trace-panel",
                    "Last sync trace",
                    env_name,
                    None,
                    |s| s.close_panel(),
                    self.sync_trace_panel(ui),
                    ui,
                )
            }
            (_, WorkspacePanel::OidcPlayground) => self.oidc_playground_panel(ui, layer),
            (_, WorkspacePanel::ProtocolDocument) => self.protocol_document_panel(ui),
            (_, WorkspacePanel::ScimImportDiff) => self.scim_import_diff_panel(ui),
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
        let idp_base = self.effective_base_url();

        let mut bar = row()
            .w_full()
            .min_h(if ui.surface == SurfaceStyle::Flat {
                34.0
            } else {
                33.0
            })
            .px(24.0)
            .py(7.0)
            .gap(12.0)
            .center_y()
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

        let bar = bar.child(meta);
        if let Some(material) = system_material_for(ui.surface) {
            let mut inner = col().w_full().child(rule(p)).child(bar);
            if let Some(tint) = chrome_overlay_tint(ui) {
                inner = inner.fill(tint);
            }
            col()
                .key("status-bar")
                .w_full()
                .fill(p.toolbar)
                .system_material(material)
                .child(inner)
        } else {
            bar.key("status-bar").fill(p.toolbar)
        }
    }

    fn settings_dialog(&self, ui: &Ui, layer: &mut Vec<El>) {
        let p = ui.p;
        let k = &ui.k;

        let scheme_row = row()
            .role("radiogroup")
            .label("Color scheme")
            .gap(10.0)
            .child(thumbnail_option(
                "settings-scheme-auto",
                "Auto",
                self.color_scheme == ColorScheme::System,
                wallpaper_tile(icon(&icons::PREVIEW_AUTO, 54.0).a11y_hidden()),
                |s, tx| s.set_color_scheme(ColorScheme::System, tx),
                ui,
            ))
            .child(thumbnail_option(
                "settings-scheme-light",
                "Light",
                self.color_scheme == ColorScheme::Light,
                wallpaper_tile(icon(&icons::PREVIEW_LIGHT, 54.0).a11y_hidden()),
                |s, tx| s.set_color_scheme(ColorScheme::Light, tx),
                ui,
            ))
            .child(thumbnail_option(
                "settings-scheme-dark",
                "Dark",
                self.color_scheme == ColorScheme::Dark,
                wallpaper_tile(icon(&icons::PREVIEW_DARK, 54.0).a11y_hidden()),
                |s, tx| s.set_color_scheme(ColorScheme::Dark, tx),
                ui,
            ));

        let surface_row = row()
            .role("radiogroup")
            .label("Interface style")
            .gap(10.0)
            .child(thumbnail_option(
                "settings-surface-classic",
                "Classic",
                self.surface_style == SurfaceStyle::Flat,
                wallpaper_tile(el().size(30.0, 30.0).radius(15.0).fill(p.card).shadow(
                    2.0,
                    6.0,
                    Color::BLACK.alpha(0.18),
                )),
                |s, tx| s.set_surface_style(SurfaceStyle::Flat, tx),
                ui,
            ))
            .child(thumbnail_option(
                "settings-surface-vibrancy",
                "Vibrancy",
                self.surface_style == SurfaceStyle::Vibrancy,
                wallpaper_tile(
                    el().size(30.0, 30.0)
                        .radius(15.0)
                        .backdrop_blur(4.0)
                        .fill(p.sidebar.alpha(0.68))
                        .border(0.75, Color::WHITE.alpha(0.32)),
                ),
                |s, tx| s.set_surface_style(SurfaceStyle::Vibrancy, tx),
                ui,
            ))
            .child(thumbnail_option(
                "settings-surface-glass",
                "Glass",
                self.surface_style == SurfaceStyle::Glass,
                wallpaper_tile(
                    el().size(30.0, 30.0)
                        .radius(15.0)
                        .backdrop_blur(1.5)
                        .fill(Color::WHITE.alpha(0.28))
                        .border(1.0, Color::WHITE.alpha(0.70))
                        .shadow(2.0, 6.0, Color::BLACK.alpha(0.18)),
                ),
                |s, tx| s.set_surface_style(SurfaceStyle::Glass, tx),
                ui,
            ));

        let mut appearance_top = row()
            .w_full()
            .px(16.0)
            .py(16.0)
            .gap(14.0)
            .items_start()
            .child(
                col()
                    .gap(10.0)
                    .child(font_text("Color scheme", 12.5, MEDIUM, p.muted, ui))
                    .child(scheme_row),
            );
        if cfg!(target_os = "macos") {
            appearance_top = appearance_top
                .child(el().w(1.0).h(102.0).fill(p.line_soft).a11y_hidden())
                .child(
                    col()
                        .gap(10.0)
                        .child(font_text("Interface style", 12.5, MEDIUM, p.muted, ui))
                        .child(surface_row),
                );
        }

        let appearance_card = col()
            .w_full()
            .radius(12.0)
            .continuous_corners()
            .fill(p.soft)
            .border(1.0, p.line)
            .child(appearance_top)
            .child(rule(p))
            .child(
                row()
                    .w_full()
                    .px(16.0)
                    .py(12.0)
                    .center_y()
                    .child(font_text("Tint with theme", 13.0, MEDIUM, p.strong, ui))
                    .child(el().grow(1.0))
                    .child(
                        Switch::new(self.tint_with_theme)
                            .label("Tint with theme")
                            .hide_label()
                            .on_toggle_tx(|s: &mut Workspace, tx| s.toggle_tint_with_theme(tx))
                            .build(k)
                            .key("settings-tint"),
                    ),
            );

        let mut theme_row = row().role("radiogroup").label("Theme").w_full().gap(8.0);
        for preset in ThemePreset::ALL {
            let selected = self.theme_preset == preset;
            let (canvas, accent) = preset.swatch(ui.dark);
            theme_row = theme_row.child(
                row()
                    .key(format!("settings-theme-{}", preset.as_str()))
                    .role("radio")
                    .label(preset.label())
                    .focusable(true)
                    .cursor(Cursor::Pointer)
                    .grow(1.0)
                    .min_w(0.0)
                    .px(10.0)
                    .py(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(9.0)
                    .continuous_corners()
                    .fill(p.card)
                    .border(
                        if selected { 2.0 } else { 1.0 },
                        if selected { p.strong } else { p.line },
                    )
                    .hover(p.fill_subtle)
                    .on_press_tx(move |s: &mut Workspace, tx| s.set_theme_preset(preset, tx))
                    .child(
                        el().size(18.0, 18.0)
                            .radius(9.0)
                            .fill(canvas)
                            .border(1.0, p.line_strong)
                            .center()
                            .a11y_hidden()
                            .child(el().size(8.0, 8.0).radius(4.0).fill(accent)),
                    )
                    .child(
                        font_text(
                            preset.label(),
                            12.5,
                            if selected { SEMIBOLD } else { MEDIUM },
                            if selected { p.strong } else { p.text },
                            ui,
                        )
                        .truncate()
                        .a11y_hidden(),
                    ),
            );
        }

        let body = col()
            .key("settings-body")
            .w_full()
            .px(20.0)
            .py(18.0)
            .gap(16.0)
            .child(
                col()
                    .w_full()
                    .gap(8.0)
                    .child(font_text("Appearance", 13.5, SEMIBOLD, p.strong, ui))
                    .child(appearance_card),
            )
            .child(
                col()
                    .w_full()
                    .gap(8.0)
                    .child(font_text("Theme", 13.5, SEMIBOLD, p.strong, ui))
                    .child(
                        col()
                            .w_full()
                            .px(14.0)
                            .py(12.0)
                            .radius(12.0)
                            .continuous_corners()
                            .fill(p.soft)
                            .border(1.0, p.line)
                            .child(theme_row),
                    ),
            );

        let footer = row()
            .key("settings-actions")
            .w_full()
            .px(20.0)
            .py(14.0)
            .justify_end()
            .child(
                Button::new("Done")
                    .variant(ButtonVariant::Contrast)
                    .on_press(|s: &mut Workspace| s.close_settings())
                    .build(k)
                    .key("settings-done")
                    .default_button(),
            );

        Dialog::new("settings", "Settings")
            .open(self.settings_open)
            .description("Customize how scimtest looks on your desktop.")
            .width(if cfg!(target_os = "macos") {
                700.0
            } else {
                560.0
            })
            .fit()
            .on_close(|s: &mut Workspace| s.close_settings())
            .child(rule(p))
            .child(body)
            .child(rule(p))
            .child(footer)
            .build(k, layer);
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
    let dark = match s.color_scheme {
        ColorScheme::System => cx.system_dark(),
        ColorScheme::Light => false,
        ColorScheme::Dark => true,
    };
    let mut ui = Ui::with_appearance(
        dark,
        AppearancePreferences {
            color_scheme: s.color_scheme,
            surface: if cfg!(target_os = "macos") {
                s.surface_style
            } else {
                SurfaceStyle::Flat
            },
            theme: s.theme_preset,
            tint_with_theme: s.tint_with_theme,
        },
    );
    if cx.system_reduced_transparency() {
        ui.k.metrics.popup_backdrop = None;
    }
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
        if let Some(banner) = s.breakpoint_banner(&ui) {
            page = page.child(banner);
        }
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

        if ui.surface == SurfaceStyle::Flat {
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
                        .child(s.sidebar(&ui, &mut layer))
                        .child(vertical_rule(p))
                        .child(page),
                )
                .child(rule(p))
                .child(s.status_bar(&ui))
        } else {
            let page_shell = row()
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .min_h(0.0)
                .fill(p.canvas)
                .child(vertical_rule(p))
                .child(page);
            col()
                .key("workspace")
                .w_full()
                .h_full()
                .child(s.toolbar(&ui, inset, &mut layer))
                .child(
                    row()
                        .key("main")
                        .w_full()
                        .grow(1.0)
                        .min_h(0.0)
                        .child(s.sidebar(&ui, &mut layer))
                        .child(page_shell),
                )
                .child(s.status_bar(&ui))
        }
    };
    if !s.is_in_shell_editor() {
        s.editor(&ui, &mut layer);
    }
    s.discard_confirmation(&ui, &mut layer);
    s.settings_dialog(&ui, &mut layer);
    s.command_palette_dialog(&ui, &mut layer);
    rune_kit::root(
        body.font(ui.k.ty.ui)
            .color(p.text)
            .on_drop_files(|s: &mut Workspace, paths, _| s.handle_dropped_files(paths)),
        layer,
    )
}
