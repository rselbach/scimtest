use rune::{Color, Shadow, TextStyle};
use rune_kit::{Kit, PaletteSeed};

#[derive(Clone, Copy)]
pub struct Palette {
    pub canvas: Color,
    pub sidebar: Color,
    pub card: Color,
    pub modal_bg: Color,
    pub toolbar: Color,
    pub topbar_fg: Color,
    pub text: Color,
    pub strong: Color,
    pub muted: Color,
    pub muted_2: Color,
    pub line: Color,
    pub line_soft: Color,
    pub line_strong: Color,
    pub soft: Color,
    pub fill_subtle: Color,
    pub hover_row: Color,
    pub accent: Color,
    pub accent_strong: Color,
    pub selected: Color,
    pub success: Color,
    pub success_soft: Color,
    pub warn: Color,
    pub warn_soft: Color,
    pub warn_border: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub code_bg: Color,
    pub code_text: Color,
    pub control_highlight: Color,
}

fn hex(value: u32) -> Color {
    rune::color::hex(&format!("#{value:06x}")).unwrap_or(Color::BLACK)
}

fn rgba(value: u32, alpha: f32) -> Color {
    hex(value).alpha(alpha)
}

impl Palette {
    pub fn get(dark: bool) -> Self {
        if dark {
            return Self {
                canvas: hex(0x1c1c1e),
                sidebar: rgba(0x262629, 0.92),
                card: hex(0x2c2c2e),
                modal_bg: hex(0x2c2c2e),
                toolbar: rgba(0x232325, 0.90),
                topbar_fg: hex(0xf5f5f7),
                text: hex(0xe5e5e7),
                strong: hex(0xf5f5f7),
                muted: hex(0xa1a1a6),
                muted_2: hex(0x8e8e93),
                line: rgba(0xffffff, 0.14),
                line_soft: rgba(0xffffff, 0.08),
                line_strong: rgba(0xffffff, 0.24),
                soft: hex(0x252527),
                fill_subtle: rgba(0xffffff, 0.10),
                hover_row: rgba(0x0a84ff, 0.11),
                accent: hex(0x0a84ff),
                accent_strong: hex(0x409cff),
                selected: rgba(0x0a84ff, 0.20),
                success: hex(0x30d158),
                success_soft: rgba(0x30d158, 0.16),
                warn: hex(0xffd60a),
                warn_soft: rgba(0xffd60a, 0.14),
                warn_border: rgba(0xffd60a, 0.38),
                danger: hex(0xff6961),
                danger_soft: rgba(0xff453a, 0.16),
                code_bg: hex(0x161618),
                code_text: hex(0xe7e7ea),
                control_highlight: rgba(0xffffff, 0.08),
            };
        }
        Self {
            canvas: hex(0xf5f5f7),
            sidebar: rgba(0xe8e8eb, 0.88),
            card: hex(0xffffff),
            modal_bg: hex(0xffffff),
            toolbar: rgba(0xf6f6f8, 0.90),
            topbar_fg: hex(0x1d1d1f),
            text: hex(0x2c2c2e),
            strong: hex(0x111113),
            muted: hex(0x6e6e73),
            muted_2: hex(0x8e8e93),
            line: rgba(0x3c3c43, 0.18),
            line_soft: rgba(0x3c3c43, 0.10),
            line_strong: rgba(0x3c3c43, 0.28),
            soft: hex(0xf0f0f2),
            fill_subtle: rgba(0x3c3c43, 0.08),
            hover_row: rgba(0x007aff, 0.055),
            accent: hex(0x007aff),
            accent_strong: hex(0x0068d9),
            selected: rgba(0x007aff, 0.12),
            success: hex(0x1b7f37),
            success_soft: rgba(0x34c759, 0.14),
            warn: hex(0x9a6700),
            warn_soft: rgba(0xff9f0a, 0.15),
            warn_border: rgba(0x9a6700, 0.35),
            danger: hex(0xc72838),
            danger_soft: rgba(0xff3b30, 0.12),
            code_bg: hex(0xf1f1f3),
            code_text: hex(0x262628),
            control_highlight: rgba(0xffffff, 0.70),
        }
    }
}

/// The palette and the component kit built from it, for one view pass.
pub struct Ui {
    pub p: Palette,
    pub k: Kit,
    pub dark: bool,
}

impl Ui {
    pub fn new(dark: bool) -> Self {
        let p = Palette::get(dark);
        let mut k = Kit::from_palette(PaletteSeed {
            bg: p.card,
            fg: p.text,
            accent: p.accent,
        });
        k.c.page = p.canvas;
        k.c.bg_base = p.card;
        k.c.layer_01 = p.card;
        k.c.layer_02 = p.soft;
        k.c.layer_03 = p.fill_subtle;
        k.c.bg_button_neutral = p.card;
        k.c.bg_contrast = p.accent;
        k.c.text_contrast = Color::WHITE;
        k.c.bg_accent = p.accent;
        k.c.text_strong = p.strong;
        k.c.text_muted = p.muted;
        k.c.text_faint = p.muted_2;
        k.c.text_accent = p.accent;
        k.c.border_base = p.line;
        k.c.border_muted = p.line_strong;
        k.c.border_strong = p.line_strong;
        k.c.border_focus = p.accent;
        k.c.hover = p.fill_subtle;
        k.c.danger.fg = p.danger;
        k.c.danger.bg = p.danger_soft;
        k.c.warning.fg = p.warn;
        k.c.warning.bg = p.warn_soft;
        k.c.warning.border = p.warn_border;
        k.c.success.fg = p.success;
        k.c.success.bg = p.success_soft;
        k.radius.md = 6.0;
        k.radius.lg = 11.0;
        k.elevation.raised = vec![
            Shadow {
                y: 0.5,
                blur: 0.0,
                color: Color::BLACK.alpha(if dark { 0.2 } else { 0.06 }),
                ..Shadow::default()
            },
            Shadow {
                y: 1.0,
                blur: 3.0,
                color: Color::BLACK.alpha(if dark { 0.25 } else { 0.05 }),
                ..Shadow::default()
            },
        ];
        Self { p, k, dark }
    }

    /// Text at `size` points and `weight`, in the kit's UI face.
    pub fn font(&self, size: f32, weight: f32) -> TextStyle {
        TextStyle {
            size,
            weight,
            line_height: 0.0,
            ..self.k.ty.ui
        }
    }

    /// Text at `size` points and `weight`, in the kit's monospace face.
    pub fn mono(&self, size: f32, weight: f32) -> TextStyle {
        TextStyle {
            size,
            weight,
            line_height: 0.0,
            ..self.k.ty.mono
        }
    }
}

pub const MEDIUM: f32 = 500.0;
pub const SEMIBOLD: f32 = 600.0;
pub const BOLD: f32 = 700.0;
