use std::{
    io::Write,
    path::{Path, PathBuf},
};

use rune::{Color, ColorScheme, Shadow, TextStyle};
use rune_kit::{Kit, PaletteSeed, PopupBackdrop};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SurfaceStyle {
    #[default]
    Flat,
    Vibrancy,
    Glass,
}

impl SurfaceStyle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Vibrancy => "vibrancy",
            Self::Glass => "glass",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vibrancy" | "sidebar" => Self::Vibrancy,
            "glass" => Self::Glass,
            _ => Self::Flat,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ThemePreset {
    #[default]
    Default,
    Paper,
    Ocean,
    Forest,
    Plum,
}

impl ThemePreset {
    pub const ALL: [Self; 5] = [
        Self::Default,
        Self::Paper,
        Self::Ocean,
        Self::Forest,
        Self::Plum,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Paper => "paper",
            Self::Ocean => "ocean",
            Self::Forest => "forest",
            Self::Plum => "plum",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Paper => "Paper",
            Self::Ocean => "Ocean",
            Self::Forest => "Forest",
            Self::Plum => "Plum",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "paper" => Self::Paper,
            "ocean" => Self::Ocean,
            "forest" => Self::Forest,
            "plum" => Self::Plum,
            _ => Self::Default,
        }
    }

    pub fn swatch(self, dark: bool) -> (Color, Color) {
        let p = Palette::for_theme(dark, self, true);
        (p.canvas, p.accent)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AppearancePreferences {
    pub color_scheme: ColorScheme,
    pub surface: SurfaceStyle,
    pub theme: ThemePreset,
    pub tint_with_theme: bool,
}

impl Default for AppearancePreferences {
    fn default() -> Self {
        Self {
            color_scheme: ColorScheme::System,
            surface: SurfaceStyle::Flat,
            theme: ThemePreset::Default,
            tint_with_theme: true,
        }
    }
}

impl AppearancePreferences {
    pub fn path_for(state_file: &Path) -> PathBuf {
        state_file.with_extension("desktop-preferences.json")
    }

    pub fn load(path: &Path) -> Self {
        let Ok(contents) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&contents) else {
            return Self::default();
        };
        let color_scheme = match value
            .get("appearance")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("light") => ColorScheme::Light,
            Some("dark") => ColorScheme::Dark,
            _ => ColorScheme::System,
        };
        let surface = value
            .get("surface")
            .and_then(|v| v.as_str())
            .map(SurfaceStyle::parse)
            .unwrap_or_default();
        let theme = value
            .get("theme")
            .and_then(|v| v.as_str())
            .map(ThemePreset::parse)
            .unwrap_or_default();
        let tint_with_theme = value
            .get("tint_with_theme")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        Self {
            color_scheme,
            surface,
            theme,
            tint_with_theme,
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let appearance = match self.color_scheme {
            ColorScheme::System => "system",
            ColorScheme::Light => "light",
            ColorScheme::Dark => "dark",
        };
        let payload = serde_json::json!({
            "appearance": appearance,
            "surface": self.surface.as_str(),
            "theme": self.theme.as_str(),
            "tint_with_theme": self.tint_with_theme,
        });
        let encoded = serde_json::to_string_pretty(&payload)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(path)?;
        file.write_all(encoded.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()
    }
}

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
        Self::for_theme(dark, ThemePreset::Default, true)
    }

    pub fn for_theme(dark: bool, theme: ThemePreset, tint_chrome: bool) -> Self {
        let base = Self::neutral(dark);
        let mut palette = match theme {
            ThemePreset::Default => base,
            ThemePreset::Paper => Self::paper(dark, base),
            ThemePreset::Ocean => Self::ocean(dark, base),
            ThemePreset::Forest => Self::forest(dark, base),
            ThemePreset::Plum => Self::plum(dark, base),
        };
        if !tint_chrome {
            palette.sidebar = base.sidebar;
            palette.toolbar = base.toolbar;
        }
        palette
    }

    fn neutral(dark: bool) -> Self {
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

    fn paper(dark: bool, base: Self) -> Self {
        if dark {
            return Self {
                canvas: hex(0x1c1917),
                sidebar: rgba(0x25211e, 0.92),
                card: hex(0x2b2622),
                modal_bg: hex(0x2b2622),
                toolbar: rgba(0x221e1b, 0.90),
                topbar_fg: hex(0xfaf5ef),
                text: hex(0xede5db),
                strong: hex(0xfaf5ef),
                muted: hex(0xa89d90),
                muted_2: hex(0x8c8174),
                line: rgba(0xfff5eb, 0.14),
                line_soft: rgba(0xfff5eb, 0.08),
                line_strong: rgba(0xfff5eb, 0.24),
                soft: hex(0x231f1c),
                fill_subtle: rgba(0xfff5eb, 0.09),
                hover_row: rgba(0xe07b54, 0.12),
                accent: hex(0xe07b54),
                accent_strong: hex(0xf0936e),
                selected: rgba(0xe07b54, 0.22),
                code_bg: hex(0x161311),
                code_text: hex(0xede5db),
                ..base
            };
        }
        Self {
            canvas: hex(0xf7efe2),
            sidebar: rgba(0xefe4d2, 0.90),
            card: hex(0xfdf9f2),
            modal_bg: hex(0xfdf9f2),
            toolbar: rgba(0xf4eadb, 0.90),
            topbar_fg: hex(0x241d17),
            text: hex(0x2b241d),
            strong: hex(0x1a1510),
            muted: hex(0x75685a),
            muted_2: hex(0x948676),
            line: rgba(0x4a3b2c, 0.16),
            line_soft: rgba(0x4a3b2c, 0.09),
            line_strong: rgba(0x4a3b2c, 0.26),
            soft: hex(0xefe6d8),
            fill_subtle: rgba(0x4a3b2c, 0.07),
            hover_row: rgba(0xc85a32, 0.07),
            accent: hex(0xc85a32),
            accent_strong: hex(0xa94724),
            selected: rgba(0xc85a32, 0.14),
            code_bg: hex(0xf1e8da),
            code_text: hex(0x2b241d),
            ..base
        }
    }

    fn ocean(dark: bool, base: Self) -> Self {
        if dark {
            return Self {
                canvas: hex(0x131a24),
                sidebar: rgba(0x192331, 0.92),
                card: hex(0x1e2a3a),
                modal_bg: hex(0x1e2a3a),
                toolbar: rgba(0x16202c, 0.90),
                topbar_fg: hex(0xf8fafc),
                text: hex(0xe2e8f0),
                strong: hex(0xf8fafc),
                muted: hex(0x94a3b8),
                muted_2: hex(0x78879b),
                line: rgba(0xe2e8f0, 0.14),
                line_soft: rgba(0xe2e8f0, 0.08),
                line_strong: rgba(0xe2e8f0, 0.24),
                soft: hex(0x192230),
                fill_subtle: rgba(0xe2e8f0, 0.09),
                hover_row: rgba(0x38bdf8, 0.12),
                accent: hex(0x38bdf8),
                accent_strong: hex(0x7dd3fc),
                selected: rgba(0x38bdf8, 0.20),
                code_bg: hex(0x0e141c),
                code_text: hex(0xe2e8f0),
                ..base
            };
        }
        Self {
            canvas: hex(0xf0f5fa),
            sidebar: rgba(0xe2ebf5, 0.90),
            card: hex(0xffffff),
            modal_bg: hex(0xffffff),
            toolbar: rgba(0xebf1f8, 0.90),
            topbar_fg: hex(0x0f172a),
            text: hex(0x1e293b),
            strong: hex(0x0f172a),
            muted: hex(0x5b6c82),
            muted_2: hex(0x7c8ca1),
            line: rgba(0x1e293b, 0.16),
            line_soft: rgba(0x1e293b, 0.09),
            line_strong: rgba(0x1e293b, 0.26),
            soft: hex(0xe6eef6),
            fill_subtle: rgba(0x1e293b, 0.07),
            hover_row: rgba(0x0284c7, 0.065),
            accent: hex(0x0284c7),
            accent_strong: hex(0x0369a1),
            selected: rgba(0x0284c7, 0.13),
            code_bg: hex(0xe9f0f7),
            code_text: hex(0x1e293b),
            ..base
        }
    }

    fn forest(dark: bool, base: Self) -> Self {
        if dark {
            return Self {
                canvas: hex(0x141c17),
                sidebar: rgba(0x1b2620, 0.92),
                card: hex(0x212e27),
                modal_bg: hex(0x212e27),
                toolbar: rgba(0x18221c, 0.90),
                topbar_fg: hex(0xf4faf6),
                text: hex(0xe2ece5),
                strong: hex(0xf4faf6),
                muted: hex(0x8fa697),
                muted_2: hex(0x758b7c),
                line: rgba(0xe2ece5, 0.14),
                line_soft: rgba(0xe2ece5, 0.08),
                line_strong: rgba(0xe2ece5, 0.24),
                soft: hex(0x1a241e),
                fill_subtle: rgba(0xe2ece5, 0.09),
                hover_row: rgba(0x4ade80, 0.11),
                accent: hex(0x4ade80),
                accent_strong: hex(0x86efac),
                selected: rgba(0x4ade80, 0.19),
                code_bg: hex(0x0f1511),
                code_text: hex(0xe2ece5),
                ..base
            };
        }
        Self {
            canvas: hex(0xf1f6f2),
            sidebar: rgba(0xe3ede6, 0.90),
            card: hex(0xfbfdfb),
            modal_bg: hex(0xfbfdfb),
            toolbar: rgba(0xebf2ed, 0.90),
            topbar_fg: hex(0x101c14),
            text: hex(0x1f2e24),
            strong: hex(0x101c14),
            muted: hex(0x597060),
            muted_2: hex(0x788e7f),
            line: rgba(0x1f2e24, 0.16),
            line_soft: rgba(0x1f2e24, 0.09),
            line_strong: rgba(0x1f2e24, 0.26),
            soft: hex(0xe7f0e9),
            fill_subtle: rgba(0x1f2e24, 0.07),
            hover_row: rgba(0x2e7d52, 0.065),
            accent: hex(0x2e7d52),
            accent_strong: hex(0x22623f),
            selected: rgba(0x2e7d52, 0.13),
            code_bg: hex(0xe8f1ea),
            code_text: hex(0x1f2e24),
            ..base
        }
    }

    fn plum(dark: bool, base: Self) -> Self {
        if dark {
            return Self {
                canvas: hex(0x1a1521),
                sidebar: rgba(0x231d2d, 0.92),
                card: hex(0x2a2236),
                modal_bg: hex(0x2a2236),
                toolbar: rgba(0x1f1928, 0.90),
                topbar_fg: hex(0xfaf7ff),
                text: hex(0xece6f5),
                strong: hex(0xfaf7ff),
                muted: hex(0xa597b8),
                muted_2: hex(0x887a9c),
                line: rgba(0xfaf7ff, 0.14),
                line_soft: rgba(0xfaf7ff, 0.08),
                line_strong: rgba(0xfaf7ff, 0.24),
                soft: hex(0x211b2b),
                fill_subtle: rgba(0xfaf7ff, 0.09),
                hover_row: rgba(0xa78bfa, 0.12),
                accent: hex(0xa78bfa),
                accent_strong: hex(0xc4b5fd),
                selected: rgba(0xa78bfa, 0.22),
                code_bg: hex(0x130f18),
                code_text: hex(0xece6f5),
                ..base
            };
        }
        Self {
            canvas: hex(0xf6f2f9),
            sidebar: rgba(0xebe3f2, 0.90),
            card: hex(0xfdfbff),
            modal_bg: hex(0xfdfbff),
            toolbar: rgba(0xf1ebf6, 0.90),
            topbar_fg: hex(0x191221),
            text: hex(0x2b2233),
            strong: hex(0x191221),
            muted: hex(0x6e5f7d),
            muted_2: hex(0x8b7c9b),
            line: rgba(0x2b2233, 0.16),
            line_soft: rgba(0x2b2233, 0.09),
            line_strong: rgba(0x2b2233, 0.26),
            soft: hex(0xeee7f4),
            fill_subtle: rgba(0x2b2233, 0.07),
            hover_row: rgba(0x7c3aed, 0.065),
            accent: hex(0x7c3aed),
            accent_strong: hex(0x6d28d9),
            selected: rgba(0x7c3aed, 0.13),
            code_bg: hex(0xefe8f5),
            code_text: hex(0x2b2233),
            ..base
        }
    }
}

/// The palette and the component kit built from it, for one view pass.
pub struct Ui {
    pub p: Palette,
    pub k: Kit,
    pub dark: bool,
    pub surface: SurfaceStyle,
    pub theme: ThemePreset,
    pub tint_with_theme: bool,
}

impl Ui {
    pub fn new(dark: bool) -> Self {
        Self::with_appearance(dark, AppearancePreferences::default())
    }

    pub fn with_appearance(dark: bool, prefs: AppearancePreferences) -> Self {
        let p = Palette::for_theme(dark, prefs.theme, prefs.tint_with_theme);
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
        if prefs.surface != SurfaceStyle::Flat {
            let sigma = if prefs.surface == SurfaceStyle::Glass {
                20.0
            } else {
                16.0
            };
            let alpha = if dark { 0.78 } else { 0.82 };
            k.metrics.popup_backdrop = Some(PopupBackdrop::frosted(sigma, alpha));
        }
        Self {
            p,
            k,
            dark,
            surface: prefs.surface,
            theme: prefs.theme,
            tint_with_theme: prefs.tint_with_theme,
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appearance_preferences_round_trip_and_fallback() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let path = AppearancePreferences::path_for(&dir.path().join("state.sqlite3"));
        assert_eq!(
            AppearancePreferences::load(&path),
            AppearancePreferences::default()
        );

        let prefs = AppearancePreferences {
            color_scheme: ColorScheme::Light,
            surface: SurfaceStyle::Glass,
            theme: ThemePreset::Paper,
            tint_with_theme: false,
        };
        prefs.save(&path).expect("save preferences");
        assert_eq!(AppearancePreferences::load(&path), prefs);

        std::fs::write(&path, r#"{"appearance":"dark","surface":"vibrancy"}"#)
            .expect("write partial json");
        assert_eq!(
            AppearancePreferences::load(&path),
            AppearancePreferences {
                color_scheme: ColorScheme::Dark,
                surface: SurfaceStyle::Vibrancy,
                theme: ThemePreset::Default,
                tint_with_theme: true,
            }
        );

        std::fs::write(&path, "not json").expect("write invalid json");
        assert_eq!(
            AppearancePreferences::load(&path),
            AppearancePreferences::default()
        );
    }
}
