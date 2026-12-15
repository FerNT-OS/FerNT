//! The OSyx look: deep slate-obsidian glass surfaces, electric cyan and
//! indigo accents, soft rounded corners. PRISM draws its decorations with
//! the same palette (`prism_core::theme`), so client content and frames match.

use osyx_gfx::{rgb, Color};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    /// Window content background (matches PRISM's window body).
    pub window: Color,
    /// Cards, side bars, tool bars.
    pub surface: Color,
    /// Rows hovered or raised controls.
    pub raised: Color,
    pub border: Color,
    pub text: Color,
    pub text_dim: Color,
    pub text_faint: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_pressed: Color,
    /// Text on accent-coloured controls.
    pub on_accent: Color,
    pub danger: Color,
    pub danger_hover: Color,
    pub success: Color,
    pub warning: Color,
    /// Selected list rows.
    pub selection: Color,
    pub field: Color,
    pub field_border: Color,
    pub scrollbar: Color,
    pub scrollbar_hover: Color,
    /// Modal dimming of the content behind a dialog.
    pub scrim: Color,
    pub radius: u32,
    pub radius_small: u32,
    pub spacing: u32,
    /// Height of buttons, fields and list rows.
    pub control_height: u32,
}

pub const MIDNIGHT: Theme = Theme {
    window: rgb(22, 27, 38),
    surface: rgb(27, 34, 48),
    raised: rgb(37, 47, 66),
    border: rgb(51, 65, 85),
    text: rgb(241, 245, 249),
    text_dim: rgb(148, 163, 184),
    text_faint: rgb(100, 116, 139),
    accent: rgb(56, 189, 248),
    accent_hover: rgb(92, 203, 250),
    accent_pressed: rgb(14, 165, 233),
    on_accent: rgb(11, 18, 32),
    danger: rgb(239, 68, 68),
    danger_hover: rgb(248, 113, 113),
    success: rgb(52, 211, 153),
    warning: rgb(251, 191, 36),
    selection: rgb(30, 58, 95),
    field: rgb(11, 16, 24),
    field_border: rgb(51, 65, 85),
    scrollbar: rgb(59, 74, 99),
    scrollbar_hover: rgb(75, 94, 125),
    scrim: rgb(5, 7, 11),
    radius: 10,
    radius_small: 8,
    spacing: 8,
    control_height: 32,
};

/// The light look: paper-white surfaces, dark text, the same accent.
pub const DAYLIGHT: Theme = Theme {
    window: rgb(246, 248, 252),
    surface: rgb(236, 240, 247),
    raised: rgb(224, 230, 240),
    border: rgb(196, 205, 220),
    text: rgb(15, 23, 42),
    text_dim: rgb(71, 85, 105),
    text_faint: rgb(120, 132, 154),
    accent: rgb(2, 132, 199),
    accent_hover: rgb(14, 165, 233),
    accent_pressed: rgb(3, 105, 161),
    on_accent: rgb(255, 255, 255),
    danger: rgb(220, 38, 38),
    danger_hover: rgb(239, 68, 68),
    success: rgb(22, 163, 74),
    warning: rgb(180, 120, 12),
    selection: rgb(186, 230, 253),
    field: rgb(255, 255, 255),
    field_border: rgb(186, 197, 214),
    scrollbar: rgb(186, 196, 212),
    scrollbar_hover: rgb(148, 163, 184),
    scrim: rgb(60, 66, 80),
    radius: 10,
    radius_small: 8,
    spacing: 8,
    control_height: 32,
};

/// Dark or light.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Dark,
    Light,
}

/// What the user chose (`/etc/osyx/theme`): a scheme, or the one the sun
/// decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemeChoice {
    Dark,
    Light,
    /// Light between sunrise and sunset.
    Automatic,
}

impl SchemeChoice {
    /// From the configuration file's text; anything unknown is dark, the
    /// look OSyx had before there was a choice.
    pub fn parse(text: &str) -> SchemeChoice {
        match text.trim() {
            "light" => SchemeChoice::Light,
            "auto" => SchemeChoice::Automatic,
            _ => SchemeChoice::Dark,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SchemeChoice::Dark => "dark",
            SchemeChoice::Light => "light",
            SchemeChoice::Automatic => "auto",
        }
    }

    /// The scheme to show at Unix time `unix` (UTC) at the given place.
    pub fn at(self, unix: i64, latitude: f64, longitude: f64) -> Scheme {
        match self {
            SchemeChoice::Dark => Scheme::Dark,
            SchemeChoice::Light => Scheme::Light,
            SchemeChoice::Automatic => {
                if crate::time::sun_is_up(unix, latitude, longitude) {
                    Scheme::Light
                } else {
                    Scheme::Dark
                }
            }
        }
    }
}

impl Theme {
    pub const fn of(scheme: Scheme) -> Theme {
        match scheme {
            Scheme::Dark => MIDNIGHT,
            Scheme::Light => DAYLIGHT,
        }
    }

    /// Whether this is a light theme (dark text on a light window).
    pub fn is_light(&self) -> bool {
        let lum = |c: Color| ((c >> 16) & 255) * 3 + ((c >> 8) & 255) * 6 + (c & 255);
        lum(self.window) > lum(self.text)
    }
}

impl Default for Theme {
    fn default() -> Theme {
        MIDNIGHT
    }
}
