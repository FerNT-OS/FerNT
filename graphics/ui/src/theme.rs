//! The Windows 11-inspired look: neutral mica surfaces, a blue accent and
//! softly rounded corners. PRISM draws its decorations with the same palette
//! (`prism_core::theme`), so client content and frames match.

use fernt_gfx::{rgb, Color};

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
    window: rgb(32, 32, 32),
    surface: rgb(39, 39, 39),
    raised: rgb(50, 50, 50),
    border: rgb(61, 61, 61),
    text: rgb(255, 255, 255),
    text_dim: rgb(201, 201, 201),
    text_faint: rgb(154, 154, 154),
    accent: rgb(96, 205, 255),
    accent_hover: rgb(122, 216, 255),
    accent_pressed: rgb(76, 194, 255),
    on_accent: rgb(0, 0, 0),
    danger: rgb(196, 43, 28),
    danger_hover: rgb(209, 52, 56),
    success: rgb(108, 203, 95),
    warning: rgb(252, 225, 0),
    selection: rgb(0, 90, 158),
    field: rgb(45, 45, 45),
    field_border: rgb(90, 90, 90),
    scrollbar: rgb(90, 90, 90),
    scrollbar_hover: rgb(155, 155, 155),
    scrim: rgb(0, 0, 0),
    radius: 8,
    radius_small: 4,
    spacing: 8,
    control_height: 32,
};

/// The light look: neutral Windows 11 surfaces, dark text, the same accent.
pub const DAYLIGHT: Theme = Theme {
    window: rgb(243, 243, 243),
    surface: rgb(250, 250, 250),
    raised: rgb(234, 234, 234),
    border: rgb(209, 209, 209),
    text: rgb(26, 26, 26),
    text_dim: rgb(93, 93, 93),
    text_faint: rgb(138, 138, 138),
    accent: rgb(0, 103, 192),
    accent_hover: rgb(25, 117, 197),
    accent_pressed: rgb(0, 90, 158),
    on_accent: rgb(255, 255, 255),
    danger: rgb(196, 43, 28),
    danger_hover: rgb(209, 52, 56),
    success: rgb(15, 123, 15),
    warning: rgb(157, 93, 0),
    selection: rgb(204, 228, 247),
    field: rgb(255, 255, 255),
    field_border: rgb(189, 189, 189),
    scrollbar: rgb(194, 194, 194),
    scrollbar_hover: rgb(138, 138, 138),
    scrim: rgb(0, 0, 0),
    radius: 8,
    radius_small: 4,
    spacing: 8,
    control_height: 32,
};

/// Dark or light.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Dark,
    Light,
}

/// What the user chose (`/etc/fernt/theme`): a scheme, or the one the sun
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
    /// look FerNT had before there was a choice.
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
