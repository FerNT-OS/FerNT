//! The Windows 11-inspired look for PRISM's own drawing (decorations,
//! shadows, cursor, fallback background): neutral mica surfaces with a blue
//! accent. The UI toolkit uses the same palette for client content.

use fernt_gfx::{rgb, Color};

pub const DESKTOP_FALLBACK: Color = rgb(24, 24, 24);
pub const TITLE_ACTIVE: Color = rgb(32, 32, 32);
pub const TITLE_INACTIVE: Color = rgb(32, 32, 32);
pub const WINDOW_BODY: Color = rgb(32, 32, 32);
pub const TITLE_TEXT: Color = rgb(255, 255, 255);
pub const TITLE_TEXT_INACTIVE: Color = rgb(160, 160, 160);
pub const BUTTON_HOVER: Color = rgb(45, 45, 45);
pub const BUTTON_PRESSED: Color = rgb(58, 58, 58);
pub const CLOSE_HOVER: Color = rgb(196, 43, 28);
pub const GLYPH: Color = rgb(255, 255, 255);
pub const ACCENT: Color = rgb(96, 205, 255);
pub const ACCENT_SECONDARY: Color = rgb(0, 120, 212);
pub const OUTLINE_INACTIVE: Color = rgb(255, 255, 255);

/// The colours PRISM draws with. The constants above are the dark set;
/// [`Compositor::set_palette`](crate::Compositor::set_palette) switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub desktop_fallback: Color,
    pub title_active: Color,
    pub title_inactive: Color,
    pub window_body: Color,
    pub title_text: Color,
    pub title_text_inactive: Color,
    pub button_hover: Color,
    pub button_pressed: Color,
    pub close_hover: Color,
    pub glyph: Color,
    pub accent: Color,
    pub outline_active: Color,
    pub outline_inactive: Color,
}

impl Palette {
    pub const DARK: Palette = Palette {
        desktop_fallback: DESKTOP_FALLBACK,
        title_active: TITLE_ACTIVE,
        title_inactive: TITLE_INACTIVE,
        window_body: WINDOW_BODY,
        title_text: TITLE_TEXT,
        title_text_inactive: TITLE_TEXT_INACTIVE,
        button_hover: BUTTON_HOVER,
        button_pressed: BUTTON_PRESSED,
        close_hover: CLOSE_HOVER,
        glyph: GLYPH,
        accent: ACCENT,
        outline_active: rgb(61, 61, 61),
        outline_inactive: OUTLINE_INACTIVE,
    };

    /// The light set, matching the toolkit's light theme.
    pub const LIGHT: Palette = Palette {
        desktop_fallback: rgb(217, 217, 217),
        title_active: rgb(243, 243, 243),
        title_inactive: rgb(243, 243, 243),
        window_body: rgb(243, 243, 243),
        title_text: rgb(26, 26, 26),
        title_text_inactive: rgb(122, 122, 122),
        button_hover: rgb(229, 229, 229),
        button_pressed: rgb(214, 214, 214),
        close_hover: rgb(196, 43, 28),
        glyph: rgb(26, 26, 26),
        accent: rgb(0, 103, 192),
        outline_active: rgb(201, 201, 201),
        outline_inactive: rgb(0, 0, 0),
    };
}

/// Height of the title bar of decorated windows.
pub const TITLE_HEIGHT: u32 = 32;
/// Corner radius of window frames.
pub const RADIUS: u32 = 8;
/// Reach of the drop shadow beyond the frame.
pub const SHADOW: u32 = 24;
/// Vertical offset of the shadow (light from above).
pub const SHADOW_OFFSET_Y: i32 = 8;
pub const SHADOW_ALPHA_ACTIVE: u32 = 112;
pub const SHADOW_ALPHA_INACTIVE: u32 = 64;
/// Opacity of glass window surfaces (0..=256): nearly opaque.
pub const GLASS_ALPHA: u32 = 244;
/// One pixel highlight just inside the frame.
pub const INNER_HIGHLIGHT: Color = rgb(255, 255, 255);
pub const INNER_HIGHLIGHT_ALPHA: u32 = 20;
/// Decoration buttons: width and gap, right-aligned in the title bar.
pub const BUTTON: u32 = 46;
pub const BUTTON_GAP: u32 = 0;
pub const BUTTON_MARGIN: u32 = 0;
/// Width of the invisible resize border around frames.
pub const RESIZE_BORDER: u32 = 6;

/// Durations of window animations (milliseconds).
pub const FADE_IN_MS: u64 = 140;
pub const FADE_OUT_MS: u64 = 120;
pub const HOVER_MS: u64 = 130;
