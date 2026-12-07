//! Colours and global look. Pure mapping helpers are unit-tested.

use egui::{Color32, Context, FontId, TextStyle};
use msf_core::console::ansi::AnsiColor;

pub const BG: Color32 = Color32::from_rgb(0x0b, 0x0f, 0x1a);
pub const PANEL: Color32 = Color32::from_rgb(0x11, 0x17, 0x26);
pub const NEON_BLUE: Color32 = Color32::from_rgb(0x5a, 0xc8, 0xff);
pub const NEON_GREEN: Color32 = Color32::from_rgb(0x2e, 0xd5, 0x73);
pub const NEON_RED: Color32 = Color32::from_rgb(0xff, 0x5f, 0x5f);
pub const WARN: Color32 = Color32::from_rgb(0xff, 0xb0, 0x2e);
pub const MUTED: Color32 = Color32::from_rgb(0x8a, 0x94, 0xa8);
/// Terminal foreground when a span has no colour.
pub const TERM_FG: Color32 = Color32::from_rgb(0xd0, 0xd6, 0xe0);

/// Dark neon look for the whole app.
pub fn apply(ctx: &Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = Color32::from_rgb(0x07, 0x0a, 0x12);
    visuals.hyperlink_color = NEON_BLUE;
    visuals.selection.bg_fill = Color32::from_rgb(0x1b, 0x4f, 0x72);
    visuals.selection.stroke.color = NEON_BLUE;
    ctx.set_visuals(visuals);
    ctx.global_style_mut(|style| {
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(13.0));
    });
}

/// Standard terminal palette (VS Code dark flavour), readable on [`BG`].
pub fn ansi_color(c: AnsiColor) -> Color32 {
    let (r, g, b) = match c {
        AnsiColor::Black => (0x3b, 0x42, 0x52),
        AnsiColor::Red => (0xcd, 0x31, 0x31),
        AnsiColor::Green => (0x0d, 0xbc, 0x79),
        AnsiColor::Yellow => (0xe5, 0xe5, 0x10),
        AnsiColor::Blue => (0x24, 0x72, 0xc8),
        AnsiColor::Magenta => (0xbc, 0x3f, 0xbc),
        AnsiColor::Cyan => (0x11, 0xa8, 0xcd),
        AnsiColor::White => (0xe5, 0xe5, 0xe5),
        AnsiColor::BrightBlack => (0x66, 0x66, 0x66),
        AnsiColor::BrightRed => (0xf1, 0x4c, 0x4c),
        AnsiColor::BrightGreen => (0x23, 0xd1, 0x8b),
        AnsiColor::BrightYellow => (0xf5, 0xf5, 0x43),
        AnsiColor::BrightBlue => (0x3b, 0x8e, 0xea),
        AnsiColor::BrightMagenta => (0xd6, 0x70, 0xd6),
        AnsiColor::BrightCyan => (0x29, 0xb8, 0xdb),
        AnsiColor::BrightWhite => (0xff, 0xff, 0xff),
    };
    Color32::from_rgb(r, g, b)
}

/// Colour of a span; `None` is the default terminal foreground.
pub fn span_color(fg: Option<AnsiColor>) -> Color32 {
    fg.map_or(TERM_FG, ansi_color)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [AnsiColor; 16] = [
        AnsiColor::Black,
        AnsiColor::Red,
        AnsiColor::Green,
        AnsiColor::Yellow,
        AnsiColor::Blue,
        AnsiColor::Magenta,
        AnsiColor::Cyan,
        AnsiColor::White,
        AnsiColor::BrightBlack,
        AnsiColor::BrightRed,
        AnsiColor::BrightGreen,
        AnsiColor::BrightYellow,
        AnsiColor::BrightBlue,
        AnsiColor::BrightMagenta,
        AnsiColor::BrightCyan,
        AnsiColor::BrightWhite,
    ];

    #[test]
    fn every_colour_is_distinct() {
        for (i, a) in ALL.iter().enumerate() {
            for b in &ALL[i + 1..] {
                assert_ne!(ansi_color(*a), ansi_color(*b), "{a:?} vs {b:?}");
            }
        }
    }

    #[test]
    fn default_and_red() {
        assert_eq!(span_color(None), TERM_FG);
        assert_eq!(
            span_color(Some(AnsiColor::Red)),
            Color32::from_rgb(0xcd, 0x31, 0x31)
        );
        assert_ne!(span_color(Some(AnsiColor::Black)), BG);
    }
}
