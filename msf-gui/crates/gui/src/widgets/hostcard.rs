//! Host cards of the Targets tab, drawn with the egui `Painter` (no image assets).
//! Layout and colour choices are pure functions so they can be tested without a frame.

use crate::theme;
use egui::{Align2, Color32, CornerRadius, FontId, Painter, Pos2, Rect, Stroke, StrokeKind, vec2};
use msf_core::parse::os::OsKind;
use msf_core::protocol::HostInfo;

pub const CARD_W: f32 = 150.0;
pub const CARD_H: f32 = 118.0;
pub const GAP: f32 = 12.0;
const ICON: f32 = 44.0;
const TOOLTIP_SERVICES: usize = 12;
const TOOLTIP_VULNS: usize = 8;

/// How a host is highlighted; `Owned` (a session exists) wins over `Vulnerable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardStyle {
    Owned,
    Vulnerable,
    Normal,
}

pub fn card_style(h: &HostInfo) -> CardStyle {
    if h.owned {
        CardStyle::Owned
    } else if !h.vulns.is_empty() {
        CardStyle::Vulnerable
    } else {
        CardStyle::Normal
    }
}

/// Border colour and width; selection only shows on an otherwise normal card.
pub fn border(style: CardStyle, selected: bool) -> Stroke {
    match (style, selected) {
        (CardStyle::Owned, _) => Stroke::new(3.0, theme::NEON_RED),
        (CardStyle::Vulnerable, _) => Stroke::new(3.0, theme::NEON_GREEN),
        (CardStyle::Normal, true) => Stroke::new(2.0, theme::NEON_BLUE),
        (CardStyle::Normal, false) => Stroke::new(1.0, Color32::from_rgb(0x3a, 0x44, 0x58)),
    }
}

/// Cards per row that fit in `width` (at least one).
pub fn grid_columns(width: f32) -> usize {
    (((width + GAP) / (CARD_W + GAP)).floor().max(1.0)) as usize
}

/// Rectangle of the `index`-th card of a wrapping grid whose top-left is `origin`.
pub fn card_rect(origin: Pos2, index: usize, cols: usize) -> Rect {
    let cols = cols.max(1);
    let (row, col) = (index / cols, index % cols);
    let min = origin + vec2(col as f32 * (CARD_W + GAP), row as f32 * (CARD_H + GAP));
    Rect::from_min_size(min, vec2(CARD_W, CARD_H))
}

/// Height of `count` cards laid out in `cols` columns.
pub fn grid_height(count: usize, cols: usize) -> f32 {
    let rows = count.div_ceil(cols.max(1));
    if rows == 0 {
        0.0
    } else {
        rows as f32 * (CARD_H + GAP) - GAP
    }
}

/// `s` cut to `max` characters, with an ellipsis when cut.
pub fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

/// Hover text: OS, services and vulnerability names (each list capped).
pub fn tooltip_lines(h: &HostInfo) -> Vec<String> {
    let mut out = vec![format!("{} ({})", h.address, os_label(h))];
    if !h.name.is_empty() {
        out.push(h.name.clone());
    }
    out.push(String::new());
    if h.services.is_empty() {
        out.push("No open services".to_owned());
    }
    for s in h.services.iter().take(TOOLTIP_SERVICES) {
        let info = if s.info.is_empty() {
            String::new()
        } else {
            format!("  {}", short(&s.info, 40))
        };
        out.push(format!("{}/{}  {}{}", s.port, s.proto, s.name, info));
    }
    if h.services.len() > TOOLTIP_SERVICES {
        out.push(format!("... {} more", h.services.len() - TOOLTIP_SERVICES));
    }
    if !h.vulns.is_empty() {
        out.push(String::new());
        out.push("Vulnerabilities".to_owned());
    }
    for v in h.vulns.iter().take(TOOLTIP_VULNS) {
        out.push(short(v, 60));
    }
    if h.vulns.len() > TOOLTIP_VULNS {
        out.push(format!("... {} more", h.vulns.len() - TOOLTIP_VULNS));
    }
    out
}

fn os_label(h: &HostInfo) -> String {
    if !h.os_name.is_empty() {
        return h.os_name.clone();
    }
    match h.os {
        OsKind::Windows => "Windows",
        OsKind::Linux => "Linux",
        OsKind::Unknown => "unknown OS",
    }
    .to_owned()
}

/// Draws one card inside `rect`.
pub fn draw_card(p: &Painter, rect: Rect, h: &HostInfo, selected: bool, hovered: bool) {
    let style = card_style(h);
    let fill = if hovered {
        Color32::from_rgb(0x1a, 0x23, 0x38)
    } else {
        theme::PANEL
    };
    let radius = CornerRadius::same(6);
    p.rect_filled(rect, radius, fill);
    p.rect_stroke(rect, radius, border(style, selected), StrokeKind::Inside);

    let cx = rect.center().x;
    draw_os_icon(p, Pos2::new(cx, rect.min.y + 38.0), ICON, h.os);
    p.text(
        Pos2::new(cx, rect.min.y + 76.0),
        Align2::CENTER_CENTER,
        short(&h.address, 18),
        FontId::monospace(12.5),
        theme::TERM_FG,
    );
    let name = if h.name.is_empty() { "-" } else { &h.name };
    p.text(
        Pos2::new(cx, rect.min.y + 92.0),
        Align2::CENTER_CENTER,
        short(name, 20),
        FontId::proportional(10.5),
        theme::MUTED,
    );
    let mut counts = format!("{} svc", h.services.len());
    if !h.vulns.is_empty() {
        counts.push_str(&format!(" · {} vuln", h.vulns.len()));
    }
    if h.owned {
        counts = format!("owned · {counts}");
    }
    let colour = match style {
        CardStyle::Owned => theme::NEON_RED,
        CardStyle::Vulnerable => theme::NEON_GREEN,
        CardStyle::Normal => theme::MUTED,
    };
    p.text(
        Pos2::new(cx, rect.min.y + 107.0),
        Align2::CENTER_CENTER,
        counts,
        FontId::proportional(10.5),
        colour,
    );
}

/// OS pictogram of side `size` centred on `c`: window panes, a penguin, or a question mark.
pub fn draw_os_icon(p: &Painter, c: Pos2, size: f32, os: OsKind) {
    match os {
        OsKind::Windows => {
            let blue = Color32::from_rgb(0x00, 0x8a, 0xe6);
            let pane = size * 0.44;
            let gap = size * 0.06;
            for (dx, dy) in [(0.0, 0.0), (1.0, 0.0), (0.0, 1.0), (1.0, 1.0)] {
                let min = c + vec2(
                    -pane - gap / 2.0 + dx * (pane + gap),
                    -pane - gap / 2.0 + dy * (pane + gap),
                );
                p.rect_filled(
                    Rect::from_min_size(min, vec2(pane, pane)),
                    CornerRadius::same(1),
                    blue,
                );
            }
        }
        OsKind::Linux => {
            let dark = Color32::from_rgb(0x1b, 0x1f, 0x2a);
            let rim = Stroke::new(1.5, Color32::from_rgb(0x9a, 0xa4, 0xb8));
            let orange = Color32::from_rgb(0xf5, 0xa6, 0x23);
            let s = size;
            for dx in [-0.2, 0.2] {
                p.circle_filled(c + vec2(dx * s, 0.44 * s), 0.1 * s, orange);
            }
            p.circle_filled(c + vec2(0.0, 0.08 * s), 0.36 * s, dark);
            p.circle_stroke(c + vec2(0.0, 0.08 * s), 0.36 * s, rim);
            p.circle_filled(
                c + vec2(0.0, 0.16 * s),
                0.22 * s,
                Color32::from_rgb(0xee, 0xee, 0xe6),
            );
            p.circle_filled(c + vec2(0.0, -0.3 * s), 0.2 * s, dark);
            p.circle_stroke(c + vec2(0.0, -0.3 * s), 0.2 * s, rim);
            for dx in [-0.08, 0.08] {
                p.circle_filled(c + vec2(dx * s, -0.34 * s), 0.04 * s, Color32::WHITE);
            }
            p.add(egui::Shape::convex_polygon(
                vec![
                    c + vec2(-0.07 * s, -0.27 * s),
                    c + vec2(0.07 * s, -0.27 * s),
                    c + vec2(0.0, -0.19 * s),
                ],
                orange,
                Stroke::NONE,
            ));
        }
        OsKind::Unknown => {
            p.circle_stroke(c, size * 0.42, Stroke::new(2.0, theme::MUTED));
            p.text(
                c,
                Align2::CENTER_CENTER,
                "?",
                FontId::proportional(size * 0.6),
                theme::MUTED,
            );
        }
    }
}
