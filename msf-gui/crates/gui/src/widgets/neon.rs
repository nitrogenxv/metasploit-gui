//! Painter-based neon emblem and glow helpers for the login screen. No assets.

use crate::theme;
use egui::epaint::PathStroke;
use egui::{
    Align2, Color32, FontId, Painter, Pos2, Rect, Response, Shape, Stroke, StrokeKind, Ui, Vec2,
};
use std::f32::consts::TAU;

/// Points along an arc; angles in radians, 0 = east, growing clockwise on screen.
pub fn arc_points(center: Pos2, radius: f32, start: f32, sweep: f32, steps: usize) -> Vec<Pos2> {
    let steps = steps.max(2);
    (0..=steps)
        .map(|i| {
            let a = start + sweep * (i as f32 / steps as f32);
            center + Vec2::angled(a) * radius
        })
        .collect()
}

fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// A stroked polyline with a soft glow: wide faint strokes under the real one.
fn glow_line(painter: &Painter, points: Vec<Pos2>, width: f32, color: Color32) {
    for (grow, alpha) in [(9.0, 14), (5.0, 30), (2.5, 60)] {
        painter.add(Shape::line(
            points.clone(),
            PathStroke::new(width + grow, with_alpha(color, alpha)),
        ));
    }
    painter.add(Shape::line(points, PathStroke::new(width, color)));
}

/// Rotating aperture ring with a `>_` glyph; `t` is time in seconds.
pub fn emblem(painter: &Painter, center: Pos2, radius: f32, t: f64) {
    let t = t as f32;
    // Outer ring: three blue arcs separated by gaps, slowly rotating.
    for k in 0..3 {
        let start = t * 0.6 + k as f32 * TAU / 3.0;
        glow_line(
            painter,
            arc_points(center, radius, start, TAU / 3.0 - 0.5, 48),
            3.0,
            theme::NEON_BLUE,
        );
    }
    // A short red accent arc counter-rotating on the same ring.
    glow_line(
        painter,
        arc_points(center, radius, -t * 1.1, 0.5, 16),
        3.5,
        theme::NEON_RED,
    );
    // Inner thin ring, breathing.
    let pulse = 0.5 + 0.5 * (t * 1.5).sin();
    let inner = with_alpha(theme::NEON_BLUE, 90 + (pulse * 90.0) as u8);
    painter.circle_stroke(center, radius * 0.84, Stroke::new(1.5, inner));

    // `>_` glyph.
    let u = radius * 0.22;
    let chevron = vec![
        center + Vec2::new(-1.6 * u, -u),
        center + Vec2::new(-0.4 * u, 0.0),
        center + Vec2::new(-1.6 * u, u),
    ];
    glow_line(painter, chevron, 4.0, theme::NEON_GREEN);
    let blink = if (t * 1.2).fract() < 0.7 { 255 } else { 60 };
    glow_line(
        painter,
        vec![
            center + Vec2::new(0.1 * u, u),
            center + Vec2::new(1.7 * u, u),
        ],
        4.0,
        with_alpha(theme::NEON_GREEN, blink),
    );
}

/// Characters of `text` visible `t` seconds after the typewriter started.
pub fn typed_len(text: &str, t: f64, cps: f64) -> usize {
    let n = (t.max(0.0) * cps) as usize;
    n.min(text.chars().count())
}

/// Title that types itself out, with an occasional horizontal glitch of the colour ghosts.
pub fn typewriter_title(painter: &Painter, pos: Pos2, text: &str, t: f64) {
    let shown: String = text.chars().take(typed_len(text, t, 14.0)).collect();
    let done = shown.chars().count() == text.chars().count();
    let cursor = if (t * 2.0).fract() < 0.5 || !done {
        "_"
    } else {
        " "
    };
    let font = FontId::monospace(26.0);
    // Glitch roughly one frame bucket in twelve once typing is finished.
    let bucket = (t * 10.0) as u64;
    if done && bucket.wrapping_mul(2_654_435_761).is_multiple_of(12) {
        let dx = 2.0 + (bucket % 3) as f32;
        painter.text(
            pos + Vec2::new(-dx, 0.0),
            Align2::CENTER_CENTER,
            &shown,
            font.clone(),
            with_alpha(theme::NEON_RED, 160),
        );
        painter.text(
            pos + Vec2::new(dx, 0.0),
            Align2::CENTER_CENTER,
            &shown,
            font.clone(),
            with_alpha(theme::NEON_BLUE, 160),
        );
    }
    painter.text(
        pos,
        Align2::CENTER_CENTER,
        format!("{shown}{cursor}"),
        font,
        theme::NEON_GREEN,
    );
}

/// Button with a glow while hovered or pressed.
pub fn neon_button(ui: &mut Ui, text: &str, enabled: bool) -> Response {
    let resp = ui.add_enabled(
        enabled,
        egui::Button::new(egui::RichText::new(text).strong().color(theme::NEON_GREEN))
            .min_size(Vec2::new(120.0, 30.0))
            .stroke(Stroke::new(1.0, theme::NEON_GREEN)),
    );
    if enabled && (resp.hovered() || resp.is_pointer_button_down_on()) {
        let rect: Rect = resp.rect;
        for (grow, alpha) in [(6.0, 18), (3.0, 40)] {
            ui.painter().rect_stroke(
                rect.expand(grow),
                6.0,
                Stroke::new(2.0, with_alpha(theme::NEON_GREEN, alpha)),
                StrokeKind::Outside,
            );
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arc_endpoints_lie_on_the_circle() {
        let c = Pos2::new(10.0, 20.0);
        let pts = arc_points(c, 5.0, 0.3, 1.0, 8);
        assert_eq!(pts.len(), 9);
        assert!(pts.iter().all(|p| ((*p - c).length() - 5.0).abs() < 1e-3));
    }

    #[test]
    fn typewriter_progress() {
        assert_eq!(typed_len("abcdef", 0.0, 10.0), 0);
        assert_eq!(typed_len("abcdef", 0.35, 10.0), 3);
        assert_eq!(typed_len("abcdef", 99.0, 10.0), 6);
        assert_eq!(typed_len("abc", -1.0, 10.0), 0);
    }
}
