//! Shared widgets: terminal-style scrollback view and a command line with history.

pub mod hostcard;
pub mod neon;

use crate::theme;
use egui::text::{LayoutJob, TextFormat};
use egui::{FontId, Id, Key, Modifiers, ScrollArea, TextEdit, Ui};
use msf_core::console::ansi::AnsiColor;
use msf_core::state::Scrollback;

/// Characters of scrollback laid out per frame; older text stays in the state, not on screen.
pub const VIEW_CHARS: usize = 60_000;
const HISTORY_CAP: usize = 500;

/// Command history navigated with Up/Down.
#[derive(Debug, Default, Clone)]
pub struct History {
    items: Vec<String>,
    pos: Option<usize>,
    draft: String,
}

impl History {
    /// Records a submitted line (empty lines and immediate repeats are skipped) and resets navigation.
    pub fn push(&mut self, line: &str) {
        self.pos = None;
        self.draft.clear();
        if line.trim().is_empty() || self.items.last().is_some_and(|l| l == line) {
            return;
        }
        self.items.push(line.to_owned());
        if self.items.len() > HISTORY_CAP {
            self.items.remove(0);
        }
    }

    /// Older entry; `current` is kept as the draft the first time. `None` if there is no history.
    pub fn up(&mut self, current: &str) -> Option<String> {
        let last = self.items.len().checked_sub(1)?;
        let pos = match self.pos {
            None => {
                self.draft = current.to_owned();
                last
            }
            Some(p) => p.saturating_sub(1),
        };
        self.pos = Some(pos);
        self.items.get(pos).cloned()
    }

    /// Newer entry, ending with the draft typed before navigation. `None` when not navigating.
    pub fn down(&mut self) -> Option<String> {
        let p = self.pos?;
        if p + 1 < self.items.len() {
            self.pos = Some(p + 1);
            self.items.get(p + 1).cloned()
        } else {
            self.pos = None;
            Some(std::mem::take(&mut self.draft))
        }
    }
}

/// Single-line input with history. Returns the submitted line on Enter and keeps focus.
pub fn command_line(
    ui: &mut Ui,
    id: Id,
    input: &mut String,
    history: &mut History,
    hint: &str,
) -> Option<String> {
    if ui.memory(|m| m.has_focus(id)) {
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
            if let Some(t) = history.up(input) {
                *input = t;
            }
        } else if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown))
            && let Some(t) = history.down()
        {
            *input = t;
        }
    }
    let r = ui.add(
        TextEdit::singleline(input)
            .id(id)
            .font(FontId::monospace(13.0))
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    );
    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
        let line = std::mem::take(input);
        history.push(&line);
        r.request_focus();
        return Some(line);
    }
    None
}

/// The last at most `budget` characters of the scrollback as `(text, colour)` runs.
pub fn tail_runs(sb: &Scrollback, budget: usize) -> Vec<(&str, Option<AnsiColor>)> {
    let spans: Vec<_> = sb.spans().collect();
    let mut left = budget;
    let mut out = Vec::new();
    for s in spans.iter().rev() {
        if left == 0 {
            break;
        }
        let n = s.text.chars().count();
        if n <= left {
            out.push((s.text.as_str(), s.fg));
            left -= n;
        } else {
            let skip = n - left;
            let cut = s.text.char_indices().nth(skip).map_or(0, |(i, _)| i);
            out.push((&s.text[cut..], s.fg));
            left = 0;
        }
    }
    out.reverse();
    out
}

/// Coloured, selectable, monospace output that sticks to the bottom until the user scrolls up.
pub fn scrollback_view(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    sb: &Scrollback,
) {
    let mut job = LayoutJob::default();
    for (text, fg) in tail_runs(sb, VIEW_CHARS) {
        job.append(
            text,
            0.0,
            TextFormat {
                font_id: FontId::monospace(13.0),
                color: theme::span_color(fg),
                ..TextFormat::default()
            },
        );
    }
    ScrollArea::vertical()
        .id_salt(id_salt)
        .stick_to_bottom(true)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add(egui::Label::new(job).selectable(true));
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use msf_core::console::ansi::Span;

    fn sp(t: &str, fg: Option<AnsiColor>) -> Span {
        Span {
            text: t.into(),
            fg,
            bold: false,
        }
    }

    #[test]
    fn history_navigation_keeps_draft() {
        let mut h = History::default();
        assert_eq!(h.up("x"), None);
        h.push("one");
        h.push("two");
        h.push("two");
        h.push("  ");
        assert_eq!(h.up("draft").as_deref(), Some("two"));
        assert_eq!(h.up("ignored").as_deref(), Some("one"));
        assert_eq!(h.up("ignored").as_deref(), Some("one"));
        assert_eq!(h.down().as_deref(), Some("two"));
        assert_eq!(h.down().as_deref(), Some("draft"));
        assert_eq!(h.down(), None);
    }

    #[test]
    fn tail_runs_cuts_on_char_boundaries() {
        let mut sb = Scrollback::new();
        sb.push(vec![sp("αβγ", None), sp("def", Some(AnsiColor::Red))]);
        let all: String = tail_runs(&sb, 100).iter().map(|r| r.0).collect();
        assert_eq!(all, "αβγdef");
        let runs = tail_runs(&sb, 4);
        let txt: String = runs.iter().map(|r| r.0).collect();
        assert_eq!(txt, "γdef");
        assert_eq!(runs[1].1, Some(AnsiColor::Red));
        assert!(tail_runs(&sb, 0).is_empty());
    }
}
