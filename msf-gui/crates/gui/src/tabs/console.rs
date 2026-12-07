//! Console tab: msfconsole instances with coloured scrollback and a history input line.

use super::TabCtx;
use crate::theme;
use crate::widgets::{History, command_line, scrollback_view};
use egui::{Id, Ui};
use msf_core::protocol::Command;
use std::collections::BTreeMap;

#[derive(Default)]
struct Pane {
    input: String,
    history: History,
}

#[derive(Default)]
pub struct ConsoleUi {
    selected: Option<String>,
    /// Number of consoles seen last frame; growth means a new one to select.
    seen: usize,
    panes: BTreeMap<String, Pane>,
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ConsoleUi) {
    let consoles = &cx.state.consoles;
    if consoles.len() > s.seen
        && let Some(last) = consoles.last()
    {
        s.selected = Some(last.id.clone());
    }
    s.seen = consoles.len();
    if s.selected
        .as_ref()
        .is_none_or(|id| cx.state.console(id).is_none())
    {
        s.selected = consoles.first().map(|c| c.id.clone());
    }
    s.panes.retain(|id, _| cx.state.console(id).is_some());

    let mut close = None;
    ui.horizontal_wrapped(|ui| {
        if ui.button("New console").clicked() {
            cx.engine.send(Command::ConsoleCreate);
        }
        ui.separator();
        for c in consoles {
            let on = s.selected.as_deref() == Some(c.id.as_str());
            if ui
                .selectable_label(on, format!("console {}", c.id))
                .clicked()
            {
                s.selected = Some(c.id.clone());
            }
            if ui
                .small_button("x")
                .on_hover_text("Close this console")
                .clicked()
            {
                close = Some(c.id.clone());
            }
        }
    });
    if let Some(id) = close {
        cx.engine.send(Command::ConsoleDestroy { id });
    }
    ui.separator();

    let Some(console) = s.selected.as_deref().and_then(|id| cx.state.console(id)) else {
        ui.label(
            egui::RichText::new("No console open. Press \"New console\".").color(theme::MUTED),
        );
        return;
    };
    let id = console.id.clone();
    let pane = s.panes.entry(id.clone()).or_default();
    egui::Panel::bottom(("console_input_panel", &id))
        .show_separator_line(false)
        .show(ui, |ui| {
            ui.add_space(4.0);
            let input_id = Id::unique(("console_input", &id));
            if let Some(line) = command_line(
                ui,
                input_id,
                &mut pane.input,
                &mut pane.history,
                "msf > command, Enter to send",
            ) {
                cx.engine.send(Command::ConsoleWrite {
                    id: id.clone(),
                    data: line,
                });
            }
        });
    egui::CentralPanel::default().show(ui, |ui| {
        scrollback_view(ui, ("console_scroll", &id), &console.output);
    });
}
