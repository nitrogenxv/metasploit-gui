//! Jobs tab: running jobs with a confirmed Stop button, plus the finished-job history.

use super::TabCtx;
use crate::theme;
use egui::{RichText, ScrollArea, Ui};
use msf_core::jobs::JobOutcome;
use msf_core::protocol::Command;

#[derive(Default)]
pub struct JobsUi {
    /// Job whose Stop button was pressed and awaits confirmation.
    confirm: Option<u32>,
}

fn outcome_text(o: JobOutcome) -> (&'static str, egui::Color32) {
    match o {
        JobOutcome::Ended => ("ended", theme::MUTED),
        JobOutcome::SessionOpened => ("session opened (probable)", theme::NEON_GREEN),
    }
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut JobsUi) {
    let jobs = &cx.state.jobs;
    if s.confirm.is_some_and(|id| !jobs.iter().any(|j| j.id == id)) {
        s.confirm = None;
    }

    ui.label(RichText::new(format!("Running jobs ({})", jobs.len())).strong());
    if jobs.is_empty() {
        ui.label(RichText::new("No running jobs.").color(theme::MUTED));
    } else {
        egui::Grid::new("jobs_grid")
            .striped(true)
            .num_columns(3)
            .show(ui, |ui| {
                for h in ["ID", "Name", ""] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for j in jobs {
                    ui.label(j.id.to_string());
                    ui.label(&j.name);
                    if s.confirm == Some(j.id) {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Stop this job?").color(theme::WARN));
                            if ui.button("Yes, stop").clicked() {
                                cx.engine.send(Command::StopJob { id: j.id });
                                s.confirm = None;
                            }
                            if ui.button("Cancel").clicked() {
                                s.confirm = None;
                            }
                        });
                    } else if ui.button("Stop").clicked() {
                        s.confirm = Some(j.id);
                    }
                    ui.end_row();
                }
            });
    }

    ui.separator();
    let hist = &cx.state.job_history;
    ui.label(RichText::new(format!("Finished jobs ({})", hist.len())).strong());
    if hist.is_empty() {
        ui.label(RichText::new("No finished jobs yet.").color(theme::MUTED));
        return;
    }
    ScrollArea::vertical()
        .id_salt("jobs_history")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            egui::Grid::new("jobs_history_grid")
                .striped(true)
                .num_columns(3)
                .show(ui, |ui| {
                    // The state keeps the oldest first; show the newest on top.
                    for j in hist.iter().rev() {
                        let (text, color) = outcome_text(j.outcome);
                        ui.label(j.id.to_string());
                        ui.label(&j.name);
                        ui.label(RichText::new(text).color(color));
                        ui.end_row();
                    }
                });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes_have_distinct_text() {
        assert_ne!(
            outcome_text(JobOutcome::Ended).0,
            outcome_text(JobOutcome::SessionOpened).0
        );
    }
}
