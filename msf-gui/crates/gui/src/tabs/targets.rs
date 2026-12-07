//! Targets tab: host cards from the database, drawn with the egui `Painter`, plus JSON
//! export / import of the host list.

use super::TabCtx;
use super::recon::{SuggestWait, check_spec, suggestions_ui};
use crate::theme;
use crate::widgets::hostcard::{card_rect, draw_card, grid_columns, grid_height, tooltip_lines};
use egui::{Button, RichText, ScrollArea, Sense, Ui, vec2};
use msf_core::modules::suggest_terms;
use msf_core::parse::os::OsKind;
use msf_core::protocol::{Command, HostInfo, ServiceInfo};
use msf_core::state::ConnStatus;
use serde::{Deserialize, Serialize};
use std::sync::mpsc::{self, Receiver, TryRecvError};

/// Largest host file accepted on import.
const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_IMPORT_HOSTS: usize = 20_000;
const MAX_SUGGEST_TERMS: usize = 6;
const FILE_VERSION: u32 = 1;

#[derive(Default)]
pub struct TargetsUi {
    /// `RefreshHosts` was sent once for this connection.
    requested: bool,
    /// Address of the selected card.
    selected: Option<String>,
    /// Hosts loaded from a file, shown instead of the live list.
    imported: Option<Vec<HostInfo>>,
    /// Outcome of the last export / import: `(is_error, text)`.
    notice: Option<(bool, String)>,
    suggest: Option<SuggestWait>,
    /// Export / import running on a helper thread.
    io: Option<Receiver<IoDone>>,
}

#[derive(Serialize, Deserialize)]
struct HostFile {
    version: u32,
    hosts: Vec<HostRec>,
}

#[derive(Serialize, Deserialize)]
struct HostRec {
    address: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    os_name: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    owned: bool,
    #[serde(default)]
    services: Vec<SvcRec>,
    #[serde(default)]
    vulns: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct SvcRec {
    port: u16,
    #[serde(default)]
    proto: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    info: String,
}

fn os_text(os: OsKind) -> &'static str {
    match os {
        OsKind::Windows => "windows",
        OsKind::Linux => "linux",
        OsKind::Unknown => "unknown",
    }
}

fn os_from_text(s: &str) -> OsKind {
    match s.to_ascii_lowercase().as_str() {
        "windows" => OsKind::Windows,
        "linux" => OsKind::Linux,
        _ => OsKind::Unknown,
    }
}

/// The host list as pretty JSON, for saving.
pub fn hosts_to_json(hosts: &[HostInfo]) -> Result<String, String> {
    let file = HostFile {
        version: FILE_VERSION,
        hosts: hosts
            .iter()
            .map(|h| HostRec {
                address: h.address.clone(),
                name: h.name.clone(),
                os_name: h.os_name.clone(),
                os: os_text(h.os).to_owned(),
                state: h.state.clone(),
                owned: h.owned,
                services: h
                    .services
                    .iter()
                    .map(|s| SvcRec {
                        port: s.port,
                        proto: s.proto.clone(),
                        name: s.name.clone(),
                        info: s.info.clone(),
                    })
                    .collect(),
                vulns: h.vulns.clone(),
            })
            .collect(),
    };
    serde_json::to_string_pretty(&file).map_err(|e| e.to_string())
}

/// Parses a file written by [`hosts_to_json`]; rejects other versions and absurd sizes.
pub fn hosts_from_json(text: &str) -> Result<Vec<HostInfo>, String> {
    let file: HostFile = serde_json::from_str(text).map_err(|e| format!("not a host file: {e}"))?;
    if file.version != FILE_VERSION {
        return Err(format!("unsupported host file version {}", file.version));
    }
    if file.hosts.len() > MAX_IMPORT_HOSTS {
        return Err(format!("more than {MAX_IMPORT_HOSTS} hosts"));
    }
    Ok(file
        .hosts
        .into_iter()
        .map(|h| HostInfo {
            address: h.address,
            name: h.name,
            os_name: h.os_name,
            os: os_from_text(&h.os),
            state: h.state,
            owned: h.owned,
            services: h
                .services
                .into_iter()
                .map(|s| ServiceInfo {
                    port: s.port,
                    proto: s.proto,
                    name: s.name,
                    info: s.info,
                })
                .collect(),
            vulns: h.vulns,
        })
        .collect())
}

/// Result of a file job, sent from the helper thread to the UI.
enum IoDone {
    /// The user closed the dialog.
    Cancelled,
    Exported(Result<String, String>),
    Imported(Result<Vec<HostInfo>, String>),
}

/// Runs `job` on a helper thread (native file dialogs and file I/O must not block the UI);
/// the result is polled each frame.
fn spawn_io(
    ctx: &egui::Context,
    job: impl FnOnce() -> IoDone + Send + 'static,
) -> Result<Receiver<IoDone>, String> {
    let (tx, rx) = mpsc::channel();
    let ctx = ctx.clone();
    std::thread::Builder::new()
        .name("hosts-file".into())
        .spawn(move || {
            // The receiver is gone only when the tab was reset; nothing left to tell.
            let _ = tx.send(job());
            ctx.request_repaint();
        })
        .map_err(|e| format!("cannot open the file dialog: {e}"))?;
    Ok(rx)
}

fn export_job(json: String, count: usize) -> IoDone {
    let Some(path) = rfd::FileDialog::new()
        .set_file_name("hosts.json")
        .add_filter("JSON", &["json"])
        .save_file()
    else {
        return IoDone::Cancelled;
    };
    IoDone::Exported(match std::fs::write(&path, json) {
        Ok(()) => Ok(format!("Saved {count} hosts to {}", path.display())),
        Err(e) => Err(format!("Could not write {}: {e}", path.display())),
    })
}

fn import_job() -> IoDone {
    match rfd::FileDialog::new()
        .add_filter("JSON", &["json"])
        .pick_file()
    {
        None => IoDone::Cancelled,
        Some(path) => IoDone::Imported(read_hosts(&path)),
    }
}

/// Reads and parses a host file, refusing files over [`MAX_IMPORT_BYTES`].
fn read_hosts(path: &std::path::Path) -> Result<Vec<HostInfo>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_IMPORT_BYTES {
        return Err(format!("{} is larger than 8 MB", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    hosts_from_json(&text)
}

impl TargetsUi {
    /// Applies a finished file job, if any. Call every frame.
    fn poll_io(&mut self) {
        let Some(rx) = &self.io else {
            return;
        };
        let done = match rx.try_recv() {
            Ok(d) => d,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                IoDone::Exported(Err("the file helper ended unexpectedly".into()))
            }
        };
        self.io = None;
        match done {
            IoDone::Cancelled => {}
            IoDone::Exported(r) => {
                self.notice = Some(match r {
                    Ok(m) => (false, m),
                    Err(e) => (true, format!("Export failed: {e}")),
                });
            }
            IoDone::Imported(Ok(h)) => {
                self.notice = Some((false, format!("Imported {} hosts (display only)", h.len())));
                self.imported = Some(h);
                self.selected = None;
            }
            IoDone::Imported(Err(e)) => self.notice = Some((true, format!("Import failed: {e}"))),
        }
    }

    fn start_io(&mut self, started: Result<Receiver<IoDone>, String>) {
        match started {
            Ok(rx) => self.io = Some(rx),
            Err(e) => self.notice = Some((true, e)),
        }
    }
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut TargetsUi) {
    s.poll_io();
    let has_db = matches!(cx.state.conn, ConnStatus::Connected { has_db: true, .. });
    if !s.requested && cx.state.is_connected() {
        s.requested = true;
        if has_db {
            cx.engine.send(Command::RefreshHosts {
                workspace: String::new(),
            });
        }
    }

    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(has_db, Button::new("Refresh hosts"))
            .on_disabled_hover_text("msfrpcd is not connected to a database")
            .clicked()
        {
            s.imported = None;
            cx.engine.send(Command::RefreshHosts {
                workspace: String::new(),
            });
        }
        let idle = s.io.is_none();
        if ui
            .add_enabled(idle, Button::new("Export JSON..."))
            .clicked()
        {
            let shown = s.imported.as_deref().unwrap_or(&cx.state.hosts);
            let count = shown.len();
            match hosts_to_json(shown) {
                Ok(json) => {
                    let started = spawn_io(ui.ctx(), move || export_job(json, count));
                    s.start_io(started);
                }
                Err(e) => s.notice = Some((true, format!("Export failed: {e}"))),
            }
        }
        if ui
            .add_enabled(idle, Button::new("Import JSON..."))
            .clicked()
        {
            let started = spawn_io(ui.ctx(), import_job);
            s.start_io(started);
        }
        if !idle {
            ui.spinner();
        }
        if s.imported.is_some() && ui.button("Back to live hosts").clicked() {
            s.imported = None;
        }
        ui.label(
            RichText::new("red border = owned, green = vulnerable; right-click a card")
                .color(theme::MUTED),
        );
    });
    if let Some((is_err, text)) = &s.notice {
        let colour = if *is_err {
            theme::NEON_RED
        } else {
            theme::NEON_GREEN
        };
        ui.label(RichText::new(text).color(colour));
    }
    ui.separator();

    let hosts: &[HostInfo] = s.imported.as_deref().unwrap_or(&cx.state.hosts);
    if s.selected
        .as_ref()
        .is_some_and(|a| !hosts.iter().any(|h| &h.address == a))
    {
        s.selected = None;
    }
    if s.suggest.is_some() {
        egui::Panel::bottom("targets_suggestions")
            .resizable(true)
            .default_size(170.0)
            .show(ui, |ui| {
                if let Some(w) = &s.suggest {
                    suggestions_ui(ui, cx, w);
                }
            });
    }
    egui::CentralPanel::default().show(ui, |ui| {
        if hosts.is_empty() {
            let msg = if has_db {
                "No hosts yet. Run a scan in the Recon tab or press Refresh hosts."
            } else {
                "No hosts: msfrpcd is not connected to a database."
            };
            ui.label(RichText::new(msg).color(theme::MUTED));
            return;
        }
        cards(ui, cx, hosts, &mut s.selected, &mut s.suggest);
    });
}

/// Distinct search terms over all services of `h`.
fn host_terms(h: &HostInfo) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    for svc in &h.services {
        for t in suggest_terms(&svc.name, &svc.info) {
            if !terms.contains(&t) {
                terms.push(t);
            }
        }
    }
    terms.truncate(MAX_SUGGEST_TERMS);
    terms
}

fn cards(
    ui: &mut Ui,
    cx: &TabCtx<'_>,
    hosts: &[HostInfo],
    selected: &mut Option<String>,
    suggest: &mut Option<SuggestWait>,
) {
    let checking = matches!(cx.state.running, Some((_, _, true)));
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let cols = grid_columns(ui.available_width());
            let (area, _) = ui.allocate_exact_size(
                vec2(ui.available_width(), grid_height(hosts.len(), cols)),
                Sense::hover(),
            );
            for (i, h) in hosts.iter().enumerate() {
                let rect = card_rect(area.min, i, cols);
                if !ui.is_rect_visible(rect) {
                    continue;
                }
                let resp = ui.interact(rect, ui.scope_id().with(("host_card", i)), Sense::click());
                let is_selected = selected.as_deref() == Some(h.address.as_str());
                draw_card(&ui.painter_at(rect), rect, h, is_selected, resp.hovered());
                if resp.clicked() || resp.secondary_clicked() {
                    *selected = Some(h.address.clone());
                }
                resp.context_menu(|ui| {
                    let terms = host_terms(h);
                    if ui
                        .add_enabled(!terms.is_empty(), Button::new("Suggest modules"))
                        .on_disabled_hover_text("No services to search modules for")
                        .clicked()
                    {
                        *suggest = Some(SuggestWait::request(cx, h.address.clone(), terms));
                        ui.close();
                    }
                    if ui.button("Copy address").clicked() {
                        ui.ctx().copy_text(h.address.clone());
                        ui.close();
                    }
                    let spec = cx
                        .state
                        .selected_module
                        .as_ref()
                        .and_then(|d| check_spec(d, &h.address, None));
                    if ui
                        .add_enabled(
                            spec.is_some() && !checking,
                            Button::new("Check with selected module"),
                        )
                        .on_disabled_hover_text(if checking {
                            "A check is already running"
                        } else {
                            "Select an exploit or auxiliary module in the Modules tab first"
                        })
                        .clicked()
                        && let Some(spec) = spec
                    {
                        cx.engine.send(Command::CheckModule(spec));
                        ui.close();
                    }
                });
                resp.on_hover_ui(|ui| {
                    for line in tooltip_lines(h) {
                        ui.label(line);
                    }
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostInfo {
        HostInfo {
            address: "10.0.0.1".into(),
            name: "box".into(),
            os_name: "Linux 5".into(),
            os: OsKind::Linux,
            state: "alive".into(),
            owned: true,
            services: vec![ServiceInfo {
                port: 22,
                proto: "tcp".into(),
                name: "ssh".into(),
                info: "OpenSSH 8".into(),
            }],
            vulns: vec!["CVE-1".into()],
        }
    }

    #[test]
    fn json_round_trip_and_rejections() {
        let hosts = vec![host()];
        let json = hosts_to_json(&hosts).unwrap_or_default();
        assert_eq!(hosts_from_json(&json), Ok(hosts));
        assert!(hosts_from_json("{}").is_err());
        assert!(hosts_from_json(r#"{"version":9,"hosts":[]}"#).is_err());
        let minimal = hosts_from_json(r#"{"version":1,"hosts":[{"address":"a"}]}"#);
        assert_eq!(minimal.map(|h| h[0].os), Ok(OsKind::Unknown));
    }

    #[test]
    fn read_hosts_reports_errors_inline() {
        let dir = std::env::temp_dir().join(format!("msf-gui-targets-{}", std::process::id()));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let good = dir.join("good.json");
        let json = hosts_to_json(&[host()]).unwrap_or_default();
        assert!(std::fs::write(&good, json).is_ok());
        assert_eq!(read_hosts(&good).map(|h| h.len()), Ok(1));
        let bad = dir.join("bad.json");
        assert!(std::fs::write(&bad, "nope").is_ok());
        assert!(read_hosts(&bad).is_err());
        assert!(read_hosts(&dir.join("missing.json")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terms_are_distinct_and_capped() {
        let mut h = host();
        h.services = (0..20)
            .map(|i| ServiceInfo {
                port: i,
                proto: "tcp".into(),
                name: format!("svc{}", i % 10),
                info: String::new(),
            })
            .collect();
        let t = host_terms(&h);
        assert_eq!(t.len(), MAX_SUGGEST_TERMS);
        assert_eq!(t[0], "svc0");
    }
}
