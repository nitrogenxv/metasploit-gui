//! Recon tab: start / cancel one port scan, show its live status and results, and offer
//! module suggestions and checks per open port.
//!
//! The engine runs at most one scan and pushes its progress as events, so this tab has no
//! timers or polling: it only renders `AppState` and sends commands.

use super::{Tab, TabCtx};
use crate::theme;
use egui::{Button, Color32, ComboBox, RichText, ScrollArea, Spinner, TextEdit, Ui};
use msf_core::engine::{CTX_SUGGEST, DEFAULT_PORTS, validate_ports, validate_target};
use msf_core::modules::{ModuleType, port_service, rank_score, suggest_terms};
use msf_core::protocol::{Command, ModuleDetail, RunSpec, ScanBackendKind, ScanStatus, UserError};
use msf_core::state::{AppState, ConnStatus, ScanState};
use std::collections::BTreeMap;

/// Result rows drawn; a /16 scan could produce far more than a table can show.
const MAX_ROWS: usize = 1000;

pub struct ReconUi {
    target: String,
    ports: String,
    backend: ScanBackendKind,
    /// A scan was running last frame, so its end can trigger one host refresh.
    was_running: bool,
    suggest: Option<SuggestWait>,
}

impl Default for ReconUi {
    fn default() -> Self {
        Self {
            target: String::new(),
            ports: String::new(),
            backend: ScanBackendKind::ConsolePortscan,
            was_running: false,
            suggest: None,
        }
    }
}

const BACKENDS: [(ScanBackendKind, &str); 3] = [
    (ScanBackendKind::ConsolePortscan, "Console portscan"),
    (ScanBackendKind::DbNmap, "db_nmap (needs database)"),
    (ScanBackendKind::WslNmap, "WSL nmap (needs wsl.exe)"),
];

fn backend_label(b: ScanBackendKind) -> &'static str {
    BACKENDS
        .iter()
        .find(|(k, _)| *k == b)
        .map_or("?", |(_, l)| l)
}

/// `RunSpec` that checks `detail` against `host` (and `port`, when known). Only exploit and
/// auxiliary modules can be checked.
pub fn check_spec(detail: &ModuleDetail, host: &str, port: Option<u16>) -> Option<RunSpec> {
    if !matches!(detail.kind, ModuleType::Exploit | ModuleType::Auxiliary) {
        return None;
    }
    let mut options = BTreeMap::from([("RHOSTS".to_owned(), host.to_owned())]);
    if let Some(p) = port {
        options.insert("RPORT".to_owned(), p.to_string());
    }
    Some(RunSpec {
        kind: detail.kind,
        name: detail.name.clone(),
        options,
        payload: None,
    })
}

/// Where a `SuggestModules` request stands, derived from `AppState` alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuggestStatus {
    Waiting,
    Done,
    Failed(String),
}

/// A pending or finished suggestion request for `key`.
#[derive(Debug, Clone)]
pub struct SuggestWait {
    key: String,
    toasts: usize,
    last_toast: Option<UserError>,
}

impl SuggestWait {
    /// Sends the request and starts waiting for its answer.
    pub fn request(cx: &TabCtx<'_>, key: String, terms: Vec<String>) -> Self {
        cx.engine.send(Command::SuggestModules {
            key: key.clone(),
            terms,
        });
        Self {
            key,
            toasts: cx.state.toasts.len(),
            last_toast: cx.state.toasts.back().cloned(),
        }
    }

    pub fn status(&self, state: &AppState) -> SuggestStatus {
        if state
            .module_suggestions
            .as_ref()
            .is_some_and(|s| s.key == self.key)
        {
            return SuggestStatus::Done;
        }
        match state.toasts.back() {
            Some(t)
                if t.context == CTX_SUGGEST
                    && (state.toasts.len() != self.toasts
                        || Some(t) != self.last_toast.as_ref()) =>
            {
                SuggestStatus::Failed(t.message.clone())
            }
            _ => SuggestStatus::Waiting,
        }
    }
}

fn rank_colour(rank: &str) -> Color32 {
    match rank_score(rank) {
        5.. => theme::NEON_GREEN,
        3..=4 => theme::NEON_BLUE,
        1..=2 => theme::WARN,
        _ => theme::MUTED,
    }
}

/// The suggestions list for `wait`; loading a module sends `LoadModule`, so it shows up in
/// the Modules tab and becomes the module used by "Check".
pub fn suggestions_ui(ui: &mut Ui, cx: &TabCtx<'_>, wait: &SuggestWait) {
    ui.label(RichText::new(format!("Suggested modules for {}", wait.key)).strong());
    match wait.status(cx.state) {
        SuggestStatus::Waiting => {
            ui.horizontal(|ui| {
                ui.add(Spinner::new());
                ui.label("Searching modules...");
            });
        }
        SuggestStatus::Failed(m) => {
            ui.label(RichText::new(m).color(theme::NEON_RED));
        }
        SuggestStatus::Done => {
            let modules = cx
                .state
                .module_suggestions
                .as_ref()
                .map_or(&[][..], |s| &s.modules[..]);
            if modules.is_empty() {
                ui.label(RichText::new("No exploit modules found.").color(theme::MUTED));
            }
            ScrollArea::vertical()
                .id_salt(("suggestions", &wait.key))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for m in modules {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{:<9}", m.rank)).color(rank_colour(&m.rank)),
                            );
                            ui.monospace(&m.name);
                            if ui
                                .small_button("Load")
                                .on_hover_text(
                                    "Open in the Modules tab; Check then uses this module",
                                )
                                .clicked()
                                && let Some((kind, _)) = m.name.split_once('/')
                                && let Some(kind) = ModuleType::parse(kind)
                            {
                                cx.engine.send(Command::LoadModule {
                                    kind,
                                    name: m.name.clone(),
                                });
                                cx.switch_to.set(Some(Tab::Modules));
                            }
                        });
                    }
                });
        }
    }
}

/// One-line outcome of the latest check, if any.
fn check_status(state: &AppState) -> Option<String> {
    if let Some((_, name, true)) = &state.running {
        return Some(format!("Checking {name}..."));
    }
    let r = state.last_run.as_ref().filter(|r| r.check)?;
    let job = r.job_id.map_or(String::new(), |j| format!(" (job {j})"));
    Some(format!("Check of {} submitted{job}", r.name))
}

pub fn show(ui: &mut Ui, cx: &mut TabCtx<'_>, s: &mut ReconUi) {
    let state = cx.state;
    let running = matches!(state.scan, ScanState::Running { .. });
    let has_db = matches!(state.conn, ConnStatus::Connected { has_db: true, .. });
    let completed = state
        .scan_result
        .as_ref()
        .is_some_and(|o| o.status == ScanStatus::Completed);
    // Once per finished scan: pick up what a database backend imported.
    if s.was_running && !running && completed && has_db {
        cx.engine.send(Command::RefreshHosts {
            workspace: String::new(),
        });
    }
    s.was_running = running;

    let target_err = (!s.target.trim().is_empty())
        .then(|| validate_target(&s.target).err())
        .flatten();
    let ports_err = validate_ports(Some(&s.ports)).err();
    let no_db = s.backend == ScanBackendKind::DbNmap && !has_db;
    let can_start = state.is_connected()
        && !running
        && !s.target.trim().is_empty()
        && target_err.is_none()
        && ports_err.is_none()
        && !no_db;

    let mut start = false;
    ui.add_enabled_ui(!running, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Target");
            let r = ui.add(
                TextEdit::singleline(&mut s.target)
                    .hint_text("10.0.0.5, 10.0.0.0/24, host.lab")
                    .desired_width(240.0),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                start = true;
            }
            ui.label("Ports");
            ui.add(
                TextEdit::singleline(&mut s.ports)
                    .hint_text(DEFAULT_PORTS)
                    .desired_width(130.0),
            );
            ui.label("Backend");
            ComboBox::from_id_salt("recon_backend")
                .selected_text(backend_label(s.backend))
                .show_ui(ui, |ui| {
                    for (kind, label) in BACKENDS {
                        ui.selectable_value(&mut s.backend, kind, label);
                    }
                });
        });
    });
    ui.horizontal(|ui| {
        start |= ui
            .add_enabled(can_start, Button::new("Start scan"))
            .clicked();
        if ui.add_enabled(running, Button::new("Cancel")).clicked() {
            cx.engine.send(Command::CancelScan);
        }
        match &state.scan {
            ScanState::Running { message, .. } => {
                ui.add(Spinner::new());
                ui.label(message);
            }
            ScanState::Idle => status_line(ui, state),
        }
    });
    if can_start && start {
        let ports = s.ports.trim();
        cx.engine.send(Command::StartScan {
            backend: s.backend,
            target: s.target.trim().to_owned(),
            ports: (!ports.is_empty()).then(|| ports.to_owned()),
        });
    }
    let hint = |ui: &mut Ui, text: String, colour: Color32| {
        ui.label(RichText::new(text).color(colour));
    };
    if let Some(e) = target_err {
        hint(ui, format!("Target: {e}"), theme::NEON_RED);
    }
    if let Some(e) = ports_err {
        hint(ui, format!("Ports: {e}"), theme::NEON_RED);
    }
    if no_db {
        hint(
            ui,
            "db_nmap needs msfrpcd connected to a database (run msfdb init and reconnect).".into(),
            theme::WARN,
        );
    }
    if s.backend == ScanBackendKind::WslNmap {
        hint(
            ui,
            "WSL nmap runs nmap through wsl.exe, so WSL with nmap installed is required.".into(),
            theme::MUTED,
        );
    }
    hint(
        ui,
        "Scan only targets you are authorized to test.".into(),
        theme::MUTED,
    );
    if let Some(line) = check_status(state) {
        hint(ui, line, theme::NEON_BLUE);
    }
    ui.separator();

    if s.suggest.is_some() {
        egui::Panel::bottom("recon_suggestions")
            .resizable(true)
            .default_size(170.0)
            .show(ui, |ui| {
                if let Some(w) = &s.suggest {
                    suggestions_ui(ui, cx, w);
                }
            });
    }
    egui::CentralPanel::default().show(ui, |ui| results(ui, cx, s));
}

fn status_line(ui: &mut Ui, state: &AppState) {
    let Some(o) = &state.scan_result else {
        return;
    };
    let (text, colour) = match &o.status {
        ScanStatus::Completed => {
            let ports: usize = o.hosts.iter().map(|h| h.services.len()).sum();
            (
                format!(
                    "Done: {ports} open ports on {} hosts ({})",
                    o.hosts.len(),
                    o.target
                ),
                theme::NEON_GREEN,
            )
        }
        ScanStatus::Cancelled => ("Scan cancelled".to_owned(), theme::WARN),
        ScanStatus::Failed(why) => (format!("Scan failed: {why}"), theme::NEON_RED),
    };
    ui.label(RichText::new(text).color(colour));
}

fn results(ui: &mut Ui, cx: &TabCtx<'_>, s: &mut ReconUi) {
    let Some(outcome) = cx
        .state
        .scan_result
        .as_ref()
        .filter(|o| o.status == ScanStatus::Completed)
    else {
        ui.label(RichText::new("No results yet. Start a scan.").color(theme::MUTED));
        return;
    };
    if outcome.hosts.iter().all(|h| h.services.is_empty()) {
        ui.label(RichText::new("The scan found no open ports.").color(theme::MUTED));
        return;
    }
    let checking = matches!(cx.state.running, Some((_, _, true)));
    let mut total = 0;
    ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("recon_results")
                .striped(true)
                .num_columns(6)
                .show(ui, |ui| {
                    for h in ["Host", "Port", "Proto", "Service", "Info", ""] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for host in &outcome.hosts {
                        for svc in &host.services {
                            total += 1;
                            if total > MAX_ROWS {
                                continue;
                            }
                            let info = format!("{} {}", svc.product, svc.version);
                            let info = info.trim();
                            ui.label(&host.ip);
                            ui.label(svc.port.to_string());
                            ui.label(&svc.proto);
                            if svc.service.is_empty() {
                                // Guessed from the port number (console portscan has no names).
                                ui.label(RichText::new(port_service(svc.port)).color(theme::MUTED));
                            } else {
                                ui.label(&svc.service);
                            }
                            ui.label(info);
                            ui.horizontal(|ui| {
                                row_actions(ui, cx, s, &host.ip, svc, info, checking);
                            });
                            ui.end_row();
                        }
                    }
                });
            if total > MAX_ROWS {
                ui.label(
                    RichText::new(format!("{} more rows not shown", total - MAX_ROWS))
                        .color(theme::WARN),
                );
            }
        });
}

fn row_actions(
    ui: &mut Ui,
    cx: &TabCtx<'_>,
    s: &mut ReconUi,
    ip: &str,
    svc: &msf_core::parse::nmap::Service,
    info: &str,
    checking: bool,
) {
    let name = if svc.service.is_empty() {
        port_service(svc.port)
    } else {
        &svc.service
    };
    let terms = suggest_terms(name, info);
    let suggest = ui
        .add_enabled(!terms.is_empty(), Button::new("Suggest modules").small())
        .on_disabled_hover_text("No service or product name to search for");
    if suggest.clicked() {
        s.suggest = Some(SuggestWait::request(
            cx,
            format!("{ip}:{}", svc.port),
            terms,
        ));
    }
    let spec = cx
        .state
        .selected_module
        .as_ref()
        .and_then(|d| check_spec(d, ip, Some(svc.port)));
    let check = ui
        .add_enabled(spec.is_some() && !checking, Button::new("Check").small())
        .on_disabled_hover_text(if checking {
            "A check is already running"
        } else {
            "Select an exploit or auxiliary module in the Modules tab first"
        });
    if check.clicked()
        && let Some(spec) = spec
    {
        cx.engine.send(Command::CheckModule(spec));
    }
}
