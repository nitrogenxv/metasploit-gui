//! The application: each frame drains engine events into `AppState`, then draws.

use crate::config::Settings;
use crate::login::LoginState;
use crate::tabs::{Tab, TabCtx, TabsUi};
use crate::theme;
use egui::{Frame, RichText, ScrollArea, Ui};
use std::cell::Cell;
use msf_core::engine::EngineHandle;
use msf_core::protocol::{Command, Event, UserError};
use msf_core::reducer::reduce;
use msf_core::state::{AppState, ConnStatus};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;

/// How long closing the window waits for the engine to drop the connection.
const EXIT_WAIT: Duration = Duration::from_secs(2);
/// Margin on top of [`EXIT_WAIT`] for the engine's `LoggedOut` (consoles freed, logout done).
const LOGOUT_GRACE: Duration = Duration::from_millis(250);

/// Newest errors shown in the bottom bar; older ones stay in `AppState::toasts`.
const TOASTS_SHOWN: usize = 5;

pub struct App {
    pub state: AppState,
    engine: EngineHandle,
    rt: Handle,
    pub settings: Settings,
    pub login: LoginState,
    pub tab: Tab,
    tabs: TabsUi,
    log_open: bool,
    was_connected: bool,
}

impl App {
    pub fn new(
        engine: EngineHandle,
        rt: Handle,
        settings: Settings,
        env_password: Option<String>,
    ) -> Self {
        let login = LoginState::new(&settings, env_password);
        Self {
            state: AppState::new(),
            engine,
            rt,
            settings,
            login,
            tab: Tab::default(),
            tabs: TabsUi::default(),
            log_open: false,
            was_connected: false,
        }
    }

    pub fn engine(&self) -> &EngineHandle {
        &self.engine
    }

    /// Asks the engine to log out and waits (bounded) until it has, so the token does not stay
    /// valid on the daemon. Blocks the calling thread; the engine runs on its own runtime.
    /// Safe to call twice.
    pub fn shutdown_and_wait(&mut self) {
        let connected = self.state.is_connected();
        self.engine.send(Command::Shutdown);
        if !connected {
            return;
        }
        let end = Instant::now() + EXIT_WAIT + LOGOUT_GRACE;
        while Instant::now() < end {
            let events = self.engine.drain_events();
            let done = events.iter().any(|e| matches!(e, Event::LoggedOut));
            for ev in events {
                reduce(&mut self.state, ev);
            }
            if done {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Starts connecting with the values currently in the login form (what Enter does).
    pub fn connect(&mut self, ctx: &egui::Context) {
        self.login.start(
            &mut self.settings,
            &mut self.state,
            &self.engine,
            &self.rt,
            ctx,
        );
    }

    /// Answers the certificate-trust dialog (what its buttons do).
    pub fn confirm_pin(&mut self, accept: bool) {
        self.login
            .resolve_confirm(accept, &mut self.settings, &mut self.state, &self.engine);
    }

    /// Shows an error in the bottom bar (for failures that did not come from the engine).
    pub fn report_error(&mut self, context: &str, message: String) {
        reduce(
            &mut self.state,
            Event::Error(UserError::new(context, message)),
        );
    }

    /// Moves every queued engine event into the state and reacts to connection changes.
    pub fn pump(&mut self) {
        for ev in self.engine.drain_events() {
            if matches!(ev, Event::ConnectFailed(_)) {
                self.login.on_failed();
            }
            reduce(&mut self.state, ev);
        }
        let now = self.state.is_connected();
        if now && !self.was_connected {
            self.tabs.on_connected(&self.engine);
            for e in self.login.on_connected() {
                self.report_error("Keyring", e);
            }
        }
        self.was_connected = now;
    }

    /// One frame: pump events, then draw the login screen or the main window.
    pub fn frame(&mut self, ui: &mut Ui) {
        self.pump();
        if self.state.is_connected() {
            self.top_bars(ui);
        }
        self.toast_bar(ui);
        if self.state.is_connected() {
            self.log_panel(ui);
            egui::CentralPanel::default().show(ui, |ui| {
                let switch_to = Cell::new(None);
                let mut cx = TabCtx {
                    state: &self.state,
                    engine: &self.engine,
                    switch_to: &switch_to,
                };
                self.tabs.show(self.tab, ui, &mut cx);
                if let Some(t) = switch_to.get() {
                    self.tab = t;
                }
            });
        } else {
            egui::CentralPanel::default()
                .frame(Frame::new().fill(theme::BG))
                .show(ui, |ui| {
                    self.login.show(
                        ui,
                        &mut self.settings,
                        &mut self.state,
                        &self.engine,
                        &self.rt,
                    );
                });
        }
    }

    fn top_bars(&mut self, ui: &mut Ui) {
        egui::Panel::top("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                match &self.state.conn {
                    ConnStatus::Connected { version, has_db } => {
                        ui.colored_label(theme::NEON_GREEN, "connected");
                        ui.label(format!("Metasploit {version}"));
                        ui.label(
                            RichText::new(if *has_db {
                                "database: yes"
                            } else {
                                "database: no"
                            })
                            .color(theme::MUTED),
                        );
                    }
                    other => {
                        ui.label(format!("{other:?}"));
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Disconnect").clicked() {
                        self.engine.send(Command::Disconnect);
                    }
                    ui.toggle_value(&mut self.log_open, "Log");
                });
            });
        });
        egui::Panel::top("tab_bar").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for t in Tab::ALL {
                    ui.selectable_value(&mut self.tab, t, t.label());
                }
            });
        });
    }

    fn toast_bar(&mut self, ui: &mut Ui) {
        if self.state.toasts.is_empty() {
            return;
        }
        let mut dismiss = None;
        let mut clear = false;
        let total = self.state.toasts.len();
        egui::Panel::bottom("toast_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Errors ({total})"))
                        .color(theme::NEON_RED)
                        .strong(),
                );
                clear = ui.small_button("Dismiss all").clicked();
            });
            ScrollArea::vertical()
                .max_height(110.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    let skip = total.saturating_sub(TOASTS_SHOWN);
                    for (i, t) in self.state.toasts.iter().enumerate().skip(skip).rev() {
                        ui.horizontal_wrapped(|ui| {
                            if ui.small_button("x").clicked() {
                                dismiss = Some(i);
                            }
                            ui.colored_label(theme::NEON_RED, t.to_string());
                        });
                    }
                });
        });
        if clear {
            self.state.toasts.clear();
        } else if let Some(i) = dismiss {
            self.state.toasts.remove(i);
        }
    }

    fn log_panel(&mut self, ui: &mut Ui) {
        if !self.log_open {
            return;
        }
        egui::Panel::bottom("log_panel")
            .resizable(true)
            .default_size(120.0)
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for line in &self.state.log {
                            ui.label(RichText::new(line).monospace().color(theme::MUTED));
                        }
                    });
            });
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Closing the window drops the app, then the runtime: log out first.
        self.shutdown_and_wait();
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.frame(ui);
    }
}
