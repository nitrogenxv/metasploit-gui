//! Tab registry. Each tab file exposes `<Name>Ui` (UI-only state) and
//! `show(ui, &mut TabCtx, &mut <Name>Ui)`; this file wires them up once so a tab's real UI
//! never requires editing `app.rs` or this file.

pub mod console;
pub mod jobs;
pub mod listener;
pub mod loot;
pub mod modules;
pub mod payload;
pub mod recon;
pub mod sessions;
pub mod targets;

use msf_core::engine::EngineHandle;
use msf_core::state::AppState;
use std::cell::Cell;

/// What a tab may read and do: render from `state`, act through `engine`.
pub struct TabCtx<'a> {
    pub state: &'a AppState,
    pub engine: &'a EngineHandle,
    /// A tab sets this to jump the window to another tab next frame (e.g. "Load" in
    /// Recon/Targets switching to Modules, where the loaded module becomes visible).
    pub switch_to: &'a Cell<Option<Tab>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Modules,
    Recon,
    Targets,
    Console,
    Listener,
    Payload,
    Sessions,
    Loot,
    Jobs,
}

impl Tab {
    pub const ALL: [Tab; 9] = [
        Tab::Modules,
        Tab::Recon,
        Tab::Targets,
        Tab::Console,
        Tab::Listener,
        Tab::Payload,
        Tab::Sessions,
        Tab::Loot,
        Tab::Jobs,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Modules => "Modules",
            Tab::Recon => "Recon",
            Tab::Targets => "Targets",
            Tab::Console => "Console",
            Tab::Listener => "Listener",
            Tab::Payload => "Payload",
            Tab::Sessions => "Sessions",
            Tab::Loot => "Loot",
            Tab::Jobs => "Jobs",
        }
    }
}

/// UI-only state of every tab.
#[derive(Default)]
pub struct TabsUi {
    pub modules: modules::ModulesUi,
    pub recon: recon::ReconUi,
    pub targets: targets::TargetsUi,
    pub console: console::ConsoleUi,
    pub listener: listener::ListenerUi,
    pub payload: payload::PayloadUi,
    pub sessions: sessions::SessionsUi,
    pub loot: loot::LootUi,
    pub jobs: jobs::JobsUi,
}

impl TabsUi {
    /// Draws `tab`.
    pub fn show(&mut self, tab: Tab, ui: &mut egui::Ui, cx: &mut TabCtx<'_>) {
        match tab {
            Tab::Modules => modules::show(ui, cx, &mut self.modules),
            Tab::Recon => recon::show(ui, cx, &mut self.recon),
            Tab::Targets => targets::show(ui, cx, &mut self.targets),
            Tab::Console => console::show(ui, cx, &mut self.console),
            Tab::Listener => listener::show(ui, cx, &mut self.listener),
            Tab::Payload => payload::show(ui, cx, &mut self.payload),
            Tab::Sessions => sessions::show(ui, cx, &mut self.sessions),
            Tab::Loot => loot::show(ui, cx, &mut self.loot),
            Tab::Jobs => jobs::show(ui, cx, &mut self.jobs),
        }
    }

    /// Called once when a connection is established: fresh UI state plus initial loads.
    pub fn on_connected(&mut self, engine: &EngineHandle) {
        *self = TabsUi::default();
        modules::on_connected(engine);
    }
}
