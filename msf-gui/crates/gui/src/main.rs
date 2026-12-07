// No console window behind the GUI in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use msf_core::engine::{Engine, HttpConnector};
use msf_gui::app::App;
use msf_gui::config::Settings;
use msf_gui::login::LoginState;
use msf_gui::theme;
use std::sync::Arc;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The runtime must outlive the window: the engine's tasks run on it.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let handle = rt.handle().clone();
    let (settings, config_error) = Settings::load_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Metasploit GUI")
            .with_inner_size([1200.0, 780.0])
            .with_min_inner_size([820.0, 540.0]),
        ..eframe::NativeOptions::default()
    };
    eframe::run_native(
        "Metasploit GUI",
        options,
        Box::new(move |cc| {
            theme::apply(&cc.egui_ctx);
            let ctx = cc.egui_ctx.clone();
            let engine = Engine::spawn(
                handle.clone(),
                HttpConnector,
                Arc::new(move || ctx.request_repaint()),
            );
            let mut app = App::new(engine, handle, settings, LoginState::env_password());
            if let Some(e) = config_error {
                app.report_error("Config", e.to_string());
            }
            Ok(Box::new(app))
        }),
    )?;
    // `App::drop` already logged out and waited (bounded) before the window closed.
    // Plain `drop` would wait forever for `spawn_blocking` readers (e.g. WSL nmap pipes).
    rt.shutdown_timeout(Duration::from_secs(1));
    Ok(())
}
