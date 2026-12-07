//! Headless smoke test: real engine + mock msfrpcd + the App drawn into a bare egui Context.

use egui::RawInput;
use mock_msfrpcd::{MockServer, Scenario, SessionSpec};
use msf_core::engine::{Engine, HttpConnector};
use msf_core::modules::ModuleType;
use msf_core::protocol::Command;
use msf_core::state::ConnStatus;
use msf_gui::app::App;
use msf_gui::config::{Config, Settings, TlsMode};
use msf_gui::tabs::Tab;
use msf_rpc::format_fingerprint;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;

fn make_app(ctx: &egui::Context, port: u16, use_ssl: bool, mode: TlsMode, pass: &str) -> App {
    let c2 = ctx.clone();
    let engine = Engine::spawn(
        Handle::current(),
        HttpConnector,
        Arc::new(move || c2.request_repaint()),
    );
    let settings = Settings::in_memory(Config {
        port,
        use_ssl,
        tls_mode: mode,
        ..Config::default()
    });
    App::new(engine, Handle::current(), settings, Some(pass.to_owned()))
}

fn frame(ctx: &egui::Context, app: &mut App) {
    let out = ctx.run_ui(RawInput::default(), |ui| app.frame(ui));
    out.drop_without_applying_deltas();
}

/// Runs frames until `done` holds (the engine works on other threads).
async fn until(ctx: &egui::Context, app: &mut App, what: &str, done: impl Fn(&App) -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done(app) {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        frame(ctx, app);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connects_and_every_tab_draws() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    server.add_session(SessionSpec::shell("192.0.2.10"));
    let ctx = egui::Context::default();
    let mut app = make_app(&ctx, server.addr().port(), false, TlsMode::Verify, "msf");

    // Login screen draws, then Enter-equivalent connect.
    for _ in 0..3 {
        frame(&ctx, &mut app);
    }
    app.connect(&ctx);
    until(&ctx, &mut app, "Connected", |a| a.state.is_connected()).await;
    until(&ctx, &mut app, "module list", |a| {
        !a.state.module_names.is_empty()
    })
    .await;
    assert!(
        app.state
            .module_names
            .iter()
            .all(|n| n.starts_with("exploit/"))
    );

    // Load a module (as a click in the list would) and an exploit payload, draw the editor.
    let first = app.state.module_names[0].clone();
    app.engine().send(Command::LoadModule {
        kind: ModuleType::Exploit,
        name: first,
    });
    until(&ctx, &mut app, "module detail", |a| {
        a.state.selected_module.is_some()
    })
    .await;
    app.engine().send(Command::ConsoleCreate);
    until(&ctx, &mut app, "console", |a| !a.state.consoles.is_empty()).await;
    until(&ctx, &mut app, "session", |a| !a.state.sessions.is_empty()).await;

    for tab in Tab::ALL {
        app.tab = tab;
        for _ in 0..4 {
            frame(&ctx, &mut app);
        }
    }
    assert!(
        app.state.toasts.is_empty(),
        "errors: {:?}",
        app.state.toasts
    );
    app.engine().send(Command::Disconnect);
    until(&ctx, &mut app, "Disconnected", |a| !a.state.is_connected()).await;
    frame(&ctx, &mut app);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_is_shown_inline() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let ctx = egui::Context::default();
    let mut app = make_app(&ctx, server.addr().port(), false, TlsMode::Verify, "wrong");
    app.connect(&ctx);
    until(&ctx, &mut app, "ConnectFailed", |a| {
        matches!(a.state.conn, ConnStatus::Failed(_))
    })
    .await;
    frame(&ctx, &mut app);
    assert!(!app.state.toasts.is_empty());
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_pin_first_use_then_match_then_mismatch() {
    let server = MockServer::start_tls(Scenario::default()).await.unwrap();
    let port = server.addr().port();
    let ctx = egui::Context::default();
    let mut app = make_app(&ctx, port, true, TlsMode::Pin, "msf");

    // First use: the fingerprint is offered for confirmation, nothing is connected yet.
    app.connect(&ctx);
    until(&ctx, &mut app, "fingerprint prompt", |a| {
        a.login.pending_fingerprint().is_some()
    })
    .await;
    let fp = app.login.pending_fingerprint().unwrap();
    let shown = format_fingerprint(&fp).replace(':', "").to_lowercase();
    assert_eq!(Some(shown), server.cert_sha256());
    assert!(!app.state.is_connected());
    frame(&ctx, &mut app); // confirm dialog draws
    app.confirm_pin(true);
    until(&ctx, &mut app, "Connected", |a| a.state.is_connected()).await;
    assert_eq!(app.settings.config.pin("127.0.0.1", port), Some(fp));

    // Stored pin matches: no prompt, straight to connected.
    app.engine().send(Command::Disconnect);
    until(&ctx, &mut app, "Disconnected", |a| !a.state.is_connected()).await;
    app.connect(&ctx);
    until(&ctx, &mut app, "Connected again", |a| {
        a.state.is_connected()
    })
    .await;
    assert!(app.login.pending_fingerprint().is_none());

    // Stored pin differs: refuse with a clear message.
    app.engine().send(Command::Disconnect);
    until(&ctx, &mut app, "Disconnected", |a| !a.state.is_connected()).await;
    app.settings.config.set_pin("127.0.0.1", port, &[9u8; 32]);
    app.connect(&ctx);
    until(&ctx, &mut app, "mismatch error", |a| {
        a.login.error.is_some()
    })
    .await;
    let msg = app.login.error.clone().unwrap_or_default();
    assert!(msg.contains("mismatch"), "{msg}");
    assert!(!app.state.is_connected());
    server.shutdown().await;
}
