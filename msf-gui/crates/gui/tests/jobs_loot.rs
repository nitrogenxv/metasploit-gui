//! Headless Jobs / Loot tab tests: real engine + mock msfrpcd + the App drawn into a bare egui Context.

use egui::RawInput;
use mock_msfrpcd::{MockServer, Scenario};
use msf_core::engine::{Engine, HttpConnector};
use msf_core::protocol::Command;
use msf_gui::app::App;
use msf_gui::config::{Config, Settings, TlsMode};
use msf_gui::tabs::Tab;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;

fn make_app(ctx: &egui::Context, port: u16) -> App {
    let c2 = ctx.clone();
    let engine = Engine::spawn(
        Handle::current(),
        HttpConnector,
        Arc::new(move || c2.request_repaint()),
    );
    let settings = Settings::in_memory(Config {
        port,
        use_ssl: false,
        tls_mode: TlsMode::Verify,
        ..Config::default()
    });
    App::new(engine, Handle::current(), settings, Some("msf".to_owned()))
}

fn frame(ctx: &egui::Context, app: &mut App) {
    let out = ctx.run_ui(RawInput::default(), |ui| app.frame(ui));
    out.drop_without_applying_deltas();
}

async fn until(ctx: &egui::Context, app: &mut App, what: &str, done: impl Fn(&App) -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done(app) {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        frame(ctx, app);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

async fn connected(server: &MockServer) -> (egui::Context, App) {
    let ctx = egui::Context::default();
    let mut app = make_app(&ctx, server.addr().port());
    app.connect(&ctx);
    until(&ctx, &mut app, "Connected", |a| a.state.is_connected()).await;
    (ctx, app)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn job_renders_and_stop_reaches_the_mock() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let (ctx, mut app) = connected(&server).await;
    app.tab = Tab::Jobs;
    frame(&ctx, &mut app);
    let id = server.add_job("exploit/fake/demo");
    until(&ctx, &mut app, "job in state", |a| {
        a.state.jobs.iter().any(|j| j.id == id)
    })
    .await;
    for _ in 0..3 {
        frame(&ctx, &mut app);
    }

    app.engine().send(Command::StopJob { id });
    until(&ctx, &mut app, "job gone", |a| a.state.jobs.is_empty()).await;
    assert!(server.requests().iter().any(|m| m == "job.stop"));
    until(&ctx, &mut app, "history entry", |a| {
        a.state.job_history.iter().any(|j| j.id == id)
    })
    .await;
    for _ in 0..3 {
        frame(&ctx, &mut app); // empty list + history draw
    }
    assert!(app.state.toasts.is_empty(), "{:?}", app.state.toasts);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loot_refreshes_on_first_show_and_draws() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let (ctx, mut app) = connected(&server).await;
    app.tab = Tab::Loot;
    // The engine asks for the daemon's current workspace (empty name); the mock only fills
    // "default", so the list stays empty here. The request reaching the mock proves the refresh.
    let end = Instant::now() + Duration::from_secs(10);
    while !server.requests().iter().any(|m| m == "db.loots") {
        assert!(Instant::now() < end, "RefreshLoot never reached the mock");
        frame(&ctx, &mut app);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let sent = server
        .requests()
        .iter()
        .filter(|m| *m == "db.loots")
        .count();
    assert_eq!(sent, 1, "refresh must be sent once on first show");
    app.engine().send(Command::RefreshLoot); // the Refresh button
    for _ in 0..3 {
        frame(&ctx, &mut app);
    }
    assert!(app.state.toasts.is_empty(), "{:?}", app.state.toasts);
    server.shutdown().await;
}
