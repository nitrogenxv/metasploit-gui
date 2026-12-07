//! Closing the app logs out on the daemon before the runtime goes away.

use egui::RawInput;
use mock_msfrpcd::{MockServer, Scenario};
use msf_core::engine::{Engine, HttpConnector};
use msf_gui::app::App;
use msf_gui::config::{Config, Settings, TlsMode};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_a_connected_app_sends_logout() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let ctx = egui::Context::default();
    let c2 = ctx.clone();
    let engine = Engine::spawn(
        Handle::current(),
        HttpConnector,
        Arc::new(move || c2.request_repaint()),
    );
    let settings = Settings::in_memory(Config {
        port: server.addr().port(),
        use_ssl: false,
        tls_mode: TlsMode::Verify,
        ..Config::default()
    });
    let mut app = App::new(engine, Handle::current(), settings, Some("msf".to_owned()));
    app.connect(&ctx);
    let end = Instant::now() + Duration::from_secs(10);
    while !app.state.is_connected() {
        assert!(Instant::now() < end, "timed out waiting for Connected");
        let out = ctx.run_ui(RawInput::default(), |ui| app.frame(ui));
        out.drop_without_applying_deltas();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let started = Instant::now();
    drop(app);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "wait is bounded"
    );
    assert!(
        server.requests().iter().any(|r| r == "auth.logout"),
        "{:?}",
        server.requests()
    );
}
