//! Headless integration test for the Meterpreter extras (Sessions tab): real engine + mock
//! msfrpcd + a bare egui::Context, same shape as `tests/smoke.rs`. Verifies the exact text
//! the builders produce reaches the session (the mock msfrpcd echoes back whatever a
//! `session.meterpreter_write` sent) and that the SOCKS starter goes through `module.execute`.

use egui::RawInput;
use mock_msfrpcd::{MockServer, Scenario, SessionSpec};
use msf_core::engine::{Engine, HttpConnector};
use msf_core::protocol::Command;
use msf_gui::app::App;
use msf_gui::config::{Config, Settings, TlsMode};
use msf_gui::tabs::sessions::{
    build_autoroute_cmd, build_download_cmd, build_socks_spec, build_upload_cmd,
};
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

/// The session scrollback text seen so far, concatenated.
fn session_text(app: &App, id: u32) -> String {
    app.state
        .session_output
        .get(&id)
        .map(|sb| sb.spans().map(|s| s.text.as_str()).collect::<String>())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn meterpreter_extras_reach_the_session_and_socks_hits_module_execute() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let id = server.add_session(SessionSpec::meterpreter("192.0.2.10"));
    let ctx = egui::Context::default();
    let mut app = make_app(&ctx, server.addr().port());

    app.connect(&ctx);
    until(&ctx, &mut app, "Connected", |a| a.state.is_connected()).await;
    until(&ctx, &mut app, "session", |a| !a.state.sessions.is_empty()).await;

    // Screenshot: a plain literal command, same path as the other extras.
    app.engine().send(Command::SessionMeterpreter {
        id,
        cmd: "screenshot".to_string(),
    });
    until(&ctx, &mut app, "screenshot echoed", |a| {
        session_text(a, id).contains("screenshot")
    })
    .await;

    // Download: the builder must quote the space in "a b".
    let dl = build_download_cmd("/tmp/a b", "C:/loot/x").unwrap();
    assert_eq!(dl, "download \"/tmp/a b\" C:/loot/x");
    app.engine().send(Command::SessionMeterpreter {
        id,
        cmd: dl.clone(),
    });
    until(&ctx, &mut app, "download echoed", |a| {
        session_text(a, id).contains(&dl)
    })
    .await;

    // Upload: local first, remote second.
    let up = build_upload_cmd("local.txt", "/tmp/remote.txt").unwrap();
    app.engine().send(Command::SessionMeterpreter {
        id,
        cmd: up.clone(),
    });
    until(&ctx, &mut app, "upload echoed", |a| {
        session_text(a, id).contains(&up)
    })
    .await;

    // Autoroute: valid CIDR only.
    let ar = build_autoroute_cmd("10.0.0.0/24").unwrap();
    assert_eq!(ar, "run autoroute -s 10.0.0.0/24");
    app.engine().send(Command::SessionMeterpreter {
        id,
        cmd: ar.clone(),
    });
    until(&ctx, &mut app, "autoroute echoed", |a| {
        session_text(a, id).contains(&ar)
    })
    .await;

    // Hostile input never reaches the session: rejected before anything is sent.
    assert!(build_autoroute_cmd("10.0.0.0/24; rm -rf /").is_err());
    assert!(build_download_cmd("/tmp/x\nrm -rf /", "/tmp/y").is_err());

    // SOCKS: starts the standard auxiliary module through RunModule, port taken from the
    // field (never hard-coded), which the mock receives as a module.execute call.
    let before = server.requests().len();
    let spec = build_socks_spec("4455").unwrap();
    assert_eq!(
        spec.options.get("SRVPORT").map(String::as_str),
        Some("4455")
    );
    app.engine().send(Command::RunModule(spec));
    until(&ctx, &mut app, "module.execute sent", |_| {
        server.requests().len() > before
    })
    .await;
    assert!(server.requests()[before..].contains(&"module.execute".to_string()));

    server.shutdown().await;
}
