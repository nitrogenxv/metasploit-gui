//! Listener and Payload tabs against the mock msfrpcd, drawn headless.

use egui::RawInput;
use mock_msfrpcd::{MockServer, Scenario};
use msf_core::engine::{Engine, HttpConnector};
use msf_core::modules::ModuleType;
use msf_core::protocol::{Command, Event};
use msf_core::reducer::reduce;
use msf_core::state::AppState;
use msf_gui::app::App;
use msf_gui::config::{Config, Settings};
use msf_gui::tabs::TabCtx;
use msf_gui::tabs::listener::{self, ListenerUi};
use msf_gui::tabs::payload::{self, PayloadUi};
use std::cell::Cell;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;

const PAYLOAD: &str = "payload/fake/shell/reverse_demo";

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
        ..Config::default()
    });
    App::new(engine, Handle::current(), settings, Some("msf".to_owned()))
}

/// Pumps engine events into `app.state`, then draws one tab of the test's own UI state.
fn draw(ctx: &egui::Context, app: &mut App, mut tab: impl FnMut(&mut egui::Ui, &mut TabCtx<'_>)) {
    app.pump();
    let switch_to = Cell::new(None);
    let mut cx = TabCtx {
        state: &app.state,
        engine: app.engine(),
        switch_to: &switch_to,
    };
    let out = ctx.run_ui(RawInput::default(), |ui| tab(ui, &mut cx));
    out.drop_without_applying_deltas();
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_and_payload_tabs_drive_the_engine() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let ctx = egui::Context::default();
    let mut app = make_app(&ctx, server.addr().port());
    app.connect(&ctx);
    until("Connected", || {
        app.pump();
        app.state.is_connected()
    })
    .await;

    let mut lui = ListenerUi::default();
    let mut pui = PayloadUi::default();

    // The Modules tab's listing must survive the payload picker.
    app.engine().send(Command::ListModules {
        kind: ModuleType::Exploit,
    });
    until("exploit listing", || {
        app.pump();
        !app.state.module_names.is_empty()
    })
    .await;
    let modules_before = (
        app.state.module_names.clone(),
        app.state.module_kind,
        app.state.module_query.clone(),
    );

    // First draw requests the payload list; it arrives in its own state slot.
    let end = Instant::now() + Duration::from_secs(10);
    while app.state.payload_names.is_empty() {
        assert!(Instant::now() < end, "payload list never loaded");
        draw(&ctx, &mut app, |ui, cx| listener::show(ui, cx, &mut lui));
        draw(&ctx, &mut app, |ui, cx| payload::show(ui, cx, &mut pui));
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(app.state.payload_names.iter().any(|n| n == PAYLOAD));
    tokio::time::sleep(Duration::from_millis(200)).await;
    draw(&ctx, &mut app, |ui, cx| listener::show(ui, cx, &mut lui));
    draw(&ctx, &mut app, |ui, cx| payload::show(ui, cx, &mut pui));
    assert_eq!(
        (
            app.state.module_names.clone(),
            app.state.module_kind,
            app.state.module_query.clone()
        ),
        modules_before,
        "listing payloads must not alter the Modules list"
    );
    assert_eq!(
        server
            .requests()
            .iter()
            .filter(|r| *r == "module.payloads")
            .count(),
        1,
        "both tabs share one lazy load per connection"
    );

    // Start stays blocked until every field is valid; LPORT has no default.
    assert!(lui.spec().is_err());
    lui.picker.selected = PAYLOAD.into();
    lui.endpoint.lhost = "192.0.2.1".into();
    assert!(lui.spec().is_err(), "LPORT is required");
    lui.endpoint.lport = "70000".into();
    assert!(lui.spec().is_err());
    lui.endpoint.lport = "4444".into();
    lui.extra.push(("ExitOnSession".into(), "false".into()));
    let spec = lui.spec().unwrap();
    assert_eq!(spec.lhost, "192.0.2.1");
    assert_eq!(spec.lport, 4444);
    assert_eq!(spec.options["ExitOnSession"], "false");

    // The mock has no multi/handler module, so the daemon's refusal must come back as an error.
    app.engine().send(Command::StartListener(spec));
    until("listener error", || {
        app.pump();
        app.state
            .toasts
            .iter()
            .any(|e| e.context == "Start listener")
    })
    .await;
    assert!(server.requests().iter().any(|r| r == "module.execute"));
    assert!(
        app.state.running.is_none(),
        "a failed listener start must not leave the Modules tab's Run/Check disabled"
    );
    assert!(app.state.listener_status.is_none());
    draw(&ctx, &mut app, |ui, cx| listener::show(ui, cx, &mut lui));

    // Invalid LHOST never reaches the daemon.
    lui.endpoint.lhost = "bad host".into();
    assert!(lui.spec().is_err());

    // Payload generation: the returned bytes land in state, nothing is written or run.
    pui.picker.selected = PAYLOAD.into();
    pui.endpoint.lhost = "192.0.2.1".into();
    pui.endpoint.lport = "4444".into();
    pui.format = "elf".into();
    let gen_spec = pui.spec().unwrap();
    assert_eq!(gen_spec.format, "elf");
    assert_eq!(gen_spec.encoder, None);
    app.engine().send(Command::GeneratePayload(gen_spec));
    until("generated payload", || {
        app.pump();
        app.state.generated_payload.is_some()
    })
    .await;
    let g = app.state.generated_payload.clone().unwrap();
    assert_eq!(g.payload, PAYLOAD);
    assert_eq!(g.bytes, b"FAKE-PAYLOAD-BYTES");
    draw(&ctx, &mut app, |ui, cx| payload::show(ui, cx, &mut pui));
    assert!(
        server
            .requests()
            .iter()
            .filter(|r| *r == "module.execute")
            .count()
            >= 2
    );

    app.engine().send(Command::Disconnect);
    server.shutdown().await;
}

#[test]
fn started_listener_shows_job_and_uuid_without_touching_running() {
    let mut st = AppState::new();
    reduce(
        &mut st,
        Event::ListenerStarted {
            job_id: Some(7),
            uuid: "u-1".into(),
        },
    );
    let l = st.listener_status.as_ref().unwrap();
    assert_eq!(
        listener::started_text(l),
        "listener started (job 7, uuid u-1)"
    );
    assert!(st.running.is_none() && st.last_run.is_none());
}
