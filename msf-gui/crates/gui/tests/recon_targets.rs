//! Headless Recon / Targets tests: real engine + mock msfrpcd + the App drawn into a bare
//! egui Context, plus pure tests of the host card layout and colours.

use egui::{Pos2, RawInput, Rect};
use mock_msfrpcd::{Chunk, MockServer, Scenario, SessionSpec};
use msf_core::engine::{Engine, HttpConnector};
use msf_core::modules::ModuleType;
use msf_core::parse::os::OsKind;
use msf_core::protocol::{
    Command, HostInfo, ModuleDetail, ScanBackendKind, ScanStatus, ServiceInfo,
};
use msf_core::state::ScanState;
use msf_gui::app::App;
use msf_gui::config::{Config, Settings, TlsMode};
use msf_gui::tabs::Tab;
use msf_gui::tabs::recon::check_spec;
use msf_gui::tabs::targets::{hosts_from_json, hosts_to_json};
use msf_gui::theme;
use msf_gui::widgets::hostcard::{
    CARD_H, CARD_W, CardStyle, GAP, border, card_rect, card_style, grid_columns, grid_height,
    short, tooltip_lines,
};
use msf_rpc::ModuleInfo;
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
    let end = Instant::now() + Duration::from_secs(15);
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

fn scan(app: &App, target: &str) {
    app.engine().send(Command::StartScan {
        backend: ScanBackendKind::ConsolePortscan,
        target: target.into(),
        ports: None,
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_scan_results_render_and_the_scan_ends_idle() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    server.set_console_script(vec![Chunk::new(
        0,
        "[+] 192.0.2.10:  - 192.0.2.10:22 - TCP OPEN\n[+] 192.0.2.10:  - 192.0.2.10:445 - TCP OPEN\n",
    )]);
    let (ctx, mut app) = connected(&server).await;
    app.tab = Tab::Recon;
    frame(&ctx, &mut app);
    scan(&app, "192.0.2.10");
    until(&ctx, &mut app, "scan result", |a| {
        a.state.scan_result.is_some()
    })
    .await;
    for _ in 0..3 {
        frame(&ctx, &mut app); // results table draws
    }
    let outcome = app.state.scan_result.clone().unwrap();
    assert_eq!(outcome.status, ScanStatus::Completed);
    assert_eq!(outcome.hosts.len(), 1);
    let ports: Vec<u16> = outcome.hosts[0].services.iter().map(|s| s.port).collect();
    assert_eq!(ports, [22, 445]);
    assert_eq!(app.state.scan, ScanState::Idle);
    assert!(app.state.toasts.is_empty(), "{:?}", app.state.toasts);

    // A second scan right after the first one is accepted (no leftover running state).
    server.set_console_script(vec![Chunk::new(0, "")]);
    scan(&app, "192.0.2.10");
    until(&ctx, &mut app, "second result", |a| {
        a.state.scan == ScanState::Idle
            && a.state
                .scan_result
                .as_ref()
                .is_some_and(|o| o.hosts.is_empty())
    })
    .await;
    assert!(app.state.toasts.is_empty(), "{:?}", app.state.toasts);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_ends_the_scan_idle_with_cancelled_status() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    server.set_console_script(vec![Chunk::new(60_000, "[*] never delivered\n")]);
    let (ctx, mut app) = connected(&server).await;
    app.tab = Tab::Recon;
    scan(&app, "192.0.2.10");
    until(&ctx, &mut app, "running", |a| {
        matches!(a.state.scan, ScanState::Running { .. })
    })
    .await;
    for _ in 0..2 {
        frame(&ctx, &mut app); // spinner + status draw
    }
    app.engine().send(Command::CancelScan);
    until(&ctx, &mut app, "cancelled result", |a| {
        a.state.scan_result.is_some()
    })
    .await;
    frame(&ctx, &mut app);
    let outcome = app.state.scan_result.clone().unwrap();
    assert_eq!(outcome.status, ScanStatus::Cancelled);
    assert!(outcome.hosts.is_empty());
    assert_eq!(app.state.scan, ScanState::Idle);
    assert!(app.state.toasts.is_empty(), "{:?}", app.state.toasts);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_scan_input_is_rejected_by_the_engine_without_a_scan() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let (ctx, mut app) = connected(&server).await;
    app.tab = Tab::Recon;
    scan(&app, "10.0.0.1; rm -rf /");
    until(&ctx, &mut app, "error toast", |a| {
        !a.state.toasts.is_empty()
    })
    .await;
    assert_eq!(app.state.scan, ScanState::Idle);
    assert!(app.state.scan_result.is_none());
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn suggestions_do_not_touch_the_modules_list() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    let (ctx, mut app) = connected(&server).await;
    until(&ctx, &mut app, "module list", |a| {
        !a.state.module_names.is_empty()
    })
    .await;
    let before = app.state.module_names.clone();
    app.engine().send(Command::SuggestModules {
        key: "192.0.2.10:9999".into(),
        terms: vec!["fake".into()],
    });
    until(&ctx, &mut app, "suggestions", |a| {
        a.state.module_suggestions.is_some()
    })
    .await;
    let s = app.state.module_suggestions.clone().unwrap();
    assert_eq!(s.key, "192.0.2.10:9999");
    assert!(!s.modules.is_empty());
    assert!(s.modules.iter().all(|m| m.name.starts_with("exploit/")));
    assert_eq!(app.state.module_names, before);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn targets_tab_refreshes_on_first_show_and_draws_cards() {
    let server = MockServer::start(Scenario::default()).await.unwrap();
    server.add_session(SessionSpec::shell("192.0.2.10"));
    let (ctx, mut app) = connected(&server).await;
    app.tab = Tab::Targets;
    until(&ctx, &mut app, "hosts in state", |a| {
        a.state.hosts.len() >= 2
    })
    .await;
    for _ in 0..4 {
        frame(&ctx, &mut app);
    }
    let linux = app
        .state
        .hosts
        .iter()
        .find(|h| h.address == "192.0.2.10")
        .unwrap();
    assert_eq!(linux.os, OsKind::Linux);
    let hosts_calls = server
        .requests()
        .iter()
        .filter(|m| *m == "db.hosts")
        .count();
    assert_eq!(hosts_calls, 1, "one refresh on first show, none per frame");
    assert!(app.state.toasts.is_empty(), "{:?}", app.state.toasts);
    server.shutdown().await;
}

fn host(address: &str) -> HostInfo {
    HostInfo {
        address: address.into(),
        name: String::new(),
        os_name: String::new(),
        os: OsKind::Unknown,
        state: "alive".into(),
        owned: false,
        services: vec![ServiceInfo {
            port: 22,
            proto: "tcp".into(),
            name: "ssh".into(),
            info: "OpenSSH 8".into(),
        }],
        vulns: vec![],
    }
}

#[test]
fn card_style_and_border_selection() {
    let mut h = host("10.0.0.1");
    assert_eq!(card_style(&h), CardStyle::Normal);
    h.vulns.push("CVE-1".into());
    assert_eq!(card_style(&h), CardStyle::Vulnerable);
    h.owned = true;
    assert_eq!(
        card_style(&h),
        CardStyle::Owned,
        "owned wins over vulnerable"
    );

    let owned = border(CardStyle::Owned, false);
    let vuln = border(CardStyle::Vulnerable, false);
    let plain = border(CardStyle::Normal, false);
    let picked = border(CardStyle::Normal, true);
    assert_eq!(
        (owned.color, vuln.color),
        (theme::NEON_RED, theme::NEON_GREEN)
    );
    assert!(owned.width > plain.width && vuln.width > plain.width);
    assert_eq!(picked.color, theme::NEON_BLUE);
    assert!(picked.width > plain.width);
    assert_eq!(
        border(CardStyle::Owned, true),
        owned,
        "selection does not hide owned"
    );
}

#[test]
fn grid_layout_wraps_and_never_overlaps() {
    assert_eq!(grid_columns(0.0), 1);
    assert_eq!(grid_columns(CARD_W), 1);
    assert_eq!(grid_columns(2.0 * CARD_W + GAP), 2);
    assert_eq!(grid_columns(2.0 * CARD_W + GAP - 1.0), 1);

    let origin = Pos2::new(10.0, 20.0);
    let cols = 3;
    let rects: Vec<Rect> = (0..7).map(|i| card_rect(origin, i, cols)).collect();
    assert_eq!(rects[0].min, origin);
    assert_eq!(rects[3].min, Pos2::new(10.0, 20.0 + CARD_H + GAP));
    for (i, a) in rects.iter().enumerate() {
        for b in &rects[i + 1..] {
            assert!(!a.intersects(*b));
        }
    }
    let bottom = rects.iter().map(|r| r.max.y).fold(0.0, f32::max);
    assert_eq!(grid_height(7, cols), bottom - origin.y);
    assert_eq!(grid_height(0, cols), 0.0);
}

#[test]
fn tooltip_lists_services_and_vulns_with_caps() {
    let mut h = host("10.0.0.1");
    h.vulns = (0..12).map(|i| format!("vuln-{i}")).collect();
    h.services = (1..=20)
        .map(|p| ServiceInfo {
            port: p,
            proto: "tcp".into(),
            name: format!("svc{p}"),
            info: String::new(),
        })
        .collect();
    let lines = tooltip_lines(&h).join("\n");
    assert!(lines.contains("1/tcp  svc1"));
    assert!(!lines.contains("svc20"));
    assert!(lines.contains("... 8 more"));
    assert!(lines.contains("vuln-0") && !lines.contains("vuln-11"));
    assert!(lines.contains("... 4 more"));
    assert_eq!(short("abcdef", 4), "abc…");
    assert_eq!(short("abc", 4), "abc");
}

#[test]
fn host_json_round_trips() {
    let mut a = host("10.0.0.1");
    a.os = OsKind::Windows;
    a.owned = true;
    a.vulns = vec!["ms17-010".into()];
    let hosts = vec![a, host("10.0.0.2")];
    let json = hosts_to_json(&hosts).unwrap();
    assert_eq!(hosts_from_json(&json).unwrap(), hosts);
    assert!(hosts_from_json("not json").is_err());
}

#[test]
fn check_needs_an_exploit_or_auxiliary_module() {
    let detail = |kind| ModuleDetail {
        kind,
        name: format!("{}/x/y", kind.as_str()),
        info: ModuleInfo::default(),
        options: vec![],
        payloads: vec![],
    };
    let spec = check_spec(&detail(ModuleType::Exploit), "10.0.0.1", Some(445)).unwrap();
    assert_eq!(
        spec.options.get("RHOSTS").map(String::as_str),
        Some("10.0.0.1")
    );
    assert_eq!(spec.options.get("RPORT").map(String::as_str), Some("445"));
    assert!(spec.payload.is_none());
    let no_port = check_spec(&detail(ModuleType::Auxiliary), "10.0.0.1", None).unwrap();
    assert!(!no_port.options.contains_key("RPORT"));
    assert!(check_spec(&detail(ModuleType::Payload), "10.0.0.1", None).is_none());
}
