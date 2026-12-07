//! Engine tests against a scripted transport (no network, virtual time).

use super::*;
use crate::console::ansi::AnsiColor;
use crate::jobs::JobOutcome;
use crate::modules::ModuleType;
use crate::protocol::{PayloadSpec, RunSpec};
use crate::reducer::reduce;
use crate::state::AppState;
use async_trait::async_trait;
use msf_rpc::testing::{FakeTransport, map};
use rmpv::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

type Reply = Result<Value, RpcError>;

/// `FakeTransport` routes plus per-method FIFO queues and an optional hanging login.
#[derive(Default)]
struct TestTransport {
    fake: FakeTransport,
    queues: Mutex<HashMap<String, VecDeque<Reply>>>,
    calls: Mutex<Vec<(String, Vec<Value>)>>,
    hang_login: AtomicBool,
    hang_version: AtomicBool,
}

impl TestTransport {
    fn queue(&self, method: &str, r: Reply) {
        lock(&self.queues)
            .entry(method.to_owned())
            .or_default()
            .push_back(r);
    }

    fn count(&self, method: &str) -> usize {
        lock(&self.calls).iter().filter(|c| c.0 == method).count()
    }

    /// Method names in call order.
    fn methods(&self) -> Vec<String> {
        lock(&self.calls).iter().map(|c| c.0.clone()).collect()
    }

    fn args_of(&self, method: &str) -> Option<Vec<Value>> {
        lock(&self.calls)
            .iter()
            .find(|c| c.0 == method)
            .map(|c| c.1.clone())
    }
}

struct Shared(Arc<TestTransport>);

#[async_trait]
impl RpcTransport for Shared {
    async fn call(&self, method: &str, args: &[Value]) -> Reply {
        let t = &self.0;
        lock(&t.calls).push((method.to_owned(), args.to_vec()));
        if method == "auth.login" && t.hang_login.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if method == "core.version" && t.hang_version.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some(r) = lock(&t.queues)
            .get_mut(method)
            .and_then(VecDeque::pop_front)
        {
            return r;
        }
        t.fake.call(method, args).await
    }
}

struct TestConnector(Arc<TestTransport>);

impl Connector for TestConnector {
    type Transport = Shared;
    fn connect(&self, p: &ConnectParams) -> Result<MsfClient<Shared>, RpcError> {
        let pw = SecretString::from(p.password.expose_secret().to_owned());
        Ok(MsfClient::new(Shared(self.0.clone()), p.user.clone(), pw))
    }
}

fn ok() -> Value {
    map([("result", "success".into())])
}

fn empty() -> Value {
    Value::Map(vec![])
}

fn invalid_token() -> Reply {
    Ok(map([
        ("error", true.into()),
        ("error_class", "Msf::RPC::Exception".into()),
        ("error_message", "Invalid Authentication Token".into()),
    ]))
}

fn boom() -> Reply {
    Err(RpcError::Transport {
        method: "x".into(),
        message: "boom".into(),
    })
}

fn transport() -> Arc<TestTransport> {
    let t = Arc::new(TestTransport::default());
    let f = &t.fake;
    f.route(
        "auth.login",
        map([("result", "success".into()), ("token", "TOK".into())]),
    );
    f.route("auth.logout", ok());
    f.route(
        "core.version",
        map([
            ("version", "6.4.0".into()),
            ("ruby", "3.3".into()),
            ("api", "1.0".into()),
        ]),
    );
    f.route("db.workspaces", map([("workspaces", Value::Array(vec![]))]));
    f.route("session.list", empty());
    f.route("job.list", empty());
    f.route(
        "console.create",
        map([
            ("id", "1".into()),
            ("prompt", "msf6 > ".into()),
            ("busy", false.into()),
        ]),
    );
    f.route(
        "console.read",
        map([
            ("data", "".into()),
            ("prompt", "".into()),
            ("busy", false.into()),
        ]),
    );
    f.route("console.write", map([("wrote", 3.into())]));
    f.route("console.destroy", ok());
    f.route(
        "module.execute",
        map([("job_id", 7.into()), ("uuid", "u-1".into())]),
    );
    f.route(
        "module.check",
        map([("job_id", 8.into()), ("uuid", "u-2".into())]),
    );
    f.route("session.shell_write", map([("write_count", 3.into())]));
    f.route(
        "session.shell_read",
        map([("seq", 1.into()), ("data", "".into())]),
    );
    f.route("session.stop", ok());
    f.route("job.stop", ok());
    t
}

fn read_reply(data: &str) -> Reply {
    Ok(map([
        ("data", data.into()),
        ("prompt", "".into()),
        ("busy", false.into()),
    ]))
}

fn params() -> ConnectParams {
    ConnectParams {
        host: "127.0.0.1".into(),
        port: 55553,
        user: "msf".into(),
        password: SecretString::from("hunter2-secret".to_owned()),
        tls: msf_rpc::TlsPolicy::Verify,
        use_ssl: true,
    }
}

struct Rig {
    h: EngineHandle,
    t: Arc<TestTransport>,
    seen: Vec<Event>,
    cursor: usize,
    repaints: Arc<AtomicUsize>,
}

impl Rig {
    fn new(t: Arc<TestTransport>) -> Self {
        let repaints = Arc::new(AtomicUsize::new(0));
        let r2 = repaints.clone();
        let repaint: Repaint = Arc::new(move || {
            r2.fetch_add(1, Ordering::SeqCst);
        });
        let h = Engine::spawn(Handle::current(), TestConnector(t.clone()), repaint);
        Self {
            h,
            t,
            seen: Vec::new(),
            cursor: 0,
            repaints,
        }
    }

    fn send(&self, c: Command) {
        self.h.send(c);
    }

    fn pull(&mut self) {
        let new = self.h.drain_events();
        self.seen.extend(new);
    }

    /// Next event (after the previously matched one) satisfying `pred`.
    async fn until(&mut self, pred: impl Fn(&Event) -> bool) -> Event {
        for _ in 0..100_000 {
            self.pull();
            if let Some(i) = self.seen[self.cursor..].iter().position(&pred) {
                let ev = self.seen[self.cursor + i].clone();
                self.cursor += i + 1;
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("event never arrived; seen: {:?}", self.seen);
    }

    async fn settle(&mut self, d: Duration) {
        tokio::time::sleep(d).await;
        self.pull();
    }

    async fn connect(&mut self) {
        self.send(Command::Connect(params()));
        self.until(|e| matches!(e, Event::Connected { .. })).await;
    }

    fn errors(&self, ctx: &str) -> usize {
        self.seen
            .iter()
            .filter(|e| matches!(e, Event::Error(u) if u.context == ctx))
            .count()
    }

    fn state(&self) -> AppState {
        let mut st = AppState::new();
        for e in self.seen.iter().cloned() {
            reduce(&mut st, e);
        }
        st
    }
}

fn is_err(e: &Event) -> bool {
    matches!(e, Event::Error(_))
}

fn text_of(spans: &[crate::console::ansi::Span]) -> String {
    spans.iter().map(|s| s.text.as_str()).collect()
}

fn str_entry<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Map(m) => m
            .iter()
            .find(|(k, _)| k.as_str() == Some(key))
            .map(|(_, v)| v),
        _ => None,
    }
}

// ---- connect ----

#[tokio::test(start_paused = true)]
async fn connect_ok_reports_version_and_db() {
    let mut r = Rig::new(transport());
    r.send(Command::Connect(params()));
    let ev = r.until(|e| matches!(e, Event::Connected { .. })).await;
    assert!(matches!(&ev, Event::Connected { version, has_db: true } if version == "6.4.0"));
    assert!(r.repaints.load(Ordering::SeqCst) > 0);
    assert!(!format!("{:?}", r.seen).contains("hunter2-secret"));
}

#[tokio::test(start_paused = true)]
async fn connect_without_database() {
    let t = transport();
    t.queue(
        "db.workspaces",
        Ok(map([
            ("error", true.into()),
            ("error_class", "X".into()),
            ("error_message", "no db".into()),
        ])),
    );
    let mut r = Rig::new(t);
    r.send(Command::Connect(params()));
    let ev = r.until(|e| matches!(e, Event::Connected { .. })).await;
    assert!(matches!(ev, Event::Connected { has_db: false, .. }));
}

#[tokio::test(start_paused = true)]
async fn connect_failure_is_reported_and_commands_say_not_connected() {
    let t = transport();
    t.fake
        .route("auth.login", map([("result", "failure".into())]));
    let mut r = Rig::new(t);
    r.send(Command::Connect(params()));
    let ev = r.until(|e| matches!(e, Event::ConnectFailed(_))).await;
    assert!(matches!(&ev, Event::ConnectFailed(u) if u.message.contains("authentication failed")));
    r.send(Command::ListModules {
        kind: ModuleType::Exploit,
    });
    let ev = r.until(is_err).await;
    assert!(matches!(&ev, Event::Error(u) if u.message == "not connected"));
}

#[tokio::test(start_paused = true)]
async fn connect_can_be_cancelled() {
    let t = transport();
    t.hang_login.store(true, Ordering::SeqCst);
    let mut r = Rig::new(t);
    r.send(Command::Connect(params()));
    r.settle(Duration::from_millis(50)).await;
    assert!(r.seen.is_empty());
    r.send(Command::CancelConnect);
    let ev = r.until(|e| matches!(e, Event::ConnectFailed(_))).await;
    assert!(matches!(&ev, Event::ConnectFailed(u) if u.message == "cancelled"));
    // The engine still works afterwards.
    r.t.hang_login.store(false, Ordering::SeqCst);
    r.connect().await;
}

#[tokio::test(start_paused = true)]
async fn connect_times_out() {
    let t = transport();
    t.hang_login.store(true, Ordering::SeqCst);
    let mut r = Rig::new(t);
    r.send(Command::Connect(params()));
    let ev = r.until(|e| matches!(e, Event::ConnectFailed(_))).await;
    assert!(matches!(&ev, Event::ConnectFailed(u) if u.message.contains("timed out")));
}

#[tokio::test(start_paused = true)]
async fn cancelled_connect_after_login_logs_out_once() {
    let t = transport();
    t.hang_version.store(true, Ordering::SeqCst);
    let mut r = Rig::new(t);
    r.send(Command::Connect(params()));
    r.settle(Duration::from_millis(50)).await;
    assert_eq!(r.t.count("auth.login"), 1);
    r.send(Command::CancelConnect);
    let ev = r.until(|e| matches!(e, Event::ConnectFailed(_))).await;
    assert!(matches!(&ev, Event::ConnectFailed(u) if u.message == "cancelled"));
    r.settle(Duration::from_millis(50)).await;
    assert_eq!(r.t.methods(), ["auth.login", "core.version", "auth.logout"]);
}

#[tokio::test(start_paused = true)]
async fn timed_out_connect_after_login_logs_out_once() {
    let t = transport();
    t.hang_version.store(true, Ordering::SeqCst);
    let mut r = Rig::new(t);
    r.send(Command::Connect(params()));
    let ev = r.until(|e| matches!(e, Event::ConnectFailed(_))).await;
    assert!(matches!(&ev, Event::ConnectFailed(u) if u.message.contains("timed out")));
    r.settle(Duration::from_millis(50)).await;
    assert_eq!(r.t.count("auth.login"), 1);
    assert_eq!(r.t.count("auth.logout"), 1);
}

#[tokio::test(start_paused = true)]
async fn reauth_is_transparent() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.t.queue("console.create", invalid_token());
    r.send(Command::ConsoleCreate);
    r.until(|e| matches!(e, Event::ConsoleCreated { .. })).await;
    assert_eq!(r.t.count("auth.login"), 2);
    r.settle(Duration::from_millis(500)).await;
    assert!(!r.seen.iter().any(is_err), "{:?}", r.seen);
}

// ---- consoles ----

#[tokio::test(start_paused = true)]
async fn console_streams_in_order_with_ansi_split_across_reads() {
    let t = transport();
    t.queue("console.read", read_reply("hello \x1b[3"));
    t.queue("console.read", read_reply("1mred\x1b[0m world\n"));
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::ConsoleCreate);
    r.until(|e| matches!(e, Event::ConsoleCreated { .. })).await;
    let a = r.until(|e| matches!(e, Event::ConsoleData { .. })).await;
    let b = r.until(|e| matches!(e, Event::ConsoleData { .. })).await;
    let (Event::ConsoleData { spans: a, .. }, Event::ConsoleData { spans: b, .. }) = (a, b) else {
        panic!("not console data");
    };
    assert_eq!(text_of(&a), "hello ");
    assert_eq!(text_of(&b), "red world\n");
    assert_eq!(b[0].fg, Some(AnsiColor::Red));
    assert_eq!(b[1].fg, None);
    assert_eq!(
        r.state().console("1").map(|c| c.output.text()).as_deref(),
        Some("hello red world\n")
    );
}

#[tokio::test(start_paused = true)]
async fn pollers_are_never_duplicated() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.send(Command::ConsoleCreate);
    r.until(|e| matches!(e, Event::ConsoleCreated { .. })).await;
    let (s0, c0) = (r.t.count("session.list"), r.t.count("console.read"));
    r.settle(Duration::from_millis(3_500)).await;
    let sessions = r.t.count("session.list") - s0;
    let reads = r.t.count("console.read") - c0;
    assert!((3..=4).contains(&sessions), "session.list x{sessions}");
    assert!((17..=19).contains(&reads), "console.read x{reads}");
    // Reconnecting replaces the poller rather than adding one.
    r.connect().await;
    let s1 = r.t.count("session.list");
    r.settle(Duration::from_millis(3_500)).await;
    let sessions = r.t.count("session.list") - s1;
    assert!(sessions <= 4, "session.list x{sessions} after reconnect");
}

#[tokio::test(start_paused = true)]
async fn console_backoff_resets_on_success_and_stops_at_the_limit() {
    let t = transport();
    for _ in 0..4 {
        t.queue("console.read", boom());
    }
    t.queue("console.read", read_reply("x"));
    for _ in 0..5 {
        t.queue("console.read", boom());
    }
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::ConsoleCreate);
    r.until(|e| matches!(e, Event::ConsoleClosed { .. })).await;
    r.settle(Duration::from_secs(30)).await;
    assert_eq!(r.errors("Console read"), 9);
    assert_eq!(r.t.count("console.read"), 10, "no reads after giving up");
    assert!(
        r.seen
            .iter()
            .any(|e| matches!(e, Event::ConsoleData { spans, .. } if text_of(spans) == "x"))
    );
    assert!(r.state().consoles.is_empty());
    assert!(
        r.state().is_connected(),
        "a dead console does not drop the connection"
    );
}

#[tokio::test(start_paused = true)]
async fn console_write_destroy_and_unknown_id() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.send(Command::ConsoleCreate);
    r.until(|e| matches!(e, Event::ConsoleCreated { .. })).await;
    r.send(Command::ConsoleWrite {
        id: "1".into(),
        data: "version".into(),
    });
    r.settle(Duration::from_millis(500)).await;
    let args = r.t.args_of("console.write").unwrap_or_default();
    assert_eq!(args.get(2).and_then(Value::as_str), Some("version\n"));
    r.send(Command::ConsoleWrite {
        id: "9".into(),
        data: "x".into(),
    });
    let ev = r.until(is_err).await;
    assert!(matches!(&ev, Event::Error(u) if u.message.contains("unknown console")));
    r.send(Command::ConsoleDestroy { id: "1".into() });
    r.until(|e| matches!(e, Event::ConsoleClosed { .. })).await;
    r.settle(Duration::from_millis(100)).await;
    let reads = r.t.count("console.read");
    r.settle(Duration::from_secs(3)).await;
    assert_eq!(r.t.count("console.read"), reads, "reader stopped");
    assert_eq!(r.t.count("console.destroy"), 1);
}

// ---- disconnect ----

#[tokio::test(start_paused = true)]
async fn disconnect_stops_all_pollers() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.send(Command::ConsoleCreate);
    r.until(|e| matches!(e, Event::ConsoleCreated { .. })).await;
    r.settle(Duration::from_secs(2)).await;
    r.send(Command::Disconnect);
    r.until(|e| matches!(e, Event::Disconnected { .. })).await;
    r.settle(Duration::from_millis(100)).await;
    let snap = |t: &TestTransport| {
        (
            t.count("console.read"),
            t.count("session.list"),
            t.count("job.list"),
        )
    };
    let before = snap(&r.t);
    r.settle(Duration::from_secs(10)).await;
    assert_eq!(snap(&r.t), before);
    assert_eq!(r.t.count("auth.logout"), 1);
    assert!(!r.state().is_connected());
    r.send(Command::ConsoleWrite {
        id: "1".into(),
        data: "x".into(),
    });
    let ev = r.until(is_err).await;
    assert!(matches!(&ev, Event::Error(u) if u.message == "not connected"));
}

fn busy_read() -> Reply {
    Ok(map([
        ("data", "".into()),
        ("prompt", "".into()),
        ("busy", true.into()),
    ]))
}

fn console_created(id: &str) -> Reply {
    Ok(map([
        ("id", id.into()),
        ("prompt", "".into()),
        ("busy", false.into()),
    ]))
}

#[tokio::test(start_paused = true)]
async fn disconnect_during_a_scan_frees_every_console_before_the_only_logout() {
    let t = transport();
    t.queue("console.create", console_created("1")); // the user's console
    t.queue("console.create", console_created("2")); // the scan's temporary console
    for _ in 0..500 {
        t.queue("console.read", busy_read());
    }
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::ConsoleCreate);
    r.until(|e| matches!(e, Event::ConsoleCreated { .. })).await;
    r.send(Command::StartScan {
        backend: crate::protocol::ScanBackendKind::ConsolePortscan,
        target: "10.0.0.5".into(),
        ports: None,
    });
    r.until(
        |e| matches!(e, Event::ScanProgress { message, .. } if message == "console scan started"),
    )
    .await;
    r.settle(Duration::from_millis(700)).await;
    r.send(Command::Disconnect);
    r.until(|e| matches!(e, Event::Disconnected { .. })).await;
    r.settle(Duration::from_secs(10)).await;

    let calls = lock(&r.t.calls).clone();
    let destroyed: BTreeSet<String> = calls
        .iter()
        .filter(|c| c.0 == "console.destroy")
        .filter_map(|c| c.1.get(1).and_then(Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(destroyed, BTreeSet::from(["1".to_owned(), "2".to_owned()]));
    assert_eq!(
        r.t.count("console.destroy"),
        2,
        "each console destroyed once"
    );
    let methods = r.t.methods();
    let logout = methods.iter().position(|m| m == "auth.logout");
    assert_eq!(r.t.count("auth.logout"), 1);
    assert_eq!(r.t.count("auth.login"), 1, "no new login after the logout");
    assert_eq!(
        logout,
        Some(methods.len() - 1),
        "logout is the last call: {methods:?}"
    );
    assert_eq!(r.errors("Scan"), 0);
}

#[tokio::test(start_paused = true)]
async fn disconnect_with_open_consoles_destroys_them_then_logs_out() {
    let t = transport();
    t.queue("console.create", console_created("1"));
    t.queue("console.create", console_created("2"));
    let mut r = Rig::new(t);
    r.connect().await;
    for _ in 0..2 {
        r.send(Command::ConsoleCreate);
        r.until(|e| matches!(e, Event::ConsoleCreated { .. })).await;
    }
    r.send(Command::Disconnect);
    r.until(|e| matches!(e, Event::Disconnected { .. })).await;
    r.settle(Duration::from_secs(1)).await;
    let methods = r.t.methods();
    let tail: Vec<&str> = methods.iter().rev().take(3).map(String::as_str).collect();
    assert_eq!(tail[0], "auth.logout", "{methods:?}");
    assert_eq!(
        &tail[1..],
        ["console.destroy", "console.destroy"],
        "{methods:?}"
    );
    assert_eq!(r.t.count("auth.login"), 1);
    assert!(r.seen.iter().all(|e| !is_err(e)), "{:?}", r.seen);
}

#[tokio::test(start_paused = true)]
async fn shutdown_disconnects_and_later_sends_report_an_error() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.send(Command::Shutdown);
    let ev = r.until(|e| matches!(e, Event::Disconnected { .. })).await;
    assert!(matches!(&ev, Event::Disconnected { reason } if reason == "engine stopped"));
    r.settle(Duration::from_millis(50)).await;
    r.send(Command::Disconnect);
    let ev = r.until(is_err).await;
    assert!(matches!(&ev, Event::Error(u) if u.context == "Engine"));
}

#[tokio::test(start_paused = true)]
async fn status_poller_giving_up_disconnects() {
    let mut r = Rig::new(transport());
    r.connect().await;
    for _ in 0..5 {
        r.t.queue("session.list", boom());
    }
    // Drop any already-delivered successes by waiting for the failures to play out.
    let ev = r.until(|e| matches!(e, Event::Disconnected { .. })).await;
    assert!(matches!(&ev, Event::Disconnected { reason } if reason.contains("connection lost")));
    assert_eq!(r.errors("Sessions/jobs refresh"), 5);
}

#[test]
fn event_queue_caps_output_but_never_drops_other_events() {
    let repaint: Repaint = Arc::new(|| {});
    let (out, queue) = Emitter::new(repaint);
    out.emit(Event::Connected {
        version: "6".into(),
        has_db: false,
    });
    let total = 3 * MAX_PENDING_OUTPUT;
    for i in 0..total {
        out.emit(if i % 2 == 0 {
            Event::ConsoleData {
                id: i.to_string(),
                spans: vec![],
            }
        } else {
            Event::SessionOutput {
                id: u32::try_from(i).unwrap_or(0),
                spans: vec![],
            }
        });
        if i == total / 2 {
            out.error("Test", "kept");
        }
    }
    out.emit(Event::Disconnected { reason: "x".into() });
    let evs = queue.drain();
    let bulk = evs.iter().filter(|e| is_bulk(e)).count();
    assert!(
        bulk <= MAX_PENDING_OUTPUT && bulk > MAX_PENDING_OUTPUT / 2,
        "{bulk}"
    );
    assert!(matches!(evs.first(), Some(Event::Connected { .. })));
    assert!(matches!(evs.last(), Some(Event::Disconnected { .. })));
    assert_eq!(evs.iter().filter(|e| is_err(e)).count(), 1);
    assert!(
        evs.iter()
            .any(|e| matches!(e, Event::Log(m) if m.contains("dropped")))
    );
    // the newest output survived, the oldest did not
    let newest = (total - 1).to_string();
    assert!(
        evs.iter()
            .any(|e| matches!(e, Event::SessionOutput { id, .. } if id.to_string() == newest))
    );
    assert!(
        !evs.iter()
            .any(|e| matches!(e, Event::ConsoleData { id, .. } if id == "0"))
    );
    // drained: the count starts over
    assert!(queue.drain().is_empty());
    out.emit(Event::ConsoleData {
        id: "a".into(),
        spans: vec![],
    });
    assert_eq!(queue.drain().len(), 1);
}

#[tokio::test]
async fn drain_events_never_blocks() {
    let t = transport();
    t.hang_login.store(true, Ordering::SeqCst);
    let r = Rig::new(t);
    assert!(r.h.drain_events().is_empty());
    r.send(Command::Connect(params()));
    for _ in 0..100 {
        assert!(r.h.drain_events().is_empty());
        tokio::task::yield_now().await;
    }
}

// ---- modules ----

#[tokio::test(start_paused = true)]
async fn list_search_and_load_modules() {
    let t = transport();
    t.fake.route(
        "module.exploits",
        map([("modules", Value::Array(vec!["multi/handler".into()]))]),
    );
    t.fake.route(
        "module.search",
        Value::Array(vec![map([
            ("type", "exploit".into()),
            ("name", "Handler".into()),
            ("fullname", "exploit/multi/handler".into()),
        ])]),
    );
    t.fake.route(
        "module.info",
        map([("name", "Handler".into()), ("description", "d".into())]),
    );
    t.fake.route(
        "module.options",
        map([(
            "LHOST",
            map([("type", "address".into()), ("required", true.into())]),
        )]),
    );
    t.fake.route(
        "module.compatible_payloads",
        map([(
            "payloads",
            Value::Array(vec!["generic/shell_reverse_tcp".into()]),
        )]),
    );
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::ListModules {
        kind: ModuleType::Exploit,
    });
    let Event::Modules(l) = r.until(|e| matches!(e, Event::Modules(_))).await else {
        panic!("not modules");
    };
    assert_eq!(
        (l.kind, l.names),
        (
            Some(ModuleType::Exploit),
            vec!["exploit/multi/handler".to_owned()]
        )
    );
    r.send(Command::SearchModules {
        query: "handler".into(),
    });
    let Event::Modules(l) = r.until(|e| matches!(e, Event::Modules(_))).await else {
        panic!("not modules");
    };
    assert_eq!(
        (l.query.as_deref(), l.names),
        (Some("handler"), vec!["exploit/multi/handler".to_owned()])
    );
    r.send(Command::LoadModule {
        kind: ModuleType::Exploit,
        name: "exploit/multi/handler".into(),
    });
    let Event::ModuleDetail(d) = r.until(|e| matches!(e, Event::ModuleDetail(_))).await else {
        panic!("not detail");
    };
    assert_eq!(d.name, "exploit/multi/handler");
    assert_eq!(d.options[0].name, "LHOST");
    assert_eq!(d.payloads, ["generic/shell_reverse_tcp"]);
    let info_args = r.t.args_of("module.info").unwrap_or_default();
    assert_eq!(
        info_args.get(2).and_then(Value::as_str),
        Some("multi/handler"),
        "no double prefix"
    );
    assert!(r.state().selected_module.is_some());
}

#[tokio::test(start_paused = true)]
async fn suggest_modules_is_separate_from_the_module_list() {
    let t = transport();
    let hit = |kind: &str, full: &str, rank: &str| {
        map([
            ("type", kind.into()),
            ("name", "n".into()),
            ("fullname", full.into()),
            ("rank", rank.into()),
        ])
    };
    t.fake.route(
        "module.search",
        Value::Array(vec![
            hit("exploit", "exploit/a/low_one", "low"),
            hit("auxiliary", "auxiliary/scanner/x", "normal"),
            hit("exploit", "exploit/a/great_one", "great"),
        ]),
    );
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::SuggestModules {
        key: "10.0.0.1:22".into(),
        terms: vec!["ssh".into(), "  ".into(), "ssh".into()],
    });
    let Event::ModuleSuggestions(s) = r.until(|e| matches!(e, Event::ModuleSuggestions(_))).await
    else {
        panic!("not suggestions");
    };
    assert_eq!(s.key, "10.0.0.1:22");
    let names: Vec<&str> = s.modules.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["exploit/a/great_one", "exploit/a/low_one"]);
    assert!(r.state().module_names.is_empty());
    assert_eq!(
        r.state()
            .module_suggestions
            .as_ref()
            .map(|s| s.key.as_str()),
        Some("10.0.0.1:22")
    );
}

fn handler_spec(name: &str) -> RunSpec {
    RunSpec {
        kind: ModuleType::Exploit,
        name: name.into(),
        options: BTreeMap::from([
            ("RHOSTS".into(), "10.0.0.5".into()),
            ("LHOST".into(), "".into()),
        ]),
        payload: Some(PayloadSpec {
            name: "payload/windows/meterpreter/reverse_tcp".into(),
            options: BTreeMap::from([
                ("LHOST".into(), "10.0.0.1".into()),
                ("LPORT".into(), "4444".into()),
            ]),
        }),
    }
}

#[tokio::test(start_paused = true)]
async fn run_module_sends_payload_options() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.send(Command::RunModule(handler_spec("exploit/multi/handler")));
    r.until(|e| matches!(e, Event::RunStarted { check: false, .. }))
        .await;
    let Event::RunResult(res) = r.until(|e| matches!(e, Event::RunResult(_))).await else {
        panic!("not a run result");
    };
    assert_eq!((res.job_id, res.uuid.as_str()), (Some(7), "u-1"));
    assert_eq!(res.name, "exploit/multi/handler");
    let args = r.t.args_of("module.execute").unwrap_or_default();
    assert_eq!(args.get(1).and_then(Value::as_str), Some("exploit"));
    assert_eq!(args.get(2).and_then(Value::as_str), Some("multi/handler"));
    let opts = args.get(3).cloned().unwrap_or(Value::Nil);
    let get = |k: &str| str_entry(&opts, k).and_then(Value::as_str);
    assert_eq!(get("LHOST"), Some("10.0.0.1"));
    assert_eq!(get("LPORT"), Some("4444"));
    assert_eq!(get("RHOSTS"), Some("10.0.0.5"));
    assert_eq!(get("PAYLOAD"), Some("windows/meterpreter/reverse_tcp"));
    assert!(r.state().running.is_none());
}

#[tokio::test(start_paused = true)]
async fn check_module_uses_check_and_failed_run_clears_running() {
    let t = transport();
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::CheckModule(handler_spec("windows/smb/x")));
    let Event::RunResult(res) = r.until(|e| matches!(e, Event::RunResult(_))).await else {
        panic!("not a run result");
    };
    assert!(res.check && res.name == "exploit/windows/smb/x");
    assert_eq!(r.t.count("module.check"), 1);
    r.t.queue(
        "module.execute",
        Ok(map([
            ("error", true.into()),
            ("error_class", "X".into()),
            ("error_message", "bad option".into()),
        ])),
    );
    r.send(Command::RunModule(handler_spec("exploit/multi/handler")));
    r.until(is_err).await;
    let st = r.state();
    assert!(st.running.is_none());
    assert_eq!(st.toasts.len(), 1);
    r.send(Command::RunModule(RunSpec {
        name: "  ".into(),
        ..handler_spec("")
    }));
    let ev = r.until(is_err).await;
    assert!(matches!(&ev, Event::Error(u) if u.message == "no module selected"));
}

// ---- sessions / jobs ----

#[tokio::test(start_paused = true)]
async fn jobs_diff_reports_finished_jobs() {
    let t = transport();
    t.queue(
        "job.list",
        Ok(map([("1", "Exploit: multi/handler".into())])),
    );
    let mut r = Rig::new(t);
    r.connect().await;
    let ev = r.until(|e| matches!(e, Event::JobFinished { .. })).await;
    assert!(matches!(
        &ev,
        Event::JobFinished {
            id: 1,
            outcome: JobOutcome::Ended,
            ..
        }
    ));
    let st = r.state();
    assert_eq!(st.job_history.len(), 1);
    assert!(st.jobs.is_empty());
}

#[tokio::test(start_paused = true)]
async fn unchanged_lists_are_not_re_emitted() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.settle(Duration::from_secs(5)).await;
    let n = |f: fn(&Event) -> bool| r.seen.iter().filter(|e| f(e)).count();
    assert_eq!(n(|e| matches!(e, Event::Sessions(_))), 1);
    assert_eq!(n(|e| matches!(e, Event::Jobs(_))), 1);
}

#[tokio::test(start_paused = true)]
async fn session_write_streams_output_and_stop_works() {
    let t = transport();
    t.queue(
        "session.shell_read",
        Ok(map([("seq", 1.into()), ("data", "uid=0(root)\n".into())])),
    );
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::SessionWrite {
        id: 3,
        data: "id".into(),
    });
    let Event::SessionOutput { id, spans } =
        r.until(|e| matches!(e, Event::SessionOutput { .. })).await
    else {
        panic!("not output");
    };
    assert_eq!((id, text_of(&spans).as_str()), (3, "uid=0(root)\n"));
    let args = r.t.args_of("session.shell_write").unwrap_or_default();
    assert_eq!(args.get(2).and_then(Value::as_str), Some("id\n"));
    r.send(Command::SessionStop { id: 3 });
    r.send(Command::StopJob { id: 4 });
    r.settle(Duration::from_secs(2)).await;
    assert_eq!((r.t.count("session.stop"), r.t.count("job.stop")), (1, 1));
}

async fn session_reads(r: &mut Rig, d: Duration) -> usize {
    let before = r.t.count("session.shell_read");
    r.settle(d).await;
    r.t.count("session.shell_read") - before
}

#[tokio::test(start_paused = true)]
async fn one_reader_per_session_no_matter_how_many_writes_or_opens() {
    let mut r = Rig::new(transport());
    r.connect().await;
    for _ in 0..3 {
        r.send(Command::SessionOpen { id: 3 });
    }
    for i in 0..5 {
        r.send(Command::SessionWrite {
            id: 3,
            data: format!("cmd{i}"),
        });
    }
    let reads = session_reads(&mut r, Duration::from_secs(3)).await;
    assert!((13..=17).contains(&reads), "shell_read x{reads}");
    let writes: Vec<_> = lock(&r.t.calls)
        .iter()
        .filter(|c| c.0 == "session.shell_write")
        .map(|c| c.1.get(2).and_then(Value::as_str).map(str::to_owned))
        .collect();
    let want: Vec<_> = (0..5)
        .map(|i| {
            Some(format!(
                "cmd{i}
"
            ))
        })
        .collect();
    assert_eq!(writes, want, "writes keep their order");
}

#[tokio::test(start_paused = true)]
async fn open_session_output_arrives_without_any_write() {
    let t = transport();
    t.queue(
        "session.shell_read",
        Ok(map([
            ("seq", 1.into()),
            (
                "data",
                "banner
"
                .into(),
            ),
        ])),
    );
    let mut r = Rig::new(t);
    r.connect().await;
    r.send(Command::SessionOpen { id: 5 });
    let Event::SessionOutput { id, spans } =
        r.until(|e| matches!(e, Event::SessionOutput { .. })).await
    else {
        panic!("not output");
    };
    assert_eq!(
        (id, text_of(&spans).as_str()),
        (
            5, "banner
"
        )
    );
    assert_eq!(r.t.count("session.shell_write"), 0);
}

#[tokio::test(start_paused = true)]
async fn session_close_stops_the_reader_and_reopen_has_no_duplicates() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.send(Command::SessionOpen { id: 3 });
    r.settle(Duration::from_secs(1)).await;
    r.send(Command::SessionClose { id: 3 });
    r.send(Command::SessionClose { id: 3 });
    r.send(Command::SessionClose { id: 99 });
    r.settle(Duration::from_millis(100)).await;
    assert_eq!(session_reads(&mut r, Duration::from_secs(3)).await, 0);
    assert_eq!(r.errors("Session open"), 0);
    r.send(Command::SessionOpen { id: 3 });
    r.send(Command::SessionOpen { id: 3 });
    let reads = session_reads(&mut r, Duration::from_secs(3)).await;
    assert!(
        (13..=17).contains(&reads),
        "shell_read x{reads} after reopen"
    );
}

#[tokio::test(start_paused = true)]
async fn disconnect_and_vanished_sessions_stop_readers() {
    let t = transport();
    let mut r = Rig::new(t.clone());
    r.connect().await;
    t.fake.route(
        "session.list",
        map([(
            "4",
            map([("type", "shell".into()), ("tunnel_peer", "x".into())]),
        )]),
    );
    r.until(|e| matches!(e, Event::Sessions(s) if s.len() == 1))
        .await;
    r.send(Command::SessionOpen { id: 4 });
    r.send(Command::SessionOpen { id: 8 });
    r.settle(Duration::from_secs(1)).await;
    t.fake.route("session.list", empty());
    r.until(|e| matches!(e, Event::Sessions(s) if s.is_empty()))
        .await;
    r.settle(Duration::from_millis(100)).await;
    assert_eq!(
        session_reads(&mut r, Duration::from_secs(2)).await,
        0,
        "readers of vanished sessions stop"
    );
    r.send(Command::SessionOpen { id: 1 });
    r.send(Command::SessionOpen { id: 2 });
    r.settle(Duration::from_secs(1)).await;
    r.send(Command::Disconnect);
    r.until(|e| matches!(e, Event::Disconnected { .. })).await;
    r.settle(Duration::from_millis(100)).await;
    assert_eq!(session_reads(&mut r, Duration::from_secs(3)).await, 0);
}

#[tokio::test(start_paused = true)]
async fn session_reader_survives_transient_errors_and_gives_up_at_the_limit() {
    let t = transport();
    for _ in 0..2 {
        t.queue("session.shell_read", boom());
    }
    t.queue(
        "session.shell_read",
        Ok(map([("seq", 1.into()), ("data", "ok".into())])),
    );
    let mut r = Rig::new(t.clone());
    r.connect().await;
    r.send(Command::SessionOpen { id: 3 });
    r.until(|e| matches!(e, Event::SessionOutput { .. })).await;
    assert_eq!(r.errors("Session read"), 2);
    for _ in 0..5 {
        t.queue("session.shell_read", boom());
    }
    r.until(|e| matches!(e, Event::Error(u) if u.message.contains("reader stopped")))
        .await;
    assert_eq!(session_reads(&mut r, Duration::from_secs(5)).await, 0);
    assert!(
        r.state().is_connected(),
        "a dead reader does not drop the connection"
    );
}

#[test]
fn http_connector_rejects_empty_host() {
    let mut p = params();
    p.host = "  ".into();
    assert!(HttpConnector.connect(&p).is_err());
}

fn logout_tokens(t: &TestTransport) -> Vec<String> {
    lock(&t.calls)
        .iter()
        .filter(|c| c.0 == "auth.logout")
        .filter_map(|c| c.1.first().and_then(Value::as_str).map(str::to_owned))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn second_connect_mid_flight_leaves_one_connection_and_logs_out_the_first_token() {
    let t = transport();
    t.queue(
        "auth.login",
        Ok(map([
            ("result", "success".into()),
            ("token", "TOK1".into()),
        ])),
    );
    t.hang_version.store(true, Ordering::SeqCst);
    let mut r = Rig::new(t.clone());
    r.send(Command::Connect(params()));
    // Attempt #1 holds TOK1 and is stuck in its version probe.
    while t.count("core.version") == 0 {
        r.settle(Duration::from_millis(10)).await;
    }
    t.hang_version.store(false, Ordering::SeqCst);
    r.send(Command::Connect(params()));
    r.until(|e| matches!(e, Event::Connected { .. })).await;
    r.settle(Duration::from_secs(1)).await;

    let connected = |r: &Rig| {
        r.seen
            .iter()
            .filter(|e| matches!(e, Event::Connected { .. }))
            .count()
    };
    assert_eq!(connected(&r), 1);
    assert!(r.state().is_connected(), "no stale ConnectFailed after it");
    assert_eq!(t.count("auth.login"), 2);
    assert_eq!(logout_tokens(&t), ["TOK1"], "first token logged out, once");
    // One poller set: the status poller of the second connection only.
    let lists = t.count("session.list");
    r.settle(Duration::from_secs(10)).await;
    let per_poller = t.count("session.list") - lists;
    r.send(Command::Disconnect);
    r.until(|e| matches!(e, Event::LoggedOut)).await;
    assert_eq!(logout_tokens(&t), ["TOK1", "TOK"]);
    let after = t.count("session.list");
    r.settle(Duration::from_secs(10)).await;
    assert_eq!(t.count("session.list"), after, "all pollers stopped");
    assert!(
        (9..=11).contains(&per_poller),
        "STATUS_POLL is 1 s, one poller: {per_poller}"
    );
}

#[tokio::test(start_paused = true)]
async fn logged_out_follows_the_logout_call() {
    let mut r = Rig::new(transport());
    r.connect().await;
    r.send(Command::Disconnect);
    r.until(|e| matches!(e, Event::Disconnected { .. })).await;
    r.until(|e| matches!(e, Event::LoggedOut)).await;
    assert_eq!(r.t.count("auth.logout"), 1);
    assert_eq!(
        r.t.methods().last().map(String::as_str),
        Some("auth.logout")
    );
}
