//! Port scans (console portscan, db_nmap, WSL nmap): one scan at a time per connection.
//!
//! A scan is a single task registered in [`RUNNING`] under its connection. It is removed
//! before the terminal `ScanResult` is emitted, so nothing outlives the scan and a new scan
//! can start right after the result arrives. Disconnecting cancels the scan's token too.
//!
//! The Python app started a new UI poll loop per scan and never stopped it; here there is
//! no poll loop at all: the task pushes events and ends.

#[path = "scan_backends.rs"]
mod scan_backends;
#[path = "scan_target.rs"]
mod scan_target;

use super::{Conn, Connector, Emitter, Inner, lock};
use crate::parse::nmap::Host as ScanHost;
use crate::protocol::{Command, Event, ScanBackendKind, ScanOutcome, ScanStatus};
use msf_rpc::RpcTransport;
use scan_backends::{ConsolePortscan, DbNmap, ScanBackend, ScanCtx, ScanError, StdRunner, WslNmap};
pub use scan_target::{DEFAULT_PORTS, validate_ports, validate_target};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use tokio_util::sync::CancellationToken;

/// `UserError::context` of every scan failure.
pub const CTX_SCAN: &str = "Scan";
const CTX: &str = CTX_SCAN;

/// Running scans keyed by connection identity (address of its `Conn`, which the scan task
/// keeps alive for as long as the entry exists).
static RUNNING: LazyLock<Mutex<HashMap<usize, CancellationToken>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn key_of<T: RpcTransport>(conn: &Arc<Conn<T>>) -> usize {
    Arc::as_ptr(conn) as usize
}

/// Removes its registry entry once, explicitly or on drop (also if the task is aborted).
struct Slot(Option<usize>);

impl Slot {
    fn release(&mut self) {
        if let Some(key) = self.0.take() {
            lock(&RUNNING).remove(&key);
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.release();
    }
}

pub(super) fn handle<C: Connector>(inner: &Arc<Inner<C>>, cmd: Command) {
    match cmd {
        Command::StartScan {
            backend,
            target,
            ports,
        } => start(inner, backend, &target, ports.as_deref()),
        Command::CancelScan => cancel(inner),
        _ => {}
    }
}

fn start<C: Connector>(
    inner: &Arc<Inner<C>>,
    kind: ScanBackendKind,
    target: &str,
    ports: Option<&str>,
) {
    let Some(conn) = inner.require_conn(CTX) else {
        return;
    };
    let targets = match validate_target(target) {
        Ok(t) => t,
        Err(m) => {
            inner.out.error(CTX, m);
            return;
        }
    };
    let ports = match validate_ports(ports) {
        Ok(p) => p,
        Err(m) => {
            inner.out.error(CTX, m);
            return;
        }
    };
    let key = key_of(&conn);
    let token = conn.cancel.child_token();
    {
        let mut running = lock(&RUNNING);
        if running.contains_key(&key) {
            drop(running);
            inner.out.error(CTX, "a scan is already running");
            return;
        }
        running.insert(key, token.clone());
    }
    let mut slot = Slot(Some(key));
    let target = targets.join(" ");
    inner.out.emit(Event::ScanProgress {
        backend: kind,
        message: format!("scanning {target}"),
    });
    let out = inner.out.clone();
    inner.rt.spawn(async move {
        let result = run(&conn, &out, kind, &token, &targets, &ports).await;
        slot.release();
        finish(&out, kind, target, result);
    });
}

fn cancel<C: Connector>(inner: &Arc<Inner<C>>) {
    let Some(conn) = inner.require_conn("Cancel scan") else {
        return;
    };
    match lock(&RUNNING).get(&key_of(&conn)) {
        Some(token) => token.cancel(),
        None => inner.out.log("no scan is running"),
    }
}

async fn run<T: RpcTransport>(
    conn: &Conn<T>,
    out: &Emitter,
    kind: ScanBackendKind,
    cancel: &CancellationToken,
    targets: &[String],
    ports: &str,
) -> Result<Vec<ScanHost>, ScanError> {
    let ctx = ScanCtx {
        client: &conn.client,
        cancel,
        out,
        kind,
        ports,
    };
    match kind {
        ScanBackendKind::ConsolePortscan => ConsolePortscan.scan(&ctx, targets).await,
        ScanBackendKind::DbNmap => DbNmap.scan(&ctx, targets).await,
        ScanBackendKind::WslNmap => WslNmap { runner: StdRunner }.scan(&ctx, targets).await,
    }
}

/// Exactly one terminal `ScanResult`; a cancelled or failed scan carries its status and no
/// hosts (the reducer returns to idle and toasts failures).
fn finish(
    out: &Emitter,
    kind: ScanBackendKind,
    target: String,
    result: Result<Vec<ScanHost>, ScanError>,
) {
    let (status, hosts) = match result {
        Ok(hosts) => (ScanStatus::Completed, hosts),
        Err(ScanError::Cancelled) => (ScanStatus::Cancelled, Vec::new()),
        Err(e) => (ScanStatus::Failed(e.to_string()), Vec::new()),
    };
    out.emit(Event::ScanResult(ScanOutcome {
        backend: kind,
        target,
        status,
        hosts,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, EngineHandle, Repaint};
    use crate::protocol::ConnectParams;
    use async_trait::async_trait;
    use msf_rpc::testing::map;
    use msf_rpc::{MsfClient, RpcError};
    use rmpv::Value;
    use secrecy::SecretString;
    use std::collections::VecDeque;
    use std::time::Duration;
    use tokio::runtime::Handle;

    #[derive(Default)]
    struct Script {
        reads: VecDeque<(String, bool)>,
        /// When the queue is empty: busy forever (a scan that never ends) or idle.
        stay_busy: bool,
        calls: Vec<(String, Vec<Value>)>,
    }

    struct Fake(Arc<Mutex<Script>>);

    #[async_trait]
    impl RpcTransport for Fake {
        async fn call(&self, method: &str, args: &[Value]) -> Result<Value, RpcError> {
            let mut s = lock(&self.0);
            s.calls.push((method.to_owned(), args.to_vec()));
            Ok(match method {
                "auth.login" => map([("result", "success".into()), ("token", "TOK".into())]),
                "core.version" => map([
                    ("version", "6.4.0".into()),
                    ("ruby", "3".into()),
                    ("api", "1".into()),
                ]),
                "session.list" | "job.list" => Value::Map(vec![]),
                "db.workspaces" => map([("workspaces", Value::Array(vec![]))]),
                "console.create" => map([
                    ("id", "7".into()),
                    ("prompt", "".into()),
                    ("busy", false.into()),
                ]),
                "console.read" => {
                    let (data, busy) = s.reads.pop_front().unwrap_or((String::new(), s.stay_busy));
                    map([
                        ("data", data.as_str().into()),
                        ("prompt", "".into()),
                        ("busy", busy.into()),
                    ])
                }
                "console.write" => map([("wrote", 1.into())]),
                "db.services" => map([(
                    "services",
                    Value::Array(vec![map([
                        ("host", "10.0.0.7".into()),
                        ("port", 22.into()),
                        ("proto", "tcp".into()),
                        ("name", "tcp/ssh".into()),
                        ("state", "open".into()),
                        ("info", "OpenSSH".into()),
                    ])]),
                )]),
                _ => map([("result", "success".into())]),
            })
        }
    }

    struct FakeConnector(Arc<Mutex<Script>>);

    impl Connector for FakeConnector {
        type Transport = Fake;
        fn connect(&self, p: &ConnectParams) -> Result<MsfClient<Fake>, RpcError> {
            Ok(MsfClient::new(
                Fake(self.0.clone()),
                p.user.clone(),
                SecretString::from("pw".to_owned()),
            ))
        }
    }

    struct Rig {
        h: EngineHandle,
        script: Arc<Mutex<Script>>,
        seen: Vec<Event>,
    }

    impl Rig {
        async fn new(script: Script) -> Self {
            let script = Arc::new(Mutex::new(script));
            let repaint: Repaint = Arc::new(|| {});
            let h = Engine::spawn(Handle::current(), FakeConnector(script.clone()), repaint);
            let mut rig = Self {
                h,
                script,
                seen: Vec::new(),
            };
            rig.h.send(Command::Connect(ConnectParams {
                host: "127.0.0.1".into(),
                port: 1,
                user: "msf".into(),
                password: SecretString::from("pw".to_owned()),
                tls: msf_rpc::TlsPolicy::Verify,
                use_ssl: false,
            }));
            rig.until(|e| matches!(e, Event::Connected { .. })).await;
            rig
        }

        /// Waits (virtual time) for the first not yet consumed event matching `pred`.
        async fn until(&mut self, pred: impl Fn(&Event) -> bool) -> Event {
            for _ in 0..100_000 {
                self.seen.extend(self.h.drain_events());
                if let Some(i) = self.seen.iter().position(&pred) {
                    return self.seen.remove(i);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("event never arrived; seen: {:?}", self.seen);
        }

        fn scan(&self, backend: ScanBackendKind, target: &str) {
            self.scan_ports(backend, target, None);
        }

        fn scan_ports(&self, backend: ScanBackendKind, target: &str, ports: Option<&str>) {
            self.h.send(Command::StartScan {
                backend,
                target: target.into(),
                ports: ports.map(str::to_owned),
            });
        }

        fn calls(&self, method: &str) -> Vec<Vec<Value>> {
            lock(&self.script)
                .calls
                .iter()
                .filter(|c| c.0 == method)
                .map(|c| c.1.clone())
                .collect()
        }

        async fn settle(&mut self) {
            tokio::time::sleep(Duration::from_secs(30)).await;
            self.seen.extend(self.h.drain_events());
        }

        fn results(&self) -> usize {
            self.seen
                .iter()
                .filter(|e| matches!(e, Event::ScanResult(_)))
                .count()
        }
    }

    fn is_result(e: &Event) -> bool {
        matches!(e, Event::ScanResult(_))
    }

    fn is_scan_error(e: &Event) -> bool {
        matches!(e, Event::Error(u) if u.context == CTX)
    }

    fn open_lines() -> String {
        "[+] 10.0.0.5:  - 10.0.0.5:445 - TCP OPEN\n\
         [+] 10.0.0.5:  - 10.0.0.5:22 - TCP OPEN\n\
         \x1b[1m[+]\x1b[0m 10.0.0.6:  - 10.0.0.6:80 - TCP OPEN\n"
            .to_owned()
    }

    #[tokio::test(start_paused = true)]
    async fn console_scan_happy_path() {
        let mut r = Rig::new(Script {
            reads: VecDeque::from([("banner\n".to_owned(), true), (open_lines(), true)]),
            ..Script::default()
        })
        .await;
        r.scan(ScanBackendKind::ConsolePortscan, "10.0.0.5, 10.0.0.6");
        r.until(|e| matches!(e, Event::ScanProgress { .. })).await;
        let Event::ScanResult(o) = r.until(is_result).await else {
            panic!("is_result matched a non-ScanResult event");
        };
        assert_eq!(o.backend, ScanBackendKind::ConsolePortscan);
        assert_eq!(o.target, "10.0.0.5 10.0.0.6");
        assert_eq!(o.status, ScanStatus::Completed);
        assert_eq!(o.hosts.len(), 2);
        assert_eq!(o.hosts[0].ip, "10.0.0.5");
        let ports: Vec<u16> = o.hosts[0].services.iter().map(|s| s.port).collect();
        assert_eq!(ports, [22, 445]);
        assert_eq!(o.hosts[1].services[0].port, 80);

        let writes = r.calls("console.write");
        assert_eq!(writes.len(), 1);
        let cmd = format!("{:?}", writes[0]);
        assert!(cmd.contains("use auxiliary/scanner/portscan/tcp"));
        assert!(cmd.contains("set RHOSTS 10.0.0.5 10.0.0.6"));
        assert!(cmd.contains("set PORTS 1-1000"));
        assert_eq!(r.calls("console.destroy").len(), 1);

        // the next scan is accepted right after the terminal result, with no leftover state
        r.scan(ScanBackendKind::ConsolePortscan, "10.0.0.5");
        r.until(is_result).await;
        r.settle().await;
        assert!(r.seen.iter().all(|e| !is_scan_error(e)), "{:?}", r.seen);
        assert_eq!(r.calls("console.destroy").len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn console_destroyed_on_cancel() {
        let mut r = Rig::new(Script {
            stay_busy: true,
            ..Script::default()
        })
        .await;
        r.scan(ScanBackendKind::ConsolePortscan, "10.0.0.5");
        r.until(|e| matches!(e, Event::ScanProgress { message, .. } if message == "console scan started"))
            .await;
        r.h.send(Command::CancelScan);
        let Event::ScanResult(o) = r.until(is_result).await else {
            panic!("is_result matched a non-ScanResult event");
        };
        assert!(o.hosts.is_empty());
        assert_eq!(o.status, ScanStatus::Cancelled);
        assert_eq!(r.calls("console.destroy").len(), 1);
        r.settle().await;
        assert_eq!(r.results(), 0, "exactly one terminal result");
        assert!(r.seen.iter().all(|e| !is_scan_error(e)), "{:?}", r.seen);
        // cancelled scan left no slot behind
        r.scan(ScanBackendKind::ConsolePortscan, "10.0.0.5");
        r.until(|e| matches!(e, Event::ScanProgress { message, .. } if message == "console scan started"))
            .await;
        r.h.send(Command::CancelScan);
        r.until(is_result).await;
    }

    #[tokio::test(start_paused = true)]
    async fn second_scan_is_rejected_while_running() {
        let mut r = Rig::new(Script {
            stay_busy: true,
            ..Script::default()
        })
        .await;
        r.scan(ScanBackendKind::ConsolePortscan, "10.0.0.5");
        r.until(|e| matches!(e, Event::ScanProgress { message, .. } if message == "console scan started"))
            .await;
        r.scan(ScanBackendKind::DbNmap, "10.0.0.6");
        let e = r.until(is_scan_error).await;
        assert!(matches!(e, Event::Error(u) if u.message.contains("already running")));
        assert_eq!(r.calls("console.create").len(), 1);
        r.h.send(Command::CancelScan);
        r.until(is_result).await;
        r.settle().await;
        assert_eq!(r.results(), 0);
        assert_eq!(r.calls("console.destroy").len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn hostile_target_never_reaches_the_console() {
        let mut r = Rig::new(Script::default()).await;
        for bad in ["10.0.0.1\nrun", "-sV", "10.0.0.1;id", ""] {
            r.scan(ScanBackendKind::ConsolePortscan, bad);
            let e = r.until(is_scan_error).await;
            assert!(matches!(e, Event::Error(u) if u.context == CTX), "{bad:?}");
        }
        for bad in ["80\nrun", "0", "65536", "1-", "80;id", "$(id)", "-p 1"] {
            r.scan_ports(ScanBackendKind::ConsolePortscan, "10.0.0.1", Some(bad));
            let e = r.until(is_scan_error).await;
            assert!(matches!(e, Event::Error(u) if u.context == CTX), "{bad:?}");
        }
        r.settle().await;
        assert!(r.calls("console.create").is_empty());
        assert_eq!(r.results(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn requested_ports_reach_the_console_backends() {
        let mut r = Rig::new(Script::default()).await;
        r.scan_ports(
            ScanBackendKind::ConsolePortscan,
            "10.0.0.5",
            Some("22,8000-8100"),
        );
        r.until(is_result).await;
        r.scan_ports(ScanBackendKind::DbNmap, "10.0.0.7", Some("443"));
        r.until(is_result).await;
        let writes = r.calls("console.write");
        assert!(format!("{:?}", writes[0]).contains("set PORTS 22,8000-8100"));
        assert!(format!("{:?}", writes[1]).contains("db_nmap -sV -p 443 10.0.0.7"));
        // blank means the default
        r.scan_ports(ScanBackendKind::DbNmap, "10.0.0.7", Some("  "));
        r.until(is_result).await;
        let cmd = format!("{:?}", r.calls("console.write")[2]);
        assert!(cmd.contains(&format!("-p {DEFAULT_PORTS} ")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_scan_reports_failed_status_in_its_single_result() {
        // never goes idle: the backend gives up with "scan timed out"
        let mut r = Rig::new(Script {
            stay_busy: true,
            ..Script::default()
        })
        .await;
        r.scan(ScanBackendKind::ConsolePortscan, "10.0.0.5");
        let Event::ScanResult(o) = r.until(is_result).await else {
            panic!("is_result matched a non-ScanResult event");
        };
        assert_eq!(o.status, ScanStatus::Failed("scan timed out".into()));
        assert!(o.hosts.is_empty());
        assert_eq!(r.calls("console.destroy").len(), 1);
        r.settle().await;
        assert_eq!(r.results(), 0, "exactly one terminal result");
    }

    #[tokio::test(start_paused = true)]
    async fn db_nmap_collects_services_and_destroys_console() {
        let mut r = Rig::new(Script::default()).await;
        r.scan(ScanBackendKind::DbNmap, "10.0.0.7");
        let Event::ScanResult(o) = r.until(is_result).await else {
            panic!("is_result matched a non-ScanResult event");
        };
        let cmd = format!("{:?}", r.calls("console.write")[0]);
        assert!(cmd.contains("db_nmap -sV -p 1-1000 10.0.0.7"));
        assert_eq!(o.hosts.len(), 1);
        let s = &o.hosts[0].services[0];
        assert_eq!(
            (s.port, s.service.as_str(), s.product.as_str()),
            (22, "ssh", "OpenSSH")
        );
        assert_eq!(r.calls("console.destroy").len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn disconnect_ends_the_scan_with_one_result_and_destroys_the_console() {
        let mut r = Rig::new(Script {
            stay_busy: true,
            ..Script::default()
        })
        .await;
        r.scan(ScanBackendKind::ConsolePortscan, "10.0.0.5");
        r.until(|e| matches!(e, Event::ScanProgress { message, .. } if message == "console scan started"))
            .await;
        r.h.send(Command::Disconnect);
        let Event::ScanResult(o) = r.until(is_result).await else {
            panic!("is_result matched a non-ScanResult event");
        };
        assert_eq!(o.status, ScanStatus::Cancelled);
        r.settle().await;
        assert_eq!(r.results(), 0);
        assert_eq!(r.calls("console.destroy").len(), 1);
    }
}
