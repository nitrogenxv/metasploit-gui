//! Hosts and loot refresh: `db.hosts` + `db.services` + `db.vulns` + `session.list` merged
//! into one `Event::Hosts`, and `db.loots` into `Event::Loot`.
//!
//! The protocol carries [`HostInfo`]: open services, vulnerability names, an [`OsKind`]
//! (from the database's `os_name`, else guessed from the services) and `owned` when a
//! session targets the host.

use super::{Conn, Connector, Emitter, Inner, lock};
use crate::parse::nmap::Service as ScanService;
use crate::parse::os::{OsKind, guess_os, os_from_name};
use crate::protocol::{Command, Event, HostInfo, ServiceInfo};
use msf_rpc::{Host, RpcError, RpcTransport, Service, Session, Vuln};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

const NO_DB: &str = "database not available";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Hosts,
    Loot,
}

/// Refreshes in flight, keyed by connection address and kind.
static IN_FLIGHT: Mutex<Vec<(usize, Kind)>> = Mutex::new(Vec::new());

/// Held by a running refresh; dropping it (finish, error or disconnect) frees the slot.
struct Slot(usize, Kind);

impl Slot {
    fn acquire(key: usize, kind: Kind) -> Option<Self> {
        let mut g = lock(&IN_FLIGHT);
        if g.contains(&(key, kind)) {
            return None;
        }
        g.push((key, kind));
        Some(Self(key, kind))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&IN_FLIGHT).retain(|e| *e != (self.0, self.1));
    }
}

pub(super) fn handle<C: Connector>(inner: &Arc<Inner<C>>, cmd: Command) {
    let (kind, ctx, workspace) = match cmd {
        Command::RefreshHosts { workspace } => (Kind::Hosts, "Hosts", workspace),
        // An empty workspace name selects the daemon's current workspace.
        Command::RefreshLoot => (Kind::Loot, "Loot", String::new()),
        _ => return,
    };
    let Some(conn) = inner.require_conn(ctx) else {
        return;
    };
    // A refresh of this kind is already running: collapse into it.
    let Some(slot) = Slot::acquire(Arc::as_ptr(&conn).addr(), kind) else {
        return;
    };
    drop(conn);
    inner.spawn_rpc(ctx, move |conn, out| async move {
        let _slot = slot;
        match kind {
            Kind::Hosts => refresh_hosts(&conn, &out, &workspace).await,
            Kind::Loot => refresh_loot(&conn, &out, &workspace).await,
        }
    });
}

/// A server-side error from a `db.*` call means the daemon has no usable database.
fn no_db(out: &Emitter, ctx: &str, e: RpcError) -> Result<(), RpcError> {
    if matches!(e, RpcError::Server { .. }) {
        out.error(ctx, NO_DB);
        out.log(format!("{ctx}: {e}"));
        Ok(())
    } else {
        Err(e)
    }
}

async fn refresh_hosts<T: RpcTransport + 'static>(
    conn: &Conn<T>,
    out: &Emitter,
    ws: &str,
) -> Result<(), RpcError> {
    let c = &conn.client;
    let (hosts, services, vulns) =
        match tokio::try_join!(c.db_hosts(ws), c.db_services(ws), c.db_vulns(ws)) {
            Ok(v) => v,
            Err(e) => return no_db(out, "Hosts", e),
        };
    let sessions = c.session_list().await?;
    out.emit(Event::Hosts(merge(hosts, &services, &vulns, &sessions)));
    Ok(())
}

async fn refresh_loot<T: RpcTransport + 'static>(
    conn: &Conn<T>,
    out: &Emitter,
    ws: &str,
) -> Result<(), RpcError> {
    match conn.client.db_loots(ws).await {
        Ok(l) => {
            out.emit(Event::Loot(l));
            Ok(())
        }
        Err(e) => no_db(out, "Loot", e),
    }
}

fn is_open(s: &Service) -> bool {
    s.state.is_empty() || s.state.eq_ignore_ascii_case("open")
}

/// Pure merge; the result is sorted by address (IPs numerically, anything else first, by text).
fn merge(
    hosts: Vec<Host>,
    services: &[Service],
    vulns: &[Vuln],
    sessions: &[Session],
) -> Vec<HostInfo> {
    let owned: HashSet<&str> = sessions
        .iter()
        .flat_map(|s| [s.target_host.as_str(), s.session_host.as_str()])
        .filter(|a| !a.is_empty())
        .collect();
    let mut open: HashMap<&str, Vec<ServiceInfo>> = HashMap::new();
    for s in services.iter().filter(|s| is_open(s)) {
        let Ok(port) = u16::try_from(s.port) else {
            continue;
        };
        open.entry(s.host.as_str()).or_default().push(ServiceInfo {
            port,
            proto: s.proto.clone(),
            name: s.name.clone(),
            info: s.info.clone(),
        });
    }
    let mut vuln_names: HashMap<&str, Vec<String>> = HashMap::new();
    for v in vulns {
        vuln_names
            .entry(v.host.as_str())
            .or_default()
            .push(v.name.clone());
    }

    let mut out: Vec<HostInfo> = hosts
        .into_iter()
        .map(|h| {
            let mut svcs = open.remove(h.address.as_str()).unwrap_or_default();
            svcs.sort_by(|a, b| (a.port, &a.proto).cmp(&(b.port, &b.proto)));
            let mut os = os_from_name(&h.os_name);
            if os == OsKind::Unknown {
                let scan: Vec<ScanService> = svcs
                    .iter()
                    .map(|s| ScanService {
                        port: s.port,
                        proto: s.proto.clone(),
                        service: s.name.clone(),
                        product: s.info.clone(),
                        version: String::new(),
                    })
                    .collect();
                os = guess_os(&scan);
            }
            HostInfo {
                owned: owned.contains(h.address.as_str()),
                vulns: vuln_names.remove(h.address.as_str()).unwrap_or_default(),
                services: svcs,
                os,
                address: h.address,
                name: h.name,
                os_name: h.os_name,
                state: h.state,
            }
        })
        .collect();
    out.sort_by_cached_key(|h| (h.address.parse::<IpAddr>().ok(), h.address.clone()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ConnectParams;
    use async_trait::async_trait;
    use msf_rpc::testing::{FakeTransport, map};
    use msf_rpc::{MsfClient, TlsPolicy};
    use rmpv::Value;
    use secrecy::SecretString;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::runtime::Handle;
    use tokio::sync::Semaphore;

    /// Scripted transport; `db.hosts` waits for a permit on `gate` so tests can hold a refresh open.
    struct T {
        fake: FakeTransport,
        gate: Semaphore,
        host_calls: AtomicUsize,
        fail_services: AtomicBool,
    }

    struct Shared(Arc<T>);

    #[async_trait]
    impl RpcTransport for Shared {
        async fn call(&self, method: &str, args: &[Value]) -> Result<Value, RpcError> {
            if method == "db.hosts" {
                self.0.host_calls.fetch_add(1, Ordering::SeqCst);
                if let Ok(p) = self.0.gate.acquire().await {
                    p.forget();
                }
            }
            if method == "db.services" && self.0.fail_services.load(Ordering::SeqCst) {
                return Err(RpcError::Transport {
                    method: method.into(),
                    message: "boom".into(),
                });
            }
            self.0.fake.call(method, args).await
        }
    }

    struct Conr(Arc<T>);

    impl Connector for Conr {
        type Transport = Shared;
        fn connect(&self, p: &ConnectParams) -> Result<MsfClient<Shared>, RpcError> {
            Ok(MsfClient::new(
                Shared(self.0.clone()),
                p.user.clone(),
                SecretString::from("pw".to_owned()),
            ))
        }
    }

    fn row<const N: usize>(pairs: [(&str, &str); N]) -> Value {
        map(pairs.map(|(k, v)| (k, Value::from(v))))
    }

    fn list(key: &str, rows: Vec<Value>) -> Value {
        map([(key, Value::Array(rows))])
    }

    fn rig(open_gate: bool) -> Arc<T> {
        let t = Arc::new(T {
            fake: FakeTransport::new(),
            gate: Semaphore::new(if open_gate { 100 } else { 0 }),
            host_calls: AtomicUsize::new(0),
            fail_services: AtomicBool::new(false),
        });
        let f = &t.fake;
        f.route(
            "auth.login",
            map([("result", "success".into()), ("token", "TOK".into())]),
        );
        f.route(
            "core.version",
            map([
                ("version", "6".into()),
                ("ruby", "3".into()),
                ("api", "1".into()),
            ]),
        );
        f.route("db.workspaces", list("workspaces", vec![]));
        f.route("job.list", Value::Map(vec![]));
        f.route("session.list", Value::Map(vec![]));
        f.route(
            "db.hosts",
            list(
                "hosts",
                vec![
                    row([
                        ("address", "10.0.0.10"),
                        ("os_name", ""),
                        ("state", "alive"),
                    ]),
                    row([
                        ("address", "10.0.0.9"),
                        ("os_name", "Linux 3.x"),
                        ("state", "alive"),
                    ]),
                    row([("address", "10.0.0.2"), ("os_name", ""), ("state", "alive")]),
                ],
            ),
        );
        f.route(
            "db.services",
            list(
                "services",
                vec![
                    row([
                        ("host", "10.0.0.10"),
                        ("port", "445"),
                        ("proto", "tcp"),
                        ("name", "microsoft-ds"),
                        ("state", "open"),
                    ]),
                    row([
                        ("host", "10.0.0.10"),
                        ("port", "80"),
                        ("proto", "tcp"),
                        ("name", "http"),
                        ("state", "closed"),
                    ]),
                    row([
                        ("host", "10.0.0.9"),
                        ("port", "22"),
                        ("proto", "tcp"),
                        ("name", "ssh"),
                        ("info", "OpenSSH"),
                        ("state", "open"),
                    ]),
                ],
            ),
        );
        f.route(
            "db.vulns",
            list(
                "vulns",
                vec![
                    row([("host", "10.0.0.10"), ("name", "ms17-010")]),
                    row([("host", "10.0.0.10"), ("name", "other")]),
                ],
            ),
        );
        f.route(
            "db.loots",
            list(
                "loots",
                vec![row([
                    ("host", "10.0.0.10"),
                    ("ltype", "hash"),
                    ("name", "sam"),
                ])],
            ),
        );
        t
    }

    struct Rig {
        h: crate::engine::EngineHandle,
        seen: Vec<Event>,
    }

    async fn start(t: &Arc<T>) -> Rig {
        let h = crate::engine::Engine::spawn(Handle::current(), Conr(t.clone()), Arc::new(|| {}));
        let mut r = Rig {
            h,
            seen: Vec::new(),
        };
        r.h.send(Command::Connect(ConnectParams {
            host: "h".into(),
            port: 1,
            user: "u".into(),
            password: SecretString::from("pw".to_owned()),
            tls: TlsPolicy::Verify,
            use_ssl: false,
        }));
        r.until(|e| matches!(e, Event::Connected { .. })).await;
        r
    }

    impl Rig {
        async fn until(&mut self, pred: impl Fn(&Event) -> bool) -> Event {
            for _ in 0..1000 {
                self.seen.extend(self.h.drain_events());
                if let Some(e) = self.seen.iter().find(|e| pred(e)) {
                    return e.clone();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("event never arrived; seen: {:?}", self.seen);
        }

        async fn settle(&mut self) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            self.seen.extend(self.h.drain_events());
        }

        fn count(&self, pred: impl Fn(&Event) -> bool) -> usize {
            self.seen.iter().filter(|e| pred(e)).count()
        }
    }

    fn hosts_cmd() -> Command {
        Command::RefreshHosts {
            workspace: "default".into(),
        }
    }

    fn is_hosts(e: &Event) -> bool {
        matches!(e, Event::Hosts(_))
    }

    async fn hosts_of(r: &mut Rig) -> Vec<HostInfo> {
        r.h.send(hosts_cmd());
        match r.until(is_hosts).await {
            Event::Hosts(h) => h,
            _ => Vec::new(),
        }
    }

    #[tokio::test]
    async fn merge_counts_os_and_deterministic_order() {
        let t = rig(true);
        let mut r = start(&t).await;
        let h = hosts_of(&mut r).await;
        let addrs: Vec<_> = h.iter().map(|h| h.address.as_str()).collect();
        assert_eq!(addrs, ["10.0.0.2", "10.0.0.9", "10.0.0.10"]);
        let win = &h[2];
        assert_eq!((win.services.len(), win.vulns.len()), (1, 2));
        assert_eq!(win.vulns, ["ms17-010", "other"]);
        assert_eq!(
            win.services,
            [ServiceInfo {
                port: 445,
                proto: "tcp".into(),
                name: "microsoft-ds".into(),
                info: String::new(),
            }]
        );
        assert_eq!(win.os, OsKind::Windows, "guessed from the services");
        assert_eq!(win.os_name, "", "the database text is kept as is");
        assert_eq!(h[1].os, OsKind::Linux);
        assert_eq!(h[1].os_name, "Linux 3.x");
        assert_eq!(h[1].services[0].info, "OpenSSH");
        assert_eq!(
            (h[0].services.len(), h[0].vulns.len(), h[0].os_name.as_str()),
            (0, 0, "")
        );
        assert_eq!(h[0].os, OsKind::Unknown);
        assert!(h.iter().all(|h| h.state == "alive"));
        let args = t
            .fake
            .calls()
            .into_iter()
            .find(|c| c.0 == "db.hosts")
            .map(|c| c.1);
        assert_eq!(
            args,
            Some(vec![
                Value::from("TOK"),
                map([("workspace", "default".into())])
            ])
        );
    }

    #[tokio::test]
    async fn sessions_flag_owned_hosts() {
        let t = rig(true);
        t.fake.route(
            "session.list",
            Value::Map(vec![(
                Value::from("1"),
                row([("type", "shell"), ("target_host", "10.0.0.9")]),
            )]),
        );
        let mut r = start(&t).await;
        let h = hosts_of(&mut r).await;
        let owned: Vec<_> = h
            .iter()
            .filter(|h| h.owned)
            .map(|h| h.address.as_str())
            .collect();
        assert_eq!(owned, ["10.0.0.9"]);
        assert!(
            h.iter().all(|h| h.state == "alive"),
            "state is not overloaded"
        );
    }

    #[tokio::test]
    async fn no_database_is_one_clear_error() {
        let t = rig(true);
        t.fake.route(
            "db.hosts",
            map([
                ("error", true.into()),
                ("error_class", "Msf::RPC::Exception".into()),
                ("error_message", "Database Not Loaded".into()),
            ]),
        );
        let mut r = start(&t).await;
        r.h.send(hosts_cmd());
        r.until(|e| matches!(e, Event::Error(u) if u.message == NO_DB))
            .await;
        r.settle().await;
        assert_eq!(
            r.count(|e| matches!(e, Event::Error(u) if u.context == "Hosts")),
            1
        );
        assert_eq!(r.count(is_hosts), 0);
    }

    #[tokio::test]
    async fn transport_failure_is_reported_not_swallowed() {
        let t = rig(true);
        t.fail_services.store(true, Ordering::SeqCst);
        let mut r = start(&t).await;
        r.h.send(hosts_cmd());
        r.until(|e| matches!(e, Event::Error(u) if u.context == "Hosts"))
            .await;
        assert_eq!(r.count(is_hosts), 0);
    }

    #[tokio::test]
    async fn concurrent_refresh_collapses_and_slot_is_released() {
        let t = rig(false);
        let mut r = start(&t).await;
        r.h.send(hosts_cmd());
        r.h.send(hosts_cmd());
        r.settle().await;
        assert_eq!(t.host_calls.load(Ordering::SeqCst), 1);
        t.gate.add_permits(10);
        r.until(is_hosts).await;
        r.settle().await;
        assert_eq!(r.count(is_hosts), 1);
        r.h.send(hosts_cmd());
        r.settle().await;
        assert_eq!(t.host_calls.load(Ordering::SeqCst), 2);
        assert_eq!(r.count(is_hosts), 2);
    }

    #[tokio::test]
    async fn loot_maps_and_reports_no_database() {
        let t = rig(true);
        let mut r = start(&t).await;
        r.h.send(Command::RefreshLoot);
        match r.until(|e| matches!(e, Event::Loot(_))).await {
            Event::Loot(l) => {
                assert_eq!((l[0].ltype.as_str(), l[0].name.as_str()), ("hash", "sam"))
            }
            e => panic!("unexpected {e:?}"),
        }
        t.fake.route(
            "db.loots",
            map([
                ("error", true.into()),
                ("error_class", "X".into()),
                ("error_message", "no db".into()),
            ]),
        );
        r.h.send(Command::RefreshLoot);
        r.until(|e| matches!(e, Event::Error(u) if u.context == "Loot" && u.message == NO_DB))
            .await;
    }

    #[test]
    fn merge_sorts_services_and_drops_closed_or_out_of_range_ports() {
        let svc = |host: &str, port: i64, proto: &str, state: &str| Service {
            host: host.into(),
            port,
            proto: proto.into(),
            state: state.into(),
            ..Service::default()
        };
        let host = Host {
            address: "10.0.0.1".into(),
            ..Host::default()
        };
        let out = merge(
            vec![host],
            &[
                svc("10.0.0.1", 443, "tcp", "open"),
                svc("10.0.0.1", 53, "udp", "open"),
                svc("10.0.0.1", 53, "tcp", ""),
                svc("10.0.0.1", 80, "tcp", "closed"),
                svc("10.0.0.1", 70000, "tcp", "open"),
                svc("10.0.0.1", -1, "tcp", "open"),
                svc("10.0.0.2", 22, "tcp", "open"),
            ],
            &[],
            &[],
        );
        let got: Vec<_> = out[0]
            .services
            .iter()
            .map(|s| (s.port, s.proto.as_str()))
            .collect();
        assert_eq!(got, [(53, "tcp"), (53, "udp"), (443, "tcp")]);
        assert!(!out[0].owned);
    }
}
