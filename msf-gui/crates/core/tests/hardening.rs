//! M6 hardening: the real `HttpConnector` engine against `mock-msfrpcd`.
//!
//! Everything runs in real time (paused tokio time would also fast-forward reqwest's own
//! timeouts while a socket is pending), so waits use generous deadlines and poll counts use
//! wide bounds.

#[cfg(test)]
mod suite {
    use async_trait::async_trait;
    use mock_msfrpcd::{Chunk, MockServer, Scenario, SessionSpec};
    use msf_core::engine::{Connector, Engine, EngineHandle, HttpConnector};
    use msf_core::modules::ModuleType;
    use msf_core::protocol::{
        Command, ConnectParams, Event, ScanBackendKind, ScanStatus, TlsPolicy, UserError,
    };
    use msf_core::reducer::reduce;
    use msf_core::state::AppState;
    use msf_rpc::{HttpTransport, MsfClient, RpcError, RpcTransport};
    use rmpv::Value;
    use secrecy::{ExposeSecret, SecretString};
    use std::collections::BTreeSet;
    use std::marker::PhantomData;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::net::TcpListener;
    use tokio::runtime::Handle;

    const FAST: Duration = Duration::from_secs(20);
    /// Outages take a while to be given up on: 5 failures with 1 s naps, plus slow refused
    /// connects on Windows.
    const SLOW: Duration = Duration::from_secs(90);

    fn params(port: u16, pass: &str) -> ConnectParams {
        ConnectParams {
            host: "127.0.0.1".into(),
            port,
            user: "msf".into(),
            password: SecretString::from(pass.to_owned()),
            tls: TlsPolicy::Verify,
            use_ssl: false,
        }
    }

    /// An engine plus everything it ever said, also folded into an `AppState`.
    struct Rig<C: Connector> {
        h: EngineHandle,
        seen: Vec<Event>,
        state: AppState,
        cursor: usize,
        _connector: PhantomData<fn() -> C>,
    }

    impl<C: Connector> Rig<C> {
        fn with(connector: C) -> Self {
            Self {
                h: Engine::spawn(Handle::current(), connector, Arc::new(|| {})),
                seen: Vec::new(),
                state: AppState::new(),
                cursor: 0,
                _connector: PhantomData,
            }
        }

        fn pump(&mut self) {
            for ev in self.h.drain_events() {
                reduce(&mut self.state, ev.clone());
                self.seen.push(ev);
            }
        }

        /// Polls until `done` holds; panics with the recent events on timeout.
        async fn until(&mut self, what: &str, within: Duration, done: impl Fn(&Self) -> bool) {
            let end = Instant::now() + within;
            loop {
                self.pump();
                if done(self) {
                    return;
                }
                if Instant::now() > end {
                    let tail: Vec<_> = self.seen.iter().rev().take(15).collect();
                    panic!("timed out waiting for {what}; newest events first: {tail:#?}");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// Next event (after the previously returned one) matching `pred`.
        async fn next(
            &mut self,
            what: &str,
            within: Duration,
            pred: impl Fn(&Event) -> bool,
        ) -> Event {
            let from = self.cursor;
            self.until(what, within, |r| r.seen.iter().skip(from).any(&pred))
                .await;
            let idx = from
                + self
                    .seen
                    .iter()
                    .skip(from)
                    .position(&pred)
                    .unwrap_or_default();
            self.cursor = idx + 1;
            self.seen[idx].clone()
        }

        fn errors(&self) -> Vec<&UserError> {
            self.seen
                .iter()
                .filter_map(|e| match e {
                    Event::Error(u) => Some(u),
                    _ => None,
                })
                .collect()
        }

        fn console_has(&self, id: &str, needle: &str) -> bool {
            self.state
                .console(id)
                .is_some_and(|c| c.output.text().contains(needle))
        }

        async fn connect_with(&mut self, p: ConnectParams) {
            self.h.send(Command::Connect(p));
            self.next("Connected", FAST, |e| matches!(e, Event::Connected { .. }))
                .await;
        }

        async fn new_console(&mut self) -> String {
            self.h.send(Command::ConsoleCreate);
            match self
                .next("ConsoleCreated", FAST, |e| {
                    matches!(e, Event::ConsoleCreated { .. })
                })
                .await
            {
                Event::ConsoleCreated { id } => id,
                other => panic!("unexpected {other:?}"),
            }
        }

        async fn run_in_console(&mut self, id: &str, cmd: &str, expect: &str) {
            self.h.send(Command::ConsoleWrite {
                id: id.into(),
                data: cmd.into(),
            });
            let (id, expect) = (id.to_owned(), expect.to_owned());
            self.until(&format!("console output {expect:?}"), FAST, |r| {
                r.console_has(&id, &expect)
            })
            .await;
        }
    }

    impl Rig<HttpConnector> {
        fn new() -> Self {
            Self::with(HttpConnector)
        }
    }

    async fn mock() -> MockServer {
        MockServer::start(Scenario::default()).await.unwrap()
    }

    fn count(srv: &MockServer, method: &str) -> usize {
        srv.requests().iter().filter(|m| *m == method).count()
    }

    /// Requests of `method` made during `window`.
    async fn count_in(srv: &MockServer, method: &str, window: Duration) -> usize {
        let before = count(srv, method);
        tokio::time::sleep(window).await;
        count(srv, method) - before
    }

    fn is_error(e: &Event) -> bool {
        matches!(e, Event::Error(_))
    }

    fn is_disconnected(e: &Event) -> bool {
        matches!(e, Event::Disconnected { .. })
    }

    // ---- 1. token expiry ----

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn token_expiry_mid_session_is_transparent() {
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;

        let (logins, reads) = (count(&srv, "auth.login"), count(&srv, "console.read"));
        srv.expire_all_tokens();
        // A write and the polls that follow all hit the expired token first.
        rig.run_in_console(&id, "help", "Core Commands").await;
        assert!(
            count(&srv, "auth.login") > logins,
            "no transparent re-login happened"
        );

        // The console keeps being polled with the new token ...
        let reads_now = count(&srv, "console.read");
        rig.until("more console.read calls", FAST, |_| {
            count(&srv, "console.read") > reads_now + 3
        })
        .await;
        assert!(count(&srv, "console.read") > reads);

        // ... and so does the sessions/jobs poller (a session added now must show up).
        srv.expire_all_tokens();
        srv.add_session(SessionSpec::shell("192.0.2.77"));
        rig.until("session after expiry", FAST, |r| {
            !r.state.sessions.is_empty()
        })
        .await;

        // A second expiry in a row, then more streaming.
        srv.expire_all_tokens();
        rig.run_in_console(&id, "version", "Console  :").await;

        rig.pump();
        assert!(rig.errors().is_empty(), "errors: {:#?}", rig.errors());
        assert!(rig.state.is_connected());
        assert!(
            !rig.seen.iter().any(is_disconnected),
            "token expiry must not disconnect"
        );
    }

    // ---- 2. daemon drops ----

    /// Waits until the mock has seen `n` more requests than `since`.
    async fn wait_requests<C: Connector>(
        rig: &mut Rig<C>,
        srv: &MockServer,
        since: usize,
        n: usize,
    ) {
        rig.until("requests to flow", FAST, |_| {
            srv.requests().len() >= since + n
        })
        .await;
    }

    async fn assert_pollers_not_multiplied(srv: &MockServer) {
        let reads = count_in(srv, "console.read", Duration::from_secs(2)).await;
        let lists = count(srv, "session.list");
        tokio::time::sleep(Duration::from_secs(2)).await;
        let lists = count(srv, "session.list") - lists;
        // One console at 200 ms: ~10 reads per 2 s. A doubled reader would give ~20.
        assert!((4..=13).contains(&reads), "console.read in 2 s: {reads}");
        // One sessions poller at 1 s: ~2 per 2 s.
        assert!((1..=5).contains(&lists), "session.list in 2 s: {lists}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropped_connections_surface_an_error_then_recover() {
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;

        let errors_before = rig.errors().len();
        let n0 = srv.requests().len();
        srv.drop_next_connections(3);
        rig.until("a user-visible error", FAST, |r| {
            r.errors().len() > errors_before
        })
        .await;
        // All three drops are consumed once three more requests were logged.
        wait_requests(&mut rig, &srv, n0, 6).await;

        rig.run_in_console(&id, "help", "Core Commands").await;
        assert!(rig.state.is_connected());
        assert!(rig.state.console(&id).is_some(), "console was closed");
        assert!(!rig.seen.iter().any(is_disconnected));
        assert_pollers_not_multiplied(&srv).await;
        assert_eq!(count(&srv, "console.create"), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mid_response_disconnect_surfaces_an_error_then_recovers() {
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;

        let errors_before = rig.errors().len();
        srv.disconnect_mid_response();
        rig.until("a user-visible error", FAST, |r| {
            r.errors().len() > errors_before
        })
        .await;

        rig.run_in_console(&id, "help", "Core Commands").await;
        assert!(rig.state.is_connected());
        assert!(!rig.seen.iter().any(is_disconnected));
        assert_pollers_not_multiplied(&srv).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn endless_drops_end_in_a_clean_disconnect_and_reconnect_works() {
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;

        srv.drop_next_connections(u32::MAX);
        let ev = rig
            .next(
                "Disconnected after the failure limit",
                SLOW,
                is_disconnected,
            )
            .await;
        let Event::Disconnected { reason } = ev else {
            panic!("not Disconnected");
        };
        assert!(reason.contains("connection lost"), "reason: {reason}");
        assert!(!rig.errors().is_empty());
        rig.pump();
        assert!(!rig.state.is_connected());
        assert!(rig.state.consoles.is_empty());

        // No poller outlives the connection.
        srv.drop_next_connections(0);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let quiet = srv.requests().len();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let extra: Vec<_> = srv.requests().split_off(quiet);
        assert!(
            extra
                .iter()
                .all(|m| m != "console.read" && m != "session.list"),
            "pollers still running after Disconnected: {extra:?}"
        );

        // Commands now fail loudly instead of hanging.
        let before = rig.errors().len();
        rig.h.send(Command::ConsoleWrite {
            id,
            data: "version".into(),
        });
        rig.until("not-connected error", FAST, |r| r.errors().len() > before)
            .await;

        // And the user can reconnect.
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;
        assert!(rig.state.is_connected());
    }

    // ---- 3. daemon goes away ----

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mock_shutdown_disconnects_and_leaks_no_task() {
        let rt = Handle::current();
        let baseline = rt.metrics().num_alive_tasks();
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;

        srv.shutdown().await;

        // A command during the outage answers with an error (no hang) ...
        let before = rig.errors().len();
        rig.h.send(Command::ListModules {
            kind: ModuleType::Exploit,
        });
        rig.until("error for a command during the outage", SLOW, |r| {
            r.errors().len() > before
        })
        .await;

        // ... the failure limit turns into a clean Disconnected ...
        rig.next("Disconnected", SLOW, is_disconnected).await;
        rig.pump();
        assert!(!rig.state.is_connected());

        // ... after which every command is answered with an error immediately.
        let commands = [
            Command::ConsoleWrite {
                id: id.clone(),
                data: "help".into(),
            },
            Command::ListModules {
                kind: ModuleType::Auxiliary,
            },
            Command::SearchModules { query: "x".into() },
            Command::StopJob { id: 1 },
            Command::ConsoleCreate,
        ];
        let n = commands.len();
        let before = rig.errors().len();
        for c in commands {
            rig.h.send(c);
        }
        rig.until("one error per command", FAST, |r| {
            r.errors().len() >= before + n
        })
        .await;

        // Dropping the handle ends the command loop and with it every task.
        drop(rig);
        let end = Instant::now() + SLOW;
        while rt.metrics().num_alive_tasks() > baseline {
            assert!(
                Instant::now() < end,
                "leaked tasks: {} alive, baseline {baseline}",
                rt.metrics().num_alive_tasks()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    // ---- 4. connect cancel / reconnect ----

    /// A TCP server that accepts and then says nothing: a handshake that never finishes.
    struct BlackHole {
        port: u16,
        accepted: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl BlackHole {
        async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicUsize::new(0));
            let n = accepted.clone();
            let task = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    held.push(stream);
                    n.fetch_add(1, Ordering::SeqCst);
                }
            });
            Self {
                port,
                accepted,
                task,
            }
        }

        async fn wait_accepted<C: Connector>(&self, rig: &mut Rig<C>) {
            rig.until("the handshake to start", FAST, |_| {
                self.accepted.load(Ordering::SeqCst) > 0
            })
            .await;
        }
    }

    impl Drop for BlackHole {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn is_cancelled_failure(e: &Event) -> bool {
        matches!(e, Event::ConnectFailed(u) if u.message.contains("cancelled"))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_connect_mid_handshake_then_connect_works() {
        let hole = BlackHole::start().await;
        let srv = mock().await;
        let mut rig = Rig::new();

        rig.h.send(Command::Connect(params(hole.port, "msf")));
        hole.wait_accepted(&mut rig).await;
        rig.h.send(Command::CancelConnect);
        rig.next("ConnectFailed(cancelled)", FAST, is_cancelled_failure)
            .await;
        assert!(!rig.state.is_connected());

        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;
        assert!(rig.state.is_connected());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_cancels_a_connect_in_flight() {
        let hole = BlackHole::start().await;
        let mut rig = Rig::new();
        rig.h.send(Command::Connect(params(hole.port, "msf")));
        hole.wait_accepted(&mut rig).await;
        rig.h.send(Command::Disconnect);
        rig.next("ConnectFailed(cancelled)", FAST, is_cancelled_failure)
            .await;
        rig.pump();
        assert!(!rig.state.is_connected());
        assert!(
            !rig.seen
                .iter()
                .any(|e| matches!(e, Event::Connected { .. })),
            "a cancelled connect must never become Connected"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_then_reconnect_works() {
        let srv = mock().await;
        let mut rig = Rig::new();
        for round in 0..3 {
            rig.connect_with(params(srv.addr().port(), "msf")).await;
            let id = rig.new_console().await;
            rig.run_in_console(&id, "version", "Framework").await;
            rig.h.send(Command::Disconnect);
            rig.next("Disconnected", FAST, is_disconnected).await;
            rig.pump();
            assert!(!rig.state.is_connected(), "round {round}");
            assert!(rig.state.consoles.is_empty(), "round {round}");
        }
        assert!(rig.errors().is_empty(), "errors: {:#?}", rig.errors());
        // Logout is best effort in the background; all three sessions end up logged out.
        rig.until("three logouts", FAST, |_| count(&srv, "auth.logout") == 3)
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn double_connect_ends_connected_with_one_poller_set() {
        let srv = mock().await;
        let mut rig = Rig::new();
        for round in 0..10 {
            rig.h
                .send(Command::Connect(params(srv.addr().port(), "msf")));
            rig.h
                .send(Command::Connect(params(srv.addr().port(), "msf")));
            rig.until("Connected", FAST, |r| r.state.is_connected())
                .await;
            // Let any stale event from the cancelled attempt arrive, then re-check.
            tokio::time::sleep(Duration::from_millis(300)).await;
            rig.pump();
            assert!(
                rig.state.is_connected(),
                "round {round}: a stale event from the first attempt overrode Connected: {:#?}",
                rig.seen.iter().rev().take(6).collect::<Vec<_>>()
            );
            rig.h.send(Command::Disconnect);
            rig.until("Disconnected", FAST, |r| !r.state.is_connected())
                .await;
        }
        // One final connection: exactly one sessions poller (1 Hz), not one per attempt.
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let lists = count_in(&srv, "session.list", Duration::from_secs(3)).await;
        assert!((1..=6).contains(&lists), "session.list in 3 s: {lists}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_while_connected_replaces_the_old_connection() {
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        let old = rig.new_console().await;
        rig.run_in_console(&old, "version", "Framework").await;

        rig.h
            .send(Command::Connect(params(srv.addr().port(), "msf")));
        rig.next("Disconnected(reconnecting)", FAST, is_disconnected)
            .await;
        rig.next("Connected again", FAST, |e| {
            matches!(e, Event::Connected { .. })
        })
        .await;
        rig.pump();
        assert!(rig.state.is_connected());
        assert!(rig.state.consoles.is_empty(), "old console survived");

        // The old console's reader is gone: it never reads again.
        let reads = count_in(&srv, "console.read", Duration::from_secs(1)).await;
        assert_eq!(reads, 0, "old console is still being polled");
        assert!(rig.errors().is_empty(), "errors: {:#?}", rig.errors());
    }

    // ---- 5. secret hygiene ----

    const PW: &str = "SENTINEL-pw-7f3a";
    const BAD_PW: &str = "SENTINEL-badpw-91c4";

    /// Real HTTP transport that remembers every auth token it sent or received.
    struct RecordingTransport {
        inner: HttpTransport,
        tokens: Arc<Mutex<BTreeSet<String>>>,
    }

    #[async_trait]
    impl RpcTransport for RecordingTransport {
        async fn call(&self, method: &str, args: &[Value]) -> Result<Value, RpcError> {
            if method != "auth.login"
                && let Some(t) = args.first().and_then(|v| v.as_str())
            {
                self.tokens.lock().unwrap().insert(t.to_owned());
            }
            let reply = self.inner.call(method, args).await?;
            if method == "auth.login"
                && let Some(t) =
                    msf_rpc::codec::map_get(&reply, "token").and_then(msf_rpc::codec::as_text)
            {
                self.tokens.lock().unwrap().insert(t);
            }
            Ok(reply)
        }
    }

    struct RecordingConnector(Arc<Mutex<BTreeSet<String>>>);

    impl Connector for RecordingConnector {
        type Transport = RecordingTransport;

        fn connect(&self, p: &ConnectParams) -> Result<MsfClient<RecordingTransport>, RpcError> {
            let inner = HttpTransport::new(&format!("http://{}:{}", p.host, p.port), p.tls, None)?;
            let password = SecretString::from(p.password.expose_secret().to_owned());
            Ok(MsfClient::new(
                RecordingTransport {
                    inner,
                    tokens: self.0.clone(),
                },
                p.user.clone(),
                password,
            ))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn secrets_never_reach_events_errors_or_state() {
        let tokens = Arc::new(Mutex::new(BTreeSet::new()));
        let srv = MockServer::start(Scenario {
            pass: "not-the-sentinel".into(),
            ..Scenario::default()
        })
        .await
        .unwrap();
        let port = srv.addr().port();
        let mut rig = Rig::with(RecordingConnector(tokens.clone()));
        let mut commands: Vec<String> = Vec::new();
        let mut sent = |rig: &Rig<RecordingConnector>, c: Command| {
            commands.push(format!("{c:?} {c:#?}"));
            rig.h.send(c);
        };

        // Failed login with the sentinel as the (wrong) password.
        let bad = params(port, PW);
        let mut ps = vec![format!("{bad:?} {bad:#?}")];
        sent(&rig, Command::Connect(bad));
        rig.next("ConnectFailed", FAST, |e| {
            matches!(e, Event::ConnectFailed(_))
        })
        .await;

        // Real session with the sentinel as the correct password.
        srv.set_login("msf", PW);
        let good = params(port, PW);
        ps.push(format!("{good:?}"));
        sent(&rig, Command::Connect(good));
        rig.next("Connected", FAST, |e| matches!(e, Event::Connected { .. }))
            .await;
        let id = rig.new_console().await;
        rig.run_in_console(&id, "version", "Framework").await;

        // Token expiry while the daemon also refuses the sentinel: re-auth fails loudly.
        srv.set_login("msf", BAD_PW);
        srv.expire_all_tokens();
        let before = rig.errors().len();
        rig.until("errors from failed re-auth", FAST, |r| {
            r.errors().len() > before
        })
        .await;
        srv.set_login("msf", PW);
        rig.run_in_console(&id, "help", "Core Commands").await;

        // Server-side error injection, dropped connections, truncated responses.
        srv.inject_error("console.read", "Msf::RPC::Exception", "injected boom", 2);
        srv.disconnect_mid_response();
        let before = rig.errors().len();
        rig.until("injected errors", FAST, |r| r.errors().len() > before + 1)
            .await;
        let n0 = srv.requests().len();
        srv.drop_next_connections(2);
        wait_requests(&mut rig, &srv, n0, 6).await;
        rig.run_in_console(&id, "version", "Console  :").await;

        sent(&rig, Command::Disconnect);
        rig.next("Disconnected", FAST, is_disconnected).await;
        rig.pump();

        // Collect every text the engine ever produced or could print.
        let mut texts: Vec<String> = commands;
        texts.extend(ps);
        for ev in &rig.seen {
            texts.push(format!("{ev:?}"));
            texts.push(format!("{ev:#?}"));
            if let Event::Error(u) | Event::ConnectFailed(u) = ev {
                texts.push(u.to_string());
                texts.push(format!("{u:?}"));
            }
        }
        texts.push(format!("{:?}", rig.state));
        texts.push(format!("{:#?}", rig.state));

        let seen_tokens = tokens.lock().unwrap().clone();
        assert!(
            seen_tokens.len() >= 2,
            "expected several tokens over the session, got {}",
            seen_tokens.len()
        );
        assert!(rig.errors().len() >= 3, "scenario produced too few errors");
        for t in &texts {
            for secret in [PW, BAD_PW, "SENTINEL"] {
                assert!(!t.contains(secret), "{secret} leaked in: {t}");
            }
            for tok in &seen_tokens {
                assert!(!t.contains(tok.as_str()), "auth token leaked in: {t}");
            }
        }
        // The redaction is real, not an absence of output.
        assert!(texts[0].contains("REDACTED"));
    }

    // ---- 6. long-running scan ----

    /// Makes the next console write (the scan's) produce output but stay busy for ten minutes.
    fn never_ending_scan(srv: &MockServer) {
        srv.set_console_script(vec![
            Chunk::new(0, "[*] scanning\n"),
            Chunk::new(600_000, "[*] done\n"),
        ]);
    }

    fn start_scan(rig: &Rig<HttpConnector>) {
        rig.h.send(Command::StartScan {
            backend: ScanBackendKind::ConsolePortscan,
            target: "192.0.2.10".into(),
            ports: None,
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_cancels_scan_and_destroys_the_temp_console() {
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        never_ending_scan(&srv);
        start_scan(&rig);
        rig.until("the scan to write its commands", FAST, |_| {
            count(&srv, "console.write") == 1
        })
        .await;
        assert_eq!(count(&srv, "console.create"), 1);
        assert_eq!(count(&srv, "console.destroy"), 0);

        rig.h.send(Command::Disconnect);
        rig.next("Disconnected", FAST, is_disconnected).await;
        let result = rig
            .next("ScanResult", FAST, |e| matches!(e, Event::ScanResult(_)))
            .await;
        let Event::ScanResult(outcome) = result else {
            panic!("not a ScanResult");
        };
        assert_eq!(outcome.status, ScanStatus::Cancelled);
        assert!(outcome.hosts.is_empty());
        rig.until("the temp console to be destroyed", FAST, |_| {
            count(&srv, "console.destroy") == 1
        })
        .await;
        // The scan stopped reading for good.
        let reads = count_in(&srv, "console.read", Duration::from_secs(2)).await;
        assert_eq!(reads, 0, "scan kept polling after Disconnect");
        rig.pump();
        assert_eq!(
            rig.seen
                .iter()
                .filter(|e| matches!(e, Event::ScanResult(_)))
                .count(),
            1,
            "exactly one terminal result"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn second_scan_is_rejected_while_one_runs() {
        let srv = mock().await;
        let mut rig = Rig::new();
        rig.connect_with(params(srv.addr().port(), "msf")).await;
        never_ending_scan(&srv);
        start_scan(&rig);
        rig.until("the scan to write its commands", FAST, |_| {
            count(&srv, "console.write") == 1
        })
        .await;

        start_scan(&rig);
        let ev = rig
            .next("an error for the second scan", FAST, is_error)
            .await;
        let Event::Error(u) = ev else {
            panic!("not an Error");
        };
        assert_eq!(u.context, msf_core::engine::CTX_SCAN);
        assert!(u.message.contains("already running"), "{u}");
        assert_eq!(
            count(&srv, "console.create"),
            1,
            "the rejected scan must not touch the daemon"
        );

        // Cancelling the first scan frees the slot and cleans up its console.
        rig.h.send(Command::CancelScan);
        let result = rig
            .next("ScanResult", FAST, |e| matches!(e, Event::ScanResult(_)))
            .await;
        assert!(matches!(
            result,
            Event::ScanResult(o) if o.status == ScanStatus::Cancelled
        ));
        rig.until("console destroyed", FAST, |_| {
            count(&srv, "console.destroy") == 1
        })
        .await;
        rig.h.send(Command::Disconnect);
        rig.next("Disconnected", FAST, is_disconnected).await;
    }
}
