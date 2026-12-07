//! Black-box tests of the mock using a tiny raw reqwest + rmpv client (not msf-rpc).

#[cfg(test)]
mod suite {
    use mock_msfrpcd::{Chunk, MockServer, Scenario, SessionSpec};
    use rmpv::Value;
    use sha2::{Digest, Sha256};
    use std::time::Duration;

    // ---- tiny client ----

    fn st(x: &str) -> Value {
        Value::from(x)
    }

    fn text(v: &Value) -> Option<String> {
        match v {
            Value::String(s) => s.as_str().map(str::to_owned),
            Value::Binary(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }

    fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Map(kv) => kv
                .iter()
                .find(|(k, _)| text(k).as_deref() == Some(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    fn gets(v: &Value, key: &str) -> String {
        get(v, key).and_then(text).unwrap_or_default()
    }

    /// reqwest is built with `rustls-no-provider`; creating any rustls builder installs the
    /// crate-feature default (aws-lc-rs) as process default, avoiding the deprecated `default_provider()`.
    fn install_provider() {
        let _ = rustls::ClientConfig::builder();
    }

    struct Rpc {
        http: reqwest::Client,
        url: String,
    }

    impl Rpc {
        fn new(url: String) -> Self {
            install_provider();
            let http = reqwest::Client::builder()
                .pool_max_idle_per_host(0)
                .timeout(Duration::from_secs(5))
                .tls_danger_accept_invalid_certs(true)
                .build()
                .unwrap();
            Self { http, url }
        }

        async fn try_raw(&self, items: Vec<Value>) -> Result<(u16, Value), reqwest::Error> {
            let mut body = Vec::new();
            rmpv::encode::write_value(&mut body, &Value::Array(items)).unwrap();
            let resp = self
                .http
                .post(&self.url)
                .header("Content-Type", "binary/message-pack")
                .body(body)
                .send()
                .await?;
            let status = resp.status().as_u16();
            let bytes = resp.bytes().await?;
            let v = rmpv::decode::read_value(&mut &bytes[..]).unwrap();
            Ok((status, v))
        }

        async fn raw(&self, items: Vec<Value>) -> (u16, Value) {
            self.try_raw(items).await.unwrap()
        }

        async fn login(&self) -> String {
            let (code, v) = self.raw(vec![st("auth.login"), st("msf"), st("msf")]).await;
            assert_eq!(code, 200);
            assert_eq!(gets(&v, "result"), "success");
            gets(&v, "token")
        }

        /// Authenticated call, expects HTTP 200.
        async fn call(&self, tok: &str, method: &str, args: Vec<Value>) -> Value {
            let (code, v) = self.call_raw(tok, method, args).await;
            assert_eq!(code, 200, "{method} -> {v:?}");
            v
        }

        async fn call_raw(&self, tok: &str, method: &str, args: Vec<Value>) -> (u16, Value) {
            let mut items = vec![st(method), st(tok)];
            items.extend(args);
            self.raw(items).await
        }
    }

    async fn setup(sc: Scenario) -> (MockServer, Rpc) {
        let srv = MockServer::start(sc).await.unwrap();
        let rpc = Rpc::new(srv.url());
        (srv, rpc)
    }

    fn no_bin() -> Scenario {
        Scenario {
            bin_share: 0.0,
            ..Scenario::default()
        }
    }

    // ---- auth ----

    #[tokio::test]
    async fn login_success_and_failure() {
        let (_srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        assert_eq!(tok.len(), 32);

        let (code, v) = rpc
            .raw(vec![st("auth.login"), st("msf"), st("wrong")])
            .await;
        assert_eq!(code, 401);
        assert_eq!(get(&v, "error"), Some(&Value::Boolean(true)));
        assert_eq!(gets(&v, "error_class"), "Msf::RPC::Exception");
        assert_eq!(gets(&v, "error_message"), "Login Failed");
    }

    #[tokio::test]
    async fn set_login_changes_credentials() {
        let (srv, rpc) = setup(no_bin()).await;
        srv.set_login("admin", "s3cret");
        let (code, _) = rpc.raw(vec![st("auth.login"), st("msf"), st("msf")]).await;
        assert_eq!(code, 401);
        let (code, _) = rpc
            .raw(vec![st("auth.login"), st("admin"), st("s3cret")])
            .await;
        assert_eq!(code, 200);
    }

    #[tokio::test]
    async fn token_expiry_then_relogin() {
        let (srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        assert_eq!(
            gets(&rpc.call(&tok, "core.version", vec![]).await, "api"),
            "1.0"
        );

        srv.expire_all_tokens();
        let (code, v) = rpc.call_raw(&tok, "core.version", vec![]).await;
        assert_eq!(code, 401);
        assert_eq!(gets(&v, "error_message"), "Invalid Authentication Token");
        assert_eq!(get(&v, "error"), Some(&Value::Boolean(true)));

        let tok2 = rpc.login().await;
        assert_ne!(tok, tok2);
        rpc.call(&tok2, "core.version", vec![]).await;
    }

    #[tokio::test]
    async fn token_ttl_expires_and_logout_invalidates() {
        let (_srv, rpc) = setup(Scenario {
            token_ttl: Some(Duration::from_millis(50)),
            ..no_bin()
        })
        .await;
        let tok = rpc.login().await;
        rpc.call(&tok, "core.version", vec![]).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(rpc.call_raw(&tok, "core.version", vec![]).await.0, 401);

        let (_srv2, rpc2) = setup(no_bin()).await;
        let t = rpc2.login().await;
        rpc2.call(&t, "auth.logout", vec![st(&t)]).await;
        assert_eq!(rpc2.call_raw(&t, "core.version", vec![]).await.0, 401);
    }

    #[tokio::test]
    async fn bad_content_type_is_rejected() {
        let (_srv, rpc) = setup(no_bin()).await;
        let resp = rpc.http.post(&rpc.url).body("x").send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 415);
    }

    // ---- str vs bin ----

    fn all_strings_are(v: &Value, want_bin: bool) -> bool {
        match v {
            Value::String(_) => !want_bin,
            Value::Binary(_) => want_bin,
            Value::Map(kv) => kv
                .iter()
                .all(|(k, v)| all_strings_are(k, want_bin) && all_strings_are(v, want_bin)),
            Value::Array(xs) => xs.iter().all(|x| all_strings_are(x, want_bin)),
            _ => true,
        }
    }

    #[tokio::test]
    async fn responses_use_bin_or_str_per_share() {
        let (_srv, rpc) = setup(Scenario {
            bin_share: 1.0,
            ..Scenario::default()
        })
        .await;
        let (_, v) = rpc.raw(vec![st("auth.login"), st("msf"), st("msf")]).await;
        assert!(all_strings_are(&v, true), "{v:?}");
        let tok = gets(&v, "token");
        assert!(!tok.is_empty());
        // the client may send the token back as bin too
        let (code, v) = rpc
            .raw(vec![st("core.version"), Value::Binary(tok.into_bytes())])
            .await;
        assert_eq!(code, 200);
        assert!(all_strings_are(&v, true));
        assert_eq!(gets(&v, "api"), "1.0");

        let (_srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        let v = rpc.call(&tok, "module.exploits", vec![]).await;
        assert!(all_strings_are(&v, false));
    }

    #[tokio::test]
    async fn default_share_mixes_str_and_bin() {
        let (_srv, rpc) = setup(Scenario {
            bin_share: 0.5,
            ..Scenario::default()
        })
        .await;
        let tok = rpc.login().await;
        let v = rpc.call(&tok, "module.search", vec![st("")]).await;
        let (mut s, mut b) = (0, 0);
        fn count(v: &Value, s: &mut i32, b: &mut i32) {
            match v {
                Value::String(_) => *s += 1,
                Value::Binary(_) => *b += 1,
                Value::Map(kv) => kv.iter().for_each(|(k, v)| {
                    count(k, s, b);
                    count(v, s, b)
                }),
                Value::Array(xs) => xs.iter().for_each(|x| count(x, s, b)),
                _ => {}
            }
        }
        count(&v, &mut s, &mut b);
        assert!(s > 0 && b > 0, "str={s} bin={b}");
    }

    // ---- modules / db ----

    #[tokio::test]
    async fn module_listing_options_and_search() {
        let (_srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;

        let v = rpc.call(&tok, "module.exploits", vec![]).await;
        let names: Vec<String> = match get(&v, "modules") {
            Some(Value::Array(xs)) => xs.iter().filter_map(text).collect(),
            other => panic!("{other:?}"),
        };
        assert_eq!(names, ["fake/demo/service_overflow"]);

        let v = rpc.call(&tok, "module.payloads", vec![]).await;
        assert!(format!("{v:?}").contains("fake/shell/reverse_demo"));

        let v = rpc
            .call(
                &tok,
                "module.options",
                vec![st("exploit"), st("fake/demo/service_overflow")],
            )
            .await;
        let rhosts = get(&v, "RHOSTS").unwrap();
        assert_eq!(get(rhosts, "required"), Some(&Value::Boolean(true)));
        assert_eq!(get(rhosts, "advanced"), Some(&Value::Boolean(false)));
        assert!(get(rhosts, "default").is_none());
        let delay = get(&v, "WfsDelay").unwrap();
        assert_eq!(get(delay, "advanced"), Some(&Value::Boolean(true)));
        assert_eq!(get(delay, "default").and_then(Value::as_i64), Some(2));

        let v = rpc
            .call(&tok, "module.search", vec![st("port_probe")])
            .await;
        let Value::Array(hits) = v else {
            panic!("search must return a bare array")
        };
        assert_eq!(hits.len(), 1);
        assert_eq!(
            gets(&hits[0], "fullname"),
            "auxiliary/fake/scanner/port_probe"
        );

        let v = rpc
            .call(
                &tok,
                "module.compatible_payloads",
                vec![st("fake/demo/service_overflow")],
            )
            .await;
        assert!(format!("{v:?}").contains("bind_demo"));

        let v = rpc
            .call(
                &tok,
                "module.info",
                vec![st("auxiliary"), st("fake/scanner/port_probe")],
            )
            .await;
        assert!(!gets(&v, "description").is_empty());

        // double type prefix is a client bug: unknown module
        let (code, v) = rpc
            .call_raw(
                &tok,
                "module.info",
                vec![st("exploit"), st("exploit/fake/demo/service_overflow")],
            )
            .await;
        assert_eq!(code, 500);
        assert!(gets(&v, "error_message").starts_with("Invalid Module"));
    }

    #[tokio::test]
    async fn db_defaults() {
        let (_srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        let ws = rpc.call(&tok, "db.workspaces", vec![]).await;
        assert!(format!("{ws:?}").contains("default"));
        let arg = || Value::Map(vec![(st("workspace"), st("default"))]);
        for (m, k) in [
            ("db.hosts", "hosts"),
            ("db.services", "services"),
            ("db.vulns", "vulns"),
            ("db.loots", "loots"),
        ] {
            let v = rpc.call(&tok, m, vec![arg()]).await;
            let Some(Value::Array(xs)) = get(&v, k) else {
                panic!("{m}: {v:?}")
            };
            assert!(!xs.is_empty(), "{m}");
        }
        assert_eq!(
            gets(&rpc.call(&tok, "db.status", vec![]).await, "driver"),
            "postgresql"
        );
    }

    // ---- execute -> job -> stop ----

    #[tokio::test]
    async fn execute_creates_job_then_stop() {
        let (_srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;

        // missing required option
        let (code, v) = rpc
            .call_raw(
                &tok,
                "module.execute",
                vec![
                    st("exploit"),
                    st("fake/demo/service_overflow"),
                    Value::Map(vec![]),
                ],
            )
            .await;
        assert_eq!(code, 500);
        assert_eq!(gets(&v, "error_class"), "Msf::OptionValidateError");
        assert!(gets(&v, "error_message").contains("RHOSTS"));

        let opts = Value::Map(vec![
            (st("RHOSTS"), st("192.0.2.10")),
            (st("RPORT"), Value::from(9999)),
        ]);
        let v = rpc
            .call(
                &tok,
                "module.execute",
                vec![st("exploit"), st("fake/demo/service_overflow"), opts],
            )
            .await;
        let jid = get(&v, "job_id").and_then(Value::as_i64).unwrap();
        assert!(!gets(&v, "uuid").is_empty());

        let jobs = rpc.call(&tok, "job.list", vec![]).await;
        assert_eq!(
            gets(&jobs, &jid.to_string()),
            "exploit/fake/demo/service_overflow"
        );
        let info = rpc.call(&tok, "job.info", vec![st(&jid.to_string())]).await;
        assert_eq!(get(&info, "jid").and_then(Value::as_i64), Some(jid));

        rpc.call(&tok, "job.stop", vec![st(&jid.to_string())]).await;
        let jobs = rpc.call(&tok, "job.list", vec![]).await;
        assert!(get(&jobs, &jid.to_string()).is_none());
        let (code, _) = rpc
            .call_raw(&tok, "job.stop", vec![st(&jid.to_string())])
            .await;
        assert_eq!(code, 500);

        // payload generation returns raw bytes, not a job
        let v = rpc
            .call(
                &tok,
                "module.execute",
                vec![
                    st("payload"),
                    st("fake/shell/reverse_demo"),
                    Value::Map(vec![(st("LHOST"), st("127.0.0.1"))]),
                ],
            )
            .await;
        assert!(matches!(get(&v, "payload"), Some(Value::Binary(_))));
    }

    #[tokio::test]
    async fn preloaded_jobs_are_listed() {
        let srv = MockServer::start(Scenario {
            jobs: vec!["Exploit: fake handler".into()],
            ..no_bin()
        })
        .await
        .unwrap();
        let rpc = Rpc::new(srv.url());
        let tok = rpc.login().await;
        let id = srv.add_job("extra");
        let jobs = rpc.call(&tok, "job.list", vec![]).await;
        assert_eq!(gets(&jobs, "0"), "Exploit: fake handler");
        assert_eq!(gets(&jobs, &id.to_string()), "extra");
    }

    // ---- console ----

    async fn read_console(rpc: &Rpc, tok: &str, id: &str) -> (String, bool) {
        let v = rpc.call(tok, "console.read", vec![st(id)]).await;
        (
            gets(&v, "data"),
            get(&v, "busy") == Some(&Value::Boolean(true)),
        )
    }

    #[tokio::test]
    async fn console_canned_commands() {
        let (_srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        let c = rpc.call(&tok, "console.create", vec![]).await;
        let id = gets(&c, "id");
        assert_eq!(read_console(&rpc, &tok, &id).await, (String::new(), false));

        let w = rpc
            .call(&tok, "console.write", vec![st(&id), st("version\n")])
            .await;
        assert_eq!(get(&w, "wrote").and_then(Value::as_i64), Some(8));
        assert!(read_console(&rpc, &tok, &id).await.0.contains("Framework:"));
        // data is only NEW output
        assert_eq!(read_console(&rpc, &tok, &id).await.0, "");

        rpc.call(&tok, "console.write", vec![st(&id), st("help\n")])
            .await;
        assert!(
            read_console(&rpc, &tok, &id)
                .await
                .0
                .contains("Core Commands")
        );
        rpc.call(
            &tok,
            "console.write",
            vec![st(&id), st("db_nmap -sV 192.0.2.10\n")],
        )
        .await;
        assert!(read_console(&rpc, &tok, &id).await.0.contains("Nmap: "));

        let l = rpc.call(&tok, "console.list", vec![]).await;
        assert!(format!("{l:?}").contains(&id));
        rpc.call(&tok, "console.destroy", vec![st(&id)]).await;
        assert_eq!(
            rpc.call_raw(&tok, "console.read", vec![st(&id)]).await.0,
            500
        );
    }

    #[tokio::test]
    async fn console_streams_chunks_in_order_with_partial_line() {
        let (srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        let id = gets(&rpc.call(&tok, "console.create", vec![]).await, "id");
        srv.set_console_script(vec![
            Chunk::new(0, "\x1b[1m\x1b[34m[*]\x1b[0m Scann"), // line split across chunks
            Chunk::new(0, "ing 192.0.2.10\n"),
            Chunk::new(150, "\x1b[32mdone\x1b[0m\n"),
        ]);
        rpc.call(&tok, "console.write", vec![st(&id), st("anything\n")])
            .await;

        let (a, busy) = read_console(&rpc, &tok, &id).await;
        assert_eq!(a, "\x1b[1m\x1b[34m[*]\x1b[0m Scann");
        assert!(busy);
        let (b, busy) = read_console(&rpc, &tok, &id).await;
        assert_eq!(b, "ing 192.0.2.10\n");
        assert!(busy);
        // third chunk is not due yet
        let (c, busy) = read_console(&rpc, &tok, &id).await;
        assert_eq!(c, "");
        assert!(busy);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (d, busy) = read_console(&rpc, &tok, &id).await;
        assert_eq!(d, "\x1b[32mdone\x1b[0m\n");
        assert!(!busy);
        assert_eq!(read_console(&rpc, &tok, &id).await.0, "");

        // script is one-shot: next write is canned again
        rpc.call(&tok, "console.write", vec![st(&id), st("version\n")])
            .await;
        assert!(read_console(&rpc, &tok, &id).await.0.contains("Framework:"));
    }

    // ---- sessions ----

    #[tokio::test]
    async fn sessions_list_read_write_stop() {
        let srv = MockServer::start(no_bin()).await.unwrap();
        let id = srv.add_session(SessionSpec::shell("192.0.2.10"));
        let mid = srv.add_session(SessionSpec::meterpreter("192.0.2.20"));
        let rpc = Rpc::new(srv.url());
        let tok = rpc.login().await;

        let list = rpc.call(&tok, "session.list", vec![]).await;
        let s = get(&list, &id.to_string()).unwrap();
        assert_eq!(gets(s, "type"), "shell");
        assert_eq!(gets(s, "target_host"), "192.0.2.10");
        assert_eq!(
            gets(get(&list, &mid.to_string()).unwrap(), "type"),
            "meterpreter"
        );

        let sid = st(&id.to_string());
        let w = rpc
            .call(
                &tok,
                "session.shell_write",
                vec![sid.clone(), st("echo hi\n")],
            )
            .await;
        assert_eq!(get(&w, "write_count").and_then(Value::as_i64), Some(8));
        let r = rpc
            .call(&tok, "session.shell_read", vec![sid.clone()])
            .await;
        assert_eq!(gets(&r, "data"), "echo hi\n");
        assert_eq!(get(&r, "seq").and_then(Value::as_i64), Some(8));
        // nothing new
        let r = rpc
            .call(&tok, "session.shell_read", vec![sid.clone()])
            .await;
        assert_eq!(gets(&r, "data"), "");
        // explicit pointer re-reads
        let r = rpc
            .call(
                &tok,
                "session.shell_read",
                vec![sid.clone(), Value::from(5)],
            )
            .await;
        assert_eq!(gets(&r, "data"), "hi\n");

        let msid = st(&mid.to_string());
        rpc.call(
            &tok,
            "session.meterpreter_run_single",
            vec![msid.clone(), st("sysinfo")],
        )
        .await;
        let r = rpc
            .call(&tok, "session.meterpreter_read", vec![msid.clone()])
            .await;
        assert!(gets(&r, "data").contains("sysinfo"));

        rpc.call(&tok, "session.stop", vec![sid.clone()]).await;
        assert!(
            get(
                &rpc.call(&tok, "session.list", vec![]).await,
                &id.to_string()
            )
            .is_none()
        );
        assert_eq!(
            rpc.call_raw(&tok, "session.shell_read", vec![sid]).await.0,
            500
        );
    }

    // ---- errors and disconnects ----

    #[tokio::test]
    async fn injected_errors_count_down() {
        let (srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        srv.inject_error("job.list", "Msf::RPC::Exception", "boom", 2);
        for _ in 0..2 {
            let (code, v) = rpc.call_raw(&tok, "job.list", vec![]).await;
            assert_eq!(code, 500);
            assert_eq!(get(&v, "error"), Some(&Value::Boolean(true)));
            assert_eq!(gets(&v, "error_message"), "boom");
            assert_eq!(gets(&v, "error_class"), "Msf::RPC::Exception");
        }
        // other methods unaffected, and the error is exhausted
        rpc.call(&tok, "core.version", vec![]).await;
        rpc.call(&tok, "job.list", vec![]).await;
        assert_eq!(
            srv.requests().iter().filter(|m| *m == "job.list").count(),
            3
        );

        // injected login failure
        srv.inject_error("auth.login", "Msf::RPC::Exception", "db down", 1);
        let (code, v) = rpc.raw(vec![st("auth.login"), st("msf"), st("msf")]).await;
        assert_eq!(code, 500);
        assert_eq!(gets(&v, "error_message"), "db down");
    }

    #[tokio::test]
    async fn expired_token_beats_injected_error() {
        let (srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        srv.inject_error("job.list", "X", "boom", 1);
        srv.expire_all_tokens();
        assert_eq!(rpc.call_raw(&tok, "job.list", vec![]).await.0, 401);
    }

    #[tokio::test]
    async fn dropped_connections_then_recovery() {
        let (srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        srv.drop_next_connections(2);
        assert!(
            rpc.try_raw(vec![st("core.version"), st(&tok)])
                .await
                .is_err()
        );
        assert!(
            rpc.try_raw(vec![st("core.version"), st(&tok)])
                .await
                .is_err()
        );
        rpc.call(&tok, "core.version", vec![]).await;
    }

    #[tokio::test]
    async fn mid_response_disconnect() {
        let (srv, rpc) = setup(no_bin()).await;
        let tok = rpc.login().await;
        srv.disconnect_mid_response();
        let mut body = Vec::new();
        rmpv::encode::write_value(&mut body, &Value::Array(vec![st("core.version"), st(&tok)]))
            .unwrap();
        let res = async {
            let resp = rpc
                .http
                .post(&rpc.url)
                .header("Content-Type", "binary/message-pack")
                .body(body)
                .send()
                .await?;
            resp.bytes().await
        }
        .await;
        assert!(
            res.is_err(),
            "truncated body must surface as an error: {res:?}"
        );
        // only once
        rpc.call(&tok, "core.version", vec![]).await;
    }

    #[tokio::test]
    async fn shutdown_refuses_connections() {
        let (srv, rpc) = setup(no_bin()).await;
        rpc.login().await;
        srv.shutdown().await;
        assert!(
            rpc.try_raw(vec![st("auth.login"), st("msf"), st("msf")])
                .await
                .is_err()
        );
    }

    // ---- TLS ----

    #[tokio::test]
    async fn tls_fingerprint_matches_served_certificate() {
        let srv = MockServer::start_tls(no_bin()).await.unwrap();
        assert!(srv.url().starts_with("https://"));
        let fp = srv.cert_sha256().unwrap();
        assert_eq!(fp.len(), 64);
        assert!(
            MockServer::start(no_bin())
                .await
                .unwrap()
                .cert_sha256()
                .is_none()
        );

        install_provider();
        let http = reqwest::Client::builder()
            .tls_danger_accept_invalid_certs(true)
            .tls_info(true)
            .build()
            .unwrap();
        let mut body = Vec::new();
        rmpv::encode::write_value(
            &mut body,
            &Value::Array(vec![st("auth.login"), st("msf"), st("msf")]),
        )
        .unwrap();
        let resp = http
            .post(srv.url())
            .header("Content-Type", "binary/message-pack")
            .body(body)
            .send()
            .await
            .unwrap();
        let info = resp.extensions().get::<reqwest::tls::TlsInfo>().unwrap();
        let der = info.peer_certificate().unwrap();
        let seen: String = Sha256::digest(der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(seen, fp);
        assert_eq!(Some(der.to_vec()), srv.cert_der());
        let bytes = resp.bytes().await.unwrap();
        let v = rmpv::decode::read_value(&mut &bytes[..]).unwrap();
        assert_eq!(gets(&v, "result"), "success");
    }

    #[tokio::test]
    async fn tls_rejected_without_trust() {
        let srv = MockServer::start_tls(no_bin()).await.unwrap();
        install_provider();
        let strict = reqwest::Client::new();
        assert!(strict.post(srv.url()).body("x").send().await.is_err());
    }
}
