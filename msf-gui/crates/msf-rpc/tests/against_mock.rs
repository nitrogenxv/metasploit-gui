//! `MsfClient` + real `HttpTransport` against `mock-msfrpcd` (wire dialect: WIRE.md).

#[cfg(test)]
mod suite {
    use mock_msfrpcd::{Chunk, MockServer, Scenario, SessionSpec};
    use msf_rpc::{
        HttpTransport, ModuleOpts, ModuleType, MsfClient, RpcError, TlsPolicy, parse_fingerprint,
    };
    use secrecy::SecretString;
    use std::time::Duration;

    type Client = MsfClient<HttpTransport>;

    const EXPLOIT: &str = "fake/demo/service_overflow";
    const AUX: &str = "fake/scanner/port_probe";
    const PAYLOAD: &str = "fake/shell/reverse_demo";

    fn transport(srv: &MockServer, tls: TlsPolicy) -> HttpTransport {
        let scheme = if srv.cert_der().is_some() {
            "https"
        } else {
            "http"
        };
        let base = format!("{scheme}://{}", srv.addr());
        HttpTransport::new(&base, tls, Some(Duration::from_secs(5))).unwrap()
    }

    fn client_as(srv: &MockServer, tls: TlsPolicy, user: &str, pass: &str) -> Client {
        MsfClient::new(
            transport(srv, tls),
            user,
            SecretString::from(pass.to_owned()),
        )
    }

    fn client(srv: &MockServer) -> Client {
        client_as(srv, TlsPolicy::Verify, "msf", "msf")
    }

    fn scenario(bin_share: f64) -> Scenario {
        Scenario {
            bin_share,
            sessions: vec![
                SessionSpec::shell("192.0.2.30"),
                SessionSpec::meterpreter("192.0.2.31"),
            ],
            jobs: vec!["scan".into()],
            ..Scenario::default()
        }
    }

    fn opts(pairs: &[(&str, &str)]) -> ModuleOpts {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect()
    }

    // ---- auth ----

    #[tokio::test]
    async fn login_ok_and_bad_password() {
        let srv = MockServer::start(Scenario::default()).await.unwrap();
        let ok = client(&srv);
        assert!(!ok.is_logged_in());
        ok.login().await.unwrap();
        assert!(ok.is_logged_in());

        let bad = client_as(&srv, TlsPolicy::Verify, "msf", "wrong");
        assert!(matches!(bad.login().await, Err(RpcError::AuthFailed)));
        assert!(!bad.is_logged_in());
        // a typed call logs in lazily and surfaces the same failure
        assert!(matches!(
            bad.core_version().await,
            Err(RpcError::AuthFailed)
        ));
    }

    #[tokio::test]
    async fn logout_closes_until_explicit_login() {
        let srv = MockServer::start(Scenario::default()).await.unwrap();
        let c = client(&srv);
        c.core_version().await.unwrap();
        c.logout().await.unwrap();
        assert!(!c.is_logged_in());
        // closed: no silent re-login
        assert!(matches!(
            c.core_version().await,
            Err(RpcError::Cancelled { .. })
        ));
        assert!(!c.is_logged_in());
        c.login().await.unwrap();
        c.core_version().await.unwrap();
        assert!(c.is_logged_in());
    }

    #[tokio::test]
    async fn token_expiry_mid_session_reauths_transparently() {
        let srv = MockServer::start(Scenario::default()).await.unwrap();
        let c = client(&srv);
        c.core_version().await.unwrap();
        srv.expire_all_tokens();
        assert_eq!(c.core_version().await.unwrap().version, "6.0.0-fake-mock");
        assert_eq!(
            srv.requests(),
            [
                "auth.login",
                "core.version",
                "core.version",
                "auth.login",
                "core.version"
            ]
        );
    }

    #[tokio::test]
    async fn token_ttl_expiry_reauths() {
        let sc = Scenario {
            token_ttl: Some(Duration::from_millis(100)),
            ..Scenario::default()
        };
        let srv = MockServer::start(sc).await.unwrap();
        let c = client(&srv);
        c.core_version().await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        c.db_status().await.unwrap();
        assert_eq!(
            srv.requests().iter().filter(|m| *m == "auth.login").count(),
            2
        );
    }

    // ---- errors / disconnects ----

    #[tokio::test]
    async fn injected_server_error_carries_method_class_message() {
        let srv = MockServer::start(Scenario::default()).await.unwrap();
        let c = client(&srv);
        srv.inject_error("db.status", "Msf::Fake::Boom", "kaboom", 1);
        match c.db_status().await {
            Err(RpcError::Server {
                method,
                class,
                message,
            }) => {
                assert_eq!(method, "db.status");
                assert_eq!(class, "Msf::Fake::Boom");
                assert_eq!(message, "kaboom");
            }
            other => panic!("expected RpcError::Server, got {other:?}"),
        }
        // count exhausted: next call is fine, and the client stayed logged in
        assert_eq!(c.db_status().await.unwrap().driver, "postgresql");
        assert_eq!(
            srv.requests().iter().filter(|m| *m == "auth.login").count(),
            1
        );
    }

    #[tokio::test]
    async fn real_server_errors_name_the_method() {
        let srv = MockServer::start(Scenario::default()).await.unwrap();
        let c = client(&srv);
        let e = c
            .module_info(ModuleType::Exploit, "no/such")
            .await
            .unwrap_err();
        assert!(
            matches!(&e, RpcError::Server { method, .. } if method == "module.info"),
            "{e:?}"
        );
        let e = c.job_info(999).await.unwrap_err();
        assert!(
            matches!(&e, RpcError::Server { method, .. } if method == "job.info"),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn mid_response_disconnect_is_transport_error_not_hang() {
        let srv = MockServer::start(Scenario::default()).await.unwrap();
        let c = client(&srv);
        c.login().await.unwrap();
        srv.disconnect_mid_response();
        let r = tokio::time::timeout(Duration::from_secs(10), c.core_version())
            .await
            .expect("call hung after mid-response disconnect");
        assert!(
            matches!(&r, Err(RpcError::Transport { method, .. }) if method == "core.version"),
            "{r:?}"
        );
        // the next call works again
        c.core_version().await.unwrap();
    }

    #[tokio::test]
    async fn dropped_connection_is_transport_error_not_hang() {
        let srv = MockServer::start(Scenario::default()).await.unwrap();
        let c = client(&srv);
        c.login().await.unwrap();
        srv.drop_next_connections(1);
        let r = tokio::time::timeout(Duration::from_secs(10), c.core_version())
            .await
            .expect("call hung after dropped connection");
        assert!(matches!(r, Err(RpcError::Transport { .. })), "{r:?}");
        c.core_version().await.unwrap();
    }

    // ---- bin vs str ----

    /// Every typed method once; `bin_share` 1.0 sends every string as msgpack bin, 0.0 as str.
    async fn tour(bin_share: f64) {
        let srv = MockServer::start(scenario(bin_share)).await.unwrap();
        let c = client(&srv);

        // core / db
        let v = c.core_version().await.unwrap();
        assert_eq!(
            (v.version.as_str(), v.api.as_str()),
            ("6.0.0-fake-mock", "1.0")
        );
        let st = c.db_status().await.unwrap();
        assert_eq!(
            (st.driver.as_str(), st.db.as_deref()),
            ("postgresql", Some("msf_mock"))
        );
        let ws = c.db_workspaces().await.unwrap();
        assert_eq!((ws.len(), ws[0].id, ws[0].name.as_str()), (1, 1, "default"));
        let hosts = c.db_hosts("default").await.unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].address, "192.0.2.10");
        assert_eq!(hosts[0].os_name, "Linux");
        assert_eq!((hosts[0].svcs, hosts[0].vulns), (Some(2), Some(1)));
        assert!(c.db_hosts("elsewhere").await.unwrap().is_empty());
        let svcs = c.db_services("default").await.unwrap();
        assert_eq!(svcs.len(), 3);
        assert_eq!(
            (svcs[0].port, svcs[0].proto.as_str(), svcs[0].name.as_str()),
            (22, "tcp", "ssh")
        );
        let vulns = c.db_vulns("default").await.unwrap();
        assert_eq!((vulns.len(), vulns[0].refs.as_str()), (1, "FAKE-2026-0001"));
        let loots = c.db_loots("default").await.unwrap();
        assert_eq!(
            (loots.len(), loots[0].data.as_deref()),
            (1, Some("demo:demo"))
        );

        // modules
        for (kind, n) in [
            (ModuleType::Exploit, 1),
            (ModuleType::Auxiliary, 1),
            (ModuleType::Post, 1),
            (ModuleType::Payload, 2),
            (ModuleType::Encoder, 1),
            (ModuleType::Nop, 1),
            (ModuleType::Evasion, 1),
        ] {
            let l = c.module_list(kind).await.unwrap();
            assert_eq!(l.len(), n, "{kind:?}: {l:?}");
            assert!(l.iter().all(|m| m.starts_with("fake/")), "{l:?}");
        }
        assert_eq!(c.module_list(ModuleType::Exploit).await.unwrap(), [EXPLOIT]);
        let hits = c.module_search("overflow").await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, "exploit");
        assert_eq!(hits[0].fullname, format!("exploit/{EXPLOIT}"));
        assert_eq!(hits[0].rank, "excellent");
        assert_eq!(hits[0].disclosuredate, "2026-01-01");
        assert_eq!(c.module_search("fake").await.unwrap().len(), 8);
        let info = c.module_info(ModuleType::Exploit, EXPLOIT).await.unwrap();
        assert_eq!(info.name, "Fake Demo Service Overflow");
        assert_eq!(info.rank, "excellent");
        assert_eq!(info.authors, ["Mock Author"]);
        assert_eq!(info.references.len(), 1);
        let o = c
            .module_options(ModuleType::Exploit, EXPLOIT)
            .await
            .unwrap();
        let names: Vec<&str> = o.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(
            names,
            ["RHOSTS", "RPORT", "SSL", "TARGETURI", "WfsDelay", "Proxies"]
        );
        assert!(o[0].required && !o[0].advanced);
        assert_eq!(o[0].kind, "address");
        assert_eq!(o[1].default.as_ref().and_then(|d| d.as_i64()), Some(9999));
        assert!(o[4].advanced);
        let aux = c.module_options(ModuleType::Auxiliary, AUX).await.unwrap();
        assert_eq!(
            aux.iter().find(|x| x.name == "Mode").unwrap().enums,
            ["quick", "full"]
        );
        assert_eq!(
            c.module_compatible_payloads(EXPLOIT).await.unwrap(),
            [PAYLOAD, "fake/shell/bind_demo"]
        );

        // execute / check (missing required option -> server error)
        let e = c
            .module_execute(ModuleType::Exploit, EXPLOIT, &ModuleOpts::new())
            .await
            .unwrap_err();
        assert!(
            matches!(&e, RpcError::Server { method, class, message }
                if method == "module.execute" && class == "Msf::OptionValidateError" && message.contains("RHOSTS")),
            "{e:?}"
        );
        let ex = c
            .module_execute(
                ModuleType::Exploit,
                EXPLOIT,
                &opts(&[("RHOSTS", "192.0.2.10")]),
            )
            .await
            .unwrap();
        assert!(ex.job_id.is_some());
        assert_eq!(ex.uuid.len(), 16);
        assert!(ex.payload.is_none());
        let ck = c
            .module_check(
                ModuleType::Exploit,
                EXPLOIT,
                &opts(&[("RHOSTS", "192.0.2.10")]),
            )
            .await
            .unwrap();
        assert!(ck.job_id.is_some() && ck.job_id != ex.job_id);
        let gen_ = c
            .module_execute(
                ModuleType::Payload,
                PAYLOAD,
                &opts(&[("LHOST", "192.0.2.1")]),
            )
            .await
            .unwrap();
        assert_eq!(gen_.payload.as_deref(), Some(&b"FAKE-PAYLOAD-BYTES"[..]));
        assert_eq!(gen_.job_id, None);

        // consoles
        let con = c.console_create().await.unwrap();
        assert!(!con.id.is_empty() && !con.busy);
        assert!(!con.prompt.is_empty());
        assert!(
            c.console_list()
                .await
                .unwrap()
                .iter()
                .any(|x| x.id == con.id)
        );
        assert_eq!(c.console_write(&con.id, "version\n").await.unwrap(), 8);
        let r = c.console_read(&con.id).await.unwrap();
        assert!(r.data.contains("Framework: 6.0.0-fake-mock"), "{r:?}");
        assert!(!r.busy);
        assert_eq!(
            c.console_read(&con.id).await.unwrap().data,
            "",
            "only NEW output"
        );
        c.console_destroy(&con.id).await.unwrap();
        assert!(
            c.console_list()
                .await
                .unwrap()
                .iter()
                .all(|x| x.id != con.id)
        );
        let e = c.console_read(&con.id).await.unwrap_err();
        assert!(
            matches!(&e, RpcError::Server { method, .. } if method == "console.read"),
            "{e:?}"
        );

        // sessions
        let ss = c.session_list().await.unwrap();
        assert_eq!(ss.iter().map(|s| s.id).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(
            (ss[0].kind.as_str(), ss[0].target_host.as_str()),
            ("shell", "192.0.2.30")
        );
        assert_eq!(ss[1].kind, "meterpreter");
        assert_eq!(ss[0].session_port, 50000);
        assert_eq!(c.session_shell_write(1, "id\n").await.unwrap(), 3);
        let rd = c.session_shell_read(1, None).await.unwrap();
        assert_eq!((rd.data.as_str(), rd.seq), ("id\n", 3));
        assert_eq!(c.session_shell_read(1, Some(0)).await.unwrap().data, "id\n");
        assert_eq!(
            c.session_shell_read(1, Some(rd.seq)).await.unwrap().data,
            ""
        );
        c.session_meterpreter_write(2, "abc").await.unwrap();
        assert_eq!(c.session_meterpreter_read(2).await.unwrap(), "abc");
        c.session_meterpreter_run_single(2, "sysinfo")
            .await
            .unwrap();
        assert_eq!(
            c.session_meterpreter_read(2).await.unwrap(),
            "fake output for: sysinfo\n"
        );
        c.session_stop(1).await.unwrap();
        assert_eq!(c.session_list().await.unwrap().len(), 1);
        let e = c.session_stop(1).await.unwrap_err();
        assert!(
            matches!(&e, RpcError::Server { method, .. } if method == "session.stop"),
            "{e:?}"
        );

        // jobs (job 0 preloaded, two more from execute/check)
        let jobs = c.job_list().await.unwrap();
        assert_eq!(jobs.len(), 3, "{jobs:?}");
        let scan = jobs.iter().find(|j| j.name == "scan").unwrap();
        assert_eq!(scan.id, 0);
        let ji = c.job_info(scan.id).await.unwrap();
        assert_eq!((ji.jid, ji.name.as_str()), (0, "scan"));
        assert!(ji.start_time > 0);
        c.job_stop(scan.id).await.unwrap();
        assert!(c.job_list().await.unwrap().iter().all(|j| j.name != "scan"));
        assert!(c.job_info(scan.id).await.is_err());

        // logout
        c.logout().await.unwrap();
        assert!(!c.is_logged_in());
    }

    #[tokio::test]
    async fn all_methods_with_every_string_as_bin() {
        tour(1.0).await;
    }

    #[tokio::test]
    async fn all_methods_with_every_string_as_str() {
        tour(0.0).await;
    }

    #[tokio::test]
    async fn all_methods_with_mixed_str_and_bin() {
        tour(0.5).await;
    }

    // ---- console streaming ----

    #[tokio::test]
    async fn console_streams_chunked_output() {
        let srv = MockServer::start(scenario(0.3)).await.unwrap();
        let c = client(&srv);
        let id = c.console_create().await.unwrap().id;
        srv.set_console_script(vec![
            Chunk::new(0, "alpha"),
            Chunk::new(120, " beta\n"),
            Chunk::new(120, "gamma"),
        ]);
        c.console_write(&id, "run\n").await.unwrap();
        let first = c.console_read(&id).await.unwrap();
        assert_eq!(first.data, "alpha");
        assert!(first.busy);
        let mut pieces = vec![first.data];
        for _ in 0..100 {
            let r = c.console_read(&id).await.unwrap();
            if !r.data.is_empty() {
                pieces.push(r.data);
            }
            if !r.busy {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(pieces, ["alpha", " beta\n", "gamma"]);
        let done = c.console_read(&id).await.unwrap();
        assert_eq!((done.data.as_str(), done.busy), ("", false));
    }

    // ---- TLS ----

    #[tokio::test]
    async fn tls_verify_rejects_self_signed() {
        let srv = MockServer::start_tls(Scenario::default()).await.unwrap();
        let c = client_as(&srv, TlsPolicy::Verify, "msf", "msf");
        let e = c.login().await.unwrap_err();
        assert!(matches!(e, RpcError::Tls { .. }), "{e:?}");
    }

    fn pin(srv: &MockServer) -> [u8; 32] {
        parse_fingerprint(&srv.cert_sha256().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn tls_pinned_right_fingerprint_succeeds() {
        let srv = MockServer::start_tls(Scenario::default()).await.unwrap();
        let c = client_as(&srv, TlsPolicy::PinnedSha256(pin(&srv)), "msf", "msf");
        assert_eq!(c.core_version().await.unwrap().version, "6.0.0-fake-mock");
    }

    #[tokio::test]
    async fn tls_pinned_wrong_fingerprint_fails() {
        let srv = MockServer::start_tls(Scenario::default()).await.unwrap();
        let mut wrong = pin(&srv);
        wrong[0] ^= 0xff;
        let c = client_as(&srv, TlsPolicy::PinnedSha256(wrong), "msf", "msf");
        let e = c.login().await.unwrap_err();
        assert!(matches!(e, RpcError::Tls { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn tls_insecure_accept_any_succeeds() {
        let srv = MockServer::start_tls(Scenario::default()).await.unwrap();
        let c = client_as(&srv, TlsPolicy::InsecureAcceptAny, "msf", "msf");
        assert_eq!(c.db_status().await.unwrap().driver, "postgresql");
    }

    #[tokio::test]
    async fn fetch_fingerprint_matches_mock_cert() {
        let srv = MockServer::start_tls(Scenario::default()).await.unwrap();
        let fp = msf_rpc::fetch_server_fingerprint("127.0.0.1", srv.addr().port())
            .await
            .unwrap();
        assert_eq!(fp, pin(&srv));
    }
}
