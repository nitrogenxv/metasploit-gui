//! Manual, READ-ONLY checks against a real msfrpcd. Off by default:
//!
//! ```text
//! MSF_RPC_PASSWORD=... cargo test -p msf-rpc --features real-msfd -- --nocapture
//! ```
//!
//! Environment: `MSF_RPC_HOST` (127.0.0.1), `MSF_RPC_PORT` (55553), `MSF_RPC_USER` (msf),
//! `MSF_RPC_PASSWORD` (required; every test prints a notice and passes without it),
//! `MSF_RPC_SSL=0` for plain HTTP (default HTTPS), `MSF_RPC_INSECURE_TLS=1` to accept a
//! self-signed certificate (otherwise the certificate is verified).
//!
//! Only listing and console create/read/destroy calls are made. No module is ever executed.
#![cfg(feature = "real-msfd")]

// `cfg(test)` so the test-only `expect`s below are covered by clippy.toml.
#[cfg(test)]
mod suite {
    use msf_rpc::{HttpTransport, ModuleType, MsfClient, TlsPolicy};
    use secrecy::SecretString;

    fn env_or(key: &str, default: &str) -> String {
        std::env::var(key).unwrap_or_else(|_| default.to_owned())
    }

    /// A client for the daemon described by the environment, or `None` (with a notice) when no
    /// password is configured.
    fn client() -> Option<MsfClient<HttpTransport>> {
        let Ok(password) = std::env::var("MSF_RPC_PASSWORD") else {
            println!("SKIPPED: MSF_RPC_PASSWORD is not set; no real msfrpcd test was run");
            return None;
        };
        let host = env_or("MSF_RPC_HOST", "127.0.0.1");
        let port: u16 = env_or("MSF_RPC_PORT", "55553")
            .parse()
            .expect("MSF_RPC_PORT must be a port number");
        let scheme = if env_or("MSF_RPC_SSL", "1") == "0" {
            "http"
        } else {
            "https"
        };
        let tls = if env_or("MSF_RPC_INSECURE_TLS", "0") == "1" {
            TlsPolicy::InsecureAcceptAny
        } else {
            TlsPolicy::Verify
        };
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        let transport = HttpTransport::new(&format!("{scheme}://{host}:{port}"), tls, None)
            .expect("transport must build");
        Some(MsfClient::new(
            transport,
            env_or("MSF_RPC_USER", "msf"),
            SecretString::from(password),
        ))
    }

    #[tokio::test]
    async fn login_and_version() {
        let Some(c) = client() else { return };
        assert!(!c.is_logged_in());
        c.login().await.expect("login");
        assert!(c.is_logged_in());
        let v = c.core_version().await.expect("core.version");
        assert!(!v.version.is_empty(), "empty version: {v:?}");
        println!("msfrpcd {} (ruby {}, api {})", v.version, v.ruby, v.api);
    }

    #[tokio::test]
    async fn database_status() {
        let Some(c) = client() else { return };
        let st = c.db_status().await.expect("db.status");
        println!("db.status: driver={:?} db={:?}", st.driver, st.db);
    }

    #[tokio::test]
    async fn module_lists_are_populated() {
        let Some(c) = client() else { return };
        for (kind, must_have) in [
            (ModuleType::Exploit, true),
            (ModuleType::Auxiliary, true),
            (ModuleType::Post, true),
            (ModuleType::Payload, true),
            (ModuleType::Encoder, true),
            (ModuleType::Nop, false),
            (ModuleType::Evasion, false),
        ] {
            let names = c
                .module_list(kind)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", kind.list_method()));
            println!("{}: {} modules", kind.as_str(), names.len());
            if must_have {
                assert!(!names.is_empty(), "no {} modules listed", kind.as_str());
            }
            assert!(
                names.iter().all(|n| !n.is_empty()),
                "empty {} module name",
                kind.as_str()
            );
        }
    }

    #[tokio::test]
    async fn console_create_read_destroy() {
        let Some(c) = client() else { return };
        let console = c.console_create().await.expect("console.create");
        // Run every step before asserting so the console is always destroyed.
        let read = c.console_read(&console.id).await;
        let listed = c.console_list().await;
        let destroyed = c.console_destroy(&console.id).await;
        read.expect("console.read");
        let listed = listed.expect("console.list");
        assert!(
            listed.iter().any(|x| x.id == console.id),
            "created console {} missing from console.list",
            console.id
        );
        destroyed.expect("console.destroy");
        let after = c.console_list().await.expect("console.list");
        assert!(
            after.iter().all(|x| x.id != console.id),
            "console {} still listed after destroy",
            console.id
        );
    }

    #[tokio::test]
    async fn sessions_and_jobs_list() {
        let Some(c) = client() else { return };
        let sessions = c.session_list().await.expect("session.list");
        let jobs = c.job_list().await.expect("job.list");
        println!("{} session(s), {} job(s)", sessions.len(), jobs.len());
    }
}
