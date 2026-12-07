//! Manual-run entry point: `cargo run -p mock-msfrpcd -- --port 55553 [--tls]`.
//! Credentials are msf/msf. For local testing only.

use mock_msfrpcd::{MockServer, Scenario, SessionSpec};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let mut port: u16 = 55553;
    let mut tls = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--tls" => tls = true,
            "--port" => match args.next().and_then(|p| p.parse().ok()) {
                Some(p) => port = p,
                None => return usage(),
            },
            _ => return usage(),
        }
    }
    let server = match MockServer::start_with(Scenario::default(), port, tls).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mock-msfrpcd: cannot start on 127.0.0.1:{port}: {e}");
            return ExitCode::FAILURE;
        }
    };
    server.add_session(SessionSpec::shell("192.0.2.10"));
    println!("mock-msfrpcd listening on {}", server.url());
    println!("credentials: msf / msf (mock only)");
    if let Some(fp) = server.cert_sha256() {
        println!("self-signed cert SHA-256: {fp}");
    }
    let _ = tokio::signal::ctrl_c().await;
    server.shutdown().await;
    ExitCode::SUCCESS
}

fn usage() -> ExitCode {
    eprintln!("usage: mock-msfrpcd [--port N] [--tls]");
    ExitCode::from(2)
}
