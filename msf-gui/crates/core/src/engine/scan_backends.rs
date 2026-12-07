//! The three scan backends behind one small [`ScanBackend`] trait.
//!
//! Every backend honours `ctx.cancel` itself, so temporary consoles are destroyed on every
//! path (success, error, cancel). Targets reaching a backend were validated by
//! [`super::scan_target::validate_target`].
//!
//! Console-based backends hold a [`CleanupGuard`] for their whole run, so a disconnect waits
//! for the temporary console to be destroyed before it logs out.
//!
//! Limitation: cancelling a WSL nmap scan only kills `wsl.exe`. The Linux `nmap` is started
//! under `timeout`, so it still ends by itself, but a cancelled scan can keep running inside
//! WSL until [`NMAP_TIMEOUT`] (plus the kill grace) has passed.

use crate::console::ansi::AnsiParser;
use crate::console::backoff::{Backoff, Retry};
use crate::engine::{CleanupGuard, Emitter, lock};
use crate::parse::nmap::{Host as ScanHost, Service as ScanService, parse_nmap_hosts};
use crate::parse::ports::parse_open_ports_by_host;
use crate::protocol::{Event, ScanBackendKind};
use msf_rpc::{MsfClient, RpcError, RpcTransport};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::future::Future;
use std::io::Read;
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

const SCAN_POLL: Duration = Duration::from_millis(500);
/// Consecutive idle (`busy == false`) reads that mean "command finished".
const IDLE_READS: u32 = 4;
const PORTSCAN_MAX_READS: u32 = 1200; // ~10 min
const DB_NMAP_MAX_READS: u32 = 1800; // ~15 min
/// Limit enforced inside WSL by `timeout`; the host-side limit is a little longer.
const NMAP_TIMEOUT: Duration = Duration::from_secs(1200);
/// `timeout -k`: seconds between its TERM and the final KILL.
const NMAP_KILL_GRACE: Duration = Duration::from_secs(5);
const DESTROY_TIMEOUT: Duration = Duration::from_secs(2);
const DB_WORKSPACE: &str = "default";
const STDERR_LIMIT: usize = 400;
const WAIT_POLL: Duration = Duration::from_millis(50);
/// Most console output kept per scan; older data is dropped (and logged).
const MAX_SCAN_TEXT: usize = 4 * 1024 * 1024;
/// A partial line longer than this is not tracked for progress.
const MAX_PARTIAL_LINE: usize = 64 * 1024;
/// Upper bound for the progress set of distinct open (host, port) pairs.
const MAX_OPEN_TRACKED: usize = 100_000;

#[derive(Debug, thiserror::Error)]
pub(super) enum ScanError {
    #[error("cancelled")]
    Cancelled,
    #[error("{0}")]
    Rpc(#[from] RpcError),
    #[error("{0}")]
    Failed(String),
}

/// Everything a backend needs; borrowed from the scan task.
pub(super) struct ScanCtx<'a, T: RpcTransport> {
    pub(super) client: &'a MsfClient<T>,
    pub(super) cancel: &'a CancellationToken,
    pub(super) out: &'a Emitter,
    pub(super) kind: ScanBackendKind,
    /// Validated by [`super::scan_target::validate_ports`].
    pub(super) ports: &'a str,
}

/// Console output of one scan: the newest [`MAX_SCAN_TEXT`] bytes, plus a running set of
/// open ports found in completed lines (so progress never re-parses the whole text).
#[derive(Default)]
struct ScanText {
    text: String,
    /// Trailing partial line, used only for the progress count.
    carry: String,
    open: BTreeSet<(Ipv4Addr, u16)>,
    cut: bool,
    announced: bool,
}

impl ScanText {
    fn push(&mut self, chunks: impl Iterator<Item = String>) {
        for chunk in chunks {
            self.add(&chunk);
        }
    }

    fn add(&mut self, chunk: &str) {
        self.text.push_str(chunk);
        if self.text.len() > MAX_SCAN_TEXT {
            self.trim();
        }
        self.carry.push_str(chunk);
        // Only look for a line end when this chunk has one (keeps tiny chunks O(chunk)).
        let line_end = if chunk.contains('\n') {
            self.carry.rfind('\n')
        } else {
            None
        };
        if let Some(end) = line_end {
            let done: String = self.carry.drain(..=end).collect();
            for (ip, ports) in parse_open_ports_by_host(&done) {
                for port in ports {
                    if self.open.len() < MAX_OPEN_TRACKED {
                        self.open.insert((ip, port));
                    }
                }
            }
        }
        if self.carry.len() > MAX_PARTIAL_LINE {
            self.carry.clear();
        }
    }

    /// Drops the oldest data, starting the kept text on a line boundary.
    fn trim(&mut self) {
        // Trim below the cap so a trickle of small chunks does not copy the buffer every time.
        let mut cut = self.text.len() - (MAX_SCAN_TEXT - MAX_SCAN_TEXT / 8);
        while !self.text.is_char_boundary(cut) {
            cut += 1;
        }
        if let Some(nl) = self.text[cut..].find('\n') {
            cut += nl + 1;
        }
        self.text.drain(..cut);
        self.cut = true;
    }

    /// True once, the first time data was dropped.
    fn take_truncation_notice(&mut self) -> bool {
        let first = self.cut && !self.announced;
        self.announced |= first;
        first
    }
}

impl<T: RpcTransport> ScanCtx<'_, T> {
    pub(super) fn progress(&self, message: impl Into<String>) {
        self.out.emit(Event::ScanProgress {
            backend: self.kind,
            message: message.into(),
        });
    }

    /// Runs `f` unless the scan is cancelled first (then `f` is dropped).
    async fn guard<F: Future>(&self, f: F) -> Result<F::Output, ScanError> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(ScanError::Cancelled),
            r = f => Ok(r),
        }
    }

    /// Refuses to create once the connection is being torn down: the console could not be
    /// destroyed after the logout. (Callers hold a [`CleanupGuard`], so a create already in
    /// flight is waited for by the teardown.)
    async fn console_create(&self) -> Result<String, ScanError> {
        if self.cancel.is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        Ok(self.client.console_create().await?.id)
    }

    /// Not cancellable, but bounded by [`DESTROY_TIMEOUT`].
    async fn console_destroy(&self, id: &str) {
        match timeout(DESTROY_TIMEOUT, self.client.console_destroy(id)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => self
                .out
                .log(format!("scan console {id} not destroyed: {e}")),
            Err(_) => self
                .out
                .log(format!("scan console {id}: destroy timed out")),
        }
    }

    async fn console_write(&self, id: &str, data: &str) -> Result<(), ScanError> {
        self.guard(self.client.console_write(id, data)).await??;
        Ok(())
    }

    /// Reads until `IDLE_READS` consecutive idle reads, returning the ANSI-stripped output.
    /// Transient read errors use the shared console `Backoff`.
    async fn read_until_idle(&self, id: &str, max_reads: u32) -> Result<String, ScanError> {
        let mut parser = AnsiParser::new();
        let mut backoff = Backoff::default();
        let mut acc = ScanText::default();
        let mut idle = 0;
        let mut open_seen = 0;
        for _ in 0..max_reads {
            self.guard(sleep(SCAN_POLL)).await?;
            match self.guard(self.client.console_read(id)).await? {
                Ok(r) => {
                    backoff.on_success();
                    acc.push(parser.feed(&r.data).into_iter().map(|s| s.text));
                    idle = if r.busy { 0 } else { idle + 1 };
                    let done = idle >= IDLE_READS;
                    if done {
                        acc.push(parser.finish().into_iter().map(|s| s.text));
                    }
                    if acc.take_truncation_notice() {
                        self.out.log(format!(
                            "scan console {id}: output exceeded {MAX_SCAN_TEXT} bytes, keeping only the newest part"
                        ));
                    }
                    if done {
                        return Ok(acc.text);
                    }
                    let open = acc.open.len();
                    if open != open_seen {
                        open_seen = open;
                        self.progress(format!("scanning, {open} open ports so far"));
                    }
                }
                Err(e) => match backoff.on_failure() {
                    Retry::After(nap) => {
                        self.out.rpc_error("Scan", &e);
                        self.guard(sleep(nap)).await?;
                    }
                    Retry::GiveUp => return Err(ScanError::Rpc(e)),
                },
            }
        }
        Err(ScanError::Failed("scan timed out".into()))
    }
}

/// One scan implementation; `targets` are validated tokens.
pub(super) trait ScanBackend<T: RpcTransport> {
    fn scan(
        &self,
        ctx: &ScanCtx<'_, T>,
        targets: &[String],
    ) -> impl Future<Output = Result<Vec<ScanHost>, ScanError>> + Send;
}

/// `auxiliary/scanner/portscan/tcp` in a temporary console.
pub(super) struct ConsolePortscan;

impl<T: RpcTransport> ScanBackend<T> for ConsolePortscan {
    async fn scan(
        &self,
        ctx: &ScanCtx<'_, T>,
        targets: &[String],
    ) -> Result<Vec<ScanHost>, ScanError> {
        let _cleanup = CleanupGuard::enter(ctx.client);
        let id = ctx.console_create().await?;
        let result = async {
            ctx.progress("console scan started");
            let cmds = format!(
                "use auxiliary/scanner/portscan/tcp\nset RHOSTS {}\nset PORTS {}\nset THREADS 50\nrun\n",
                targets.join(" "),
                ctx.ports
            );
            ctx.console_write(&id, &cmds).await?;
            let text = ctx.read_until_idle(&id, PORTSCAN_MAX_READS).await?;
            Ok(hosts_from_portscan(&text))
        }
        .await;
        ctx.console_destroy(&id).await;
        result
    }
}

fn hosts_from_portscan(text: &str) -> Vec<ScanHost> {
    parse_open_ports_by_host(text)
        .into_iter()
        .map(|(ip, ports)| ScanHost {
            ip: ip.to_string(),
            services: ports
                .into_iter()
                .map(|port| ScanService {
                    port,
                    proto: "tcp".into(),
                    service: String::new(),
                    product: String::new(),
                    version: String::new(),
                })
                .collect(),
        })
        .collect()
}

/// `db_nmap` in a temporary console, then hosts/services read back from the database.
pub(super) struct DbNmap;

impl<T: RpcTransport> ScanBackend<T> for DbNmap {
    async fn scan(
        &self,
        ctx: &ScanCtx<'_, T>,
        targets: &[String],
    ) -> Result<Vec<ScanHost>, ScanError> {
        let _cleanup = CleanupGuard::enter(ctx.client);
        let id = ctx.console_create().await?;
        let result = async {
            ctx.progress("db_nmap started");
            let cmd = format!("db_nmap -sV -p {} {}\n", ctx.ports, targets.join(" "));
            ctx.console_write(&id, &cmd).await?;
            ctx.read_until_idle(&id, DB_NMAP_MAX_READS).await?;
            ctx.progress("reading hosts and services from the database");
            let services = ctx.guard(ctx.client.db_services(DB_WORKSPACE)).await??;
            Ok(hosts_from_db(services))
        }
        .await;
        ctx.console_destroy(&id).await;
        result
    }
}

// ponytail: returns every open service of the workspace (Python parity), not only this
// scan's targets; filter by target when the UI needs it.
fn hosts_from_db(services: Vec<msf_rpc::Service>) -> Vec<ScanHost> {
    let mut by_host: BTreeMap<String, Vec<ScanService>> = BTreeMap::new();
    for s in services {
        let Ok(port) = u16::try_from(s.port) else {
            continue;
        };
        if s.state != "open" || s.host.is_empty() {
            continue;
        }
        by_host.entry(s.host).or_default().push(ScanService {
            port,
            proto: if s.proto.is_empty() {
                "tcp".into()
            } else {
                s.proto
            },
            service: s.name.rsplit('/').next().unwrap_or_default().to_owned(),
            product: s.info,
            version: String::new(),
        });
    }
    by_host
        .into_iter()
        .map(|(ip, services)| ScanHost { ip, services })
        .collect()
}

/// Captured result of an external command.
#[derive(Debug, Clone)]
pub(super) struct CmdOutput {
    pub(super) success: bool,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

/// Runs an external program with an argument array (never a shell). Dropping the returned
/// future must kill the process.
pub(super) trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[String],
    ) -> impl Future<Output = Result<CmdOutput, ScanError>> + Send;
}

/// Kills and reaps the child when dropped: cancel, timeout and error paths all drop it.
struct KillOnDrop(Arc<Mutex<Child>>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let mut child = lock(&self.0);
        // Errors only mean the process already exited; there is nothing left to stop.
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn read_all<R: Read + Send + 'static>(mut r: R) -> JoinHandle<std::io::Result<Vec<u8>>> {
    tokio::task::spawn_blocking(move || {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).map(|_| buf)
    })
}

/// Environment variable names that must not reach child processes: `MSF_RPC_PASSWORD` and
/// anything whose name contains PASSWORD, TOKEN or SECRET (case-insensitive).
fn secret_env_names(names: impl Iterator<Item = OsString>) -> Vec<OsString> {
    names
        .filter(|n| {
            let up = n.to_string_lossy().to_uppercase();
            up == "MSF_RPC_PASSWORD"
                || ["PASSWORD", "TOKEN", "SECRET"]
                    .iter()
                    .any(|w| up.contains(w))
        })
        .collect()
}

/// `std::process` + blocking reader tasks: tokio's `process` feature is not enabled for
/// this crate. Killing the child closes its pipes, which ends the reader tasks.
pub(super) struct StdRunner;

impl CommandRunner for StdRunner {
    async fn run(&self, program: &str, args: &[String]) -> Result<CmdOutput, ScanError> {
        let fail = |what: &str, e: &dyn std::fmt::Display| {
            ScanError::Failed(format!("{program}: {what}: {e}"))
        };
        let mut command = Command::new(program);
        // The child (wsl.exe) must not inherit credentials such as MSF_RPC_PASSWORD.
        for name in secret_env_names(std::env::vars_os().map(|(k, _)| k)) {
            command.env_remove(name);
        }
        let mut child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| fail("could not start", &e))?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill();
            return Err(ScanError::Failed(format!("{program}: no output pipes")));
        };
        let child = KillOnDrop(Arc::new(Mutex::new(child)));
        let (out, err) = (read_all(stdout), read_all(stderr));
        let status = loop {
            match lock(&child.0).try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(e) => return Err(fail("wait failed", &e)),
            }
            sleep(WAIT_POLL).await;
        };
        let out = out
            .await
            .map_err(|e| fail("reader failed", &e))?
            .map_err(|e| fail("read failed", &e))?;
        let err = err
            .await
            .map_err(|e| fail("reader failed", &e))?
            .map_err(|e| fail("read failed", &e))?;
        Ok(CmdOutput {
            success: status.success(),
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
        })
    }
}

/// `wsl.exe --exec timeout -k 5 1200 nmap -sV -oX - <targets>`; XML on stdout.
pub(super) struct WslNmap<R: CommandRunner> {
    pub(super) runner: R,
}

impl<T: RpcTransport, R: CommandRunner> ScanBackend<T> for WslNmap<R> {
    async fn scan(
        &self,
        ctx: &ScanCtx<'_, T>,
        targets: &[String],
    ) -> Result<Vec<ScanHost>, ScanError> {
        ctx.progress("nmap started (wsl.exe)");
        let args = nmap_args(ctx.ports, targets);
        let run = ctx.guard(timeout(
            NMAP_TIMEOUT + NMAP_KILL_GRACE * 2,
            self.runner.run("wsl.exe", &args),
        ));
        let out = run
            .await?
            .map_err(|_| ScanError::Failed("nmap timed out".into()))??;
        match parse_nmap_hosts(&out.stdout) {
            Ok(hosts) if !hosts.is_empty() || out.success => Ok(hosts),
            Ok(_) => Err(nmap_failure(&out)),
            Err(_) if !out.success => Err(nmap_failure(&out)),
            Err(e) => Err(ScanError::Failed(format!(
                "could not parse nmap output: {e}"
            ))),
        }
    }
}

/// `--exec` runs the program directly, so the Linux default shell never re-parses the argv.
/// `timeout` ends nmap inside WSL even if `wsl.exe` was killed or the scan ran too long.
fn nmap_args(ports: &str, targets: &[String]) -> Vec<String> {
    let mut args: Vec<String> = [
        "--exec",
        "timeout",
        "-k",
        &NMAP_KILL_GRACE.as_secs().to_string(),
        &NMAP_TIMEOUT.as_secs().to_string(),
        "nmap",
        "-sV",
        "-p",
        ports,
        "-oX",
        "-",
    ]
    .map(String::from)
    .into();
    args.extend(targets.iter().cloned());
    args
}

fn nmap_failure(out: &CmdOutput) -> ScanError {
    let msg: String = out.stderr.trim().chars().take(STDERR_LIMIT).collect();
    ScanError::Failed(if msg.is_empty() {
        "nmap failed".into()
    } else {
        msg
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Repaint;
    use msf_rpc::testing::FakeTransport;
    use secrecy::SecretString;

    const XML: &str = r#"<?xml version="1.0"?><nmaprun>
        <host><address addr="10.0.0.5" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.2"/></port></ports></host></nmaprun>"#;

    /// Records the invocation and replies with a canned result.
    struct FakeRunner {
        reply: Result<CmdOutput, String>,
        seen: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl FakeRunner {
        fn new(success: bool, stdout: &str, stderr: &str) -> Self {
            Self {
                reply: Ok(CmdOutput {
                    success,
                    stdout: stdout.into(),
                    stderr: stderr.into(),
                }),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for &FakeRunner {
        async fn run(&self, program: &str, args: &[String]) -> Result<CmdOutput, ScanError> {
            lock(&self.seen).push((program.to_owned(), args.to_vec()));
            self.reply.clone().map_err(ScanError::Failed)
        }
    }

    async fn wsl_scan_ports(
        runner: &FakeRunner,
        targets: &[&str],
        ports: &str,
    ) -> Result<Vec<ScanHost>, ScanError> {
        let repaint: Repaint = Arc::new(|| {});
        let (out, _queue) = Emitter::new(repaint);
        let client = MsfClient::new(
            FakeTransport::new(),
            "u",
            SecretString::from("p".to_owned()),
        );
        let cancel = CancellationToken::new();
        let ctx = ScanCtx {
            client: &client,
            cancel: &cancel,
            out: &out,
            kind: ScanBackendKind::WslNmap,
            ports,
        };
        let targets: Vec<String> = targets.iter().map(|t| (*t).to_owned()).collect();
        WslNmap { runner }.scan(&ctx, &targets).await
    }

    async fn wsl_scan(runner: &FakeRunner, targets: &[&str]) -> Result<Vec<ScanHost>, ScanError> {
        wsl_scan_ports(runner, targets, "1-1000").await
    }

    #[tokio::test]
    async fn wsl_nmap_uses_an_argument_array_and_parses_xml() {
        let runner = FakeRunner::new(true, XML, "");
        let hosts = wsl_scan(&runner, &["10.0.0.5", "host.lab"]).await.unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, "10.0.0.5");
        assert_eq!(hosts[0].services[0].product, "OpenSSH");
        let seen = lock(&runner.seen);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "wsl.exe");
        assert_eq!(
            seen[0].1,
            [
                "--exec", "timeout", "-k", "5", "1200", "nmap", "-sV", "-p", "1-1000", "-oX", "-",
                "10.0.0.5", "host.lab"
            ]
        );
    }

    #[tokio::test]
    async fn wsl_nmap_passes_the_requested_ports_as_one_argument() {
        let runner = FakeRunner::new(true, XML, "");
        wsl_scan_ports(&runner, &["10.0.0.5"], "22,8000-8100")
            .await
            .unwrap();
        let seen = lock(&runner.seen);
        assert_eq!(
            seen[0].1,
            [
                "--exec",
                "timeout",
                "-k",
                "5",
                "1200",
                "nmap",
                "-sV",
                "-p",
                "22,8000-8100",
                "-oX",
                "-",
                "10.0.0.5"
            ]
        );
    }

    #[tokio::test]
    async fn wsl_nmap_failures_become_errors() {
        let r = FakeRunner::new(false, "", "nmap: command not found\n");
        let e = wsl_scan(&r, &["10.0.0.5"]).await.unwrap_err();
        assert_eq!(e.to_string(), "nmap: command not found");

        let r = FakeRunner::new(true, "garbage", "");
        let e = wsl_scan(&r, &["10.0.0.5"]).await.unwrap_err();
        assert!(e.to_string().contains("could not parse nmap output"));

        // exit code 0 and no open ports is a valid, empty result
        let r = FakeRunner::new(true, "<nmaprun></nmaprun>", "");
        assert!(wsl_scan(&r, &["10.0.0.5"]).await.unwrap().is_empty());

        let r = FakeRunner {
            reply: Err("could not start wsl.exe".into()),
            seen: Mutex::new(Vec::new()),
        };
        assert!(wsl_scan(&r, &["10.0.0.5"]).await.is_err());
    }

    #[tokio::test]
    async fn std_runner_captures_output_and_reports_missing_programs() {
        // The running test binary always exists; `--list` prints test names and exits 0.
        let me = std::env::current_exe().unwrap();
        let out = StdRunner
            .run(&me.to_string_lossy(), &["--list".to_owned()])
            .await
            .unwrap();
        assert!(out.success, "{out:?}");
        assert!(out.stdout.contains("std_runner_captures_output"), "{out:?}");
        let e = StdRunner
            .run("definitely-not-a-program-xyz", &[])
            .await
            .unwrap_err();
        assert!(e.to_string().contains("could not start"));
    }

    #[test]
    fn secret_env_names_picks_credentials_only() {
        let names = [
            "PATH",
            "MSF_RPC_PASSWORD",
            "github_token",
            "My_Secret_Key",
            "HOME",
            "DB_PassWord",
        ];
        let got = secret_env_names(names.iter().map(OsString::from));
        let want: Vec<OsString> = [
            "MSF_RPC_PASSWORD",
            "github_token",
            "My_Secret_Key",
            "DB_PassWord",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(got, want);
    }

    fn open_line(ip: &str, port: u16) -> String {
        format!("[+] {ip}:  - {ip}:{port} - TCP OPEN\n")
    }

    #[test]
    fn scan_text_small_output_is_kept_whole_and_counts_open_ports() {
        let mut t = ScanText::default();
        let a = open_line("10.0.0.5", 22);
        let b = open_line("10.0.0.5", 80);
        // a line split across two pushes is counted once it completes
        t.push([a.clone(), b[..10].to_owned()].into_iter());
        assert_eq!(t.open.len(), 1);
        t.push([b[10..].to_owned(), a.clone()].into_iter());
        assert_eq!(t.open.len(), 2); // duplicate line not double counted
        assert_eq!(t.text, format!("{a}{b}{a}"));
        assert!(!t.take_truncation_notice());
    }

    #[test]
    fn scan_text_caps_huge_output_and_keeps_the_newest() {
        let mut t = ScanText::default();
        let filler = "x".repeat(1000) + "\n";
        for _ in 0..(10 * 1024) {
            t.add(&filler);
        }
        // a partial line that never ends must not grow the carry unboundedly
        t.add(&"y".repeat(10 * MAX_PARTIAL_LINE));
        t.add(&format!("\n{}", open_line("10.0.0.9", 443)));
        assert!(t.text.len() <= MAX_SCAN_TEXT);
        assert!(t.carry.len() <= MAX_PARTIAL_LINE);
        assert!(t.text.ends_with(&open_line("10.0.0.9", 443)));
        assert!(t.text.starts_with('x') || t.text.starts_with('y'));
        assert_eq!(t.open.len(), 1);
        assert!(t.take_truncation_notice());
        assert!(!t.take_truncation_notice(), "announced once");
        let hosts = hosts_from_portscan(&t.text);
        assert_eq!(hosts[0].services[0].port, 443);
    }

    #[test]
    fn scan_text_trims_on_char_boundaries() {
        let mut t = ScanText::default();
        // 3 bytes each and MAX_SCAN_TEXT is not a multiple of 3: the cut lands mid-character
        for _ in 0..(MAX_SCAN_TEXT / 3 + 10) {
            t.add("€");
        }
        assert!(t.text.len() <= MAX_SCAN_TEXT);
        assert!(!t.text.is_empty() && t.text.chars().all(|c| c == '€'));
    }

    #[test]
    fn db_services_grouped_per_host_open_only() {
        let svc = |host: &str, port: i64, name: &str, state: &str| msf_rpc::Service {
            host: host.into(),
            port,
            proto: "tcp".into(),
            name: name.into(),
            state: state.into(),
            info: "i".into(),
        };
        let hosts = hosts_from_db(vec![
            svc("10.0.0.2", 80, "http", "open"),
            svc("10.0.0.1", 22, "tcp/ssh", "open"),
            svc("10.0.0.1", 23, "telnet", "closed"),
            svc("10.0.0.1", 99999, "x", "open"),
        ]);
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].ip, "10.0.0.1");
        assert_eq!(hosts[0].services.len(), 1);
        assert_eq!(hosts[0].services[0].service, "ssh");
    }
}
