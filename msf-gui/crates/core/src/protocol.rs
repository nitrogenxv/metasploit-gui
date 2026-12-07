//! The message API between a UI and the [`crate::engine`]: the UI sends [`Command`]s and
//! receives [`Event`]s. Nothing here performs I/O.

use crate::console::ansi::Span;
use crate::jobs::JobOutcome;
use crate::modules::ModuleType;
use crate::parse::nmap::Host as ScanHost;
use crate::parse::os::OsKind;
use msf_rpc::{JobEntry, Loot, ModuleInfo, ModuleOption, Session};
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeMap;

pub use crate::engine::DEFAULT_PORTS;
pub use msf_rpc::TlsPolicy;

/// A failure shown to the user. `message` never contains credentials or tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserError {
    /// What was being attempted, e.g. `"Run module"`.
    pub context: String,
    pub message: String,
}

/// Longest `UserError` field or log line kept, in bytes.
pub const MAX_TEXT_BYTES: usize = 1024;

/// Cuts `s` to at most `max` bytes on a char boundary, ending in an ellipsis when cut.
pub(crate) fn cap_text(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push('…');
    s
}

impl UserError {
    /// Both fields are capped at [`MAX_TEXT_BYTES`].
    pub fn new(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            context: cap_text(context.into(), MAX_TEXT_BYTES),
            message: cap_text(message.into(), MAX_TEXT_BYTES),
        }
    }

    /// Re-applies the caps (for values built with a struct literal).
    pub(crate) fn capped(self) -> Self {
        Self::new(self.context, self.message)
    }

    pub fn rpc(context: impl Into<String>, e: &msf_rpc::RpcError) -> Self {
        Self::new(context, e.to_string())
    }
}

impl std::fmt::Display for UserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.context, self.message)
    }
}

/// Connection settings. The password is held as a secret and is redacted in `Debug`.
pub struct ConnectParams {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: SecretString,
    pub tls: TlsPolicy,
    /// `https` when true, plain `http` otherwise.
    pub use_ssl: bool,
}

impl Clone for ConnectParams {
    fn clone(&self) -> Self {
        Self {
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            password: SecretString::from(self.password.expose_secret().to_owned()),
            tls: self.tls,
            use_ssl: self.use_ssl,
        }
    }
}

impl std::fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectParams")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &"[REDACTED]")
            .field("tls", &self.tls)
            .field("use_ssl", &self.use_ssl)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadSpec {
    /// With or without a leading `payload/`.
    pub name: String,
    /// Payload options (LHOST, LPORT, ...); merged into the module options when run.
    pub options: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSpec {
    pub kind: ModuleType,
    /// With or without the `<type>/` prefix.
    pub name: String,
    pub options: BTreeMap<String, String>,
    pub payload: Option<PayloadSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanBackendKind {
    ConsolePortscan,
    DbNmap,
    WslNmap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerSpec {
    pub payload: String,
    pub lhost: String,
    pub lport: u16,
    pub options: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadGenSpec {
    pub payload: String,
    pub lhost: String,
    pub lport: u16,
    /// Output format, e.g. `"exe"`, `"elf"`, `"raw"`.
    pub format: String,
    pub encoder: Option<String>,
    pub options: BTreeMap<String, String>,
}

/// UI to engine. Handled in order of arrival; long operations run as background tasks.
#[derive(Debug, Clone)]
pub enum Command {
    Connect(ConnectParams),
    CancelConnect,
    Disconnect,

    ListModules {
        kind: ModuleType,
    },
    SearchModules {
        query: String,
    },
    /// Exploit suggestions for service / product search `terms`; answered with
    /// [`Event::ModuleSuggestions`] carrying the same `key`. Does not touch the Modules list.
    SuggestModules {
        key: String,
        terms: Vec<String>,
    },
    /// Info, options and (for exploits) compatible payloads of one module.
    LoadModule {
        kind: ModuleType,
        name: String,
    },
    RunModule(RunSpec),
    CheckModule(RunSpec),

    ConsoleCreate,
    ConsoleWrite {
        id: String,
        data: String,
    },
    ConsoleDestroy {
        id: String,
    },

    /// A session pane was opened: starts the session's single reader task so banners and
    /// later output arrive without a write. Idempotent.
    SessionOpen {
        id: u32,
    },
    /// The pane was closed (or the session vanished): stops the reader. Idempotent.
    SessionClose {
        id: u32,
    },
    SessionWrite {
        id: u32,
        data: String,
    },
    SessionMeterpreter {
        id: u32,
        cmd: String,
    },
    SessionStop {
        id: u32,
    },
    StopJob {
        id: u32,
    },

    RefreshHosts {
        workspace: String,
    },
    RefreshLoot,
    StartScan {
        backend: ScanBackendKind,
        target: String,
        /// Port list such as `1-1000,3389`; `None` (or blank) scans [`DEFAULT_PORTS`].
        ports: Option<String>,
    },
    CancelScan,
    StartListener(ListenerSpec),
    GeneratePayload(PayloadGenSpec),
    /// Names of all payloads, answered with [`Event::PayloadNames`]. Fetched once per
    /// connection (repeats are ignored unless the fetch failed); never touches the Modules list.
    ListPayloads,

    /// Stops every task and ends the engine.
    Shutdown,
}

/// One suggested module: type-prefixed full name and its rank (`excellent`, `good`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSuggestion {
    pub name: String,
    pub rank: String,
}

/// Suggestions for one request `key`, best rank first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSuggestions {
    pub key: String,
    pub modules: Vec<ModuleSuggestion>,
}

/// Info, options and compatible payloads of one module.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleDetail {
    pub kind: ModuleType,
    /// Type-prefixed full name, e.g. `exploit/multi/handler`.
    pub name: String,
    pub info: ModuleInfo,
    /// Options in wire order.
    pub options: Vec<ModuleOption>,
    /// Empty unless `kind` is an exploit.
    pub payloads: Vec<String>,
}

/// Result of a module listing or search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleList {
    /// `Some` for a type listing, `None` for a search.
    pub kind: Option<ModuleType>,
    pub query: Option<String>,
    /// Type-prefixed full names.
    pub names: Vec<String>,
}

/// Outcome of a `module.execute` / `module.check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    pub kind: ModuleType,
    pub name: String,
    pub check: bool,
    pub job_id: Option<i64>,
    pub uuid: String,
}

/// How a scan ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    Completed,
    Cancelled,
    /// Human-readable reason.
    Failed(String),
}

/// The single terminal result of a scan; `hosts` is empty unless `status` is `Completed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutcome {
    pub backend: ScanBackendKind,
    pub target: String,
    pub status: ScanStatus,
    pub hosts: Vec<ScanHost>,
}

/// An open service of a [`HostInfo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub port: u16,
    pub proto: String,
    pub name: String,
    pub info: String,
}

/// A database host merged with its open services, vulnerabilities and sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    pub address: String,
    pub name: String,
    /// The database's OS text; may be empty (see `os` for the classified value).
    pub os_name: String,
    /// From `os_name`, else guessed from the services.
    pub os: OsKind,
    pub state: String,
    /// A session targets this host.
    pub owned: bool,
    /// Open services, sorted by port then protocol.
    pub services: Vec<ServiceInfo>,
    /// Vulnerability names.
    pub vulns: Vec<String>,
}

/// Engine to UI.
#[derive(Debug, Clone)]
pub enum Event {
    Connected {
        version: String,
        has_db: bool,
    },
    ConnectFailed(UserError),
    Disconnected {
        reason: String,
    },
    /// Last event of a teardown: consoles freed and `auth.logout` finished (or timed out).
    LoggedOut,

    Modules(ModuleList),
    ModuleSuggestions(ModuleSuggestions),
    ModuleDetail(Box<ModuleDetail>),
    RunStarted {
        kind: ModuleType,
        name: String,
        check: bool,
    },
    RunResult(RunResult),

    ConsoleCreated {
        id: String,
    },
    ConsoleData {
        id: String,
        spans: Vec<Span>,
    },
    ConsoleClosed {
        id: String,
    },

    Sessions(Vec<Session>),
    /// Output read from an open session (or after a write to it).
    SessionOutput {
        id: u32,
        spans: Vec<Span>,
    },
    Jobs(Vec<JobEntry>),
    JobFinished {
        id: u32,
        name: String,
        outcome: JobOutcome,
    },

    Hosts(Vec<HostInfo>),
    Loot(Vec<Loot>),
    ScanProgress {
        backend: ScanBackendKind,
        message: String,
    },
    ScanResult(ScanOutcome),
    PayloadGenerated {
        payload: String,
        bytes: Vec<u8>,
    },
    /// All payload names, type-prefixed (`payload/...`).
    PayloadNames(Vec<String>),
    /// The `multi/handler` job started by `StartListener`. Failures arrive as `Error`.
    ListenerStarted {
        job_id: Option<i64>,
        uuid: String,
    },

    Error(UserError),
    Log(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_params_debug_hides_password() {
        let p = ConnectParams {
            host: "h".into(),
            port: 1,
            user: "u".into(),
            password: SecretString::from("hunter2-secret".to_owned()),
            tls: TlsPolicy::Verify,
            use_ssl: true,
        };
        let shown = format!("{:?} {:?}", p, Command::Connect(p.clone()));
        assert!(!shown.contains("hunter2-secret"));
        assert_eq!(p.clone().password.expose_secret(), "hunter2-secret");
    }

    #[test]
    fn user_error_display() {
        assert_eq!(UserError::new("Run", "boom").to_string(), "Run: boom");
    }

    #[test]
    fn user_error_fields_are_capped_on_char_boundaries() {
        let e = UserError::new("c".repeat(5000), "é".repeat(5000));
        assert!(e.context.len() <= MAX_TEXT_BYTES && e.context.ends_with('…'));
        assert!(e.message.len() <= MAX_TEXT_BYTES && e.message.ends_with('…'));
        assert!(e.message.trim_end_matches('…').chars().all(|c| c == 'é'));
        let short = "x".repeat(MAX_TEXT_BYTES);
        assert_eq!(UserError::new("c", short.clone()).message, short);
    }
}
