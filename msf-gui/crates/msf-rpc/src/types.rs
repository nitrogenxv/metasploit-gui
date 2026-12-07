//! Typed responses. Decoding is lenient: missing fields default, numbers may arrive as
//! strings (and vice versa), nil becomes the default, unknown fields are ignored.

use rmpv::Value;
use serde::Deserialize;

/// Lenient scalar used by the `deserialize_with` helpers below.
#[derive(Deserialize)]
#[serde(untagged)]
enum Lit {
    Nil(()),
    B(bool),
    I(i64),
    U(u64),
    F(f64),
    S(String),
    Seq(Vec<Lit>),
    Other(serde::de::IgnoredAny),
}

impl Lit {
    fn text(self) -> String {
        match self {
            Lit::B(b) => b.to_string(),
            Lit::I(i) => i.to_string(),
            Lit::U(u) => u.to_string(),
            Lit::F(f) => f.to_string(),
            Lit::S(s) => s,
            Lit::Seq(v) => v.into_iter().map(Lit::text).collect::<Vec<_>>().join(", "),
            Lit::Nil(()) | Lit::Other(_) => String::new(),
        }
    }

    fn int(self) -> Option<i64> {
        match self {
            Lit::B(b) => Some(i64::from(b)),
            Lit::I(i) => Some(i),
            Lit::U(u) => i64::try_from(u).ok(),
            Lit::F(f) if f.is_finite() => Some(f as i64),
            Lit::S(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn flag(self) -> bool {
        match self {
            Lit::B(b) => b,
            Lit::S(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
            other => other.int().is_some_and(|i| i != 0),
        }
    }

    fn list(self) -> Vec<String> {
        match self {
            Lit::Seq(v) => v.into_iter().map(Lit::text).collect(),
            Lit::Nil(()) | Lit::Other(_) => Vec::new(),
            other => vec![other.text()],
        }
    }
}

pub(crate) mod lenient {
    use super::Lit;
    use serde::{Deserialize, Deserializer};

    pub fn s<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        Lit::deserialize(d).map(Lit::text)
    }
    pub fn i<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        Lit::deserialize(d).map(|l| l.int().unwrap_or(0))
    }
    pub fn opt_i<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
        Lit::deserialize(d).map(Lit::int)
    }
    pub fn opt_s<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        Lit::deserialize(d).map(|l| match l {
            Lit::Nil(()) | Lit::Other(_) => None,
            other => Some(other.text()),
        })
    }
    pub fn b<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        Lit::deserialize(d).map(Lit::flag)
    }
    pub fn list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
        Lit::deserialize(d).map(Lit::list)
    }
}

macro_rules! wire_struct {
    ($(#[$m:meta])* $name:ident { $( $(#[$fm:meta])* $f:ident : $t:ty ),* $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Default, PartialEq, Deserialize)]
        pub struct $name { $( $(#[$fm])* #[serde(default)] pub $f: $t, )* }
    };
}

wire_struct!(
    /// `core.version`.
    CoreVersion {
        #[serde(deserialize_with = "lenient::s")]
        version: String,
        #[serde(deserialize_with = "lenient::s")]
        ruby: String,
        #[serde(deserialize_with = "lenient::s")]
        api: String,
    }
);

wire_struct!(
    /// `db.status`; `db` is `None` when no database is attached.
    DbStatus {
        #[serde(deserialize_with = "lenient::s")] driver: String,
        #[serde(deserialize_with = "lenient::opt_s")] db: Option<String>,
    }
);

wire_struct!(
    /// Entry of `db.workspaces`.
    Workspace {
        #[serde(deserialize_with = "lenient::i")]
        id: i64,
        #[serde(deserialize_with = "lenient::s")]
        name: String,
    }
);

wire_struct!(
    /// Entry of `db.hosts`.
    Host {
        #[serde(deserialize_with = "lenient::s")] address: String,
        #[serde(deserialize_with = "lenient::s")] mac: String,
        #[serde(deserialize_with = "lenient::s")] name: String,
        #[serde(deserialize_with = "lenient::s")] os_name: String,
        #[serde(deserialize_with = "lenient::s")] os_flavor: String,
        #[serde(deserialize_with = "lenient::s")] state: String,
        #[serde(deserialize_with = "lenient::opt_i")] svcs: Option<i64>,
        #[serde(deserialize_with = "lenient::opt_i")] vulns: Option<i64>,
    }
);

wire_struct!(
    /// Entry of `db.services`.
    Service {
        #[serde(deserialize_with = "lenient::s")]
        host: String,
        #[serde(deserialize_with = "lenient::i")]
        port: i64,
        #[serde(deserialize_with = "lenient::s")]
        proto: String,
        #[serde(deserialize_with = "lenient::s")]
        name: String,
        #[serde(deserialize_with = "lenient::s")]
        state: String,
        #[serde(deserialize_with = "lenient::s")]
        info: String,
    }
);

wire_struct!(
    /// Entry of `db.vulns`; `refs` is joined with ", " if the server sends a list.
    Vuln {
        #[serde(deserialize_with = "lenient::s")]
        host: String,
        #[serde(deserialize_with = "lenient::s")]
        name: String,
        #[serde(deserialize_with = "lenient::s")]
        refs: String,
    }
);

wire_struct!(
    /// Entry of `db.loots`.
    Loot {
        #[serde(deserialize_with = "lenient::s")] host: String,
        #[serde(deserialize_with = "lenient::s")] ltype: String,
        #[serde(deserialize_with = "lenient::s")] name: String,
        #[serde(deserialize_with = "lenient::s")] info: String,
        #[serde(deserialize_with = "lenient::opt_s")] data: Option<String>,
    }
);

/// Module type; selects the `module.<type>s` listing method and the `type` argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModuleType {
    Exploit,
    Auxiliary,
    Post,
    Payload,
    Encoder,
    Nop,
    Evasion,
}

impl ModuleType {
    /// Value of the `type` argument (`"exploit"`, ...).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exploit => "exploit",
            Self::Auxiliary => "auxiliary",
            Self::Post => "post",
            Self::Payload => "payload",
            Self::Encoder => "encoder",
            Self::Nop => "nop",
            Self::Evasion => "evasion",
        }
    }

    /// RPC method listing modules of this type.
    pub fn list_method(self) -> &'static str {
        match self {
            Self::Exploit => "module.exploits",
            Self::Auxiliary => "module.auxiliary",
            Self::Post => "module.post",
            Self::Payload => "module.payloads",
            Self::Encoder => "module.encoders",
            Self::Nop => "module.nops",
            Self::Evasion => "module.evasion",
        }
    }
}

wire_struct!(
    /// Entry of `module.search`.
    ModuleSearchHit {
        #[serde(rename = "type", deserialize_with = "lenient::s")]
        kind: String,
        #[serde(deserialize_with = "lenient::s")]
        name: String,
        #[serde(deserialize_with = "lenient::s")]
        fullname: String,
        #[serde(deserialize_with = "lenient::s")]
        rank: String,
        #[serde(deserialize_with = "lenient::s")]
        disclosuredate: String,
    }
);

wire_struct!(
    /// `module.info`. `references` are the raw `[type, value]` pairs.
    ModuleInfo {
        #[serde(deserialize_with = "lenient::s")] name: String,
        #[serde(deserialize_with = "lenient::s")] description: String,
        #[serde(deserialize_with = "lenient::s")] rank: String,
        references: Vec<Value>,
        #[serde(deserialize_with = "lenient::list")] authors: Vec<String>,
    }
);

wire_struct!(
    /// One option of `module.options`; `name` is the map key.
    ModuleOption {
        #[serde(skip)] name: String,
        #[serde(rename = "type", deserialize_with = "lenient::s")] kind: String,
        #[serde(deserialize_with = "lenient::b")] required: bool,
        #[serde(deserialize_with = "lenient::b")] advanced: bool,
        #[serde(deserialize_with = "lenient::s")] desc: String,
        default: Option<Value>,
        #[serde(deserialize_with = "lenient::list")] enums: Vec<String>,
    }
);

/// Result of `module.execute` / `module.check`. `payload` is set only for payload generation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExecuteResult {
    pub job_id: Option<i64>,
    pub uuid: String,
    pub payload: Option<Vec<u8>>,
}

wire_struct!(
    /// Entry of `console.create` / `console.list`.
    Console {
        #[serde(deserialize_with = "lenient::s")]
        id: String,
        #[serde(deserialize_with = "lenient::s")]
        prompt: String,
        #[serde(deserialize_with = "lenient::b")]
        busy: bool,
    }
);

wire_struct!(
    /// `console.read`: only the output since the previous read.
    ConsoleRead {
        #[serde(deserialize_with = "lenient::s")]
        data: String,
        #[serde(deserialize_with = "lenient::s")]
        prompt: String,
        #[serde(deserialize_with = "lenient::b")]
        busy: bool,
    }
);

wire_struct!(
    /// Entry of `session.list`; `id` is the map key.
    Session {
        #[serde(skip)]
        id: u32,
        #[serde(rename = "type", deserialize_with = "lenient::s")]
        kind: String,
        #[serde(deserialize_with = "lenient::s")]
        tunnel_local: String,
        #[serde(deserialize_with = "lenient::s")]
        tunnel_peer: String,
        #[serde(deserialize_with = "lenient::s")]
        via_exploit: String,
        #[serde(deserialize_with = "lenient::s")]
        via_payload: String,
        #[serde(deserialize_with = "lenient::s")]
        desc: String,
        #[serde(deserialize_with = "lenient::s")]
        info: String,
        #[serde(deserialize_with = "lenient::s")]
        workspace: String,
        #[serde(deserialize_with = "lenient::s")]
        session_host: String,
        #[serde(deserialize_with = "lenient::i")]
        session_port: i64,
        #[serde(deserialize_with = "lenient::s")]
        target_host: String,
        #[serde(deserialize_with = "lenient::s")]
        username: String,
        #[serde(deserialize_with = "lenient::s")]
        uuid: String,
        #[serde(deserialize_with = "lenient::s")]
        exploit_uuid: String,
        #[serde(deserialize_with = "lenient::s")]
        routes: String,
        #[serde(deserialize_with = "lenient::s")]
        arch: String,
        #[serde(deserialize_with = "lenient::s")]
        platform: String,
    }
);

wire_struct!(
    /// `session.shell_read`.
    ShellRead {
        #[serde(deserialize_with = "lenient::i")]
        seq: i64,
        #[serde(deserialize_with = "lenient::s")]
        data: String,
    }
);

/// Entry of `job.list` (wire form is a map `id -> name`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JobEntry {
    pub id: u32,
    pub name: String,
}

wire_struct!(
    /// `job.info`.
    JobInfo {
        #[serde(deserialize_with = "lenient::i")]
        jid: i64,
        #[serde(deserialize_with = "lenient::s")]
        name: String,
        #[serde(deserialize_with = "lenient::i")]
        start_time: i64,
    }
);
