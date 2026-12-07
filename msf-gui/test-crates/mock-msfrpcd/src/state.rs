//! In-memory daemon state and the RPC method table. Pure and synchronous: the HTTP glue is in lib.rs.

use rmpv::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const EXC: &str = "Msf::RPC::Exception";
const PROMPT: &str = "msf6 > ";
const MODULE_TYPES: [&str; 7] = [
    "exploit",
    "auxiliary",
    "post",
    "payload",
    "encoder",
    "nop",
    "evasion",
];

/// One piece of scripted console output, released `delay_ms` after the previous piece.
#[derive(Clone, Debug)]
pub struct Chunk {
    pub delay_ms: u64,
    pub data: String,
}

impl Chunk {
    pub fn new(delay_ms: u64, data: impl Into<String>) -> Self {
        Self {
            delay_ms,
            data: data.into(),
        }
    }
}

/// Describes a fake session for `add_session`.
#[derive(Clone, Debug)]
pub struct SessionSpec {
    /// "shell" or "meterpreter"
    pub kind: String,
    pub target_host: String,
    pub username: String,
    pub via_exploit: String,
    pub via_payload: String,
    pub info: String,
    pub platform: String,
    pub arch: String,
}

impl SessionSpec {
    pub fn shell(target_host: &str) -> Self {
        Self {
            kind: "shell".into(),
            target_host: target_host.into(),
            username: "demo".into(),
            via_exploit: "exploit/fake/demo/service_overflow".into(),
            via_payload: "payload/fake/shell/reverse_demo".into(),
            info: "fake demo session".into(),
            platform: "linux".into(),
            arch: "x64".into(),
        }
    }

    pub fn meterpreter(target_host: &str) -> Self {
        Self {
            kind: "meterpreter".into(),
            ..Self::shell(target_host)
        }
    }
}

/// Initial configuration of the mock daemon.
#[derive(Clone, Debug)]
pub struct Scenario {
    pub user: String,
    pub pass: String,
    /// Probability (0.0..=1.0) that each string key/value is sent as msgpack bin instead of str.
    pub bin_share: f64,
    /// Tokens older than this are rejected (None = until `expire_all_tokens`).
    pub token_ttl: Option<Duration>,
    pub sessions: Vec<SessionSpec>,
    pub jobs: Vec<String>,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            user: "msf".into(),
            pass: "msf".into(),
            bin_share: 0.3,
            token_ttl: None,
            sessions: Vec::new(),
            jobs: Vec::new(),
        }
    }
}

pub(crate) enum Reply {
    Body(u16, Vec<u8>),
    /// Close the connection without answering.
    Drop,
    /// Send the head and half of the body, then abort the connection.
    Partial(Vec<u8>),
}

struct RpcErr {
    status: u16,
    class: String,
    msg: String,
}

fn err(msg: impl Into<String>) -> RpcErr {
    RpcErr {
        status: 500,
        class: EXC.into(),
        msg: msg.into(),
    }
}

struct Injected {
    method: String,
    class: String,
    message: String,
    remaining: u32,
}

#[derive(Default)]
struct Console {
    queue: VecDeque<Chunk>,
    next_due: Option<Instant>,
}

struct Session {
    spec: SessionSpec,
    buf: Vec<u8>,
    read_ptr: usize,
    mbuf: String,
}

struct Job {
    name: String,
    start_time: u64,
}

pub(crate) struct State {
    user: String,
    pass: String,
    bin_share: f64,
    token_ttl: Option<Duration>,
    tokens: HashMap<String, Instant>,
    injected: Vec<Injected>,
    pub(crate) drop_next: u32,
    pub(crate) mid_response: u32,
    pub(crate) console_script: Option<Vec<Chunk>>,
    consoles: BTreeMap<u32, Console>,
    next_console: u32,
    sessions: BTreeMap<u32, Session>,
    next_session: u32,
    jobs: BTreeMap<u32, Job>,
    next_job: u32,
    pub(crate) log: Vec<String>,
}

// ---- value helpers ----

fn m(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::from(k), v))
            .collect(),
    )
}

fn s(x: &str) -> Value {
    Value::from(x)
}

fn strs(xs: &[&str]) -> Value {
    Value::Array(xs.iter().map(|x| s(x)).collect())
}

fn ok_result() -> Value {
    m(vec![("result", s("success"))])
}

/// str or bin -> String.
fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(x) => Some(x.as_str().map(str::to_owned).unwrap_or_default()),
        Value::Binary(b) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

fn arg_text(a: &[Value], i: usize) -> Result<String, RpcErr> {
    a.get(i)
        .and_then(text)
        .ok_or_else(|| err(format!("Missing or invalid argument {i}")))
}

/// Ids arrive as str ("1") or int (1).
fn arg_id(a: &[Value], i: usize) -> Result<u32, RpcErr> {
    let n = match a.get(i) {
        Some(Value::Integer(n)) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Some(other) => text(other).and_then(|t| t.parse().ok()),
        None => None,
    };
    n.ok_or_else(|| err(format!("Missing or invalid id argument {i}")))
}

fn binify(v: Value, share: f64) -> Value {
    let flip = |x: Value| match x {
        Value::String(t) if rand::random::<f64>() < share => {
            Value::Binary(t.as_str().unwrap_or_default().as_bytes().to_vec())
        }
        other => other,
    };
    match v {
        Value::Map(kv) => Value::Map(
            kv.into_iter()
                .map(|(k, v)| (flip(k), binify(v, share)))
                .collect(),
        ),
        Value::Array(xs) => Value::Array(xs.into_iter().map(|x| binify(x, share)).collect()),
        other => flip(other),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

// ---- fake catalog ----

struct ModDef {
    kind: &'static str,
    name: &'static str,
    title: &'static str,
    rank: &'static str,
    date: &'static str,
}

const fn def(
    kind: &'static str,
    name: &'static str,
    title: &'static str,
    rank: &'static str,
    date: &'static str,
) -> ModDef {
    ModDef {
        kind,
        name,
        title,
        rank,
        date,
    }
}

const MODULES: &[ModDef] = &[
    def(
        "exploit",
        "fake/demo/service_overflow",
        "Fake Demo Service Overflow",
        "excellent",
        "2026-01-01",
    ),
    def(
        "auxiliary",
        "fake/scanner/port_probe",
        "Fake Port Probe",
        "normal",
        "2026-01-02",
    ),
    def(
        "post",
        "fake/gather/demo_collect",
        "Fake Demo Collector",
        "normal",
        "2026-01-03",
    ),
    def(
        "payload",
        "fake/shell/reverse_demo",
        "Fake Reverse Demo Shell",
        "normal",
        "",
    ),
    def(
        "payload",
        "fake/shell/bind_demo",
        "Fake Bind Demo Shell",
        "normal",
        "",
    ),
    def(
        "encoder",
        "fake/encoder/demo_xor",
        "Fake Demo Encoder",
        "normal",
        "",
    ),
    def("nop", "fake/nop/demo_nop", "Fake Demo Nop", "normal", ""),
    def(
        "evasion",
        "fake/evasion/demo_wrap",
        "Fake Demo Evasion",
        "normal",
        "2026-01-04",
    ),
];

fn find_module(kind: &str, name: &str) -> Result<&'static ModDef, RpcErr> {
    MODULES
        .iter()
        .find(|d| d.kind == kind && d.name == name)
        .ok_or_else(|| err(format!("Invalid Module: {kind}/{name}")))
}

struct Opt {
    name: &'static str,
    ty: &'static str,
    required: bool,
    advanced: bool,
    desc: &'static str,
    default: Option<Value>,
    enums: &'static [&'static str],
}

fn o(
    name: &'static str,
    ty: &'static str,
    required: bool,
    advanced: bool,
    desc: &'static str,
    default: Option<Value>,
) -> Opt {
    Opt {
        name,
        ty,
        required,
        advanced,
        desc,
        default,
        enums: &[],
    }
}

fn options_for(kind: &str) -> Vec<Opt> {
    let i = |n: i64| Some(Value::from(n));
    match kind {
        "exploit" => vec![
            o("RHOSTS", "address", true, false, "Target address", None),
            o("RPORT", "port", true, false, "Target port", i(9999)),
            o(
                "SSL",
                "bool",
                false,
                false,
                "Use SSL",
                Some(Value::Boolean(false)),
            ),
            o(
                "TARGETURI",
                "string",
                false,
                false,
                "Base path",
                Some(s("/")),
            ),
            o("WfsDelay", "integer", false, true, "Seconds to wait", i(2)),
            o("Proxies", "string", false, true, "Proxy chain", None),
        ],
        "auxiliary" => vec![
            o("RHOSTS", "address", true, false, "Target address", None),
            o(
                "PORTS",
                "string",
                true,
                false,
                "Ports to probe",
                Some(s("1-1024")),
            ),
            o(
                "THREADS",
                "integer",
                false,
                false,
                "Concurrent threads",
                i(1),
            ),
            Opt {
                enums: &["quick", "full"],
                ..o("Mode", "enum", false, false, "Probe mode", Some(s("quick")))
            },
            o("Timeout", "integer", false, true, "Timeout in ms", i(1000)),
        ],
        "payload" => vec![
            o("LHOST", "address", true, false, "Listen address", None),
            o("LPORT", "port", true, false, "Listen port", i(5555)),
        ],
        "post" => vec![o(
            "SESSION",
            "integer",
            true,
            false,
            "Session to run on",
            None,
        )],
        _ => Vec::new(),
    }
}

impl Opt {
    fn to_value(&self) -> Value {
        let mut p = vec![
            ("type", s(self.ty)),
            ("required", Value::Boolean(self.required)),
            ("advanced", Value::Boolean(self.advanced)),
            ("desc", s(self.desc)),
        ];
        if let Some(d) = &self.default {
            p.push(("default", d.clone()));
        }
        if !self.enums.is_empty() {
            p.push(("enums", strs(self.enums)));
        }
        m(p)
    }
}

fn hosts() -> Vec<Value> {
    let h = |addr: &str, name: &str, os: &str, flavor: &str, svcs: i64, vulns: i64| {
        m(vec![
            ("address", s(addr)),
            ("mac", s("00:00:5e:00:53:01")),
            ("name", s(name)),
            ("os_name", s(os)),
            ("os_flavor", s(flavor)),
            ("state", s("alive")),
            ("svcs", Value::from(svcs)),
            ("vulns", Value::from(vulns)),
        ])
    };
    vec![
        h("192.0.2.10", "demo-linux", "Linux", "Fake 1.0", 2, 1),
        h("192.0.2.20", "demo-windows", "Windows", "Fake 2026", 1, 0),
    ]
}

fn services() -> Vec<Value> {
    let sv = |host: &str, port: i64, name: &str, info: &str| {
        m(vec![
            ("host", s(host)),
            ("port", Value::from(port)),
            ("proto", s("tcp")),
            ("name", s(name)),
            ("state", s("open")),
            ("info", s(info)),
        ])
    };
    vec![
        sv("192.0.2.10", 22, "ssh", "fake sshd"),
        sv("192.0.2.10", 9999, "fake-demo", "fake demo service"),
        sv("192.0.2.20", 445, "microsoft-ds", "fake smb"),
    ]
}

fn canned(cmd: &str) -> Vec<Chunk> {
    const INFO: &str = "\x1b[1m\x1b[34m[*]\x1b[0m";
    let out = if cmd == "version" {
        "Framework: 6.0.0-fake-mock\nConsole  : 6.0.0-fake-mock\n".to_string()
    } else if cmd == "help" || cmd == "?" {
        "\nCore Commands\n=============\n\n    Command    Description\n    -------    -----------\n    ?          Help menu\n    help       Help menu\n    version    Show the framework and console library version numbers\n    db_nmap    Executes nmap and records the output automatically\n\n".to_string()
    } else if cmd.starts_with("db_nmap") {
        format!(
            "{INFO} Nmap: Starting Nmap 0.0 ( fake )\n{INFO} Nmap: Nmap scan report for 192.0.2.10\n{INFO} Nmap: 22/tcp   open  ssh\n{INFO} Nmap: 9999/tcp open  fake-demo\n{INFO} Nmap: done: 1 IP address (1 host up) scanned in 0.01 seconds\n"
        )
    } else if cmd.is_empty() {
        String::new()
    } else {
        let word = cmd.split_whitespace().next().unwrap_or_default();
        format!(
            "\x1b[1m\x1b[31m[-]\x1b[0m Unknown command: {word}. Run the help command for more details.\n"
        )
    };
    if out.is_empty() {
        Vec::new()
    } else {
        vec![Chunk::new(0, out)]
    }
}

impl State {
    pub(crate) fn new(sc: Scenario) -> Self {
        let mut st = Self {
            user: sc.user,
            pass: sc.pass,
            bin_share: sc.bin_share.clamp(0.0, 1.0),
            token_ttl: sc.token_ttl,
            tokens: HashMap::new(),
            injected: Vec::new(),
            drop_next: 0,
            mid_response: 0,
            console_script: None,
            consoles: BTreeMap::new(),
            next_console: 0,
            sessions: BTreeMap::new(),
            next_session: 1,
            jobs: BTreeMap::new(),
            next_job: 0,
            log: Vec::new(),
        };
        for spec in sc.sessions {
            st.add_session(spec);
        }
        for name in sc.jobs {
            st.add_job(&name);
        }
        st
    }

    pub(crate) fn set_login(&mut self, user: &str, pass: &str) {
        self.user = user.into();
        self.pass = pass.into();
    }

    pub(crate) fn expire_all_tokens(&mut self) {
        self.tokens.clear();
    }

    pub(crate) fn inject_error(&mut self, method: &str, class: &str, message: &str, count: u32) {
        self.injected.push(Injected {
            method: method.into(),
            class: class.into(),
            message: message.into(),
            remaining: count,
        });
    }

    pub(crate) fn add_session(&mut self, spec: SessionSpec) -> u32 {
        let id = self.next_session;
        self.next_session += 1;
        self.sessions.insert(
            id,
            Session {
                spec,
                buf: Vec::new(),
                read_ptr: 0,
                mbuf: String::new(),
            },
        );
        id
    }

    pub(crate) fn add_job(&mut self, name: &str) -> u32 {
        let id = self.next_job;
        self.next_job += 1;
        self.jobs.insert(
            id,
            Job {
                name: name.into(),
                start_time: unix_now(),
            },
        );
        id
    }

    fn encode(&self, v: Value) -> Vec<u8> {
        let mut out = Vec::new();
        // writing into a Vec cannot fail
        let _ = rmpv::encode::write_value(&mut out, &binify(v, self.bin_share));
        out
    }

    /// Transport-level rejection (wrong content type etc.), same error shape as RPC errors.
    pub(crate) fn reject(&self, status: u16, msg: &str) -> Reply {
        self.error_reply(RpcErr {
            status,
            class: EXC.into(),
            msg: msg.into(),
        })
    }

    fn error_reply(&self, e: RpcErr) -> Reply {
        let v = m(vec![
            ("error", Value::Boolean(true)),
            ("error_class", s(&e.class)),
            ("error_message", s(&e.msg)),
            ("error_backtrace", strs(&["mock-msfrpcd: no backtrace"])),
        ]);
        Reply::Body(e.status, self.encode(v))
    }

    fn token_valid(&mut self, tok: &str) -> bool {
        match (self.tokens.get(tok), self.token_ttl) {
            (None, _) => false,
            (Some(t), Some(ttl)) if t.elapsed() > ttl => {
                self.tokens.remove(tok);
                false
            }
            _ => true,
        }
    }

    fn take_injected(&mut self, method: &str) -> Option<RpcErr> {
        let i = self
            .injected
            .iter_mut()
            .find(|i| i.remaining > 0 && i.method == method)?;
        i.remaining -= 1;
        Some(RpcErr {
            status: 500,
            class: i.class.clone(),
            msg: i.message.clone(),
        })
    }

    /// Handle one request body.
    pub(crate) fn handle(&mut self, body: &[u8]) -> Reply {
        let mut rd = body;
        let items = match rmpv::decode::read_value(&mut rd) {
            Ok(Value::Array(items)) if !items.is_empty() => items,
            _ => return self.error_reply(err("Request body must be a non-empty msgpack array")),
        };
        let Some(method) = items.first().and_then(text) else {
            return self.error_reply(err("Method name must be a string"));
        };
        self.log.push(method.clone());
        if self.drop_next > 0 {
            self.drop_next -= 1;
            return Reply::Drop;
        }
        let result = if method == "auth.login" {
            self.login(&items)
        } else {
            let tok = items.get(1).and_then(text).unwrap_or_default();
            if self.token_valid(&tok) {
                match self.take_injected(&method) {
                    Some(e) => Err(e),
                    None => self.call(&method, items.get(2..).unwrap_or_default()),
                }
            } else {
                Err(RpcErr {
                    status: 401,
                    class: EXC.into(),
                    msg: "Invalid Authentication Token".into(),
                })
            }
        };
        match result {
            Ok(v) if self.mid_response > 0 => {
                self.mid_response -= 1;
                Reply::Partial(self.encode(v))
            }
            Ok(v) => Reply::Body(200, self.encode(v)),
            Err(e) => self.error_reply(e),
        }
    }

    fn login(&mut self, items: &[Value]) -> Result<Value, RpcErr> {
        if let Some(e) = self.take_injected("auth.login") {
            return Err(e);
        }
        let u = items.get(1).and_then(text);
        let p = items.get(2).and_then(text);
        if u.as_deref() == Some(&self.user) && p.as_deref() == Some(&self.pass) {
            let tok = format!("{:032x}", rand::random::<u128>());
            self.tokens.insert(tok.clone(), Instant::now());
            Ok(m(vec![("result", s("success")), ("token", s(&tok))]))
        } else {
            Err(RpcErr {
                status: 401,
                class: EXC.into(),
                msg: "Login Failed".into(),
            })
        }
    }

    /// `a` = arguments after the token.
    fn call(&mut self, method: &str, a: &[Value]) -> Result<Value, RpcErr> {
        match method {
            "auth.logout" => {
                self.tokens.remove(&arg_text(a, 0)?);
                Ok(ok_result())
            }
            "core.version" => Ok(m(vec![
                ("version", s("6.0.0-fake-mock")),
                ("ruby", s("3.0.0 (mock)")),
                ("api", s("1.0")),
            ])),
            "db.status" => Ok(m(vec![("driver", s("postgresql")), ("db", s("msf_mock"))])),
            "db.workspaces" => Ok(m(vec![(
                "workspaces",
                Value::Array(vec![m(vec![
                    ("id", Value::from(1)),
                    ("name", s("default")),
                ])]),
            )])),
            "db.hosts" | "db.services" | "db.vulns" | "db.loots" => Ok(Self::db(method, a)),
            "module.search" => Ok(Self::search(&arg_text(a, 0)?)),
            "module.info" => {
                let d = find_module(&arg_text(a, 0)?, &arg_text(a, 1)?)?;
                Ok(m(vec![
                    ("name", s(d.title)),
                    (
                        "description",
                        s("Canned description of a fake module. It does nothing."),
                    ),
                    ("rank", s(d.rank)),
                    (
                        "references",
                        Value::Array(vec![strs(&["URL", "https://example.invalid/fake"])]),
                    ),
                    ("authors", strs(&["Mock Author"])),
                ]))
            }
            "module.options" => {
                let d = find_module(&arg_text(a, 0)?, &arg_text(a, 1)?)?;
                Ok(Value::Map(
                    options_for(d.kind)
                        .iter()
                        .map(|x| (s(x.name), x.to_value()))
                        .collect(),
                ))
            }
            "module.compatible_payloads" => {
                find_module("exploit", &arg_text(a, 0)?)?;
                Ok(m(vec![(
                    "payloads",
                    strs(&["fake/shell/reverse_demo", "fake/shell/bind_demo"]),
                )]))
            }
            "module.execute" | "module.check" => self.execute(method == "module.check", a),
            "console.create" => {
                let id = self.next_console;
                self.next_console += 1;
                self.consoles.insert(id, Console::default());
                Ok(m(vec![
                    ("id", s(&id.to_string())),
                    ("prompt", s(PROMPT)),
                    ("busy", Value::Boolean(false)),
                ]))
            }
            "console.list" => Ok(m(vec![(
                "consoles",
                Value::Array(
                    self.consoles
                        .iter()
                        .map(|(id, c)| {
                            m(vec![
                                ("id", s(&id.to_string())),
                                ("prompt", s(PROMPT)),
                                ("busy", Value::Boolean(!c.queue.is_empty())),
                            ])
                        })
                        .collect(),
                ),
            )])),
            "console.read" => self.console_read(arg_id(a, 0)?),
            "console.write" => self.console_write(arg_id(a, 0)?, &arg_text(a, 1)?),
            "console.destroy" => {
                self.consoles
                    .remove(&arg_id(a, 0)?)
                    .ok_or_else(|| err("Invalid Console ID"))?;
                Ok(ok_result())
            }
            "session.list" => Ok(self.session_list()),
            "session.stop" => {
                let id = arg_id(a, 0)?;
                self.sessions
                    .remove(&id)
                    .ok_or_else(|| err(format!("Unknown Session ID {id}")))?;
                Ok(ok_result())
            }
            "session.shell_read"
            | "session.shell_write"
            | "session.meterpreter_write"
            | "session.meterpreter_read"
            | "session.meterpreter_run_single" => self.session_io(method, a),
            "job.list" => Ok(Value::Map(
                self.jobs
                    .iter()
                    .map(|(id, j)| (s(&id.to_string()), s(&j.name)))
                    .collect(),
            )),
            "job.info" => {
                let id = arg_id(a, 0)?;
                let j = self
                    .jobs
                    .get(&id)
                    .ok_or_else(|| err(format!("Invalid Job: {id}")))?;
                Ok(m(vec![
                    ("jid", Value::from(id)),
                    ("name", s(&j.name)),
                    ("start_time", Value::from(j.start_time)),
                ]))
            }
            "job.stop" => {
                let id = arg_id(a, 0)?;
                self.jobs
                    .remove(&id)
                    .ok_or_else(|| err(format!("Invalid Job: {id}")))?;
                Ok(ok_result())
            }
            other => {
                // module.exploits, module.auxiliary, module.payloads, ...
                let kind = other.strip_prefix("module.").and_then(|rest| {
                    MODULE_TYPES
                        .iter()
                        .find(|k| **k == rest || format!("{k}s") == rest)
                });
                match kind {
                    Some(kind) => {
                        let names: Vec<&str> = MODULES
                            .iter()
                            .filter(|d| d.kind == *kind)
                            .map(|d| d.name)
                            .collect();
                        Ok(m(vec![("modules", strs(&names))]))
                    }
                    None => Err(err(format!("Invalid Method: {other}"))),
                }
            }
        }
    }

    fn db(method: &str, a: &[Value]) -> Value {
        let ws = a
            .first()
            .and_then(|v| match v {
                Value::Map(kv) => kv
                    .iter()
                    .find(|(k, _)| text(k).as_deref() == Some("workspace"))
                    .and_then(|(_, v)| text(v)),
                _ => None,
            })
            .unwrap_or_else(|| "default".into());
        let current = ws.is_empty() || ws == "default";
        let list = |v: Vec<Value>| Value::Array(if current { v } else { Vec::new() });
        match method {
            "db.hosts" => m(vec![("hosts", list(hosts()))]),
            "db.services" => m(vec![("services", list(services()))]),
            "db.vulns" => m(vec![(
                "vulns",
                list(vec![m(vec![
                    ("host", s("192.0.2.10")),
                    ("name", s("Fake Demo Service Overflow")),
                    ("refs", s("FAKE-2026-0001")),
                ])]),
            )]),
            _ => m(vec![(
                "loots",
                list(vec![m(vec![
                    ("host", s("192.0.2.10")),
                    ("ltype", s("fake.credentials")),
                    ("name", s("creds.txt")),
                    ("info", s("canned demo credentials")),
                    ("data", s("demo:demo")),
                ])]),
            )]),
        }
    }

    fn search(query: &str) -> Value {
        let q = query
            .rsplit(':')
            .next()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        Value::Array(
            MODULES
                .iter()
                .filter(|d| {
                    let full = format!("{}/{}", d.kind, d.name);
                    q.is_empty()
                        || full.to_lowercase().contains(&q)
                        || d.title.to_lowercase().contains(&q)
                })
                .map(|d| {
                    m(vec![
                        ("type", s(d.kind)),
                        ("name", s(d.title)),
                        ("fullname", s(&format!("{}/{}", d.kind, d.name))),
                        ("rank", s(d.rank)),
                        ("disclosuredate", s(d.date)),
                    ])
                })
                .collect(),
        )
    }

    fn execute(&mut self, check: bool, a: &[Value]) -> Result<Value, RpcErr> {
        let kind = arg_text(a, 0)?;
        let name = arg_text(a, 1)?;
        let d = find_module(&kind, &name)?;
        let given: Vec<String> = match a.get(2) {
            Some(Value::Map(kv)) => kv.iter().filter_map(|(k, _)| text(k)).collect(),
            _ => Vec::new(),
        };
        let missing: Vec<&str> = options_for(d.kind)
            .iter()
            .filter(|x| x.required && x.default.is_none() && !given.iter().any(|g| g == x.name))
            .map(|x| x.name)
            .collect();
        if !missing.is_empty() {
            return Err(RpcErr {
                status: 500,
                class: "Msf::OptionValidateError".into(),
                msg: format!(
                    "One or more options failed to validate: {}.",
                    missing.join(", ")
                ),
            });
        }
        if d.kind == "payload" && !check {
            return Ok(m(vec![(
                "payload",
                Value::Binary(b"FAKE-PAYLOAD-BYTES".to_vec()),
            )]));
        }
        let jid = self.add_job(&format!("{}/{}", d.kind, d.name));
        Ok(m(vec![
            ("job_id", Value::from(jid)),
            ("uuid", s(&format!("{:016x}", rand::random::<u64>()))),
        ]))
    }

    fn console_write(&mut self, id: u32, data: &str) -> Result<Value, RpcErr> {
        let script = self.console_script.take();
        let c = self
            .consoles
            .get_mut(&id)
            .ok_or_else(|| err("Invalid Console ID"))?;
        let chunks = script.unwrap_or_else(|| canned(data.trim()));
        if c.queue.is_empty() {
            c.next_due = chunks
                .first()
                .map(|f| Instant::now() + Duration::from_millis(f.delay_ms));
        }
        c.queue.extend(chunks);
        Ok(m(vec![("wrote", Value::from(data.len() as u64))]))
    }

    fn console_read(&mut self, id: u32) -> Result<Value, RpcErr> {
        let c = self
            .consoles
            .get_mut(&id)
            .ok_or_else(|| err("Invalid Console ID"))?;
        let mut data = String::new();
        let due = c.next_due.is_some_and(|t| Instant::now() >= t);
        if due && let Some(chunk) = c.queue.pop_front() {
            data = chunk.data;
            c.next_due = c
                .queue
                .front()
                .map(|n| Instant::now() + Duration::from_millis(n.delay_ms));
        }
        Ok(m(vec![
            ("data", s(&data)),
            ("prompt", s(PROMPT)),
            ("busy", Value::Boolean(!c.queue.is_empty())),
        ]))
    }

    fn session_list(&self) -> Value {
        Value::Map(
            self.sessions
                .iter()
                .map(|(id, x)| {
                    let sp = &x.spec;
                    (
                        s(&id.to_string()),
                        m(vec![
                            ("type", s(&sp.kind)),
                            ("tunnel_local", s("127.0.0.1:4444")),
                            ("tunnel_peer", s(&format!("{}:50000", sp.target_host))),
                            ("via_exploit", s(&sp.via_exploit)),
                            ("via_payload", s(&sp.via_payload)),
                            ("desc", s("Fake session")),
                            ("info", s(&sp.info)),
                            ("workspace", s("default")),
                            ("session_host", s(&sp.target_host)),
                            ("session_port", Value::from(50000)),
                            ("target_host", s(&sp.target_host)),
                            ("username", s(&sp.username)),
                            ("uuid", s(&format!("{id:016x}"))),
                            ("exploit_uuid", s(&format!("{id:016x}"))),
                            ("routes", s("")),
                            ("arch", s(&sp.arch)),
                            ("platform", s(&sp.platform)),
                        ]),
                    )
                })
                .collect(),
        )
    }

    fn session_io(&mut self, method: &str, a: &[Value]) -> Result<Value, RpcErr> {
        let id = arg_id(a, 0)?;
        let x = self
            .sessions
            .get_mut(&id)
            .ok_or_else(|| err(format!("Unknown Session ID {id}")))?;
        match method {
            "session.shell_write" => {
                let d = arg_text(a, 1)?;
                x.buf.extend_from_slice(d.as_bytes());
                Ok(m(vec![("write_count", Value::from(d.len() as u64))]))
            }
            "session.shell_read" => {
                let start = match a.get(1) {
                    Some(Value::Integer(n)) => n.as_u64().and_then(|n| usize::try_from(n).ok()),
                    Some(other) => text(other).and_then(|t| t.parse().ok()),
                    None => None,
                }
                .unwrap_or(x.read_ptr)
                .min(x.buf.len());
                let data =
                    String::from_utf8_lossy(x.buf.get(start..).unwrap_or_default()).into_owned();
                x.read_ptr = x.buf.len();
                Ok(m(vec![
                    ("seq", Value::from(x.buf.len() as u64)),
                    ("data", s(&data)),
                ]))
            }
            "session.meterpreter_write" => {
                x.mbuf.push_str(&arg_text(a, 1)?);
                Ok(ok_result())
            }
            "session.meterpreter_run_single" => {
                x.mbuf
                    .push_str(&format!("fake output for: {}\n", arg_text(a, 1)?));
                Ok(ok_result())
            }
            _ => Ok(m(vec![("data", s(&std::mem::take(&mut x.mbuf)))])),
        }
    }
}
