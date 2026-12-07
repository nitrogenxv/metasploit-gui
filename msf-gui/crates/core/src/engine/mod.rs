//! Headless application engine: owns the msfrpcd connection and all background tasks.
//!
//! The UI calls [`EngineHandle::send`] and [`EngineHandle::drain_events`]; both are
//! non-blocking. Every long operation runs as a spawned task whose result becomes an
//! [`Event`], after which the repaint callback fires. Every failure becomes an
//! [`Event::Error`].

mod connect;
mod console;
mod hosts_loot;
mod listener_payload;
mod modules;
mod recon;
mod sessions_jobs;
#[cfg(test)]
mod tests;

pub use modules::{CTX_CHECK, CTX_RUN, CTX_SUGGEST};
pub use recon::{CTX_SCAN, DEFAULT_PORTS, validate_ports, validate_target};

use crate::protocol::{Command, ConnectParams, Event, UserError};
use msf_rpc::{HttpTransport, MsfClient, RpcError, RpcTransport};
use secrecy::{ExposeSecret, SecretString};
use std::collections::{HashMap, HashSet, VecDeque};
use std::marker::PhantomData;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use tokio::runtime::Handle;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio_util::sync::CancellationToken;

/// Called after events were queued; typically `ctx.request_repaint()`.
pub type Repaint = Arc<dyn Fn() + Send + Sync>;

/// Builds a (not yet logged-in) client for the given settings. Tests supply a fake transport.
pub trait Connector: Send + Sync + 'static {
    type Transport: RpcTransport + 'static;
    fn connect(&self, params: &ConnectParams) -> Result<MsfClient<Self::Transport>, RpcError>;
}

/// Production connector: HTTP(S) transport to a real msfrpcd.
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpConnector;

impl Connector for HttpConnector {
    type Transport = HttpTransport;

    fn connect(&self, p: &ConnectParams) -> Result<MsfClient<HttpTransport>, RpcError> {
        let host = p.host.trim();
        if host.is_empty() {
            return Err(RpcError::Transport {
                method: "connect".into(),
                message: "host is empty".into(),
            });
        }
        let scheme = if p.use_ssl { "https" } else { "http" };
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let transport = HttpTransport::new(&format!("{scheme}://{host}:{}", p.port), p.tls, None)?;
        let password = SecretString::from(p.password.expose_secret().to_owned());
        Ok(MsfClient::new(transport, p.user.clone(), password))
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Most `ConsoleData`/`SessionOutput` events kept while the UI does not drain; beyond this
/// the oldest of them are dropped (with a `Log` notice). All other events are never dropped.
const MAX_PENDING_OUTPUT: usize = 10_000;

fn is_bulk(ev: &Event) -> bool {
    matches!(ev, Event::ConsoleData { .. } | Event::SessionOutput { .. })
}

#[derive(Default)]
struct Pending {
    events: VecDeque<Event>,
    /// Number of bulk (output) events currently in `events`.
    bulk: usize,
}

/// Events waiting for the UI, with a cap on high-frequency output.
#[derive(Default)]
pub(crate) struct EventQueue(Mutex<Pending>);

impl EventQueue {
    fn push(&self, ev: Event) {
        let mut guard = lock(&self.0);
        let p = &mut *guard;
        let bulk = is_bulk(&ev);
        p.events.push_back(ev);
        if !bulk {
            return;
        }
        p.bulk += 1;
        if p.bulk > MAX_PENDING_OUTPUT {
            // Drop down to 90 % of the cap at once so this pass runs rarely.
            let mut left = p.bulk - (MAX_PENDING_OUTPUT - MAX_PENDING_OUTPUT / 10);
            let dropped = left;
            p.events.retain(|e| {
                let drop_it = left > 0 && is_bulk(e);
                left -= usize::from(drop_it);
                !drop_it
            });
            p.bulk -= dropped;
            p.events.push_back(Event::Log(format!(
                "UI is not draining events: dropped the {dropped} oldest output events"
            )));
        }
    }

    pub(crate) fn drain(&self) -> Vec<Event> {
        let mut p = lock(&self.0);
        p.bulk = 0;
        std::mem::take(&mut p.events).into()
    }
}

/// Queues events for the UI and requests a repaint.
#[derive(Clone)]
pub(crate) struct Emitter {
    queue: Arc<EventQueue>,
    repaint: Repaint,
}

impl Emitter {
    pub(crate) fn new(repaint: Repaint) -> (Self, Arc<EventQueue>) {
        let queue = Arc::new(EventQueue::default());
        (
            Self {
                queue: queue.clone(),
                repaint,
            },
            queue,
        )
    }

    pub(crate) fn emit(&self, ev: Event) {
        self.queue.push(ev);
        (self.repaint)();
    }

    pub(crate) fn error(&self, context: &str, message: impl Into<String>) {
        self.emit(Event::Error(UserError::new(context, message)));
    }

    pub(crate) fn rpc_error(&self, context: &str, e: &RpcError) {
        self.emit(Event::Error(UserError::rpc(context, e)));
    }

    pub(crate) fn log(&self, line: impl Into<String>) {
        self.emit(Event::Log(line.into()));
    }
}

/// Client addresses with cleanup RPCs in flight (temp scan consoles, a reader's give-up
/// destroy). Teardown waits for them before logging out, so they never need a new login.
static CLEANUPS: LazyLock<Mutex<HashMap<usize, usize>>> = LazyLock::new(Mutex::default);

fn client_key<T: RpcTransport>(client: &MsfClient<T>) -> usize {
    std::ptr::from_ref(client) as usize
}

/// Held while a task still owes the daemon a cleanup call made through `client`.
pub(crate) struct CleanupGuard(usize);

impl CleanupGuard {
    pub(crate) fn enter<T: RpcTransport>(client: &MsfClient<T>) -> Self {
        let key = client_key(client);
        *lock(&CLEANUPS).entry(key).or_default() += 1;
        Self(key)
    }

    pub(crate) fn pending<T: RpcTransport>(client: &MsfClient<T>) -> bool {
        lock(&CLEANUPS).contains_key(&client_key(client))
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        let mut map = lock(&CLEANUPS);
        if let Some(n) = map.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.0);
            }
        }
    }
}

/// Per-console write queue and cancellation.
pub(crate) struct ConsoleHandle {
    pub(crate) cancel: CancellationToken,
    pub(crate) writes: UnboundedSender<String>,
}

/// One live, logged-in connection and everything that dies with it.
pub(crate) struct Conn<T: RpcTransport> {
    pub(crate) client: MsfClient<T>,
    /// Cancelled on disconnect: stops every poller and in-flight task.
    pub(crate) cancel: CancellationToken,
    pub(crate) status_poller_started: AtomicBool,
    /// Set by `ListPayloads` so the list is fetched once per connection (reset on failure).
    pub(crate) payloads_requested: AtomicBool,
    pub(crate) consoles: Mutex<HashMap<String, ConsoleHandle>>,
    /// One reader task per open session.
    pub(crate) sessions: Mutex<HashMap<u32, sessions_jobs::SessionHandle>>,
    /// Ids of Meterpreter sessions in the last session list (picks the read channel).
    pub(crate) meterpreter_ids: Mutex<HashSet<u32>>,
}

pub(crate) struct Inner<C: Connector> {
    pub(crate) connector: C,
    pub(crate) out: Emitter,
    pub(crate) rt: Handle,
    pub(crate) conn: Mutex<Option<Arc<Conn<C::Transport>>>>,
    /// Token of the connect attempt in flight, if any.
    pub(crate) connecting: Mutex<Option<CancellationToken>>,
}

impl<C: Connector> Inner<C> {
    /// The live connection, or an `Error` event naming `ctx`.
    pub(crate) fn require_conn(&self, ctx: &str) -> Option<Arc<Conn<C::Transport>>> {
        let conn = lock(&self.conn).clone();
        if conn.is_none() {
            self.out.error(ctx, "not connected");
        }
        conn
    }

    /// Runs `f` as a background task against the live connection. An `Err` becomes
    /// `Event::Error` with context `ctx`; a disconnect silently drops the task.
    pub(crate) fn spawn_rpc<F, Fut>(&self, ctx: &'static str, f: F)
    where
        F: FnOnce(Arc<Conn<C::Transport>>, Emitter) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), RpcError>> + Send + 'static,
    {
        let Some(conn) = self.require_conn(ctx) else {
            return;
        };
        let out = self.out.clone();
        self.rt.spawn(async move {
            let cancel = conn.cancel.clone();
            let work = f(conn, out.clone());
            tokio::select! {
                () = cancel.cancelled() => {}
                r = work => {
                    if let Err(e) = r {
                        out.rpc_error(ctx, &e);
                    }
                }
            }
        });
    }

    /// For features that later milestones fill in.
    pub(crate) fn not_implemented(&self, what: &str) {
        self.out.error(what, "not implemented yet");
    }

    /// Returns false when the command loop should end.
    fn dispatch(self: &Arc<Self>, cmd: Command) -> bool {
        match cmd {
            Command::Connect(p) => self.connect(p),
            Command::CancelConnect => self.cancel_connect(),
            Command::Disconnect => self.disconnect("disconnected by user"),

            Command::ListModules { kind } => self.list_modules(kind),
            Command::SearchModules { query } => self.search_modules(query),
            Command::SuggestModules { key, terms } => self.suggest_modules(key, terms),
            Command::LoadModule { kind, name } => self.load_module(kind, name),
            Command::RunModule(spec) => self.run_module(spec, false),
            Command::CheckModule(spec) => self.run_module(spec, true),

            Command::ConsoleCreate => self.console_create(),
            Command::ConsoleWrite { id, data } => self.console_write(id, data),
            Command::ConsoleDestroy { id } => self.console_destroy(id),

            Command::SessionOpen { id } => self.session_open(id),
            Command::SessionClose { id } => self.session_close(id),
            Command::SessionWrite { id, data } => self.session_write(id, data),
            Command::SessionMeterpreter { id, cmd } => self.session_meterpreter(id, cmd),
            Command::SessionStop { id } => self.session_stop(id),
            Command::StopJob { id } => self.stop_job(id),

            c @ (Command::RefreshHosts { .. } | Command::RefreshLoot) => {
                hosts_loot::handle(self, c)
            }
            c @ (Command::StartScan { .. } | Command::CancelScan) => recon::handle(self, c),
            c @ (Command::StartListener(_)
            | Command::GeneratePayload(_)
            | Command::ListPayloads) => {
                listener_payload::handle(self, c);
            }

            Command::Shutdown => return false,
        }
        true
    }
}

/// Entry point: `Engine::spawn(handle, connector, repaint)`.
pub struct Engine<C: Connector>(PhantomData<fn() -> C>);

impl<C: Connector> Engine<C> {
    /// Starts the command loop on `handle`. Dropping the returned handle (or sending
    /// `Command::Shutdown`) disconnects and stops every task.
    pub fn spawn(handle: Handle, connector: C, repaint: Repaint) -> EngineHandle {
        let (out, events) = Emitter::new(repaint);
        let (cmd_tx, mut cmd_rx) = unbounded_channel::<Command>();
        let inner = Arc::new(Inner {
            connector,
            out: out.clone(),
            rt: handle.clone(),
            conn: Mutex::new(None),
            connecting: Mutex::new(None),
        });
        handle.spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                if !inner.dispatch(cmd) {
                    break;
                }
            }
            inner.shutdown();
        });
        EngineHandle {
            cmd_tx,
            events,
            out,
        }
    }
}

/// The UI's side of the engine.
pub struct EngineHandle {
    cmd_tx: UnboundedSender<Command>,
    events: Arc<EventQueue>,
    out: Emitter,
}

impl EngineHandle {
    /// Queues a command; never blocks. If the engine has stopped, an `Error` event says so.
    pub fn send(&self, cmd: Command) {
        if self.cmd_tx.send(cmd).is_err() {
            self.out.error("Engine", "the engine has stopped");
        }
    }

    /// Takes every event queued so far; never blocks (apart from a brief internal lock).
    /// While the UI does not drain, output events beyond a large cap are dropped oldest-first.
    pub fn drain_events(&self) -> Vec<Event> {
        self.events.drain()
    }
}
