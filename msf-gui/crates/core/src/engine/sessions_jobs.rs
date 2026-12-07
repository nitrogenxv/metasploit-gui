//! The single sessions + jobs poller, session shell I/O, stop session / job.

use super::{Conn, Connector, Emitter, Inner, lock};
use crate::console::ansi::AnsiParser;
use crate::console::backoff::{Backoff, Retry};
use crate::jobs::diff_jobs;
use crate::protocol::Event;
use msf_rpc::{JobEntry, RpcTransport, Session};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::{MissedTickBehavior, interval, sleep};
use tokio_util::sync::CancellationToken;

pub(crate) const STATUS_POLL: Duration = Duration::from_secs(1);
pub(crate) const SESSION_POLL: Duration = Duration::from_millis(200);
const CTX: &str = "Sessions/jobs refresh";
const READ_CTX: &str = "Session read";

#[derive(Clone, Copy)]
enum Channel {
    Shell,
    Meterpreter,
}

/// One queued write; the session's task performs it so ordering is kept.
pub(crate) struct SessionOp {
    channel: Channel,
    data: String,
}

/// Write queue and cancellation of one open session's reader task.
pub(crate) struct SessionHandle {
    cancel: CancellationToken,
    writes: UnboundedSender<SessionOp>,
}

fn with_newline(mut s: String) -> String {
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

impl<T: RpcTransport> Conn<T> {
    /// Records which sessions are Meterpreter and cancels readers of vanished sessions.
    fn sync_sessions(&self, list: &[Session]) {
        *lock(&self.meterpreter_ids) = list
            .iter()
            .filter(|s| s.kind.eq_ignore_ascii_case("meterpreter"))
            .map(|s| s.id)
            .collect();
        lock(&self.sessions).retain(|id, h| {
            let alive = list.iter().any(|s| s.id == *id);
            if !alive {
                h.cancel.cancel();
            }
            alive
        });
    }
}

impl<C: Connector> Inner<C> {
    /// Starts the sessions + jobs poller unless this connection already has one.
    pub(crate) fn start_status_poller(self: &Arc<Self>, conn: &Arc<Conn<C::Transport>>) -> bool {
        if conn.status_poller_started.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.rt.spawn(status_task(self.clone(), conn.clone()));
        true
    }

    /// The write queue of session `id`'s reader, starting the reader if none is running.
    fn session_sender(
        &self,
        conn: &Arc<Conn<C::Transport>>,
        id: u32,
    ) -> UnboundedSender<SessionOp> {
        let mut map = lock(&conn.sessions);
        if let Some(h) = map.get(&id).filter(|h| !h.cancel.is_cancelled()) {
            return h.writes.clone();
        }
        let (writes, rx) = unbounded_channel();
        let cancel = conn.cancel.child_token();
        map.insert(
            id,
            SessionHandle {
                cancel: cancel.clone(),
                writes: writes.clone(),
            },
        );
        self.rt
            .spawn(session_task(conn.clone(), self.out.clone(), id, cancel, rx));
        writes
    }

    fn session_send(&self, ctx: &str, id: u32, op: SessionOp) {
        let Some(conn) = self.require_conn(ctx) else {
            return;
        };
        if self.session_sender(&conn, id).send(op).is_err() {
            self.out.error(ctx, format!("session {id} is closed"));
        }
    }

    /// Idempotent: a session that is already open keeps its single reader.
    pub(super) fn session_open(&self, id: u32) {
        if let Some(conn) = self.require_conn("Session open") {
            self.session_sender(&conn, id);
        }
    }

    /// Idempotent and silent: stops the session's reader, if any.
    pub(super) fn session_close(&self, id: u32) {
        let conn = lock(&self.conn).clone();
        if let Some(h) = conn.and_then(|c| lock(&c.sessions).remove(&id)) {
            h.cancel.cancel();
        }
    }

    pub(super) fn session_write(&self, id: u32, data: String) {
        let op = SessionOp {
            channel: Channel::Shell,
            data,
        };
        self.session_send("Session write", id, op);
    }

    pub(super) fn session_meterpreter(&self, id: u32, cmd: String) {
        let op = SessionOp {
            channel: Channel::Meterpreter,
            data: cmd,
        };
        self.session_send("Meterpreter command", id, op);
    }

    pub(super) fn session_stop(&self, id: u32) {
        self.spawn_rpc("Stop session", move |conn, out| async move {
            conn.client.session_stop(id).await?;
            if let Some(h) = lock(&conn.sessions).remove(&id) {
                h.cancel.cancel();
            }
            out.log(format!("session {id} stopped"));
            Ok(())
        });
    }

    pub(super) fn stop_job(&self, id: u32) {
        self.spawn_rpc("Stop job", move |conn, out| async move {
            conn.client.job_stop(id).await?;
            out.log(format!("job {id} stopped"));
            Ok(())
        });
    }
}

/// Reads and writes one open session in order: queued writes first, then a read per tick.
async fn session_task<T: RpcTransport + 'static>(
    conn: Arc<Conn<T>>,
    out: Emitter,
    id: u32,
    cancel: CancellationToken,
    mut writes: UnboundedReceiver<SessionOp>,
) {
    let mut channel = if lock(&conn.meterpreter_ids).contains(&id) {
        Channel::Meterpreter
    } else {
        Channel::Shell
    };
    let mut parser = AnsiParser::new();
    let mut backoff = Backoff::default();
    let mut tick = interval(SESSION_POLL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            Some(op) = writes.recv() => {
                channel = op.channel;
                let line = with_newline(op.data);
                let wrote = tokio::select! {
                    () = cancel.cancelled() => return,
                    r = async {
                        match channel {
                            Channel::Shell => conn.client.session_shell_write(id, &line).await.map(|_| ()),
                            Channel::Meterpreter => conn.client.session_meterpreter_write(id, &line).await,
                        }
                    } => r,
                };
                if let Err(e) = wrote {
                    let ctx = match channel {
                        Channel::Shell => "Session write",
                        Channel::Meterpreter => "Meterpreter command",
                    };
                    out.rpc_error(ctx, &e);
                }
                continue;
            }
            _ = tick.tick() => {}
        }
        let read = tokio::select! {
            () = cancel.cancelled() => return,
            r = async {
                match channel {
                    Channel::Shell => conn.client.session_shell_read(id, None).await.map(|r| r.data),
                    Channel::Meterpreter => conn.client.session_meterpreter_read(id).await,
                }
            } => r,
        };
        match read {
            Ok(data) => {
                backoff.on_success();
                let spans = parser.feed(&data);
                if !spans.is_empty() {
                    out.emit(Event::SessionOutput { id, spans });
                }
            }
            Err(e) => match backoff.on_failure() {
                Retry::After(nap) => {
                    out.rpc_error(READ_CTX, &e);
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        () = sleep(nap) => {}
                    }
                }
                Retry::GiveUp => {
                    out.error(
                        READ_CTX,
                        format!(
                            "session {id}: {e}; reader stopped after {} consecutive failures",
                            backoff.failures()
                        ),
                    );
                    cancel.cancel();
                    let mut map = lock(&conn.sessions);
                    if map.get(&id).is_some_and(|h| h.cancel.is_cancelled()) {
                        map.remove(&id);
                    }
                    return;
                }
            },
        }
    }
}

async fn status_task<C: Connector>(inner: Arc<Inner<C>>, conn: Arc<Conn<C::Transport>>) {
    let out = inner.out.clone();
    let mut backoff = Backoff::default();
    let mut tick = interval(STATUS_POLL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last: Option<(Vec<Session>, Vec<JobEntry>)> = None;
    loop {
        tokio::select! {
            () = conn.cancel.cancelled() => return,
            _ = tick.tick() => {}
        }
        let fetched = tokio::select! {
            () = conn.cancel.cancelled() => return,
            r = async { Ok((conn.client.session_list().await?, conn.client.job_list().await?)) } => r,
        };
        match fetched {
            Ok((sessions, jobs)) => {
                backoff.on_success();
                publish(&out, &conn, &mut last, sessions, jobs);
            }
            Err(e) => match backoff.on_failure() {
                Retry::After(nap) => {
                    out.rpc_error(CTX, &e);
                    tokio::select! {
                        () = conn.cancel.cancelled() => return,
                        () = sleep(nap) => {}
                    }
                }
                Retry::GiveUp => {
                    let msg = format!(
                        "{e}; connection lost after {} consecutive failures",
                        backoff.failures()
                    );
                    out.error(CTX, msg.clone());
                    inner.connection_lost(&conn, &msg);
                    return;
                }
            },
        }
    }
}

/// Emits `Sessions` / `Jobs` when they changed and `JobFinished` for vanished jobs.
fn publish<T: RpcTransport>(
    out: &Emitter,
    conn: &Conn<T>,
    last: &mut Option<(Vec<Session>, Vec<JobEntry>)>,
    sessions: Vec<Session>,
    jobs: Vec<JobEntry>,
) {
    let (sessions_changed, jobs_changed) = match last.as_ref() {
        None => (true, true),
        Some((s, j)) => (*s != sessions, *j != jobs),
    };
    let ended = last.as_ref().map(|(old_s, old_j)| {
        let map = |l: &[JobEntry]| {
            l.iter()
                .map(|j| (j.id, j.name.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        let ids = |l: &[Session]| l.iter().map(|s| s.id).collect::<Vec<_>>();
        diff_jobs(&map(old_j), &map(&jobs), &ids(old_s), &ids(&sessions))
    });
    if sessions_changed {
        conn.sync_sessions(&sessions);
        out.emit(Event::Sessions(sessions.clone()));
    }
    if jobs_changed {
        out.emit(Event::Jobs(jobs.clone()));
    }
    for j in ended.into_iter().flatten() {
        out.emit(Event::JobFinished {
            id: j.id,
            name: j.name,
            outcome: j.outcome,
        });
    }
    *last = Some((sessions, jobs));
}
