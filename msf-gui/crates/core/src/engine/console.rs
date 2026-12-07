//! Console create/write/destroy and the one reader task per console.

use super::{CleanupGuard, Conn, Connector, ConsoleHandle, Emitter, Inner, lock};
use crate::console::ansi::AnsiParser;
use crate::console::backoff::{Backoff, Retry};
use crate::protocol::Event;
use msf_rpc::RpcTransport;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tokio_util::sync::CancellationToken;

pub(crate) const CONSOLE_POLL: Duration = Duration::from_millis(200);
/// Best-effort destroy when the reader gives up; never blocks the task for long.
const DESTROY_TIMEOUT: Duration = Duration::from_secs(2);

impl<C: Connector> Inner<C> {
    pub(super) fn console_create(&self) {
        self.spawn_rpc("Console create", |conn, out| async move {
            let id = conn.client.console_create().await?.id;
            let (writes, rx) = unbounded_channel();
            let cancel = conn.cancel.child_token();
            let fresh = {
                let mut map = lock(&conn.consoles);
                if map.contains_key(&id) {
                    false
                } else {
                    map.insert(
                        id.clone(),
                        ConsoleHandle {
                            cancel: cancel.clone(),
                            writes,
                        },
                    );
                    true
                }
            };
            if fresh {
                out.emit(Event::ConsoleCreated { id: id.clone() });
                tokio::spawn(console_task(conn, out, id, cancel, rx));
            } else {
                out.error("Console create", format!("console {id} already open"));
            }
            Ok(())
        });
    }

    pub(super) fn console_write(&self, id: String, mut data: String) {
        let Some(conn) = self.require_conn("Console write") else {
            return;
        };
        if !data.ends_with('\n') {
            data.push('\n');
        }
        let sent = lock(&conn.consoles)
            .get(&id)
            .map(|h| h.writes.send(data).is_ok());
        match sent {
            Some(true) => {}
            Some(false) => self
                .out
                .error("Console write", format!("console {id} is closed")),
            None => self
                .out
                .error("Console write", format!("unknown console {id}")),
        }
    }

    pub(super) fn console_destroy(&self, id: String) {
        let Some(conn) = self.require_conn("Console destroy") else {
            return;
        };
        if let Some(h) = lock(&conn.consoles).remove(&id) {
            h.cancel.cancel();
        }
        self.out.emit(Event::ConsoleClosed { id: id.clone() });
        self.spawn_rpc("Console destroy", move |conn, _| async move {
            conn.client.console_destroy(&id).await
        });
    }
}

/// Reads and writes one console in order: queued writes first, then a read per tick.
async fn console_task<T: RpcTransport + 'static>(
    conn: Arc<Conn<T>>,
    out: Emitter,
    id: String,
    cancel: CancellationToken,
    mut writes: UnboundedReceiver<String>,
) {
    const CTX: &str = "Console read";
    let mut parser = AnsiParser::new();
    let mut backoff = Backoff::default();
    let mut tick = interval(CONSOLE_POLL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            Some(data) = writes.recv() => {
                let wrote = tokio::select! {
                    () = cancel.cancelled() => return,
                    r = conn.client.console_write(&id, &data) => r,
                };
                if let Err(e) = wrote {
                    out.rpc_error("Console write", &e);
                }
                continue;
            }
            _ = tick.tick() => {}
        }
        let read = tokio::select! {
            () = cancel.cancelled() => return,
            r = conn.client.console_read(&id) => r,
        };
        match read {
            Ok(r) => {
                backoff.on_success();
                let spans = parser.feed(&r.data);
                if !spans.is_empty() {
                    out.emit(Event::ConsoleData {
                        id: id.clone(),
                        spans,
                    });
                }
            }
            Err(e) => match backoff.on_failure() {
                Retry::After(nap) => {
                    out.rpc_error(CTX, &e);
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        () = sleep(nap) => {}
                    }
                }
                Retry::GiveUp => {
                    out.error(
                        CTX,
                        format!(
                            "console {id}: {e}; reader stopped after {} consecutive failures",
                            backoff.failures()
                        ),
                    );
                    // Still ours (not already destroyed by the user): also free it on the daemon.
                    // The guard makes teardown wait for this destroy before it logs out; once
                    // teardown began, it frees the console itself.
                    let _cleanup = CleanupGuard::enter(&conn.client);
                    let ours =
                        !conn.cancel.is_cancelled() && lock(&conn.consoles).remove(&id).is_some();
                    out.emit(Event::ConsoleClosed { id: id.clone() });
                    if ours {
                        match timeout(DESTROY_TIMEOUT, conn.client.console_destroy(&id)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => out.log(format!("console {id} not destroyed: {e}")),
                            Err(_) => out.log(format!("console {id}: destroy timed out")),
                        }
                    }
                    return;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Repaint;
    use async_trait::async_trait;
    use msf_rpc::testing::{FakeTransport, map};
    use msf_rpc::{MsfClient, RpcError};
    use rmpv::Value;
    use secrecy::SecretString;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    /// Lets the test inspect the calls after the client took ownership of its transport.
    struct Shared(Arc<FakeTransport>);

    #[async_trait]
    impl RpcTransport for Shared {
        async fn call(&self, method: &str, args: &[Value]) -> Result<Value, RpcError> {
            self.0.call(method, args).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reader_giving_up_also_destroys_the_console_on_the_daemon() {
        let fake = Arc::new(FakeTransport::new());
        fake.route(
            "auth.login",
            map([("result", "success".into()), ("token", "TOK".into())]),
        )
        .route(
            "core.version",
            map([
                ("version", "6.4.0".into()),
                ("ruby", "3".into()),
                ("api", "1".into()),
            ]),
        )
        .route("console.destroy", map([("result", "success".into())]));
        // console.read has no route: every read fails until the backoff gives up
        let conn = Arc::new(Conn {
            client: MsfClient::new(
                Shared(fake.clone()),
                "u",
                SecretString::from("p".to_owned()),
            ),
            cancel: CancellationToken::new(),
            status_poller_started: AtomicBool::new(false),
            payloads_requested: AtomicBool::new(false),
            consoles: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            meterpreter_ids: Mutex::new(HashSet::new()),
        });
        let repaint: Repaint = Arc::new(|| {});
        let (out, queue) = Emitter::new(repaint);
        let (writes, rx) = unbounded_channel();
        let cancel = conn.cancel.child_token();
        lock(&conn.consoles).insert(
            "7".into(),
            ConsoleHandle {
                cancel: cancel.clone(),
                writes,
            },
        );
        console_task(conn.clone(), out, "7".into(), cancel, rx).await;

        assert!(lock(&conn.consoles).is_empty());
        let calls = fake.calls();
        let destroys: Vec<_> = calls.iter().filter(|c| c.0 == "console.destroy").collect();
        assert_eq!(destroys.len(), 1, "{calls:?}");
        let events = queue.drain();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::ConsoleClosed { id } if id == "7")),
            "{events:?}"
        );
    }
}
