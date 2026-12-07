//! Connect (cancelable, with timeout), disconnect and connection-loss handling.

use super::{CleanupGuard, Conn, Connector, Emitter, Inner, lock};
use crate::protocol::{ConnectParams, Event, UserError};
use msf_rpc::{MsfClient, RpcTransport};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Whole connect attempt: login, version and database probe. Timing out or cancelling drops the
/// request in flight, so a token the daemon issued but we never saw cannot be logged out
/// (inherent; msfrpcd expires idle tokens).
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);
/// Logout of a connect attempt that did not become a connection.
const ABORT_LOGOUT_TIMEOUT: Duration = Duration::from_secs(2);
/// Per console destroy, and the wait for in-flight cleanups, before logging out.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);
const CLEANUP_POLL: Duration = Duration::from_millis(20);
const CTX: &str = "Connect";

/// Server version, database present.
type Probed = (String, bool);

impl<C: Connector> Inner<C> {
    pub(super) fn connect(self: &Arc<Self>, params: ConnectParams) {
        // Cancel the previous attempt first: from here on it can no longer install a connection
        // (`finish_connect` checks its token under the same lock), so nothing slips in between
        // the swap and `drop_connection`.
        let token = CancellationToken::new();
        if let Some(old) = lock(&self.connecting).replace(token.clone()) {
            old.cancel();
        }
        self.drop_connection("reconnecting");
        let inner = self.clone();
        self.rt.spawn(async move {
            let conn = match inner.new_conn(&params) {
                Ok(c) => c,
                Err(e) => {
                    inner.finish_connect(&token, None, Err(UserError::rpc(CTX, &e)));
                    return;
                }
            };
            let attempt = tokio::time::timeout(CONNECT_TIMEOUT, probe(&conn.client));
            let result = tokio::select! {
                biased;
                () = token.cancelled() => Err(UserError::new(CTX, "cancelled")),
                r = attempt => match r {
                    Ok(Ok(v)) => Ok(v),
                    Ok(Err(e)) => Err(UserError::rpc(CTX, &e)),
                    Err(_) => Err(UserError::new(
                        CTX,
                        format!("timed out after {} s", CONNECT_TIMEOUT.as_secs()),
                    )),
                },
            };
            inner.finish_connect(&token, Some(conn), result);
        });
    }

    fn new_conn(
        &self,
        params: &ConnectParams,
    ) -> Result<Arc<Conn<C::Transport>>, msf_rpc::RpcError> {
        Ok(Arc::new(Conn {
            client: self.connector.connect(params)?,
            cancel: CancellationToken::new(),
            status_poller_started: AtomicBool::new(false),
            payloads_requested: AtomicBool::new(false),
            consoles: std::sync::Mutex::new(HashMap::new()),
            sessions: std::sync::Mutex::new(HashMap::new()),
            meterpreter_ids: std::sync::Mutex::new(HashSet::new()),
        }))
    }

    /// Installs `conn` on success. Otherwise (failed, timed out, cancelled) the token it may
    /// already hold is released with a best-effort background logout.
    fn finish_connect(
        self: &Arc<Self>,
        token: &CancellationToken,
        conn: Option<Arc<Conn<C::Transport>>>,
        result: Result<Probed, UserError>,
    ) {
        // Held while installing so a concurrent cancel either wins or finds nothing to cancel.
        let mut slot = lock(&self.connecting);
        let result = if token.is_cancelled() {
            Err(UserError::new(CTX, "cancelled"))
        } else {
            result
        };
        match (result, conn) {
            (Ok((version, has_db)), Some(conn)) => {
                *slot = None;
                let old = lock(&self.conn).replace(conn.clone());
                drop(slot);
                // Defensive: never leave a displaced connection without cancel and logout.
                if let Some(old) = old {
                    self.teardown(old, "replaced by a new connection");
                }
                self.out.emit(Event::Connected { version, has_db });
                self.start_status_poller(&conn);
            }
            (result, conn) => {
                // Cancelled while a newer attempt owns the slot: that attempt reports instead.
                let superseded = token.is_cancelled() && slot.is_some();
                if !token.is_cancelled() {
                    *slot = None;
                }
                drop(slot);
                if let Some(conn) = conn {
                    self.rt.spawn(async move {
                        // Nothing to report: the connect already failed or was cancelled.
                        let _ =
                            tokio::time::timeout(ABORT_LOGOUT_TIMEOUT, conn.client.logout()).await;
                    });
                }
                if superseded {
                    return;
                }
                let e = result
                    .err()
                    .unwrap_or_else(|| UserError::new(CTX, "failed"));
                self.out.emit(Event::ConnectFailed(e));
            }
        }
    }

    pub(super) fn cancel_connect(&self) {
        if let Some(t) = lock(&self.connecting).take() {
            t.cancel();
        }
    }

    pub(super) fn disconnect(&self, reason: &str) {
        self.cancel_connect();
        self.drop_connection(reason);
    }

    /// Stops everything of the live connection, if any, and announces `Disconnected`.
    fn drop_connection(&self, reason: &str) {
        let taken = lock(&self.conn).take();
        if let Some(conn) = taken {
            self.teardown(conn, reason);
        }
    }

    /// Final cleanup when the command loop ends.
    pub(super) fn shutdown(&self) {
        self.cancel_connect();
        self.drop_connection("engine stopped");
    }

    /// Cancels all tasks of `conn`, announces `Disconnected`, then in the background frees
    /// its consoles on the daemon and only afterwards logs out (cleanup needs the token).
    /// `LoggedOut` follows once the logout finished or timed out.
    fn teardown(&self, conn: Arc<Conn<C::Transport>>, reason: &str) {
        conn.cancel.cancel();
        self.out.emit(Event::Disconnected {
            reason: reason.to_owned(),
        });
        let out = self.out.clone();
        self.rt.spawn(async move {
            release_consoles(&conn, &out).await;
            match tokio::time::timeout(LOGOUT_TIMEOUT, conn.client.logout()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => out.log(format!("logout failed: {e}")),
                Err(_) => out.log("logout timed out"),
            }
            out.emit(Event::LoggedOut);
        });
    }

    /// A poller gave up: if `conn` is still the live connection, tear it down.
    pub(super) fn connection_lost(&self, conn: &Arc<Conn<C::Transport>>, reason: &str) {
        let mut slot = lock(&self.conn);
        if slot.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            let taken = slot.take();
            drop(slot);
            if let Some(c) = taken {
                self.teardown(c, reason);
            }
        }
    }
}

async fn probe<T: RpcTransport>(client: &MsfClient<T>) -> Result<Probed, msf_rpc::RpcError> {
    client.login().await?;
    let version = client.core_version().await?.version;
    // Any failure here (no database plugin, server error) just means "no database".
    let has_db = client.db_workspaces().await.is_ok();
    Ok((version, has_db))
}

/// Best effort, bounded by [`CLEANUP_TIMEOUT`]: destroys the user's consoles in parallel and
/// waits for tasks that are destroying their own (temporary scan consoles, a reader that gave up).
async fn release_consoles<T: RpcTransport + 'static>(conn: &Arc<Conn<T>>, out: &Emitter) {
    let ids: Vec<String> = lock(&conn.consoles)
        .drain()
        .map(|(id, h)| {
            h.cancel.cancel();
            id
        })
        .collect();
    let mut destroys = JoinSet::new();
    for id in ids {
        let (conn, out) = (conn.clone(), out.clone());
        destroys.spawn(async move {
            match tokio::time::timeout(CLEANUP_TIMEOUT, conn.client.console_destroy(&id)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => out.log(format!("console {id} not destroyed: {e}")),
                Err(_) => out.log(format!("console {id}: destroy timed out")),
            }
        });
    }
    let in_flight = async {
        while CleanupGuard::pending(&conn.client) {
            tokio::time::sleep(CLEANUP_POLL).await;
        }
    };
    let _ = tokio::join!(
        tokio::time::timeout(CLEANUP_TIMEOUT + CLEANUP_POLL, in_flight),
        async { while destroys.join_next().await.is_some() {} }
    );
}
