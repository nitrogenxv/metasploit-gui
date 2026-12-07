//! Scripted in-memory transport for tests (`testing` cargo feature, always on in this crate's tests).

use crate::error::RpcError;
use crate::transport::RpcTransport;
use async_trait::async_trait;
use rmpv::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};

type Reply = Result<Value, RpcError>;

/// Replies come first from the FIFO queue, then from per-method routes, else a transport error.
#[derive(Default)]
pub struct FakeTransport {
    queue: Mutex<VecDeque<Reply>>,
    routes: Mutex<HashMap<String, Value>>,
    calls: Mutex<Vec<(String, Vec<Value>)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl FakeTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue one successful reply.
    pub fn push_ok(&self, v: Value) -> &Self {
        lock(&self.queue).push_back(Ok(v));
        self
    }

    /// Queue one error reply.
    pub fn push_err(&self, e: RpcError) -> &Self {
        lock(&self.queue).push_back(Err(e));
        self
    }

    /// Queue a server error map as the daemon sends it.
    pub fn push_server_error(&self, message: &str) -> &Self {
        self.push_ok(map([
            ("error", Value::Boolean(true)),
            ("error_class", "Msf::RPC::Exception".into()),
            ("error_message", message.into()),
        ]))
    }

    /// Persistent reply for every call of `method` once the queue is empty.
    pub fn route(&self, method: &str, v: Value) -> &Self {
        lock(&self.routes).insert(method.to_owned(), v);
        self
    }

    /// Every `(method, args)` seen so far.
    pub fn calls(&self) -> Vec<(String, Vec<Value>)> {
        lock(&self.calls).clone()
    }
}

#[async_trait]
impl RpcTransport for FakeTransport {
    async fn call(&self, method: &str, args: &[Value]) -> Reply {
        // Yield like real I/O so concurrent callers interleave in tests.
        tokio::task::yield_now().await;
        lock(&self.calls).push((method.to_owned(), args.to_vec()));
        if let Some(r) = lock(&self.queue).pop_front() {
            return r;
        }
        lock(&self.routes)
            .get(method)
            .cloned()
            .ok_or_else(|| RpcError::transport(method, "FakeTransport: no reply scripted"))
    }
}

/// Build a msgpack map with str keys.
pub fn map<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::from(k), v))
            .collect(),
    )
}
