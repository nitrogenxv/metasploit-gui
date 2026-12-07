//! Typed client with token handling and one-shot re-authentication.

use crate::codec::{as_text, check_error, map_get, normalize};
use crate::error::{RpcError, clip};
use crate::transport::RpcTransport;
use crate::types::*;
use rmpv::Value;
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::Mutex;
use tokio::sync::Mutex as AsyncMutex;

/// Option value sent in `module.execute` / `module.check`.
#[derive(Debug, Clone, PartialEq)]
pub enum OptValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

impl From<&str> for OptValue {
    fn from(s: &str) -> Self {
        Self::Str(s.to_owned())
    }
}
impl From<String> for OptValue {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}
impl From<i64> for OptValue {
    fn from(i: i64) -> Self {
        Self::Int(i)
    }
}
impl From<bool> for OptValue {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

/// Module options by name.
pub type ModuleOpts = BTreeMap<String, OptValue>;

fn opts_value(opts: &ModuleOpts) -> Value {
    Value::Map(
        opts.iter()
            .map(|(k, v)| {
                let v = match v {
                    OptValue::Str(s) => Value::from(s.as_str()),
                    OptValue::Int(i) => Value::from(*i),
                    OptValue::Bool(b) => Value::from(*b),
                };
                (Value::from(k.as_str()), v)
            })
            .collect(),
    )
}

/// RPC client. Logs in lazily; on "Invalid Authentication Token" it logs in once and retries once.
///
/// After [`MsfClient::logout`] the client is *closed*: every call fails with
/// [`RpcError::Cancelled`] and never logs in again behind the caller's back (late cleanup calls
/// must not resurrect a token nobody will log out). An explicit [`MsfClient::login`] reopens it.
pub struct MsfClient<T: RpcTransport> {
    tx: T,
    user: String,
    password: SecretString,
    token: Mutex<TokenState>,
    /// Serialises logins so concurrent callers with an expired token log in once.
    login_gate: AsyncMutex<()>,
}

/// Current token plus a counter bumped on every change, so a caller whose token was already
/// replaced by someone else does not throw the fresh one away.
struct TokenState {
    generation: u64,
    /// Set by `logout()`, cleared only by an explicit `login()`; while set, `authed()` refuses.
    closed: bool,
    token: Option<SecretString>,
}

impl<T: RpcTransport> std::fmt::Debug for MsfClient<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MsfClient")
            .field("user", &self.user)
            .field("password", &"[REDACTED]")
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn decode<D: DeserializeOwned>(method: &str, v: Value) -> Result<D, RpcError> {
    rmpv::ext::from_value(normalize(v)).map_err(|e| RpcError::decode(method, e))
}

/// Entries of a list that is either a bare array or a map holding it under `key`.
fn list_of<D: DeserializeOwned>(method: &str, v: Value, key: &str) -> Result<Vec<D>, RpcError> {
    let items = match v {
        Value::Map(mut m) => match m
            .iter()
            .position(|(k, _)| as_text(k).as_deref() == Some(key))
        {
            Some(i) => m.swap_remove(i).1,
            None => Value::Map(m),
        },
        other => other,
    };
    match normalize(items) {
        Value::Array(a) => a
            .into_iter()
            .map(|e| rmpv::ext::from_value(e).map_err(|e| RpcError::decode(method, e)))
            .collect(),
        Value::Nil => Ok(Vec::new()),
        other => Err(RpcError::decode(
            method,
            format!("expected array for `{key}`, got {other}"),
        )),
    }
}

fn entries(method: &str, v: Value) -> Result<Vec<(String, Value)>, RpcError> {
    match normalize(v) {
        Value::Map(m) => Ok(m
            .into_iter()
            .map(|(k, v)| (as_text(&k).unwrap_or_default(), v))
            .collect()),
        Value::Nil => Ok(Vec::new()),
        other => Err(RpcError::decode(
            method,
            format!("expected map, got {other}"),
        )),
    }
}

fn parse_id(method: &str, key: &str) -> Result<u32, RpcError> {
    key.trim()
        .parse()
        .map_err(|_| RpcError::decode(method, format!("non-numeric id `{key}`")))
}

fn expect_success(method: &str, v: &Value) -> Result<(), RpcError> {
    match map_get(v, "result").and_then(as_text).as_deref() {
        Some("success") => Ok(()),
        other => Err(RpcError::Server {
            method: method.to_owned(),
            class: "UnexpectedResult".into(),
            message: clip(&format!("result was {other:?}, expected \"success\"")),
        }),
    }
}

impl<T: RpcTransport> MsfClient<T> {
    pub fn new(transport: T, user: impl Into<String>, password: SecretString) -> Self {
        Self {
            tx: transport,
            user: user.into(),
            password,
            token: Mutex::new(TokenState {
                generation: 0,
                closed: false,
                token: None,
            }),
            login_gate: AsyncMutex::new(()),
        }
    }

    /// The underlying transport (useful for test inspection).
    pub fn transport(&self) -> &T {
        &self.tx
    }

    fn state(&self) -> std::sync::MutexGuard<'_, TokenState> {
        self.token.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Generation and a copy of the current token.
    fn snapshot(&self) -> (u64, Option<SecretString>) {
        let s = self.state();
        let t = s
            .token
            .as_ref()
            .map(|t| SecretString::from(t.expose_secret().to_owned()));
        (s.generation, t)
    }

    fn token(&self) -> Option<SecretString> {
        self.snapshot().1
    }

    fn set_token(&self, t: Option<SecretString>) {
        let mut s = self.state();
        s.generation = s.generation.wrapping_add(1);
        s.token = t;
    }

    /// Drop the token, but only if it is still the one (`seen`) that the caller used.
    fn invalidate(&self, seen: u64) {
        let mut s = self.state();
        if s.generation == seen {
            s.generation = s.generation.wrapping_add(1);
            s.token = None;
        }
    }

    /// `auth.login`; stores the token and reopens a client closed by `logout()`.
    /// Errors: `AuthFailed` if rejected (a closed client stays closed then).
    ///
    /// Secret hygiene: the token and password held by this client are `SecretString`s, but the
    /// request body, the HTTP buffers and the decoded `rmpv::Value`s that carry them on the way
    /// out and back are plain transient `Vec`/`Bytes`/`Value`s and are not zeroized (accepted
    /// limitation).
    pub async fn login(&self) -> Result<(), RpcError> {
        let _gate = self.login_gate.lock().await;
        self.do_login().await?;
        self.state().closed = false;
        Ok(())
    }

    /// Login without taking the gate (callers hold it).
    async fn do_login(&self) -> Result<(), RpcError> {
        const M: &str = "auth.login";
        let args = [
            Value::from(self.user.as_str()),
            Value::from(self.password.expose_secret()),
        ];
        let reply = self.tx.call(M, &args).await?;
        check_error(M, &reply)?;
        let token = map_get(&reply, "token").and_then(as_text);
        match (expect_success(M, &reply), token) {
            (Ok(()), Some(t)) if !t.is_empty() => {
                self.set_token(Some(SecretString::from(t)));
                Ok(())
            }
            _ => Err(RpcError::AuthFailed),
        }
    }

    /// `auth.logout` for the current token (best effort; the local token is always cleared) and
    /// closes the client: later calls fail with [`RpcError::Cancelled`] until `login()`.
    ///
    /// Takes the login gate, so a login already in flight finishes first and its token is the one
    /// logged out here; a login that starts later sees the closed flag and refuses.
    ///
    /// The closed flag is also set before waiting for the gate, so a caller that gives up on
    /// this future (timeout) while a slow login holds the gate still leaves the client closed.
    pub async fn logout(&self) -> Result<(), RpcError> {
        const M: &str = "auth.logout";
        self.state().closed = true;
        let tok = {
            let _gate = self.login_gate.lock().await;
            let tok = self.token();
            self.state().closed = true;
            self.set_token(None);
            tok
        };
        let Some(tok) = tok else {
            return Ok(());
        };
        let t = Value::from(tok.expose_secret());
        let reply = self.tx.call(M, &[t.clone(), t]).await?;
        check_error(M, &reply)?;
        expect_success(M, &reply)
    }

    /// True once a token is held.
    pub fn is_logged_in(&self) -> bool {
        self.token().is_some()
    }

    /// The current token (with its generation), logging in first if there is none.
    /// Concurrent callers share one login: the gate is held and the token re-checked under it.
    async fn authed(&self, method: &str) -> Result<(u64, SecretString), RpcError> {
        let closed = || RpcError::Cancelled {
            method: method.to_owned(),
        };
        if self.state().closed {
            return Err(closed());
        }
        if let (g, Some(t)) = self.snapshot() {
            return Ok((g, t));
        }
        let _gate = self.login_gate.lock().await;
        // Re-check under the gate: logout() may have run while we waited.
        if self.state().closed {
            return Err(closed());
        }
        if let (g, Some(t)) = self.snapshot() {
            return Ok((g, t));
        }
        self.do_login().await?;
        match self.snapshot() {
            (g, Some(t)) => Ok((g, t)),
            (_, None) => Err(RpcError::AuthFailed),
        }
    }

    async fn send(
        &self,
        method: &str,
        args: &[Value],
        tok: &SecretString,
    ) -> Result<Value, RpcError> {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push(Value::from(tok.expose_secret()));
        full.extend_from_slice(args);
        let reply = self.tx.call(method, &full).await?;
        check_error(method, &reply)?;
        Ok(reply)
    }

    /// Authenticated call with the single re-auth retry (single-flight across concurrent callers).
    async fn call(&self, method: &str, args: Vec<Value>) -> Result<Value, RpcError> {
        let (seen, tok) = self.authed(method).await?;
        match self.send(method, &args, &tok).await {
            Err(RpcError::InvalidToken { .. }) => {
                self.invalidate(seen);
                let (_, tok) = self.authed(method).await?;
                self.send(method, &args, &tok).await
            }
            other => other,
        }
    }

    async fn typed<D: DeserializeOwned>(
        &self,
        method: &str,
        args: Vec<Value>,
    ) -> Result<D, RpcError> {
        decode(method, self.call(method, args).await?)
    }

    async fn success(&self, method: &str, args: Vec<Value>) -> Result<(), RpcError> {
        expect_success(method, &self.call(method, args).await?)
    }

    // ---- core / db ----

    pub async fn core_version(&self) -> Result<CoreVersion, RpcError> {
        self.typed("core.version", vec![]).await
    }

    pub async fn db_status(&self) -> Result<DbStatus, RpcError> {
        self.typed("db.status", vec![]).await
    }

    pub async fn db_workspaces(&self) -> Result<Vec<Workspace>, RpcError> {
        let m = "db.workspaces";
        list_of(m, self.call(m, vec![]).await?, "workspaces")
    }

    async fn db_list<D: DeserializeOwned>(
        &self,
        method: &str,
        key: &str,
        workspace: &str,
    ) -> Result<Vec<D>, RpcError> {
        let arg = Value::Map(vec![(Value::from("workspace"), Value::from(workspace))]);
        list_of(method, self.call(method, vec![arg]).await?, key)
    }

    pub async fn db_hosts(&self, workspace: &str) -> Result<Vec<Host>, RpcError> {
        self.db_list("db.hosts", "hosts", workspace).await
    }

    pub async fn db_services(&self, workspace: &str) -> Result<Vec<Service>, RpcError> {
        self.db_list("db.services", "services", workspace).await
    }

    pub async fn db_vulns(&self, workspace: &str) -> Result<Vec<Vuln>, RpcError> {
        self.db_list("db.vulns", "vulns", workspace).await
    }

    pub async fn db_loots(&self, workspace: &str) -> Result<Vec<Loot>, RpcError> {
        self.db_list("db.loots", "loots", workspace).await
    }

    // ---- modules ----

    /// Module names of one type (without type prefix).
    pub async fn module_list(&self, kind: ModuleType) -> Result<Vec<String>, RpcError> {
        let m = kind.list_method();
        list_of(m, self.call(m, vec![]).await?, "modules")
    }

    pub async fn module_search(&self, query: &str) -> Result<Vec<ModuleSearchHit>, RpcError> {
        let m = "module.search";
        list_of(m, self.call(m, vec![Value::from(query)]).await?, "modules")
    }

    pub async fn module_info(&self, kind: ModuleType, name: &str) -> Result<ModuleInfo, RpcError> {
        self.typed("module.info", vec![kind.as_str().into(), name.into()])
            .await
    }

    /// Options in wire order.
    pub async fn module_options(
        &self,
        kind: ModuleType,
        name: &str,
    ) -> Result<Vec<ModuleOption>, RpcError> {
        let m = "module.options";
        let reply = self
            .call(m, vec![kind.as_str().into(), name.into()])
            .await?;
        entries(m, reply)?
            .into_iter()
            .map(|(name, v)| {
                let mut o: ModuleOption =
                    rmpv::ext::from_value(v).map_err(|e| RpcError::decode(m, e))?;
                o.name = name;
                Ok(o)
            })
            .collect()
    }

    pub async fn module_compatible_payloads(&self, exploit: &str) -> Result<Vec<String>, RpcError> {
        let m = "module.compatible_payloads";
        list_of(m, self.call(m, vec![exploit.into()]).await?, "payloads")
    }

    async fn run_module(
        &self,
        method: &str,
        kind: ModuleType,
        name: &str,
        opts: &ModuleOpts,
    ) -> Result<ExecuteResult, RpcError> {
        let args = vec![kind.as_str().into(), name.into(), opts_value(opts)];
        let reply = self.call(method, args).await?;
        let payload = match map_get(&reply, "payload") {
            Some(Value::Binary(b)) => Some(b.clone()),
            Some(v) => as_text(v).map(String::into_bytes),
            None => None,
        };
        let job_id = map_get(&reply, "job_id").and_then(|v| match v {
            Value::Integer(i) => i.as_i64(),
            other => as_text(other).and_then(|s| s.trim().parse().ok()),
        });
        let uuid = map_get(&reply, "uuid")
            .and_then(as_text)
            .unwrap_or_default();
        Ok(ExecuteResult {
            job_id,
            uuid,
            payload,
        })
    }

    /// `module.execute`; for payload generation the bytes land in `ExecuteResult::payload`.
    pub async fn module_execute(
        &self,
        kind: ModuleType,
        name: &str,
        opts: &ModuleOpts,
    ) -> Result<ExecuteResult, RpcError> {
        self.run_module("module.execute", kind, name, opts).await
    }

    /// `module.check`; the verdict is read from the job / console output.
    pub async fn module_check(
        &self,
        kind: ModuleType,
        name: &str,
        opts: &ModuleOpts,
    ) -> Result<ExecuteResult, RpcError> {
        self.run_module("module.check", kind, name, opts).await
    }

    // ---- consoles ----

    pub async fn console_create(&self) -> Result<Console, RpcError> {
        self.typed("console.create", vec![]).await
    }

    pub async fn console_list(&self) -> Result<Vec<Console>, RpcError> {
        let m = "console.list";
        list_of(m, self.call(m, vec![]).await?, "consoles")
    }

    /// New output since the previous read (may contain ANSI escapes).
    pub async fn console_read(&self, id: &str) -> Result<ConsoleRead, RpcError> {
        self.typed("console.read", vec![id.into()]).await
    }

    /// `data` must end with a newline to run a command. Returns bytes written.
    pub async fn console_write(&self, id: &str, data: &str) -> Result<i64, RpcError> {
        let m = "console.write";
        let v = self.call(m, vec![id.into(), data.into()]).await?;
        Ok(decode::<WroteCount>(m, v)?.wrote)
    }

    pub async fn console_destroy(&self, id: &str) -> Result<(), RpcError> {
        self.success("console.destroy", vec![id.into()]).await
    }

    // ---- sessions ----

    pub async fn session_list(&self) -> Result<Vec<Session>, RpcError> {
        let m = "session.list";
        let reply = self.call(m, vec![]).await?;
        entries(m, reply)?
            .into_iter()
            .map(|(key, v)| {
                let mut s: Session =
                    rmpv::ext::from_value(v).map_err(|e| RpcError::decode(m, e))?;
                s.id = parse_id(m, &key)?;
                Ok(s)
            })
            .collect()
    }

    /// `ptr` is the `seq` returned by the previous read, to fetch only newer data.
    pub async fn session_shell_read(
        &self,
        id: u32,
        ptr: Option<i64>,
    ) -> Result<ShellRead, RpcError> {
        let mut args = vec![Value::from(id)];
        args.extend(ptr.map(Value::from));
        self.typed("session.shell_read", args).await
    }

    /// Returns the number of bytes written.
    pub async fn session_shell_write(&self, id: u32, data: &str) -> Result<i64, RpcError> {
        let m = "session.shell_write";
        let v = self.call(m, vec![id.into(), data.into()]).await?;
        Ok(decode::<WriteCount>(m, v)?.write_count)
    }

    pub async fn session_meterpreter_write(&self, id: u32, data: &str) -> Result<(), RpcError> {
        self.success("session.meterpreter_write", vec![id.into(), data.into()])
            .await
    }

    pub async fn session_meterpreter_read(&self, id: u32) -> Result<String, RpcError> {
        let m = "session.meterpreter_read";
        let v = self.call(m, vec![id.into()]).await?;
        Ok(decode::<DataOnly>(m, v)?.data)
    }

    pub async fn session_meterpreter_run_single(&self, id: u32, cmd: &str) -> Result<(), RpcError> {
        self.success(
            "session.meterpreter_run_single",
            vec![id.into(), cmd.into()],
        )
        .await
    }

    pub async fn session_stop(&self, id: u32) -> Result<(), RpcError> {
        self.success("session.stop", vec![id.into()]).await
    }

    // ---- jobs ----

    pub async fn job_list(&self) -> Result<Vec<JobEntry>, RpcError> {
        let m = "job.list";
        let reply = self.call(m, vec![]).await?;
        entries(m, reply)?
            .into_iter()
            .map(|(key, v)| {
                Ok(JobEntry {
                    id: parse_id(m, &key)?,
                    name: as_text(&v).unwrap_or_default(),
                })
            })
            .collect()
    }

    pub async fn job_info(&self, id: u32) -> Result<JobInfo, RpcError> {
        self.typed("job.info", vec![id.into()]).await
    }

    pub async fn job_stop(&self, id: u32) -> Result<(), RpcError> {
        self.success("job.stop", vec![id.into()]).await
    }
}

#[derive(serde::Deserialize, Default)]
struct WroteCount {
    #[serde(default, deserialize_with = "crate::types::lenient::i")]
    wrote: i64,
}

#[derive(serde::Deserialize, Default)]
struct WriteCount {
    #[serde(default, deserialize_with = "crate::types::lenient::i")]
    write_count: i64,
}

#[derive(serde::Deserialize, Default)]
struct DataOnly {
    #[serde(default, deserialize_with = "crate::types::lenient::s")]
    data: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeTransport, map};

    fn client(t: FakeTransport) -> MsfClient<FakeTransport> {
        MsfClient::new(t, "msf", SecretString::from("hunter2-secret".to_owned()))
    }

    fn login_ok(tok: &str) -> Value {
        map([("result", "success".into()), ("token", tok.into())])
    }

    fn bin(s: &str) -> Value {
        Value::Binary(s.as_bytes().to_vec())
    }

    #[tokio::test]
    async fn reauth_once_then_retry() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T1"))
            .push_server_error("Invalid Authentication Token")
            .push_ok(login_ok("T2"))
            .push_ok(map([
                ("version", "6.4".into()),
                ("ruby", "3.3".into()),
                ("api", "1.0".into()),
            ]));
        let c = client(t);
        let v = c.core_version().await.unwrap();
        assert_eq!(v.version, "6.4");
        let calls = c.transport().calls();
        let names: Vec<_> = calls.iter().map(|(m, _)| m.as_str()).collect();
        assert_eq!(
            names,
            ["auth.login", "core.version", "auth.login", "core.version"]
        );
        assert_eq!(calls[1].1[0], Value::from("T1"));
        assert_eq!(calls[3].1[0], Value::from("T2"));
    }

    #[tokio::test]
    async fn reauth_gives_up_after_one_retry() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T1"))
            .push_server_error("Invalid Authentication Token")
            .push_ok(login_ok("T2"))
            .push_server_error("Invalid Authentication Token");
        let c = client(t);
        let e = c.core_version().await.unwrap_err();
        assert!(matches!(e, RpcError::InvalidToken { ref method } if method == "core.version"));
        assert_eq!(c.transport().calls().len(), 4);
    }

    #[tokio::test]
    async fn login_failure_is_auth_failed_and_not_leaky() {
        let t = FakeTransport::new();
        t.push_server_error("Login Failed");
        let c = client(t);
        let e = c.login().await.unwrap_err();
        assert!(matches!(e, RpcError::AuthFailed));
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("hunter2"));
    }

    #[tokio::test]
    async fn other_server_errors_surface_with_method() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T")).push_server_error("boom");
        let c = client(t);
        let e = c.db_status().await.unwrap_err();
        assert!(
            matches!(e, RpcError::Server { ref method, ref message, .. } if method == "db.status" && message == "boom")
        );
        assert_eq!(
            c.transport().calls().len(),
            2,
            "no retry for non-token errors"
        );
    }

    #[tokio::test]
    async fn logout_sends_token_twice_and_clears() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T"))
            .push_ok(map([("result", "success".into())]));
        let c = client(t);
        c.login().await.unwrap();
        assert!(c.is_logged_in());
        c.logout().await.unwrap();
        assert!(!c.is_logged_in());
        let calls = c.transport().calls();
        assert_eq!(calls[1].0, "auth.logout");
        assert_eq!(calls[1].1, vec![Value::from("T"), Value::from("T")]);
    }

    #[tokio::test]
    async fn closed_client_refuses_calls_without_logging_in() {
        let t = FakeTransport::new();
        t.route("auth.login", login_ok("T"))
            .route("auth.logout", map([("result", "success".into())]))
            .route("console.destroy", map([("result", "success".into())]));
        let c = client(t);
        c.login().await.unwrap();
        c.logout().await.unwrap();
        let before = c.transport().calls().len();
        let e = c.console_destroy("0").await.unwrap_err();
        assert!(matches!(e, RpcError::Cancelled { ref method } if method == "console.destroy"));
        assert!(!c.is_logged_in());
        assert_eq!(c.transport().calls().len(), before, "no wire traffic");
        // a client that never logged in is closed by logout too
        let fresh = client(FakeTransport::new());
        fresh.logout().await.unwrap();
        assert!(matches!(
            fresh.core_version().await,
            Err(RpcError::Cancelled { .. })
        ));
        assert!(fresh.transport().calls().is_empty());
        // explicit login reopens
        c.login().await.unwrap();
        c.console_destroy("0").await.unwrap();
        assert!(c.is_logged_in());
    }

    #[tokio::test]
    async fn logout_racing_inflight_login_leaves_no_token() {
        let t = FakeTransport::new();
        t.route("auth.login", login_ok("T"))
            .route("auth.logout", map([("result", "success".into())]))
            .route("core.version", map([("version", "6.4".into())]));
        let c = std::sync::Arc::new(client(t));
        let caller = {
            let c = c.clone();
            tokio::spawn(async move { c.core_version().await })
        };
        tokio::task::yield_now().await; // the caller now holds the gate, login in flight
        c.logout().await.unwrap();
        assert!(!c.is_logged_in());
        let _ = caller.await.unwrap(); // Ok or Cancelled, never a stray live token
        assert!(!c.is_logged_in());
        let calls = c.transport().calls();
        let logins = calls.iter().filter(|(m, _)| m == "auth.login").count();
        let logouts: Vec<_> = calls.iter().filter(|(m, _)| m == "auth.logout").collect();
        assert_eq!(logins, 1);
        assert_eq!(
            logouts.len(),
            1,
            "the token the login produced was logged out"
        );
        assert_eq!(logouts[0].1, vec![Value::from("T"), Value::from("T")]);
    }

    /// `FakeTransport` whose `auth.login` blocks until the gate is opened.
    struct SlowLogin {
        inner: FakeTransport,
        open: std::sync::Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl RpcTransport for SlowLogin {
        async fn call(&self, method: &str, args: &[Value]) -> Result<Value, RpcError> {
            if method == "auth.login" {
                self.open.notified().await;
            }
            self.inner.call(method, args).await
        }
    }

    #[tokio::test]
    async fn logout_timing_out_behind_a_slow_login_still_closes_the_client() {
        let open = std::sync::Arc::new(tokio::sync::Notify::new());
        let inner = FakeTransport::new();
        inner
            .route("auth.login", login_ok("T"))
            .route("core.version", map([("version", "6.4".into())]));
        let c = std::sync::Arc::new(MsfClient::new(
            SlowLogin {
                inner,
                open: open.clone(),
            },
            "msf",
            SecretString::from("hunter2-secret".to_owned()),
        ));
        // A cleanup-style caller holds the login gate in a slow re-login.
        let caller = {
            let c = c.clone();
            tokio::spawn(async move { c.core_version().await })
        };
        tokio::task::yield_now().await;
        let r = tokio::time::timeout(std::time::Duration::from_millis(50), c.logout()).await;
        assert!(r.is_err(), "logout is stuck behind the gate");
        let e = c.console_destroy("0").await.unwrap_err();
        assert!(matches!(e, RpcError::Cancelled { .. }), "{e:?}");
        open.notify_one();
        let _ = caller.await;
    }

    fn login_count(c: &MsfClient<FakeTransport>) -> usize {
        c.transport()
            .calls()
            .iter()
            .filter(|(m, _)| m == "auth.login")
            .count()
    }

    #[tokio::test]
    async fn concurrent_first_calls_log_in_once() {
        let t = FakeTransport::new();
        t.route("auth.login", login_ok("T1"))
            .route("core.version", map([("version", "6.4".into())]));
        let c = std::sync::Arc::new(client(t));
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let c = c.clone();
                tokio::spawn(async move { c.core_version().await })
            })
            .collect();
        for h in tasks {
            assert!(h.await.unwrap().is_ok());
        }
        assert_eq!(login_count(&c), 1);
    }

    #[tokio::test]
    async fn concurrent_expired_token_relogs_in_once() {
        let t = FakeTransport::new();
        t.route("auth.login", login_ok("T1"))
            .route("core.version", map([("version", "6.4".into())]));
        let c = std::sync::Arc::new(client(t));
        c.login().await.unwrap();
        for _ in 0..8 {
            c.transport()
                .push_server_error("Invalid Authentication Token");
        }
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let c = c.clone();
                tokio::spawn(async move { c.core_version().await })
            })
            .collect();
        for h in tasks {
            assert!(h.await.unwrap().is_ok());
        }
        assert_eq!(login_count(&c), 2, "initial login + exactly one re-login");
    }

    #[tokio::test]
    async fn decode_error_truncates_server_text() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T"))
            .push_ok(map([("modules", "x".repeat(100_000).into())]));
        let c = client(t);
        let e = c.module_list(ModuleType::Exploit).await.unwrap_err();
        let shown = e.to_string();
        assert!(matches!(e, RpcError::Decode { .. }));
        assert!(shown.len() < 1300 && shown.contains("truncated"), "{shown}");
    }

    #[test]
    fn debug_is_redacted() {
        let c = client(FakeTransport::new());
        c.set_token(Some(SecretString::from("tok-abc123".to_owned())));
        let s = format!("{c:?} {:?}", c.password);
        assert!(!s.contains("hunter2") && !s.contains("tok-abc123"), "{s}");
        assert!(s.contains("REDACTED"));
    }

    #[tokio::test]
    async fn bin_keys_values_and_bare_arrays_decode() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T"));
        // module.search as bare array with bin keys and values
        t.push_ok(Value::Array(vec![Value::Map(vec![
            (bin("type"), bin("exploit")),
            (bin("name"), bin("ms17_010")),
            (bin("fullname"), bin("exploit/windows/smb/ms17_010")),
            (bin("rank"), bin("average")),
            (bin("disclosuredate"), bin("2017-03-14")),
            (bin("extra"), Value::from(1)),
        ])]));
        // wrapped form
        t.push_ok(map([(
            "modules",
            Value::Array(vec![bin("a/b"), "c/d".into()]),
        )]));
        let c = client(t);
        let hits = c.module_search("ms17").await.unwrap();
        assert_eq!(hits[0].kind, "exploit");
        assert_eq!(hits[0].fullname, "exploit/windows/smb/ms17_010");
        let names = c.module_list(ModuleType::Exploit).await.unwrap();
        assert_eq!(names, ["a/b", "c/d"]);
    }

    #[tokio::test]
    async fn options_sessions_jobs_shapes() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T"));
        t.push_ok(Value::Map(vec![
            (
                bin("RHOSTS"),
                Value::Map(vec![
                    (bin("type"), bin("address")),
                    (bin("required"), Value::Boolean(true)),
                    (bin("advanced"), Value::Boolean(false)),
                    (bin("desc"), bin("target")),
                ]),
            ),
            (
                bin("RPORT"),
                Value::Map(vec![
                    (bin("type"), "port".into()),
                    (bin("default"), Value::from(445)),
                    (bin("enums"), Value::Array(vec![bin("x")])),
                ]),
            ),
        ]));
        t.push_ok(Value::Map(vec![(
            Value::from(3),
            map([
                ("type", "shell".into()),
                ("session_port", Value::from("22")),
                ("info", Value::Nil),
            ]),
        )]));
        t.push_ok(Value::Map(vec![(bin("7"), bin("Exploit: x"))]));
        let c = client(t);
        let o = c.module_options(ModuleType::Exploit, "x").await.unwrap();
        assert_eq!(
            (o[0].name.as_str(), o[0].required, o[0].kind.as_str()),
            ("RHOSTS", true, "address")
        );
        assert_eq!(o[1].default, Some(Value::from(445)));
        assert_eq!(o[1].enums, ["x"]);
        let s = c.session_list().await.unwrap();
        assert_eq!(
            (
                s[0].id,
                s[0].kind.as_str(),
                s[0].session_port,
                s[0].info.as_str()
            ),
            (3, "shell", 22, "")
        );
        let j = c.job_list().await.unwrap();
        assert_eq!(
            j,
            [JobEntry {
                id: 7,
                name: "Exploit: x".into()
            }]
        );
    }

    #[tokio::test]
    async fn execute_sends_typed_options_and_keeps_binary_payload() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T"));
        t.push_ok(map([
            ("job_id", Value::Nil),
            ("uuid", "u".into()),
            ("payload", Value::Binary(vec![0, 255, 7])),
        ]));
        t.push_ok(map([("job_id", Value::from(4)), ("uuid", bin("u2"))]));
        let c = client(t);
        let mut opts = ModuleOpts::new();
        opts.insert("RHOSTS".into(), "10.0.0.1".into());
        opts.insert("RPORT".into(), 445_i64.into());
        opts.insert("SSL".into(), true.into());
        let r = c
            .module_execute(ModuleType::Payload, "p", &opts)
            .await
            .unwrap();
        assert_eq!((r.job_id, r.payload), (None, Some(vec![0, 255, 7])));
        let chk = c
            .module_check(ModuleType::Exploit, "e", &opts)
            .await
            .unwrap();
        assert_eq!((chk.job_id, chk.uuid.as_str()), (Some(4), "u2"));
        let sent = &c.transport().calls()[1].1;
        assert_eq!(&sent[1..3], [Value::from("payload"), Value::from("p")]);
        assert_eq!(map_get(&sent[3], "RPORT"), Some(&Value::from(445)));
        assert_eq!(map_get(&sent[3], "SSL"), Some(&Value::Boolean(true)));
    }

    #[tokio::test]
    async fn console_and_session_calls() {
        let t = FakeTransport::new();
        t.push_ok(login_ok("T"));
        t.push_ok(map([
            ("id", bin("0")),
            ("prompt", bin("msf6 > ")),
            ("busy", Value::Boolean(false)),
        ]));
        t.push_ok(map([
            ("data", bin("hi\n")),
            ("prompt", "p".into()),
            ("busy", Value::Boolean(true)),
        ]));
        t.push_ok(map([("wrote", Value::from(5))]));
        t.push_ok(map([("seq", Value::from(9)), ("data", "d".into())]));
        t.push_ok(map([("result", "failure".into())]));
        let c = client(t);
        let con = c.console_create().await.unwrap();
        assert_eq!((con.id.as_str(), con.busy), ("0", false));
        let r = c.console_read("0").await.unwrap();
        assert_eq!((r.data.as_str(), r.busy), ("hi\n", true));
        assert_eq!(c.console_write("0", "help\n").await.unwrap(), 5);
        let sr = c.session_shell_read(2, Some(8)).await.unwrap();
        assert_eq!(sr.seq, 9);
        assert!(matches!(
            c.session_stop(2).await,
            Err(RpcError::Server { .. })
        ));
        let calls = c.transport().calls();
        assert_eq!(
            calls[4].1,
            vec![Value::from("T"), Value::from(2), Value::from(8)]
        );
    }
}
