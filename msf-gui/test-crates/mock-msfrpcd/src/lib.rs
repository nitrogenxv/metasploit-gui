//! Fake Metasploit RPC daemon (MessagePack over HTTP/HTTPS) for testing clients without Metasploit.
//!
//! Contains no exploit or payload code: only obviously fake module names and canned output.
//! The wire dialect is documented in `WIRE.md` at the workspace root.

mod state;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State as AxState;
use axum::http::{HeaderMap, HeaderValue, Response, header};
use axum::routing::post;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use sha2::{Digest, Sha256};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

pub use state::{Chunk, Scenario, SessionSpec};
use state::{Reply, State};

type Shared = Arc<Mutex<State>>;

struct TlsInfo {
    der: Vec<u8>,
    sha256: String,
}

/// A running mock msfrpcd. Dropping it stops the server.
pub struct MockServer {
    addr: SocketAddr,
    shared: Shared,
    tls: Option<TlsInfo>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl MockServer {
    /// Plain HTTP on 127.0.0.1 with an OS-assigned port.
    pub async fn start(scenario: Scenario) -> io::Result<Self> {
        Self::start_with(scenario, 0, false).await
    }

    /// HTTPS with a freshly generated self-signed certificate.
    pub async fn start_tls(scenario: Scenario) -> io::Result<Self> {
        Self::start_with(scenario, 0, true).await
    }

    /// Bind 127.0.0.1:`port` (0 = any), optionally with TLS.
    pub async fn start_with(scenario: Scenario, port: u16, tls: bool) -> io::Result<Self> {
        let (acceptor, info) = if tls {
            let (a, i) = make_tls().map_err(io::Error::other)?;
            (Some(a), Some(i))
        } else {
            (None, None)
        };
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let addr = listener.local_addr()?;
        let shared: Shared = Arc::new(Mutex::new(State::new(scenario)));
        let router = Router::new()
            .route("/api/", post(rpc))
            .route("/api", post(rpc))
            .with_state(shared.clone());
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(accept_loop(listener, router, acceptor, stop_rx));
        Ok(Self {
            addr,
            shared,
            tls: info,
            stop,
            task: Some(task),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Full RPC endpoint, e.g. `http://127.0.0.1:41234/api/`.
    pub fn url(&self) -> String {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        format!("{scheme}://{}/api/", self.addr)
    }

    /// Lowercase hex SHA-256 of the server certificate (DER); None for plain HTTP.
    pub fn cert_sha256(&self) -> Option<String> {
        self.tls.as_ref().map(|t| t.sha256.clone())
    }

    /// Server certificate in DER form; None for plain HTTP.
    pub fn cert_der(&self) -> Option<Vec<u8>> {
        self.tls.as_ref().map(|t| t.der.clone())
    }

    /// Stop accepting and drop all connections.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Change the accepted credentials (default msf/msf). Existing tokens stay valid.
    pub fn set_login(&self, user: &str, pass: &str) {
        self.lock().set_login(user, pass);
    }

    /// Invalidate every token: the next authenticated call gets 401 Invalid Authentication Token.
    pub fn expire_all_tokens(&self) {
        self.lock().expire_all_tokens();
    }

    /// Close the connection without any response for the next `n` requests.
    pub fn drop_next_connections(&self, n: u32) {
        self.lock().drop_next = n;
    }

    /// The next successful response is cut off halfway (head and half the body, then reset).
    pub fn disconnect_mid_response(&self) {
        self.lock().mid_response += 1;
    }

    /// Answer the next `count` calls of `method` (after auth) with HTTP 500 and this error.
    pub fn inject_error(&self, method: &str, class: &str, message: &str, count: u32) {
        self.lock().inject_error(method, class, message, count);
    }

    /// The next `console.write` to any console streams these chunks (one per `console.read`,
    /// each released `delay_ms` after the previous one) instead of the canned output.
    pub fn set_console_script(&self, chunks: Vec<Chunk>) {
        self.lock().console_script = Some(chunks);
    }

    /// Add a fake session; returns its id.
    pub fn add_session(&self, spec: SessionSpec) -> u32 {
        self.lock().add_session(spec)
    }

    /// Add a fake running job; returns its id.
    pub fn add_job(&self, name: &str) -> u32 {
        self.lock().add_job(name)
    }

    /// Method names of every request received so far, in order (including dropped ones).
    pub fn requests(&self) -> Vec<String> {
        self.lock().log.clone()
    }
}

fn make_tls() -> Result<(TlsAcceptor, TlsInfo), String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()])
        .map_err(|e| e.to_string())?;
    let der = ck.cert.der().to_vec();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    // explicit provider: never depends on (or installs) a process default
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der.clone())], key)
        .map_err(|e| e.to_string())?;
    let sha256 = Sha256::digest(&der)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((TlsAcceptor::from(Arc::new(cfg)), TlsInfo { der, sha256 }))
}

async fn accept_loop(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsAcceptor>,
    mut stop: watch::Receiver<bool>,
) {
    // Dropping the JoinSet on exit aborts every open connection.
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    conns.spawn(serve_conn(stream, router.clone(), tls.clone()));
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

async fn serve_conn(stream: TcpStream, app: Router, tls: Option<TlsAcceptor>) {
    let kill = Arc::new(Notify::new());
    let app = app.layer(axum::Extension(kill.clone()));
    match tls {
        Some(acc) => {
            if let Ok(s) = acc.accept(stream).await {
                drive(s, app, kill).await;
            }
        }
        None => drive(stream, app, kill).await,
    }
}

async fn drive<I>(io: I, app: Router, kill: Arc<Notify>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let conn =
        http1::Builder::new().serve_connection(TokioIo::new(io), TowerToHyperService::new(app));
    tokio::select! {
        _ = conn => {}
        _ = kill.notified() => {}
    }
}

async fn rpc(
    AxState(shared): AxState<Shared>,
    axum::Extension(kill): axum::Extension<Arc<Notify>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let content_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.trim()
                .to_ascii_lowercase()
                .starts_with("binary/message-pack")
        });
    let reply = {
        let mut st = shared.lock().unwrap_or_else(PoisonError::into_inner);
        if content_ok {
            st.handle(&body)
        } else {
            st.reject(415, "Content-Type must be binary/message-pack")
        }
    };
    match reply {
        Reply::Drop => {
            kill.notify_one();
            std::future::pending().await
        }
        Reply::Body(status, bytes) => build(status, bytes.len(), Body::from(bytes)),
        Reply::Partial(bytes) => {
            let total = bytes.len();
            let half = Bytes::copy_from_slice(bytes.get(..total / 2).unwrap_or_default());
            let parts: Vec<Result<Bytes, io::Error>> = vec![
                Ok(half),
                Err(io::Error::other("mock mid-response disconnect")),
            ];
            build(
                200,
                total,
                Body::from_stream(futures_util::stream::iter(parts)),
            )
        }
    }
}

fn build(status: u16, len: usize, body: Body) -> Response<Body> {
    let mut resp = Response::new(body);
    *resp.status_mut() = axum::http::StatusCode::from_u16(status).unwrap_or_default();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("binary/message-pack"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    resp
}
