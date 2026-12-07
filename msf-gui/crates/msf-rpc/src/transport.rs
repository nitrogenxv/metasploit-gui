//! Raw transport: one MessagePack request, one decoded response value.

use crate::codec;
use crate::error::RpcError;
use crate::tls::{TlsPolicy, client_config};
use async_trait::async_trait;
use rmpv::Value;
use std::error::Error as _;
use std::time::Duration;

/// Default per-request timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest response body accepted (16 MiB); a hostile daemon cannot make us buffer more.
/// Decoded size is bounded separately (`codec::MAX_VALUES` / `MAX_DEPTH`).
///
/// Secrets: the login request body and the `auth.login` reply live in plain transient
/// `Vec`/`Bytes`/`rmpv::Value` buffers that are not zeroized (accepted limitation).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Extra attempts after a failed connection establishment (nothing was sent yet).
const CONNECT_RETRIES: usize = 2;
const RETRY_BACKOFF: [Duration; CONNECT_RETRIES] =
    [Duration::from_millis(150), Duration::from_millis(450)];

/// Raw RPC transport. `args` already include the auth token where the method needs one.
/// Implementations return the decoded response as-is (error maps are NOT interpreted here).
#[async_trait]
pub trait RpcTransport: Send + Sync {
    async fn call(&self, method: &str, args: &[Value]) -> Result<Value, RpcError>;
}

/// HTTP(S) transport posting to `{base}/api/`.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
    url: String,
    max_body: usize,
}

impl HttpTransport {
    /// `base` like `https://127.0.0.1:55553` (scheme required). `request_timeout` defaults to 60 s.
    pub fn new(
        base: &str,
        tls: TlsPolicy,
        request_timeout: Option<Duration>,
    ) -> Result<Self, RpcError> {
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(client_config(tls)?)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(request_timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT))
            .no_proxy()
            // A redirect would re-send the login body (password) to wherever the server points.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| RpcError::transport("client.build", e))?;
        Ok(Self {
            client,
            url: format!("{}/api/", base.trim_end_matches('/')),
            max_body: MAX_RESPONSE_BYTES,
        })
    }
}

fn too_big(method: &str, limit: usize) -> RpcError {
    RpcError::decode(method, format!("response body exceeds {limit} bytes"))
}

/// Read the body in chunks, failing as soon as it exceeds `limit` (also checks Content-Length).
async fn read_limited(
    method: &str,
    mut resp: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, RpcError> {
    if resp
        .content_length()
        .is_some_and(|n| usize::try_from(n).map_or(true, |n| n > limit))
    {
        return Err(too_big(method, limit));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| classify(method, &e))? {
        if chunk.len() > limit - buf.len() {
            return Err(too_big(method, limit));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn classify(method: &str, e: &reqwest::Error) -> RpcError {
    if e.is_timeout() {
        return RpcError::Timeout {
            method: method.to_owned(),
        };
    }
    let mut chain = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        chain.push_str(": ");
        chain.push_str(&s.to_string());
        src = s.source();
    }
    let lower = chain.to_ascii_lowercase();
    if [
        "certificate",
        "fingerprint",
        "tls",
        "handshake",
        "invalid peer",
    ]
    .iter()
    .any(|k| lower.contains(k))
    {
        RpcError::Tls {
            method: method.to_owned(),
            message: chain,
        }
    } else {
        RpcError::transport(method, chain)
    }
}

#[async_trait]
impl RpcTransport for HttpTransport {
    async fn call(&self, method: &str, args: &[Value]) -> Result<Value, RpcError> {
        let body = codec::encode_request(method, args)?;
        let mut attempt = 0;
        let resp = loop {
            let sent = self
                .client
                .post(&self.url)
                .header(reqwest::header::CONTENT_TYPE, "binary/message-pack")
                .body(body.clone())
                .send()
                .await;
            match sent {
                Ok(r) => break r,
                Err(e) => {
                    let err = classify(method, &e);
                    // Retry only when the connection could not be established (nothing sent).
                    if e.is_connect()
                        && matches!(err, RpcError::Transport { .. })
                        && attempt < CONNECT_RETRIES
                    {
                        tokio::time::sleep(RETRY_BACKOFF[attempt]).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            }
        };
        let status = resp.status();
        if status.is_redirection() {
            // Never follow (it would forward the request body) and never echo `Location`.
            return Err(RpcError::transport(
                method,
                format!("HTTP {status}: redirects are not followed"),
            ));
        }
        let bytes = read_limited(method, resp, self.max_body).await?;
        // Errors arrive as HTTP 401/500 with a map body; the client interprets the map.
        codec::decode_body(method, &bytes).map_err(|e| {
            if status.is_success() {
                e
            } else {
                RpcError::transport(method, format!("HTTP {status} with undecodable body"))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{fetch_server_fingerprint, sha256_der};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Serve `reply` (with `status`) to every connection; returns the port and the cert hash.
    async fn serve(tls: bool, status: u16, reply: Value) -> (u16, [u8; 32]) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let der = ck.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key.into())
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut body = Vec::new();
        rmpv::encode::write_value(&mut body, &reply).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let body = body.clone();
                tokio::spawn(async move {
                    if tls {
                        if let Ok(s) = acceptor.accept(tcp).await {
                            let _ = respond(s, status, &body).await;
                        }
                    } else {
                        let _ = respond(tcp, status, &body).await;
                    }
                });
            }
        });
        (port, sha256_der(der.as_ref()))
    }

    async fn respond<S: AsyncReadExt + AsyncWriteExt + Unpin>(
        mut s: S,
        status: u16,
        body: &[u8],
    ) -> std::io::Result<()> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let (head_end, content_len) = loop {
            let n = s.read(&mut chunk).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                assert!(head.contains("content-type: binary/message-pack"), "{head}");
                assert!(head.starts_with("post /api/ "), "{head}");
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                break (p + 4, len);
            }
        };
        while buf.len() < head_end + content_len {
            let n = s.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let head = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: binary/message-pack\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).await?;
        s.write_all(body).await?;
        s.shutdown().await
    }

    fn ok_reply() -> Value {
        Value::Map(vec![(
            Value::Binary(b"version".to_vec()),
            Value::Binary(b"6".to_vec()),
        )])
    }

    #[tokio::test]
    async fn plain_http_roundtrip_and_error_body_on_500() {
        let (port, _) = serve(false, 200, ok_reply()).await;
        let t = HttpTransport::new(
            &format!("http://127.0.0.1:{port}/"),
            TlsPolicy::Verify,
            None,
        )
        .unwrap();
        let v = t.call("core.version", &[Value::from("tok")]).await.unwrap();
        assert!(v.is_map());

        let err = Value::Map(vec![(Value::from("error"), Value::Boolean(true))]);
        let (port, _) = serve(false, 500, err.clone()).await;
        let t = HttpTransport::new(&format!("http://127.0.0.1:{port}"), TlsPolicy::Verify, None)
            .unwrap();
        assert_eq!(t.call("x", &[]).await.unwrap(), err);
    }

    #[tokio::test]
    async fn pinned_tls_accepts_match_and_rejects_mismatch() {
        let (port, fp) = serve(true, 200, ok_reply()).await;
        let base = format!("https://127.0.0.1:{port}");
        let good = HttpTransport::new(&base, TlsPolicy::PinnedSha256(fp), None).unwrap();
        assert!(good.call("core.version", &[]).await.is_ok());

        let mut wrong = fp;
        wrong[0] ^= 0xff;
        let bad = HttpTransport::new(&base, TlsPolicy::PinnedSha256(wrong), None).unwrap();
        assert!(matches!(
            bad.call("core.version", &[]).await,
            Err(RpcError::Tls { .. })
        ));

        let strict = HttpTransport::new(&base, TlsPolicy::Verify, None).unwrap();
        assert!(matches!(
            strict.call("core.version", &[]).await,
            Err(RpcError::Tls { .. })
        ));

        let any = HttpTransport::new(&base, TlsPolicy::InsecureAcceptAny, None).unwrap();
        assert!(any.call("core.version", &[]).await.is_ok());

        assert_eq!(
            fetch_server_fingerprint("127.0.0.1", port).await.unwrap(),
            fp
        );
    }

    /// Accept one connection at a time, read the request head, write `reply` verbatim, close.
    async fn serve_raw(reply: Vec<u8>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut chunk).await {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let _ = s.write_all(&reply).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        port
    }

    fn plain(port: u16) -> HttpTransport {
        HttpTransport::new(&format!("http://127.0.0.1:{port}"), TlsPolicy::Verify, None).unwrap()
    }

    #[tokio::test]
    async fn oversized_body_is_rejected_by_content_length_and_by_streaming() {
        // Declared length above the limit: rejected before reading.
        let (port, _) = serve(false, 200, ok_reply()).await;
        let mut t = plain(port);
        t.max_body = 4;
        let e = t.call("core.version", &[]).await.unwrap_err();
        assert!(
            matches!(&e, RpcError::Decode { message, .. } if message.contains("exceeds 4 bytes")),
            "{e}"
        );

        // No Content-Length (read until close): rejected while streaming.
        let mut reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        reply.extend(std::iter::repeat_n(0xc0u8, 5000));
        let port = serve_raw(reply).await;
        let mut t = plain(port);
        t.max_body = 1000;
        let e = t.call("m", &[]).await.unwrap_err();
        assert!(
            matches!(&e, RpcError::Decode { message, .. } if message.contains("exceeds")),
            "{e}"
        );

        // Same body within the limit is read (and fails to decode only if malformed).
        let (port, _) = serve(false, 200, ok_reply()).await;
        assert!(plain(port).call("core.version", &[]).await.is_ok());
    }

    #[tokio::test]
    async fn redirect_is_an_error_and_is_not_followed() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let reply = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{target_port}/api/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let port = serve_raw(reply.into_bytes()).await;
        let args = [Value::from("msf"), Value::from("hunter2-secret")];
        let e = plain(port).call("auth.login", &args).await.unwrap_err();
        let shown = e.to_string();
        assert!(matches!(e, RpcError::Transport { .. }), "{shown}");
        assert!(shown.contains("307"), "{shown}");
        assert!(!shown.contains("hunter2") && !shown.contains(&target_port.to_string()));
        let hit = tokio::time::timeout(Duration::from_millis(300), target.accept()).await;
        assert!(hit.is_err(), "redirect target must not be contacted");
    }

    #[tokio::test]
    async fn connect_failure_is_transport_error() {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let t = HttpTransport::new(&format!("http://127.0.0.1:{port}"), TlsPolicy::Verify, None)
            .unwrap();
        assert!(matches!(
            t.call("m", &[]).await,
            Err(RpcError::Transport { .. })
        ));
    }
}
