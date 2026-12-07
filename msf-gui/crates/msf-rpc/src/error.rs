//! Error type. Messages carry the method name and never any credential or token.

/// Every failure the RPC layer can report.
#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    /// Connection / HTTP level failure.
    #[error("{method}: transport error: {message}")]
    Transport { method: String, message: String },
    /// TLS handshake or certificate failure (including pin mismatch).
    #[error("{method}: TLS error: {message}")]
    Tls { method: String, message: String },
    /// Request exceeded the configured timeout.
    #[error("{method}: request timed out")]
    Timeout { method: String },
    /// The response could not be decoded into the expected shape.
    #[error("{method}: decode error: {message}")]
    Decode { method: String, message: String },
    /// The server answered with an `{"error": true, ...}` map.
    #[error("{method}: server error {class}: {message}")]
    Server {
        method: String,
        class: String,
        message: String,
    },
    /// `auth.login` was rejected.
    #[error("authentication failed")]
    AuthFailed,
    /// The server reported the token as invalid or expired.
    #[error("{method}: invalid authentication token")]
    InvalidToken { method: String },
    /// The operation was cancelled by the caller.
    #[error("{method}: cancelled")]
    Cancelled { method: String },
}

/// Longest server-supplied text kept in an error message.
pub(crate) const MAX_MESSAGE_BYTES: usize = 1024;

/// Cap `s` at [`MAX_MESSAGE_BYTES`] on a char boundary, marking the cut.
pub(crate) fn clip(s: &str) -> String {
    if s.len() <= MAX_MESSAGE_BYTES {
        return s.to_owned();
    }
    let mut end = MAX_MESSAGE_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [truncated, {} bytes total]", &s[..end], s.len())
}

impl RpcError {
    pub(crate) fn decode(method: &str, message: impl std::fmt::Display) -> Self {
        Self::Decode {
            method: method.to_owned(),
            message: clip(&message.to_string()),
        }
    }

    pub(crate) fn transport(method: &str, message: impl std::fmt::Display) -> Self {
        Self::Transport {
            method: method.to_owned(),
            message: clip(&message.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_caps_on_char_boundary() {
        assert_eq!(clip("short"), "short");
        // 'é' is 2 bytes; 1024 is mid-char for an odd prefix.
        let s = format!("a{}", "é".repeat(2000));
        let c = clip(&s);
        assert!(c.starts_with('a') && c.contains("truncated"), "{c}");
        assert!(c.len() < MAX_MESSAGE_BYTES + 64);
        let e = RpcError::decode("m", "x".repeat(100_000));
        assert!(e.to_string().len() < MAX_MESSAGE_BYTES + 128);
    }
}
