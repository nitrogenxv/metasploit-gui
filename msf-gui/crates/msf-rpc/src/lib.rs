//! Typed MessagePack-RPC client for Metasploit's `msfrpcd`. See `METHODS.md` for the method table
//! and `WIRE.md` (workspace root) for the wire dialect.

mod client;
pub mod codec;
mod error;
mod tls;
mod transport;
mod types;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use client::{ModuleOpts, MsfClient, OptValue};
pub use error::RpcError;
pub use tls::{
    TlsPolicy, fetch_server_fingerprint, fingerprint_matches, format_fingerprint,
    parse_fingerprint, sha256_der,
};
pub use transport::{DEFAULT_REQUEST_TIMEOUT, HttpTransport, RpcTransport};
pub use types::*;
