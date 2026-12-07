//! Persistent settings (JSON in the user config dir). The password is never part of it.

use msf_rpc::{format_fingerprint, parse_fingerprint};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Normal certificate validation.
    #[default]
    Verify,
    /// Trust on first use: pin the SHA-256 of the server certificate.
    Pin,
    /// Accept any certificate (lab only).
    Insecure,
}

impl TlsMode {
    pub const ALL: [TlsMode; 3] = [TlsMode::Verify, TlsMode::Pin, TlsMode::Insecure];

    pub fn label(self) -> &'static str {
        match self {
            TlsMode::Verify => "Verify (default)",
            TlsMode::Pin => "Pin certificate (trust on first use)",
            TlsMode::Insecure => "Insecure: accept any (lab only)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub use_ssl: bool,
    pub tls_mode: TlsMode,
    /// Opt-in: the password lives in the OS keyring (never in this file).
    pub remember_in_keyring: bool,
    /// `host:port` (lowercase) to `AA:BB:..` SHA-256 fingerprint.
    pub pins: BTreeMap<String, String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 55553,
            user: "msf".into(),
            use_ssl: true,
            tls_mode: TlsMode::Verify,
            remember_in_keyring: false,
            pins: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io(String),
    Parse(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(m) => write!(f, "config file: {m}"),
            ConfigError::Parse(m) => write!(f, "config file is not valid JSON: {m}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// `host:port`, lowercased: the key under which a pin is stored.
pub fn pin_key(host: &str, port: u16) -> String {
    format!("{}:{port}", host.trim().to_lowercase())
}

impl Config {
    /// Default location: `<config dir>/msf-gui/config.json`.
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("msf-gui").join("config.json"))
    }

    /// Missing file is not an error (first run): returns defaults.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| ConfigError::Parse(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(ConfigError::Io(e.to_string())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| ConfigError::Io(e.to_string()))?;
        }
        let text =
            serde_json::to_string_pretty(self).map_err(|e| ConfigError::Parse(e.to_string()))?;
        std::fs::write(path, text).map_err(|e| ConfigError::Io(e.to_string()))
    }

    /// The stored pin for `host:port`; `None` when absent or unparsable.
    pub fn pin(&self, host: &str, port: u16) -> Option<[u8; 32]> {
        self.pins
            .get(&pin_key(host, port))
            .and_then(|s| parse_fingerprint(s))
    }

    pub fn set_pin(&mut self, host: &str, port: u16, fp: &[u8; 32]) {
        self.pins
            .insert(pin_key(host, port), format_fingerprint(fp));
    }
}

/// A [`Config`] together with where it is saved (`None`: do not persist, e.g. in tests).
#[derive(Debug, Clone)]
pub struct Settings {
    pub config: Config,
    pub path: Option<PathBuf>,
}

impl Settings {
    /// Loads from the default location. A broken file yields defaults plus the error to show.
    pub fn load_default() -> (Settings, Option<ConfigError>) {
        let path = Config::default_path();
        let (config, err) = match path.as_deref().map(Config::load) {
            Some(Ok(c)) => (c, None),
            Some(Err(e)) => (Config::default(), Some(e)),
            None => (Config::default(), None),
        };
        (Settings { config, path }, err)
    }

    pub fn in_memory(config: Config) -> Settings {
        Settings { config, path: None }
    }

    pub fn save(&self) -> Result<(), ConfigError> {
        match &self.path {
            Some(p) => self.config.save(p),
            None => Ok(()),
        }
    }
}

/// True for `localhost`, `127.0.0.0/8` and `::1`; everything else sends credentials off-box.
pub fn is_loopback(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_in_temp_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("config.json");
        let mut c = Config {
            host: "10.0.0.5".into(),
            port: 1234,
            tls_mode: TlsMode::Pin,
            remember_in_keyring: true,
            ..Config::default()
        };
        c.set_pin("10.0.0.5", 1234, &[7u8; 32]);
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), c);
        assert_eq!(c.pin("10.0.0.5", 1234), Some([7u8; 32]));
        assert_eq!(c.pin("10.0.0.5", 1), None);
    }

    #[test]
    fn missing_file_gives_defaults_and_bad_json_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::load(&dir.path().join("none.json")).unwrap(),
            Config::default()
        );
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, "{nope").unwrap();
        assert!(matches!(Config::load(&bad), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn partial_file_fills_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.json");
        std::fs::write(&p, r#"{"host":"h"}"#).unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!((c.host.as_str(), c.port, c.use_ssl), ("h", 55553, true));
    }

    #[test]
    fn password_is_never_serialised() {
        let json = serde_json::to_string(&Config::default())
            .unwrap()
            .to_lowercase();
        assert!(!json.contains("password") && !json.contains("secret"));
        let c = Config {
            user: "hunter2-user".into(),
            ..Config::default()
        };
        // Every field that exists is listed here; none can carry a password.
        let v: serde_json::Value = serde_json::to_value(&c).unwrap();
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "host",
                "pins",
                "port",
                "remember_in_keyring",
                "tls_mode",
                "use_ssl",
                "user"
            ]
        );
    }

    #[test]
    fn loopback_detection() {
        for h in [
            "127.0.0.1",
            "localhost",
            "LOCALHOST",
            "::1",
            "[::1]",
            "127.1.2.3",
            " 127.0.0.1 ",
        ] {
            assert!(is_loopback(h), "{h}");
        }
        for h in [
            "192.168.1.5",
            "example.com",
            "0.0.0.0",
            "",
            "127.0.0.1.evil.com",
        ] {
            assert!(!is_loopback(h), "{h}");
        }
    }

    #[test]
    fn pin_key_is_normalised() {
        assert_eq!(pin_key(" Host.EXAMPLE ", 55553), "host.example:55553");
    }
}
