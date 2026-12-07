//! OS classification from msfdb host data or detected services.

use super::nmap::Service;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OsKind {
    Windows,
    Linux,
    #[default]
    Unknown,
}

/// Maps a msfdb host `os_name` (e.g. "Microsoft Windows 10", "Linux 3.x", "Unix").
pub fn os_from_name(os_name: &str) -> OsKind {
    let s = os_name.to_lowercase();
    if s.contains("windows") {
        OsKind::Windows
    } else if s.contains("linux") || s.contains("unix") {
        OsKind::Linux
    } else {
        OsKind::Unknown
    }
}

const WIN_HINTS: [&str; 11] = [
    "windows",
    "microsoft",
    "microsoft-ds",
    "netbios",
    "msrpc",
    "ms-sql",
    "mssql",
    "rdp",
    "iis",
    "ms-wbt",
    "ms-wbt-server",
];
const NIX_HINTS: [&str; 11] = [
    "linux", "ubuntu", "debian", "samba", "openssh", "apache", "nginx", "vsftpd", "unix", "centos",
    "red hat",
];

/// Heuristic guess from service and product names; Windows hints win over Linux ones.
pub fn guess_os(services: &[Service]) -> OsKind {
    let blob = services
        .iter()
        .map(|s| format!("{} {}", s.service, s.product))
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let has = |hints: &[&str]| hints.iter().any(|h| blob.contains(h));
    if has(&WIN_HINTS) {
        OsKind::Windows
    } else if has(&NIX_HINTS) {
        OsKind::Linux
    } else {
        OsKind::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(service: &str, product: &str) -> Service {
        Service {
            port: 1,
            proto: "tcp".into(),
            service: service.into(),
            product: product.into(),
            version: String::new(),
        }
    }

    #[test]
    fn guess_from_services() {
        assert_eq!(
            guess_os(&[svc("microsoft-ds", "Windows Server 2016")]),
            OsKind::Windows
        );
        assert_eq!(guess_os(&[svc("ssh", "OpenSSH 8.2 Ubuntu")]), OsKind::Linux);
        assert_eq!(guess_os(&[svc("ftp", "vsftpd 2.3.4")]), OsKind::Linux);
        assert_eq!(guess_os(&[svc("http", "")]), OsKind::Unknown);
        assert_eq!(guess_os(&[]), OsKind::Unknown);
    }

    #[test]
    fn from_name() {
        assert_eq!(os_from_name("Microsoft Windows 10"), OsKind::Windows);
        assert_eq!(os_from_name("Linux 3.2"), OsKind::Linux);
        assert_eq!(os_from_name("UNIX"), OsKind::Linux);
        assert_eq!(os_from_name(""), OsKind::Unknown);
        assert_eq!(os_from_name("FreeBSD"), OsKind::Unknown);
    }
}
