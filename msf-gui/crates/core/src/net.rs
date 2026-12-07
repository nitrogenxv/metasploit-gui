//! Local network interfaces, for an LHOST picker.

use std::net::Ipv4Addr;

/// One local IPv4 address and the interface it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalIp {
    pub name: String,
    pub ip: Ipv4Addr,
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("cannot list network interfaces: {0}")]
    Interfaces(#[from] std::io::Error),
}

/// All non-loopback IPv4 addresses on this host, one entry per (interface, address).
///
/// Unlike a default-route guess, this includes isolated lab NICs (VMnet, WSL),
/// so the caller can let the user choose instead of silently picking the wrong one.
pub fn local_ips() -> Result<Vec<LocalIp>, NetError> {
    let ifaces = if_addrs::get_if_addrs()?;
    Ok(collect_ipv4(ifaces.iter().filter_map(|i| match i.ip() {
        std::net::IpAddr::V4(ip) => Some((i.name.as_str(), ip)),
        std::net::IpAddr::V6(_) => None,
    })))
}

/// Drops loopback/unspecified addresses and exact duplicates, keeping order.
fn collect_ipv4<'a>(items: impl IntoIterator<Item = (&'a str, Ipv4Addr)>) -> Vec<LocalIp> {
    let mut out: Vec<LocalIp> = Vec::new();
    for (name, ip) in items {
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let entry = LocalIp {
            name: name.to_owned(),
            ip,
        };
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_every_nic_and_drops_loopback() {
        // The four NICs from BUGS.md #3: all must be offered, not one guessed.
        let ip = |a, b, c, d| Ipv4Addr::new(a, b, c, d);
        let got = collect_ipv4([
            ("lo", ip(127, 0, 0, 1)),
            ("Wi-Fi", ip(192, 168, 1, 51)),
            ("VMnet1", ip(192, 168, 174, 1)),
            ("VMnet8", ip(192, 168, 26, 1)),
            ("vEthernet (WSL)", ip(172, 19, 16, 1)),
            ("VMnet8", ip(192, 168, 26, 1)),
            ("any", ip(0, 0, 0, 0)),
        ]);
        let ips: Vec<_> = got.iter().map(|l| l.ip.to_string()).collect();
        assert_eq!(
            ips,
            [
                "192.168.1.51",
                "192.168.174.1",
                "192.168.26.1",
                "172.19.16.1"
            ]
        );
        assert_eq!(got[2].name, "VMnet8");
    }

    #[test]
    fn real_call_never_returns_loopback() {
        // Host may have no NICs in CI; only the invariant is asserted.
        if let Ok(list) = local_ips() {
            assert!(list.iter().all(|l| !l.ip.is_loopback()));
        }
    }
}
