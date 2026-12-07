//! Open-port extraction from `auxiliary/scanner/portscan/tcp` console output.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// Lines look like `[+] 10.0.0.1:  - 10.0.0.1:445 - TCP OPEN` (format varies by version).
/// Returns the optional host and the port of each `...:<port> - TCP OPEN` line.
fn open_entries(text: &str) -> impl Iterator<Item = (Option<Ipv4Addr>, u16)> + '_ {
    text.lines().filter_map(|line| {
        // ASCII lowercasing keeps byte offsets valid for slicing `line`.
        let at = line.to_ascii_lowercase().find("tcp open")?;
        let head = line[..at].trim_end().strip_suffix('-')?.trim_end();
        let digits = head
            .bytes()
            .rev()
            .take_while(u8::is_ascii_digit)
            .count()
            .min(5);
        let (before, port) = head.split_at(head.len() - digits);
        let before = before.strip_suffix(':')?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        let host_len = before
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_digit() || *b == b'.')
            .count();
        let host = before[before.len() - host_len..].parse().ok();
        Some((host, port))
    })
}

/// Distinct open TCP ports, sorted.
pub fn parse_open_ports(text: &str) -> Vec<u16> {
    let ports: BTreeSet<u16> = open_entries(text).map(|(_, p)| p).collect();
    ports.into_iter().collect()
}

/// Distinct open TCP ports per host, sorted. Lines without an IPv4 host are skipped.
pub fn parse_open_ports_by_host(text: &str) -> BTreeMap<Ipv4Addr, Vec<u16>> {
    let mut by_host: BTreeMap<Ipv4Addr, BTreeSet<u16>> = BTreeMap::new();
    for (host, port) in open_entries(text) {
        if let Some(h) = host {
            by_host.entry(h).or_default().insert(port);
        }
    }
    by_host
        .into_iter()
        .map(|(h, p)| (h, p.into_iter().collect()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduped_sorted_ports() {
        let scan = "[+] 192.168.1.10:        - 192.168.1.10:445 - TCP OPEN\n\
                    [+] 192.168.1.10:        - 192.168.1.10:139 - TCP OPEN\n\
                    [*] 192.168.1.10:        - 192.168.1.10:445 - TCP OPEN\n\
                    [*] Scanned 1 of 1 hosts (100% complete)\n";
        assert_eq!(parse_open_ports(scan), [139, 445]);
        assert!(parse_open_ports("nothing open here").is_empty());
    }

    #[test]
    fn by_host() {
        let multi = "10.0.0.5:22 - TCP OPEN\n10.0.0.5:80 - TCP OPEN\n\
                     10.0.0.6:445 - TCP OPEN\n10.0.0.5:22 - TCP OPEN\n";
        let got = parse_open_ports_by_host(multi);
        let h5: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let h6: Ipv4Addr = "10.0.0.6".parse().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[&h5], [22, 80]);
        assert_eq!(got[&h6], [445]);
    }

    #[test]
    fn tolerant_edges() {
        // case-insensitive, flexible spacing, CRLF
        assert_eq!(parse_open_ports("1.2.3.4:8080-tcp open\r\n"), [8080]);
        assert_eq!(parse_open_ports("1.2.3.4:80   -   TCP OPEN"), [80]);
        // out of range / zero / no port are dropped
        assert!(parse_open_ports("1.2.3.4:0 - TCP OPEN").is_empty());
        assert!(parse_open_ports("1.2.3.4:70000 - TCP OPEN").is_empty());
        assert!(parse_open_ports("1.2.3.4 - TCP OPEN").is_empty());
        assert!(parse_open_ports("1.2.3.4:80 - TCP CLOSED").is_empty());
        // non-ASCII text before the marker must not break slicing
        assert_eq!(parse_open_ports("[✓] ünï 1.2.3.4:22 - TCP OPEN"), [22]);
        // no host => counted globally but not per host
        assert_eq!(parse_open_ports("x:22 - TCP OPEN"), [22]);
        assert!(parse_open_ports_by_host("x:22 - TCP OPEN").is_empty());
    }
}
