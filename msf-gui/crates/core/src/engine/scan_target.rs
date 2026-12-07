//! Strict validation of scan targets: the only text from the UI that ends up in a console
//! command line or in an `nmap` argument list.

use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_LEN: usize = 1024;
const MAX_TOKENS: usize = 64;
/// Port list scanned when the UI does not give one.
pub const DEFAULT_PORTS: &str = "1-1000";
const MAX_PORTS_LEN: usize = 256;
const MAX_PORT_ITEMS: usize = 64;

/// Splits `raw` into validated targets (space/comma separated). Every token is a hostname,
/// IPv4/IPv6 literal, CIDR block or an IPv4 range such as `10.0.0.1-20`; anything else is
/// rejected, so the tokens are safe to put in a console command or an argv slot.
pub fn validate_target(raw: &str) -> Result<Vec<String>, String> {
    if raw.chars().any(char::is_control) {
        return Err("target contains control characters or newlines".into());
    }
    if raw.len() > MAX_LEN {
        return Err(format!("target is longer than {MAX_LEN} characters"));
    }
    let tokens: Vec<&str> = raw.split([' ', ',']).filter(|t| !t.is_empty()).collect();
    if tokens.is_empty() {
        return Err("target is empty".into());
    }
    if tokens.len() > MAX_TOKENS {
        return Err(format!("more than {MAX_TOKENS} targets"));
    }
    for t in &tokens {
        if !valid_token(t) {
            return Err(format!("invalid target {t:?}"));
        }
    }
    Ok(tokens.into_iter().map(str::to_owned).collect())
}

/// Validates a port list (`80`, `1-1000,3389`): digits, commas and hyphens only, every
/// port 1-65535, ranges ascending. `None` or a blank string selects [`DEFAULT_PORTS`]. The
/// returned text is safe to put in a console command or an argv slot.
pub fn validate_ports(raw: Option<&str>) -> Result<String, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_PORTS.to_owned());
    };
    if raw.chars().any(char::is_control) {
        return Err("ports contain control characters or newlines".into());
    }
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(DEFAULT_PORTS.to_owned());
    }
    if raw.len() > MAX_PORTS_LEN {
        return Err(format!("ports are longer than {MAX_PORTS_LEN} characters"));
    }
    let items: Vec<&str> = raw.split(',').collect();
    if items.len() > MAX_PORT_ITEMS {
        return Err(format!("more than {MAX_PORT_ITEMS} port entries"));
    }
    for item in items {
        let ok = match item.split_once('-') {
            None => port(item).is_some(),
            Some((lo, hi)) => matches!((port(lo), port(hi)), (Some(l), Some(h)) if l <= h),
        };
        if !ok {
            return Err(format!("invalid port entry {item:?}"));
        }
    }
    Ok(raw.to_owned())
}

/// A decimal port 1-65535 (ASCII digits only, so no sign, space or `0x` prefix).
fn port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|p| *p != 0)
}

fn valid_token(t: &str) -> bool {
    if t.starts_with('-') {
        return false;
    }
    if t.parse::<Ipv4Addr>().is_ok() || t.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    if let Some((ip, prefix)) = t.split_once('/') {
        let max = if ip.parse::<Ipv4Addr>().is_ok() {
            32
        } else if ip.parse::<Ipv6Addr>().is_ok() {
            128
        } else {
            return false;
        };
        return prefix.bytes().all(|b| b.is_ascii_digit())
            && prefix.parse::<u8>().is_ok_and(|p| p <= max);
    }
    valid_ipv4_range(t) || valid_hostname(t)
}

/// `a.b.c.d` where each octet is a number or `lo-hi` (`10.0.0.1-20`, `10.0.0-3.1`).
fn valid_ipv4_range(t: &str) -> bool {
    let parts: Vec<&str> = t.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| match p.split_once('-') {
            None => octet(p).is_some(),
            Some((lo, hi)) => matches!((octet(lo), octet(hi)), (Some(l), Some(h)) if l <= h),
        })
}

fn octet(s: &str) -> Option<u8> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// RFC 1123 labels (plus `_`); the last label must contain a letter so that malformed
/// dotted numbers such as `10.0.0.256` are not mistaken for hostnames.
fn valid_hostname(t: &str) -> bool {
    if t.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = t.split('.').collect();
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) && labels
        .last()
        .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_targets() {
        for ok in [
            "10.0.0.1",
            "192.168.1.0/24",
            "10.0.0.1-20",
            "10.0.0-3.1",
            "::1",
            "fe80::1",
            "2001:db8::/32",
            "localhost",
            "scanme.example.org",
            "my-host_1.lab",
            "10.0.0.1 10.0.0.2",
            "10.0.0.1, 10.0.0.2,host.lab",
            "  10.0.0.9  ",
        ] {
            assert!(validate_target(ok).is_ok(), "{ok:?} should be accepted");
        }
        assert_eq!(
            validate_target("10.0.0.1, host.lab  10.0.0.0/30").unwrap(),
            ["10.0.0.1", "host.lab", "10.0.0.0/30"]
        );
    }

    #[test]
    fn rejects_hostile_targets() {
        for bad in [
            "",
            "   ",
            ",",
            "-sV",
            "10.0.0.1 -sV",
            "10.0.0.1 --script=evil",
            "-oN /tmp/x",
            "10.0.0.1\nrun",
            "10.0.0.1\r\nset RHOSTS x",
            "10.0.0.1\tx",
            "10.0.0.1;id",
            "10.0.0.1|cat",
            "10.0.0.1&&id",
            "10.0.0.1&",
            "`id`",
            "$(id)",
            "$HOME",
            "\"10.0.0.1\"",
            "'10.0.0.1'",
            "10.0.0.1 > out",
            "a b;c",
            "host name!",
            "10.0.0.256",
            "10.0.0.1/33",
            "10.0.0.1/",
            "10.0.0.1/-1",
            "10.0.0.1-300",
            "10.0.0.20-1",
            "fe80::1%eth0",
            "::1/129",
            "host..lab",
            "-host.lab",
            "host-.lab",
            "ho\u{0}st",
            "exämple.com",
            "{1..9}",
            "*.lab",
            "file:///etc/passwd",
            "../../x",
        ] {
            assert!(validate_target(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(validate_target(&"a.".repeat(600)).is_err());
        assert!(validate_target(&"1.1.1.1 ".repeat(65)).is_err());
    }

    #[test]
    fn ports_default_and_accepted() {
        assert_eq!(validate_ports(None).unwrap(), DEFAULT_PORTS);
        assert_eq!(validate_ports(Some("  ")).unwrap(), DEFAULT_PORTS);
        for ok in [
            "80",
            "1-1000",
            "22,80,443",
            "1-1024,3389,8000-8100",
            "65535",
            " 80 ",
            "5-5",
        ] {
            assert_eq!(validate_ports(Some(ok)).unwrap(), ok.trim(), "{ok:?}");
        }
    }

    #[test]
    fn rejects_hostile_ports() {
        for bad in [
            "0",
            "65536",
            "99999999999999999999",
            "-1",
            "1-",
            "-80",
            "1--5",
            "1-2-3",
            "100-10",
            "0-10",
            "1-65536",
            ",",
            "80,",
            ",80",
            "80,,443",
            "80 443",
            "80;id",
            "80\nrun",
            "80\r\nset X y",
            "80\t",
            "\n",
            "+80",
            "0x50",
            "8e1",
            "80.5",
            "$(id)",
            "`id`",
            "80|cat",
            "80&&id",
            "U:53",
            "http",
            "\u{0661}\u{0662}",
            "80\u{0}",
        ] {
            assert!(
                validate_ports(Some(bad)).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(validate_ports(Some(&"1,".repeat(129))).is_err());
        assert!(validate_ports(Some(&"1,".repeat(65))).is_err());
        assert!(validate_ports(Some(&"1".repeat(300))).is_err());
    }
}
