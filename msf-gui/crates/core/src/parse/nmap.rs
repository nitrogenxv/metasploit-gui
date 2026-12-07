//! `nmap -sV -oX -` parsing.

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

/// One open port with its detected service (empty strings when nmap gave none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub port: u16,
    pub proto: String,
    pub service: String,
    pub product: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub ip: String,
    pub services: Vec<Service>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NmapError {
    #[error("invalid XML: {0}")]
    Xml(String),
    #[error("not nmap output: no <nmaprun> root element")]
    NotNmap,
    #[error("truncated XML: unclosed <{0}>")]
    Truncated(String),
    #[error("invalid port id {0:?}")]
    BadPort(String),
}

fn xml_err(e: impl std::fmt::Display) -> NmapError {
    NmapError::Xml(e.to_string())
}

/// Attribute value by name, or "" when absent.
fn attr(e: &BytesStart<'_>, name: &str) -> Result<String, NmapError> {
    for a in e.attributes() {
        let a = a.map_err(xml_err)?;
        if a.key.as_ref() == name {
            return Ok(a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(xml_err)?
                .into_owned());
        }
    }
    Ok(String::new())
}

#[derive(Default)]
struct PortAcc {
    port: u16,
    proto: String,
    open: bool,
    service: String,
    product: String,
    version: String,
}

#[derive(Default)]
struct HostAcc {
    ip: Option<String>,
    services: Vec<Service>,
    port: Option<PortAcc>,
}

/// Parses every `<host>` that has an address and at least one open port.
/// Hosts are matched only at `nmaprun/host`, so `<hosthint>` addresses are ignored.
pub fn parse_nmap_hosts(xml: &str) -> Result<Vec<Host>, NmapError> {
    let mut reader = Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let mut seen_root = false;
    let mut hosts = Vec::new();
    let mut cur = HostAcc::default();

    loop {
        let (e, is_empty) = match reader.read_event().map_err(xml_err)? {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(_) => {
                if let Some(name) = path.pop() {
                    close(&name, &path, &mut cur, &mut hosts);
                }
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };
        let name = e.name().as_ref().to_owned();
        if path.is_empty() && name == "nmaprun" {
            seen_root = true;
        }
        let parent: Vec<&str> = path.iter().map(String::as_str).collect();
        open(&name, &parent, &e, &mut cur)?;
        if is_empty {
            close(&name, &path, &mut cur, &mut hosts);
        } else {
            path.push(name);
        }
    }
    if let Some(open) = path.pop() {
        return Err(NmapError::Truncated(open));
    }
    if !seen_root {
        return Err(NmapError::NotNmap);
    }
    Ok(hosts)
}

/// Flat list of open services across all hosts that have an address.
pub fn parse_nmap_xml(xml: &str) -> Result<Vec<Service>, NmapError> {
    Ok(parse_nmap_hosts(xml)?
        .into_iter()
        .flat_map(|h| h.services)
        .collect())
}

fn open(
    name: &str,
    parent: &[&str],
    e: &BytesStart<'_>,
    cur: &mut HostAcc,
) -> Result<(), NmapError> {
    match (parent, name) {
        (["nmaprun"], "host") => *cur = HostAcc::default(),
        (["nmaprun", "host"], "address") if cur.ip.is_none() => {
            if matches!(attr(e, "addrtype")?.as_str(), "ipv4" | "ipv6") {
                cur.ip = Some(attr(e, "addr")?);
            }
        }
        (["nmaprun", "host", "ports"], "port") => {
            let id = attr(e, "portid")?;
            let port = id.trim().parse().map_err(|_| NmapError::BadPort(id))?;
            let proto = attr(e, "protocol")?;
            cur.port = Some(PortAcc {
                port,
                proto: if proto.is_empty() {
                    "tcp".into()
                } else {
                    proto
                },
                ..PortAcc::default()
            });
        }
        (["nmaprun", "host", "ports", "port"], "state") => {
            if let Some(p) = cur.port.as_mut() {
                p.open = attr(e, "state")? == "open";
            }
        }
        (["nmaprun", "host", "ports", "port"], "service") => {
            if let Some(p) = cur.port.as_mut() {
                p.service = attr(e, "name")?;
                p.product = attr(e, "product")?;
                p.version = attr(e, "version")?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// `parent` is the path after popping `name`.
fn close(name: &str, parent: &[String], cur: &mut HostAcc, hosts: &mut Vec<Host>) {
    let parent: Vec<&str> = parent.iter().map(String::as_str).collect();
    match (parent.as_slice(), name) {
        (["nmaprun", "host", "ports"], "port") => {
            if let Some(p) = cur.port.take().filter(|p| p.open) {
                cur.services.push(Service {
                    port: p.port,
                    proto: p.proto,
                    service: p.service,
                    product: p.product,
                    version: p.version,
                });
            }
        }
        (["nmaprun"], "host") => {
            let done = std::mem::take(cur);
            if let (Some(ip), false) = (done.ip, done.services.is_empty()) {
                hosts.push(Host {
                    ip,
                    services: done.services,
                });
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SINGLE: &str = r#"<?xml version="1.0"?><nmaprun>
        <host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
        <ports>
        <port protocol="tcp" portid="445"><state state="open"/>
        <service name="microsoft-ds" product="Samba smbd" version="4.6.2"/></port>
        <port protocol="tcp" portid="23"><state state="closed"/>
        <service name="telnet"/></port>
        </ports></host></nmaprun>"#;

    #[test]
    fn single_host_drops_closed_ports() {
        let svcs = parse_nmap_xml(SINGLE).unwrap();
        assert_eq!(svcs.len(), 1);
        let s = &svcs[0];
        assert_eq!((s.port, s.proto.as_str()), (445, "tcp"));
        assert_eq!(s.service, "microsoft-ds");
        assert_eq!(s.product, "Samba smbd");
        assert_eq!(s.version, "4.6.2");
    }

    #[test]
    fn multi_host() {
        let mx = r#"<?xml version="1.0"?><nmaprun>
            <host><address addr="10.0.0.5" addrtype="ipv4"/><ports>
            <port protocol="tcp" portid="22"><state state="open"/>
            <service name="ssh" product="OpenSSH"/></port></ports></host>
            <host><address addr="10.0.0.6" addrtype="ipv4"/><ports>
            <port protocol="tcp" portid="445"><state state="open"/>
            <service name="microsoft-ds"/></port></ports></host></nmaprun>"#;
        let hosts = parse_nmap_hosts(mx).unwrap();
        let ips: Vec<_> = hosts.iter().map(|h| h.ip.as_str()).collect();
        assert_eq!(ips, ["10.0.0.5", "10.0.0.6"]);
        assert_eq!(hosts[0].services[0].service, "ssh");
        assert_eq!(hosts[1].services[0].product, "");
    }

    #[test]
    fn skips_hosts_without_address_or_open_ports_and_hosthints() {
        let x = r#"<nmaprun>
            <hosthint><address addr="9.9.9.9" addrtype="ipv4"/></hosthint>
            <host><address addr="aa:bb" addrtype="mac"/><ports>
              <port portid="80"><state state="open"/></port></ports></host>
            <host><address addr="10.0.0.7" addrtype="ipv4"/><ports>
              <port portid="80"><state state="filtered"/></port></ports></host>
            <host><address addr="10.0.0.8" addrtype="ipv4"/><ports>
              <port portid="80"><state state="open"/></port></ports></host>
            </nmaprun>"#;
        let hosts = parse_nmap_hosts(x).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, "10.0.0.8");
        assert_eq!(hosts[0].services[0].proto, "tcp"); // default protocol
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        assert_eq!(parse_nmap_xml("not xml at all"), Err(NmapError::NotNmap));
        assert_eq!(parse_nmap_xml(""), Err(NmapError::NotNmap));
        assert!(matches!(
            parse_nmap_xml("<nmaprun><host></nmaprun>"),
            Err(NmapError::Xml(_))
        ));
        assert!(matches!(
            parse_nmap_xml("<nmaprun><host>"),
            Err(NmapError::Truncated(_))
        ));
        let bad = r#"<nmaprun><host><address addr="1.1.1.1" addrtype="ipv4"/><ports>
            <port portid="x"><state state="open"/></port></ports></host></nmaprun>"#;
        assert_eq!(parse_nmap_hosts(bad), Err(NmapError::BadPort("x".into())));
        let big = bad.replace("\"x\"", "\"70000\"");
        assert!(matches!(parse_nmap_hosts(&big), Err(NmapError::BadPort(_))));
        assert!(parse_nmap_xml("<nmaprun><host><address addr=></host></nmaprun>").is_err());
        assert!(parse_nmap_xml("<other/>").is_err());
    }

    #[test]
    fn empty_run_is_ok() {
        assert_eq!(parse_nmap_xml("<nmaprun/>"), Ok(vec![]));
    }
}
