//! Reading `ifconfig -a`: which interfaces and networks exist, and which one the session uses.

use crate::edit::{Live, LiveIface};
use crate::keys::IfaceStatus;
use crate::wgconf::Cidr;
use std::net::IpAddr;

/// One interface and its global addresses, with their prefix lengths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nic {
    pub name: String,
    pub up: bool,
    pub addrs: Vec<Cidr>,
}

const SKIPPED: [&str; 5] = ["lo", "pflog", "pfsync", "enc", "ipfw"];

fn prefix_of_mask(mask: &str) -> Option<u8> {
    let bits = u32::from_str_radix(mask.strip_prefix("0x")?, 16).ok()?;
    u8::try_from(bits.count_ones()).ok()
}

/// Parse `ifconfig -a`. Loopback and pseudo interfaces are left out, and so are link-local
/// addresses.
#[must_use]
pub fn parse_ifconfig(text: &str) -> Vec<Nic> {
    let mut out: Vec<Nic> = Vec::new();
    let mut keep = false;
    for line in text.lines() {
        if !line.starts_with(['\t', ' ']) && !line.is_empty() {
            let Some((name, rest)) = line.split_once(": flags=") else {
                keep = false;
                continue;
            };
            keep = !SKIPPED.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit()));
            if keep {
                let flags = rest.split(['<', '>']).nth(1).unwrap_or_default();
                out.push(Nic { name: name.to_string(), up: flags.split(',').any(|f| f == "UP"), addrs: Vec::new() });
            }
            continue;
        }
        if !keep {
            continue;
        }
        let Some(nic) = out.last_mut() else { continue };
        let t: Vec<&str> = line.split_whitespace().collect();
        match t.as_slice() {
            ["inet", addr, "netmask", mask, ..] | ["inet", addr, "-->", _, "netmask", mask, ..] => {
                if let (Ok(a), Some(prefix)) = (addr.parse::<IpAddr>(), prefix_of_mask(mask)) {
                    nic.addrs.push(Cidr { addr: a, prefix });
                }
            }
            ["inet6", addr, "prefixlen", p, ..] => {
                let a = addr.split('%').next().unwrap_or_default();
                if let (Ok(IpAddr::V6(v6)), Ok(prefix)) = (a.parse::<IpAddr>(), p.parse::<u8>()) {
                    if v6.segments().first().is_some_and(|s| s & 0xffc0 != 0xfe80) {
                        nic.addrs.push(Cidr { addr: IpAddr::V6(v6), prefix });
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// What the edit rules need to know, from the interfaces and the settings read.
#[must_use]
pub fn to_live(nics: &[Nic], status: &[IfaceStatus], forwarding_v4: bool, forwarding_v6: bool, pf_enabled: bool) -> Live {
    let ifaces = nics
        .iter()
        .map(|n| LiveIface { name: n.name.clone(), addrs: n.addrs.clone(), listen_port: status.iter().find(|s| s.name == n.name).and_then(|s| s.listen_port) })
        .collect();
    Live { ifaces, forwarding_v4: Some(forwarding_v4), forwarding_v6: Some(forwarding_v6), pf_enabled, pf_udp_ports: Vec::new(), default_route: None }
}

/// The interface the person's ssh session arrives on: the one that carries the server address of
/// `SSH_CONNECTION`.
#[must_use]
pub fn session_interface(connection: Option<&str>, nics: &[Nic]) -> Option<String> {
    let server: IpAddr = connection?.split_whitespace().nth(2)?.parse().ok()?;
    nics.iter().find(|n| n.addrs.iter().any(|a| a.addr == server)).map(|n| n.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const IFCONFIG: &str = "\
vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether aa:bb:cc:00:00:01
\tinet 203.0.113.10 netmask 0xffffff00 broadcast 203.0.113.255
\tinet6 fe80::a8bb:ccff:fe00:1%vtnet0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8:ff::10 prefixlen 64
vtnet1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
wg9: flags=10080c1<UP,RUNNING,NOARP,MULTICAST,LOWER_UP> metric 0 mtu 1420
\tinet 10.77.0.1 netmask 0xffffff00
\tinet6 fd00:77::1 prefixlen 64
\tgroups: wg
";

    #[test]
    fn interfaces_are_read_with_prefixes_and_pseudo_ones_skipped() {
        let nics = parse_ifconfig(IFCONFIG);
        let names: Vec<&str> = nics.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["vtnet0", "vtnet1", "wg9"]);
        let v0 = nics.first().unwrap();
        assert!(v0.up);
        assert_eq!(v0.addrs.iter().map(ToString::to_string).collect::<Vec<_>>(), ["203.0.113.10/24", "2001:db8:ff::10/64"], "link-local is left out");
        assert_eq!(nics.last().unwrap().addrs.iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.77.0.1/24", "fd00:77::1/64"]);
    }

    #[test]
    fn point_to_point_addresses_are_read() {
        let n = parse_ifconfig("tun0: flags=8051<UP,POINTOPOINT> metric 0 mtu 1500\n\tinet 10.8.0.1 --> 10.8.0.2 netmask 0xffffffff\n");
        assert_eq!(n.first().unwrap().addrs.first().unwrap().to_string(), "10.8.0.1/32");
    }

    #[test]
    fn the_edit_rules_get_addresses_and_listen_ports() {
        let nics = parse_ifconfig(IFCONFIG);
        let status = vec![IfaceStatus { name: "wg9".into(), public_key: String::new(), listen_port: Some(51820), peers: Vec::new() }];
        let live = to_live(&nics, &status, false, true, true);
        let wg = live.ifaces.iter().find(|i| i.name == "wg9").unwrap();
        assert_eq!((wg.listen_port, wg.addrs.len()), (Some(51820), 2));
        assert_eq!((live.forwarding_v4, live.forwarding_v6, live.pf_enabled), (Some(false), Some(true), true));
    }

    #[test]
    fn the_session_interface_is_the_one_with_the_servers_address() {
        let nics = parse_ifconfig(IFCONFIG);
        assert_eq!(session_interface(Some("192.0.2.77 5555 192.0.2.1 22"), &nics).as_deref(), Some("vtnet1"));
        assert_eq!(session_interface(Some("10.77.0.2 5555 10.77.0.1 22"), &nics).as_deref(), Some("wg9"));
        assert_eq!(session_interface(Some("192.0.2.77 5555 198.18.0.1 22"), &nics), None);
        for none in [Some(""), Some("garbage"), None] {
            assert_eq!(session_interface(none, &nics), None);
        }
    }
}
