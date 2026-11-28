//! Reading `ifconfig -a`: which interfaces exist and which addresses they have, and which interface
//! carries the ssh session.

use crate::edit::{Live, LiveIface};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nic {
    pub name: String,
    pub up: bool,
    /// Every address the interface has (link-local ones included).
    pub addrs: Vec<IpAddr>,
}

impl Nic {
    fn has_global(&self, v6: bool) -> bool {
        self.addrs.iter().any(|a| match a {
            IpAddr::V4(_) => !v6,
            IpAddr::V6(x) => v6 && x.segments().first().is_some_and(|s| s & 0xffc0 != 0xfe80),
        })
    }
}

/// Pseudo interfaces that are not places rules apply to.
const SKIPPED: [&str; 5] = ["lo", "pflog", "pfsync", "enc", "ipfw"];

/// Read `ifconfig -a`. Loopback and packet-log pseudo interfaces are left out.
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
        if let [kind @ ("inet" | "inet6"), addr, ..] = t.as_slice() {
            let _ = kind;
            if let Ok(a) = addr.split('%').next().unwrap_or_default().parse::<IpAddr>() {
                nic.addrs.push(a);
            }
        }
    }
    out
}

/// What the warnings need to know about the interfaces.
#[must_use]
pub fn to_live(nics: &[Nic], pf_boot_enabled: bool) -> Live {
    Live { ifaces: nics.iter().map(|n| LiveIface { name: n.name.clone(), has_v4: n.has_global(false), has_v6: n.has_global(true), addrs: n.addrs.clone() }).collect(), pf_boot_enabled, session_ip: None }
}

/// The interface the ssh session arrives on: the one that has the session's server address.
/// `SSH_CONNECTION` is "client-ip client-port server-ip server-port".
#[must_use]
pub fn session_interface(connection: Option<&str>, nics: &[Nic]) -> Option<String> {
    let server: IpAddr = connection?.split_whitespace().nth(2)?.parse().ok()?;
    nics.iter().find(|n| n.addrs.contains(&server)).map(|n| n.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const IFCONFIG: &str = "\
em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether aa:bb:cc:00:00:01
\tinet 203.0.113.10 netmask 0xffffff00 broadcast 203.0.113.255
\tinet6 fe80::a8bb:ccff:fe00:1%em0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8:ff::10 prefixlen 64
em1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 fe80::2%em1 prefixlen 64 scopeid 0x2
em2: flags=1008802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether aa:bb:cc:00:00:03
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
pflog0: flags=100<PROMISC> metric 0 mtu 33152
";

    #[test]
    fn interfaces_and_their_addresses_are_read_and_pseudo_ones_skipped() {
        let nics = parse_ifconfig(IFCONFIG);
        let names: Vec<&str> = nics.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["em0", "em1", "em2"]);
        assert!(nics[0].up && !nics[2].up);
        assert_eq!(nics[0].addrs.len(), 3);
        assert!(nics[2].addrs.is_empty());
    }

    #[test]
    fn tunnels_are_listed_because_they_need_rules_too() {
        let text = format!("{IFCONFIG}tun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> metric 0 mtu 1500\n\tinet 10.8.0.1 --> 10.8.0.2 netmask 0xffffffff\n");
        let nics = parse_ifconfig(&text);
        let tun = nics.iter().find(|n| n.name == "tun0").expect("tun0 listed");
        assert!(tun.addrs.contains(&"10.8.0.1".parse().unwrap()));
        assert!(to_live(&nics, true).ifaces.iter().any(|i| i.name == "tun0" && i.has_v4));
    }

    #[test]
    fn global_addresses_count_but_link_local_ones_do_not() {
        let nics = parse_ifconfig(IFCONFIG);
        let live = to_live(&nics, true);
        let by = |n: &str| live.ifaces.iter().find(|i| i.name == n).unwrap().clone();
        assert!(by("em0").has_v4 && by("em0").has_v6);
        assert!(by("em1").has_v4 && !by("em1").has_v6, "only a link-local IPv6 address");
        assert!(!by("em2").has_v4 && !by("em2").has_v6);
    }

    #[test]
    fn the_session_interface_is_the_one_with_the_servers_address() {
        let nics = parse_ifconfig(IFCONFIG);
        assert_eq!(session_interface(Some("192.0.2.77 5555 192.0.2.1 22"), &nics).as_deref(), Some("em1"));
        assert_eq!(session_interface(Some("2001:db8:ff::99 5555 2001:db8:ff::10 22"), &nics).as_deref(), Some("em0"));
        assert_eq!(session_interface(Some("192.0.2.77 5555 198.18.0.1 22"), &nics), None);
        assert_eq!(session_interface(Some(""), &nics), None);
        assert_eq!(session_interface(Some("garbage"), &nics), None);
        assert_eq!(session_interface(None, &nics), None);
    }
}
