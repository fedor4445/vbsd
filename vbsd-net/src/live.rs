//! Readers for the live system: `ifconfig -a` and `netstat -rn` output.

use crate::ifmodel::Offload;
use crate::net::{Ipv4Cidr, Ipv6Cidr, Mac};
use std::net::{Ipv4Addr, Ipv6Addr};

/// One network interface as the running system shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nic {
    pub name: String,
    pub mac: Option<Mac>,
    /// The UP flag.
    pub up: bool,
    /// A cable or carrier is present.
    pub link: bool,
    pub v4: Vec<Ipv4Cidr>,
    /// Global addresses only (the link-local one every interface has is left out).
    pub v6: Vec<Ipv6Cidr>,
    pub descr: Option<String>,
    /// Offloads the driver offers (`capabilities=` of `ifconfig -m`); `true` means it has it.
    /// All false when the text had no `capabilities=` line.
    pub can: Offload,
    /// Offloads that are on right now (`options=`); `true` means on.
    pub on: Offload,
}

/// The offload words of `options=...<A,B>` / `capabilities=...<A,B>`.
fn offload_of(flags: &str) -> Offload {
    let has = |names: &[&str]| flags.split(',').any(|f| names.contains(&f));
    Offload { rxcsum: has(&["RXCSUM", "RXCSUM_IPV6"]), txcsum: has(&["TXCSUM", "TXCSUM_IPV6"]), tso: has(&["TSO4", "TSO6", "TSO"]), lro: has(&["LRO"]) }
}

/// Pseudo interfaces that are not network cards (tunnels belong to the apps tool).
const SKIPPED: [&str; 8] = ["lo", "pflog", "pfsync", "enc", "ipfw", "tun", "gif", "wg"];

fn skipped(name: &str) -> bool {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
    SKIPPED.contains(&base)
}

/// Read `ifconfig -a`. Loopback, packet-log and similar pseudo interfaces are left out.
#[must_use]
pub fn parse_ifconfig(text: &str) -> Vec<Nic> {
    let mut out: Vec<Nic> = Vec::new();
    let mut keep = false;
    for line in text.lines() {
        if !line.starts_with(['\t', ' ']) && !line.is_empty() {
            let Some((name, rest)) = line.split_once(": flags=") else { keep = false; continue };
            keep = !skipped(name);
            if keep {
                let flags = rest.split(['<', '>']).nth(1).unwrap_or_default();
                let up = flags.split(',').any(|f| f == "UP");
                out.push(Nic { name: name.to_string(), mac: None, up, link: false, v4: Vec::new(), v6: Vec::new(), descr: None, can: Offload::default(), on: Offload::default() });
            }
            continue;
        }
        if !keep {
            continue;
        }
        let Some(nic) = out.last_mut() else { continue };
        let t: Vec<&str> = line.split_whitespace().collect();
        match t.as_slice() {
            ["ether", mac, ..] => nic.mac = mac.parse().ok(),
            ["description:", rest @ ..] => nic.descr = Some(rest.join(" ")),
            ["inet", addr, "netmask", mask, ..] => {
                let mask = mask.trim_start_matches("0x");
                if let (Ok(a), Ok(m)) = (addr.parse::<Ipv4Addr>(), u32::from_str_radix(mask, 16)) {
                    if let Ok(prefix) = u8::try_from(m.leading_ones()) {
                        nic.v4.push(Ipv4Cidr { addr: a, prefix });
                    }
                }
            }
            ["inet6", addr, "prefixlen", len, ..] => {
                let addr = addr.split('%').next().unwrap_or_default();
                if let (Ok(a), Ok(prefix)) = (addr.parse::<Ipv6Addr>(), len.parse::<u8>()) {
                    if a.segments().first().is_some_and(|s| s & 0xffc0 != 0xfe80) {
                        nic.v6.push(Ipv6Cidr { addr: a, prefix });
                    }
                }
            }
            [first, ..] if first.starts_with("options=") || first.starts_with("capabilities=") => {
                let flags = line.split(['<', '>']).nth(1).unwrap_or_default();
                if first.starts_with("options=") {
                    nic.on = offload_of(flags);
                } else {
                    nic.can = offload_of(flags);
                }
            }
            ["status:", rest @ ..] => nic.link = rest.first().is_some_and(|w| *w == "active"),
            _ => {}
        }
    }
    out
}

/// The default routes of the running system.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routes {
    pub default4: Option<Ipv4Addr>,
    pub default6: Option<Ipv6Addr>,
}

/// Read `netstat -rn`: only the default route of each family matters here.
#[must_use]
pub fn parse_routes(text: &str) -> Routes {
    let mut routes = Routes::default();
    let mut v6 = false;
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        match t.as_slice() {
            ["Internet:"] => v6 = false,
            ["Internet6:"] => v6 = true,
            ["default", gw, ..] => {
                let gw = gw.split('%').next().unwrap_or_default();
                if v6 {
                    routes.default6 = routes.default6.or_else(|| gw.parse().ok());
                } else {
                    routes.default4 = routes.default4.or_else(|| gw.parse().ok());
                }
            }
            _ => {}
        }
    }
    routes
}

/// The interface that carries the current ssh session: the one that owns the server address in
/// `SSH_CONNECTION` (`<client> <port> <server> <port>`).
#[must_use]
pub fn session_interface(ssh_connection: Option<&str>, nics: &[Nic]) -> Option<String> {
    let server = ssh_connection?.split_whitespace().nth(2)?;
    if let Ok(v4) = server.parse::<Ipv4Addr>() {
        return nics.iter().find(|n| n.v4.iter().any(|c| c.addr == v4)).map(|n| n.name.clone());
    }
    let v6: Ipv6Addr = server.split('%').next()?.parse().ok()?;
    nics.iter().find(|n| n.v6.iter().any(|c| c.addr == v6)).map(|n| n.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IFCONFIG: &str = "\
em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tdescription: WAN
\toptions=4e527bb<RXCSUM,TXCSUM,VLAN_MTU,VLAN_HWTAGGING>
\tether aa:bb:cc:00:00:01
\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
\tinet 192.0.2.11 netmask 0xffffffff broadcast 192.0.2.11
\tinet6 fe80::a8bb:ccff:fe00:1%em0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8:1::10 prefixlen 64
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
\tnd6 options=23<PERFORMNUD,ACCEPT_RTADV,AUTO_LINKLOCAL>
em1: flags=1008802<BROADCAST,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether aa:bb:cc:00:00:02
\tmedia: Ethernet autoselect (none)
\tstatus: no carrier
em1.10: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether aa:bb:cc:00:00:02
\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255
\tgroups: vlan
\tvlan: 10 vlanproto: 802.1q vlanpcp: 0 parent interface: em1
\tstatus: active
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet6 ::1 prefixlen 128
\tinet 127.0.0.1 netmask 0xff000000
pflog0: flags=1000141<UP,RUNNING,PROMISC,LOWER_UP> metric 0 mtu 33160
\tgroups: pflog
enc0: flags=0<> metric 0 mtu 1536
\tgroups: enc
";

    const ROUTES: &str = "\
Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            192.0.2.254        UGS             em0
127.0.0.1          link#4             UH              lo0
192.0.2.0/24       link#1             U               em0

Internet6:
Destination                       Gateway                       Flags     Netif Expire
default                           fe80::fe%em0                  UGS         em0
::1                               link#4                        UHS         lo0
2001:db8:1::/64                   link#1                        U           em0
";

    #[test]
    fn offloads_on_now_and_offered_are_read_from_options_and_capabilities() {
        let text = "em0: flags=8843<UP> metric 0 mtu 1500\n\toptions=4e527bb<RXCSUM,TXCSUM,TSO4,VLAN_MTU>\n\tcapabilities=4f657bb<RXCSUM,TXCSUM,TSO4,TSO6,LRO,VLAN_MTU>\n\tether aa:bb:cc:00:00:01\nvtnet0: flags=8843<UP> metric 0 mtu 1500\n\toptions=8c00b8<VLAN_MTU,LINKSTATE>\n";
        let nics = parse_ifconfig(text);
        assert_eq!(nics[0].on, Offload { rxcsum: true, txcsum: true, tso: true, lro: false });
        assert_eq!(nics[0].can, Offload { rxcsum: true, txcsum: true, tso: true, lro: true });
        assert!(nics[1].on.is_empty() && nics[1].can.is_empty());
    }

    #[test]
    fn nics_with_several_addresses_and_vlans() {
        let nics = parse_ifconfig(IFCONFIG);
        let names: Vec<&str> = nics.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["em0", "em1", "em1.10"]);
        let em0 = &nics[0];
        assert_eq!(em0.v4.iter().map(ToString::to_string).collect::<Vec<_>>(), vec!["192.0.2.10/24", "192.0.2.11/32"]);
        assert_eq!(em0.v6.iter().map(ToString::to_string).collect::<Vec<_>>(), vec!["2001:db8:1::10/64"], "link-local is left out");
        assert_eq!(em0.descr.as_deref(), Some("WAN"));
    }

    #[test]
    fn loopback_pflog_and_enc_are_skipped() {
        let nics = parse_ifconfig(IFCONFIG);
        assert!(!nics.iter().any(|n| n.name == "lo0" || n.name == "pflog0" || n.name == "enc0"));
    }

    #[test]
    fn link_state_and_mac() {
        let nics = parse_ifconfig(IFCONFIG);
        assert_eq!(nics[0].mac.unwrap().to_string(), "aa:bb:cc:00:00:01");
        assert!(nics[0].up && nics[0].link);
        assert!(!nics[1].up && !nics[1].link, "em1 is down and has no carrier");
        assert!(nics[2].up && nics[2].link);
    }

    #[test]
    fn default_routes_both_families() {
        let r = parse_routes(ROUTES);
        assert_eq!(r.default4, Some("192.0.2.254".parse().unwrap()));
        assert_eq!(r.default6, Some("fe80::fe".parse().unwrap()), "the zone id is dropped");
    }

    #[test]
    fn no_default_route_is_none() {
        let r = parse_routes("Internet:\nDestination Gateway Flags Netif Expire\n127.0.0.1 link#4 UH lo0\n");
        assert_eq!((r.default4, r.default6), (None, None));
    }

    #[test]
    fn session_interface_found_by_server_address() {
        let nics = parse_ifconfig(IFCONFIG);
        assert_eq!(session_interface(Some("198.51.100.77 52000 198.51.100.1 22"), &nics).as_deref(), Some("em1.10"));
        assert_eq!(session_interface(Some("2001:db8:1::99 52000 2001:db8:1::10 22"), &nics).as_deref(), Some("em0"));
        assert_eq!(session_interface(Some("192.0.2.5 1 203.0.113.9 22"), &nics), None, "an address no NIC has");
    }

    #[test]
    fn no_ssh_connection_means_no_session_interface() {
        let nics = parse_ifconfig(IFCONFIG);
        assert_eq!(session_interface(None, &nics), None);
        assert_eq!(session_interface(Some("garbage"), &nics), None);
    }
}
