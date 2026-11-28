//! Reader for the neighbour table printed by `arp -an` (IPv4; IPv6 neighbours are not listed in v1).

use crate::net::Mac;
use std::net::Ipv4Addr;

/// One address seen on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub iface: String,
}

/// The entries of `arp -an`. Incomplete entries and lines that cannot be read are skipped.
#[must_use]
pub fn parse_arp(out: &str) -> Vec<Neighbor> {
    out.lines().filter_map(line).collect()
}

fn line(text: &str) -> Option<Neighbor> {
    let (_, rest) = text.split_once('(')?;
    let (ip, rest) = rest.split_once(") at ")?;
    let (mac, rest) = rest.split_once(' ')?;
    let (_, rest) = rest.split_once("on ")?;
    let iface = rest.split_whitespace().next()?;
    Some(Neighbor { ip: ip.parse().ok()?, mac: mac.parse().ok()?, iface: iface.to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_lines_parse_including_permanent() {
        let out = "? (192.0.2.7) at aa:bb:cc:00:00:07 on vtnet0 expires in 1100 seconds [ethernet]\n\
                   router.lan (192.0.2.1) at aa:bb:cc:00:00:01 on vtnet0 permanent [ethernet]\n";
        let n = parse_arp(out);
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].ip.to_string(), n[0].mac.to_string(), n[0].iface.as_str()), ("192.0.2.7".into(), "aa:bb:cc:00:00:07".into(), "vtnet0"));
        assert_eq!(n[1].ip.to_string(), "192.0.2.1");
    }

    #[test]
    fn arp_short_mac_groups_are_accepted() {
        let n = parse_arp("? (192.0.2.8) at aa:bb:cc:0:0:8 on vtnet1 expires in 30 seconds [ethernet]\n");
        assert_eq!(n[0].mac.to_string(), "aa:bb:cc:00:00:08");
    }

    #[test]
    fn incomplete_arp_lines_are_skipped() {
        let n = parse_arp("? (192.0.2.9) at (incomplete) on vtnet0 expired [ethernet]\n");
        assert!(n.is_empty());
    }

    #[test]
    fn garbage_lines_are_ignored_not_fatal() {
        let out = "arp: something went wrong\n\n? (not-an-ip) at aa:bb:cc:00:00:01 on vtnet0 permanent [ethernet]\n? (192.0.2.5) at aa:bb:cc:00:00:05 on vtnet0 permanent [ethernet]\n";
        let n = parse_arp(out);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].ip.to_string(), "192.0.2.5");
    }
}
