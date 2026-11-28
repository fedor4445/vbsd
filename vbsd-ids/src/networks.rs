//! The networks the router has an address in, and which one an address belongs to. Pure: no I/O.
//! Used to silence a rule for a whole network ("the network of this address") and, later, to write
//! `HOME_NET`.

use crate::nics::Detected;
use std::net::IpAddr;

/// One network the router is attached to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Net {
    /// The card (`igb1.20`).
    pub card: String,
    /// The network, normalised ("198.51.100.0/24").
    pub cidr: String,
}

/// The smallest prefix a network silence may have: wider than this is "everything", and that is what
/// disabling the rule is for.
pub const MIN_V4: u8 = 8;
pub const MIN_V6: u8 = 32;

fn mask_v4(ip: u32, bits: u8) -> u32 {
    if bits == 0 { 0 } else { ip & (u32::MAX << (32 - u32::from(bits))) }
}

fn mask_v6(ip: u128, bits: u8) -> u128 {
    if bits == 0 { 0 } else { ip & (u128::MAX << (128 - u32::from(bits))) }
}

/// The network part of `addr/bits`, as text. None for an address that does not parse or whose prefix
/// is out of range.
#[must_use]
pub fn network_of(spec: &str) -> Option<(IpAddr, u8)> {
    let (a, p) = spec.split_once('/')?;
    let ip: IpAddr = a.parse().ok()?;
    let bits: u8 = p.parse().ok()?;
    match ip {
        IpAddr::V4(v) if bits <= 32 => Some((IpAddr::V4(mask_v4(u32::from(v), bits).into()), bits)),
        IpAddr::V6(v) if bits <= 128 => Some((IpAddr::V6(mask_v6(u128::from(v), bits).into()), bits)),
        _ => None,
    }
}

/// Every network the cards have an address in. Loopback and host-only (/32, /128) addresses are left out:
/// they are not networks other machines sit in.
#[must_use]
pub fn from_cards(cards: &[Detected]) -> Vec<Net> {
    let mut out: Vec<Net> = Vec::new();
    for c in cards {
        for spec in &c.addrs {
            let Some((ip, bits)) = network_of(spec) else { continue };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if bits == max || ip.is_loopback() {
                continue;
            }
            let n = Net { card: c.name.clone(), cidr: format!("{ip}/{bits}") };
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

/// Whether `ip` lies inside `cidr`.
#[must_use]
pub fn contains(cidr: &str, ip: &str) -> bool {
    let Some((net, bits)) = network_of(cidr) else { return false };
    let Ok(ip) = ip.parse::<IpAddr>() else { return false };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => mask_v4(u32::from(i), bits) == u32::from(n),
        (IpAddr::V6(n), IpAddr::V6(i)) => mask_v6(u128::from(i), bits) == u128::from(n),
        _ => false,
    }
}

/// The router's network that holds `ip` (the narrowest, if two overlap).
#[must_use]
pub fn find(nets: &[Net], ip: &str) -> Option<Net> {
    let bare = ip.split('/').next().unwrap_or(ip);
    nets.iter()
        .filter(|n| contains(&n.cidr, bare))
        .max_by_key(|n| n.cidr.rsplit('/').next().and_then(|b| b.parse::<u8>().ok()).unwrap_or(0))
        .cloned()
}

/// Whether a prefix is wide enough to be refused as "everything".
#[must_use]
pub fn too_wide(spec: &str) -> bool {
    let Some((ip, bits)) = network_of(spec) else { return false };
    bits < if ip.is_ipv4() { MIN_V4 } else { MIN_V6 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nics::Kind;

    fn card(name: &str, addrs: &[&str]) -> Detected {
        Detected {
            name: name.into(), kind: Kind::Physical, hardware: None, bus: None, mac: None, up: true, link: true, speed: None,
            addrs: addrs.iter().map(|s| (*s).to_string()).collect(), default_route: false, dhcp: false,
        }
    }

    #[test]
    fn a_card_address_becomes_its_network() {
        let n = from_cards(&[card("igb1.20", &["198.51.100.7/24", "2001:db8:1::1/64"])]);
        assert_eq!(n[0], Net { card: "igb1.20".into(), cidr: "198.51.100.0/24".into() });
        assert_eq!(n[1].cidr, "2001:db8:1::/64");
    }

    #[test]
    fn host_addresses_and_loopback_are_not_networks() {
        assert!(from_cards(&[card("lo0", &["127.0.0.1/8"]), card("wg0", &["10.9.0.1/32"])]).is_empty());
    }

    #[test]
    fn an_address_is_matched_to_the_narrowest_network() {
        let nets = from_cards(&[card("igb0", &["10.0.0.1/8"]), card("igb1", &["10.1.2.1/24"])]);
        assert_eq!(find(&nets, "10.1.2.9").unwrap().card, "igb1");
        assert_eq!(find(&nets, "10.7.7.7").unwrap().card, "igb0");
        assert!(find(&nets, "192.0.2.1").is_none());
        assert!(find(&nets, "not-an-ip").is_none());
    }

    #[test]
    fn v4_and_v6_never_match_each_other() {
        assert!(!contains("198.51.100.0/24", "2001:db8::1"));
        assert!(contains("2001:db8::/32", "2001:db8:5::1"));
    }

    #[test]
    fn everything_is_too_wide_to_silence() {
        assert!(too_wide("0.0.0.0/0") && too_wide("10.0.0.0/7") && too_wide("::/0") && too_wide("2001::/31"));
        assert!(!too_wide("10.0.0.0/8") && !too_wide("2001:db8::/32") && !too_wide("192.0.2.5"));
    }
}
