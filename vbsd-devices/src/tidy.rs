//! The tidy-up check: problems in the reservations, names and devices, in plain words.

use crate::devices::{Device, How};
use crate::kea_conf::{KeaConf, Subnet};
use crate::names::NameEntry;
use crate::net::Mac;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The same MAC reserved twice in one subnet (Kea itself refuses this).
    DuplicateMac(Mac),
    /// The same address reserved for two devices.
    DuplicateIp(Ipv4Addr),
    /// A reservation inside the dynamic pool: DHCP may give that address to someone else first.
    InPool { mac: Mac, ip: Ipv4Addr },
    /// A reservation whose address is not inside its own subnet.
    OutsideSubnets { mac: Mac, ip: Ipv4Addr },
    /// One name pointing at several addresses.
    NameManyIps(String),
    /// One address with several names.
    IpManyNames(Ipv4Addr),
    /// A name pointing at an address no device has.
    NameWithoutDevice { name: String, ip: Ipv4Addr },
    /// A reserved device not seen for this many days (only when the check is switched on).
    NotSeenFor { mac: Mac, days: u64 },
    /// A device with a fixed address inside the dynamic pool.
    StaticInPool { mac: Mac, ip: Ipv4Addr },
}

impl Problem {
    /// The problem in plain words.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Problem::DuplicateMac(mac) => format!("{mac} is reserved more than once in the same subnet"),
            Problem::DuplicateIp(ip) => format!("{ip} is reserved for more than one device"),
            Problem::InPool { mac, ip } => format!("the reservation {mac} -> {ip} is inside the dynamic pool, so DHCP may hand that address to another device first"),
            Problem::OutsideSubnets { mac, ip } => format!("the reservation {mac} -> {ip} is not inside its own subnet, so it can never be used"),
            Problem::NameManyIps(name) => format!("the name {name} points at more than one address"),
            Problem::IpManyNames(ip) => format!("{ip} has more than one name"),
            Problem::NameWithoutDevice { name, ip } => format!("the name {name} points at {ip}, but no device has that address"),
            Problem::NotSeenFor { mac, days } => format!("the reserved device {mac} has not been seen for {days} days"),
            Problem::StaticInPool { mac, ip } => format!("the device {mac} uses the fixed address {ip}, which is inside the dynamic pool"),
        }
    }
}

fn in_pool(subnet: &Subnet, ip: Ipv4Addr) -> bool {
    subnet.pools.iter().any(|(a, b)| *a <= ip && ip <= *b)
}

/// Look for problems. `not_seen_days` switches on the "not seen for N days" check (it needs
/// sightings recorded over time, so it says nothing about a device never recorded).
#[must_use]
pub fn check(conf: &KeaConf, devices: &[Device], names: &[NameEntry], not_seen_days: Option<u64>, now: u64) -> Vec<Problem> {
    let mut out = Vec::new();
    let mut ips: BTreeMap<Ipv4Addr, usize> = BTreeMap::new();
    for subnet in &conf.subnets {
        let mut macs: BTreeMap<Mac, usize> = BTreeMap::new();
        for r in &subnet.reservations {
            *macs.entry(r.mac).or_default() += 1;
            *ips.entry(r.ip).or_default() += 1;
            if !subnet.cidr.contains(r.ip) {
                out.push(Problem::OutsideSubnets { mac: r.mac, ip: r.ip });
            } else if in_pool(subnet, r.ip) {
                out.push(Problem::InPool { mac: r.mac, ip: r.ip });
            }
        }
        out.extend(macs.into_iter().filter(|(_, n)| *n > 1).map(|(m, _)| Problem::DuplicateMac(m)));
    }
    out.extend(ips.into_iter().filter(|(_, n)| *n > 1).map(|(ip, _)| Problem::DuplicateIp(ip)));

    let unique: BTreeSet<(&str, Ipv4Addr)> = names.iter().map(|n| (n.name.as_str(), n.ip)).collect();
    let mut by_name: BTreeMap<&str, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    let mut by_ip: BTreeMap<Ipv4Addr, BTreeSet<&str>> = BTreeMap::new();
    for (name, ip) in &unique {
        by_name.entry(name).or_default().insert(*ip);
        by_ip.entry(*ip).or_default().insert(name);
    }
    out.extend(by_name.into_iter().filter(|(_, v)| v.len() > 1).map(|(n, _)| Problem::NameManyIps(n.to_string())));
    out.extend(by_ip.into_iter().filter(|(_, v)| v.len() > 1).map(|(ip, _)| Problem::IpManyNames(ip)));
    for (name, ip) in &unique {
        if !devices.iter().any(|d| d.ips.contains(ip)) {
            out.push(Problem::NameWithoutDevice { name: (*name).to_string(), ip: *ip });
        }
    }

    for d in devices {
        if d.how == How::Static {
            for ip in &d.ips {
                if conf.subnets.iter().any(|s| s.cidr.contains(*ip) && in_pool(s, *ip)) {
                    out.push(Problem::StaticInPool { mac: d.mac, ip: *ip });
                }
            }
        }
        if let (Some(limit), Some(seen), true) = (not_seen_days, d.last_seen, d.in_reservations && !d.in_arp_now) {
            let days = now.saturating_sub(seen) / 86_400;
            if days >= limit {
                out.push(Problem::NotSeenFor { mac: d.mac, days });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::join;
    use crate::kea_conf::parse;
    use crate::neigh::Neighbor;
    use crate::seen::Seen;
    use std::io;
    use std::path::Path;

    const DAY: u64 = 86_400;

    fn conf(reservations: &str) -> KeaConf {
        let text = format!(
            r#"{{ "Dhcp4": {{ "subnet4": [
              {{ "id": 1, "subnet": "192.0.2.0/24", "pools": [ {{ "pool": "192.0.2.100 - 192.0.2.199" }} ], "reservations": [ {reservations} ] }},
              {{ "id": 2, "subnet": "198.51.100.0/24", "pools": [ {{ "pool": "198.51.100.100 - 198.51.100.199" }} ] }} ] }} }}"#
        );
        parse(&text, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap()
    }

    fn res(mac: u8, ip: &str) -> String {
        format!(r#"{{ "hw-address": "aa:bb:cc:00:00:{mac:02x}", "ip-address": "{ip}" }}"#)
    }

    fn mac(n: u8) -> Mac {
        format!("aa:bb:cc:00:00:{n:02x}").parse().unwrap()
    }

    fn entry(name: &str, ip: &str) -> NameEntry {
        NameEntry { name: name.into(), ip: ip.parse().unwrap() }
    }

    fn run(c: &KeaConf, neigh: &[Neighbor], names: &[NameEntry], seen: &Seen, days: Option<u64>, now: u64) -> Vec<Problem> {
        let devices = join(c, &[], neigh, names, seen, "lan");
        check(c, &devices, names, days, now)
    }

    fn quiet(c: &KeaConf) -> Vec<Problem> {
        run(c, &[], &[], &Seen::default(), None, 0)
    }

    #[test]
    fn a_clean_setup_has_no_problems() {
        let c = conf(&format!("{}, {}", res(1, "192.0.2.20"), res(2, "192.0.2.30")));
        let names = [entry("printer.lan", "192.0.2.20")];
        assert_eq!(run(&c, &[], &names, &Seen::default(), None, 0), vec![]);
    }

    #[test]
    fn duplicate_ip_and_duplicate_mac_in_one_subnet_are_found() {
        let c = conf(&format!("{}, {}", res(1, "192.0.2.20"), res(2, "192.0.2.20")));
        assert!(quiet(&c).contains(&Problem::DuplicateIp("192.0.2.20".parse().unwrap())));
        let c = conf(&format!("{}, {}", res(1, "192.0.2.20"), res(1, "192.0.2.21")));
        assert!(quiet(&c).contains(&Problem::DuplicateMac(mac(1))));
    }

    #[test]
    fn one_mac_in_two_different_subnets_is_not_a_problem() {
        let mut c = conf(&res(1, "192.0.2.20"));
        c.subnets[1].reservations = vec![crate::kea_conf::Reservation { mac: mac(1), ip: "198.51.100.20".parse().unwrap(), hostname: None, extra: serde_json::Map::new() }];
        assert!(!quiet(&c).iter().any(|p| matches!(p, Problem::DuplicateMac(_))), "{:?}", quiet(&c));
    }

    #[test]
    fn a_reservation_inside_the_pool_is_found() {
        let c = conf(&res(1, "192.0.2.150"));
        assert!(quiet(&c).contains(&Problem::InPool { mac: mac(1), ip: "192.0.2.150".parse().unwrap() }));
    }

    #[test]
    fn a_reservation_outside_its_subnet_is_found() {
        let c = conf(&res(1, "203.0.113.5"));
        assert!(quiet(&c).contains(&Problem::OutsideSubnets { mac: mac(1), ip: "203.0.113.5".parse().unwrap() }));
        let c = conf(&res(1, "198.51.100.5"));
        assert!(quiet(&c).iter().any(|p| matches!(p, Problem::OutsideSubnets { .. })), "inside another subnet is still outside its own");
    }

    #[test]
    fn name_and_address_mismatches_are_found() {
        let c = conf(&res(1, "192.0.2.20"));
        let names = [entry("printer.lan", "192.0.2.20"), entry("printer.lan", "192.0.2.21"), entry("alias.lan", "192.0.2.20"), entry("ghost.lan", "192.0.2.77")];
        let found = run(&c, &[], &names, &Seen::default(), None, 0);
        assert!(found.contains(&Problem::NameManyIps("printer.lan".into())), "{found:?}");
        assert!(found.contains(&Problem::IpManyNames("192.0.2.20".parse().unwrap())), "{found:?}");
        assert!(found.contains(&Problem::NameWithoutDevice { name: "ghost.lan".into(), ip: "192.0.2.77".parse().unwrap() }), "{found:?}");
    }

    #[test]
    fn an_exact_duplicate_name_entry_is_not_a_name_with_many_ips() {
        let c = conf(&res(1, "192.0.2.20"));
        let names = [entry("printer.lan", "192.0.2.20"), entry("printer.lan", "192.0.2.20")];
        let found = run(&c, &[], &names, &Seen::default(), None, 0);
        assert!(!found.iter().any(|p| matches!(p, Problem::NameManyIps(_) | Problem::IpManyNames(_))), "{found:?}");
    }

    #[test]
    fn a_static_device_inside_the_pool_is_found() {
        let c = conf("");
        let neigh = [Neighbor { ip: "192.0.2.150".parse().unwrap(), mac: mac(9), iface: "vtnet0".into() }];
        let found = run(&c, &neigh, &[], &Seen::default(), None, 0);
        assert!(found.contains(&Problem::StaticInPool { mac: mac(9), ip: "192.0.2.150".parse().unwrap() }), "{found:?}");
    }

    #[test]
    fn not_seen_is_off_by_default_and_needs_data() {
        let c = conf(&res(1, "192.0.2.20"));
        let mut seen = Seen::default();
        seen.record(&[mac(1)], 1_000);
        let now = 1_000 + 100 * DAY;
        assert!(!run(&c, &[], &[], &seen, None, now).iter().any(|p| matches!(p, Problem::NotSeenFor { .. })), "off by default");
        let found = run(&c, &[], &[], &seen, Some(30), now);
        assert!(found.contains(&Problem::NotSeenFor { mac: mac(1), days: 100 }), "{found:?}");
        let no_data = run(&c, &[], &[], &Seen::default(), Some(30), now);
        assert!(!no_data.iter().any(|p| matches!(p, Problem::NotSeenFor { .. })), "no sighting recorded, nothing to say");
        let recent = run(&c, &[], &[], &seen, Some(300), now);
        assert!(!recent.iter().any(|p| matches!(p, Problem::NotSeenFor { .. })));
    }

    #[test]
    fn a_reserved_device_that_is_on_the_wire_now_is_never_not_seen() {
        let c = conf(&res(1, "192.0.2.20"));
        let mut seen = Seen::default();
        seen.record(&[mac(1)], 1_000);
        let neigh = [Neighbor { ip: "192.0.2.20".parse().unwrap(), mac: mac(1), iface: "vtnet0".into() }];
        assert!(!run(&c, &neigh, &[], &seen, Some(1), 1_000 + 100 * DAY).iter().any(|p| matches!(p, Problem::NotSeenFor { .. })));
    }

    #[test]
    fn every_problem_describes_itself_in_words() {
        let ip: std::net::Ipv4Addr = "192.0.2.20".parse().unwrap();
        for p in [
            Problem::DuplicateMac(mac(1)),
            Problem::DuplicateIp(ip),
            Problem::InPool { mac: mac(1), ip },
            Problem::OutsideSubnets { mac: mac(1), ip },
            Problem::NameManyIps("a.lan".into()),
            Problem::IpManyNames(ip),
            Problem::NameWithoutDevice { name: "a.lan".into(), ip },
            Problem::NotSeenFor { mac: mac(1), days: 40 },
            Problem::StaticInPool { mac: mac(1), ip },
        ] {
            let text = p.describe();
            assert!(text.len() > 20 && !text.contains("{:?}") && !text.contains("Problem"), "{text}");
        }
    }
}
