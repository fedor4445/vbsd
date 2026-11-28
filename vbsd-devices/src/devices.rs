//! Everything on the networks as one list, joined by MAC address from Kea, the neighbour table
//! and the names backend.

use crate::kea_conf::KeaConf;
use crate::leases::Lease;
use crate::names::NameEntry;
use crate::neigh::Neighbor;
use crate::net::Mac;
use crate::seen::Seen;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// How a device got its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// A DHCP reservation in Kea.
    Reserved,
    /// An ordinary DHCP lease.
    Lease,
    /// Seen on the wire only: a fixed address set on the device itself.
    Static,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Device {
    pub mac: Mac,
    pub ips: Vec<Ipv4Addr>,
    pub name: Option<String>,
    pub how: How,
    pub subnet_id: Option<u32>,
    pub in_arp_now: bool,
    /// When vbsd-devices last saw it (from the sightings store), if ever.
    pub last_seen: Option<u64>,
    pub in_reservations: bool,
    /// The names backend has an entry pointing at one of its addresses.
    pub has_dns_name: bool,
    /// The full name: the name with the configured domain after it (`printer` becomes `printer.lan`);
    /// a name that already has dots (a record in another domain) is shown as it is.
    pub fqdn: Option<String>,
    /// The note on the reservation: Kea's own `user-context` `comment`.
    pub description: Option<String>,
}

/// The text of the `comment` in a reservation's `user-context`, if there is one.
#[must_use]
pub fn comment_of(extra: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    extra.get("user-context")?.get("comment")?.as_str().map(str::to_string).filter(|c| !c.is_empty())
}

#[derive(Default)]
struct Acc {
    ips: BTreeSet<Ipv4Addr>,
    reservation_name: Option<String>,
    description: Option<String>,
    lease_name: Option<String>,
    reserved: bool,
    leased: bool,
    arp: bool,
    subnet: Option<u32>,
}

/// Join the sources into one row per MAC, sorted by subnet and then address. The name comes from
/// the reservation's hostname, then the names backend (the `domain` suffix removed), then the lease.
#[must_use]
pub fn join(conf: &KeaConf, leases: &[Lease], neigh: &[Neighbor], names: &[NameEntry], seen: &Seen, domain: &str) -> Vec<Device> {
    let mut map: BTreeMap<Mac, Acc> = BTreeMap::new();
    for subnet in &conf.subnets {
        for r in &subnet.reservations {
            let a = map.entry(r.mac).or_default();
            a.ips.insert(r.ip);
            a.reserved = true;
            if a.reservation_name.is_none() {
                a.reservation_name.clone_from(&r.hostname);
            }
            if a.description.is_none() {
                a.description = comment_of(&r.extra);
            }
            a.subnet.get_or_insert(subnet.id);
        }
    }
    for l in leases {
        let a = map.entry(l.mac).or_default();
        a.ips.insert(l.ip);
        a.leased = true;
        if a.lease_name.is_none() {
            a.lease_name.clone_from(&l.hostname);
        }
        a.subnet.get_or_insert(l.subnet_id);
    }
    for n in neigh {
        let a = map.entry(n.mac).or_default();
        a.ips.insert(n.ip);
        a.arp = true;
    }
    let suffix = format!(".{domain}");
    let mut out: Vec<Device> = map
        .into_iter()
        .map(|(mac, a)| {
            let subnet_id = a.subnet.or_else(|| a.ips.iter().find_map(|ip| conf.subnets.iter().find(|s| s.cidr.contains(*ip)).map(|s| s.id)));
            let dns = names.iter().find(|n| a.ips.contains(&n.ip));
            let name = a
                .reservation_name
                .clone()
                .or_else(|| dns.map(|n| n.name.strip_suffix(&suffix).unwrap_or(&n.name).to_string()))
                .or_else(|| a.lease_name.clone());
            let how = if a.reserved {
                How::Reserved
            } else if a.leased {
                How::Lease
            } else {
                How::Static
            };
            let fqdn = name.as_ref().map(|n| if n.contains('.') { n.clone() } else { format!("{n}{suffix}") });
            Device {
                mac,
                ips: a.ips.into_iter().collect(),
                name,
                how,
                subnet_id,
                in_arp_now: a.arp,
                last_seen: seen.last(&mac),
                in_reservations: a.reserved,
                has_dns_name: dns.is_some(),
                fqdn,
                description: a.description,
            }
        })
        .collect();
    out.sort_by_key(|d| (d.subnet_id.unwrap_or(u32::MAX), d.ips.first().copied()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kea_conf::parse;
    use std::io;
    use std::path::Path;

    fn conf() -> KeaConf {
        let text = r#"{ "Dhcp4": { "subnet4": [
          { "id": 1, "subnet": "192.0.2.0/24", "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
            "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ] },
          { "id": 2, "subnet": "198.51.100.0/24" } ] } }"#;
        parse(text, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap()
    }

    fn mac(n: u8) -> Mac {
        format!("aa:bb:cc:00:00:{n:02x}").parse().unwrap()
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn lease(n: u8, addr: &str, host: Option<&str>) -> Lease {
        Lease { ip: ip(addr), mac: mac(n), hostname: host.map(str::to_string), expires: 9_999, subnet_id: 1 }
    }

    fn arp(n: u8, addr: &str) -> Neighbor {
        Neighbor { ip: ip(addr), mac: mac(n), iface: "vtnet0".into() }
    }

    fn by(d: &[Device], n: u8) -> &Device {
        d.iter().find(|x| x.mac == mac(n)).unwrap()
    }

    fn entry(name: &str, addr: &str) -> NameEntry {
        NameEntry { name: name.into(), ip: ip(addr) }
    }

    #[test]
    fn one_row_per_mac_with_all_its_ips() {
        let leases = [lease(5, "192.0.2.150", None)];
        let neigh = [arp(5, "192.0.2.150"), arp(5, "198.51.100.7")];
        let d = join(&conf(), &leases, &neigh, &[], &Seen::default(), "lan");
        assert_eq!(d.len(), 2, "the reserved printer and the one device");
        assert_eq!(by(&d, 5).ips, vec![ip("192.0.2.150"), ip("198.51.100.7")]);
    }

    #[test]
    fn arp_only_device_is_static_and_finds_its_subnet() {
        let d = join(&conf(), &[], &[arp(9, "198.51.100.9")], &[], &Seen::default(), "lan");
        let x = by(&d, 9);
        assert_eq!(x.how, How::Static);
        assert!(x.in_arp_now && !x.in_reservations);
        assert_eq!(x.subnet_id, Some(2));
    }

    #[test]
    fn a_reserved_device_with_a_lease_and_arp_is_reserved() {
        let d = join(&conf(), &[lease(1, "192.0.2.20", None)], &[arp(1, "192.0.2.20")], &[], &Seen::default(), "lan");
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].how, d[0].in_reservations, d[0].in_arp_now, d[0].subnet_id), (How::Reserved, true, true, Some(1)));
        assert_eq!(d[0].ips, vec![ip("192.0.2.20")]);
    }

    #[test]
    fn a_device_with_only_a_lease_is_a_lease() {
        let d = join(&conf(), &[lease(7, "192.0.2.107", Some("laptop"))], &[], &[], &Seen::default(), "lan");
        assert_eq!(by(&d, 7).how, How::Lease);
        assert!(!by(&d, 7).in_arp_now);
    }

    #[test]
    fn name_comes_from_reservation_then_names_backend_then_lease() {
        let names = [entry("printer.lan", "192.0.2.20"), entry("laptop.lan", "192.0.2.107")];
        let leases = [lease(1, "192.0.2.20", Some("lease-name")), lease(7, "192.0.2.107", Some("lease-laptop")), lease(8, "192.0.2.108", Some("only-lease"))];
        let d = join(&conf(), &leases, &[], &names, &Seen::default(), "lan");
        let by = |n: u8| d.iter().find(|x| x.mac == mac(n)).unwrap();
        assert_eq!(by(1).name.as_deref(), Some("printer"), "the reservation hostname wins");
        assert_eq!(by(7).name.as_deref(), Some("laptop"), "the names backend beats the lease, domain stripped");
        assert_eq!(by(8).name.as_deref(), Some("only-lease"));
        assert!(by(1).has_dns_name && by(7).has_dns_name && !by(8).has_dns_name);
    }

    #[test]
    fn with_no_names_the_reservation_hostname_still_names_the_device() {
        let d = join(&conf(), &[], &[], &[], &Seen::default(), "lan");
        assert_eq!(d[0].name.as_deref(), Some("printer"));
        assert!(!d[0].has_dns_name);
    }

    #[test]
    fn the_full_name_is_the_name_with_the_domain_and_a_name_with_dots_is_left_alone() {
        let names = [entry("other.example.org", "192.0.2.107")];
        let d = join(&conf(), &[lease(7, "192.0.2.107", None), lease(8, "192.0.2.108", Some("only-lease"))], &[], &names, &Seen::default(), "lan");
        let by = |n: u8| d.iter().find(|x| x.mac == mac(n)).unwrap();
        assert_eq!(by(1).fqdn.as_deref(), Some("printer.lan"));
        assert_eq!(by(7).fqdn.as_deref(), Some("other.example.org"), "a record in another domain is shown as it is");
        assert_eq!(by(8).fqdn.as_deref(), Some("only-lease.lan"));
        let nameless = join(&conf(), &[lease(9, "192.0.2.109", None)], &[], &[], &Seen::default(), "lan");
        assert_eq!(nameless.iter().find(|x| x.mac == mac(9)).unwrap().fqdn, None);
    }

    #[test]
    fn the_description_is_the_comment_of_the_reservations_user_context() {
        let text = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "reservations": [
          { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer", "user-context": { "comment": "Hall printer", "owner": "x" } },
          { "hw-address": "aa:bb:cc:00:00:02", "ip-address": "192.0.2.21", "user-context": { "other": 1 } },
          { "hw-address": "aa:bb:cc:00:00:03", "ip-address": "192.0.2.22", "user-context": { "comment": "" } } ] } ] } }"#;
        let c = parse(text, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap();
        let d = join(&c, &[], &[], &[], &Seen::default(), "lan");
        let by = |n: u8| d.iter().find(|x| x.mac == mac(n)).unwrap();
        assert_eq!(by(1).description.as_deref(), Some("Hall printer"));
        assert_eq!(by(2).description, None);
        assert_eq!(by(3).description, None, "an empty comment is no description");
    }

    #[test]
    fn a_name_in_another_domain_keeps_its_full_form() {
        let d = join(&conf(), &[], &[arp(9, "198.51.100.9")], &[entry("cam.example.org", "198.51.100.9")], &Seen::default(), "lan");
        assert_eq!(by(&d, 9).name.as_deref(), Some("cam.example.org"));
    }

    #[test]
    fn last_seen_comes_from_the_store_and_rows_are_sorted_by_subnet_then_ip() {
        let mut seen = Seen::default();
        seen.record(&[mac(9)], 4_000);
        let d = join(&conf(), &[lease(7, "192.0.2.107", None)], &[arp(9, "198.51.100.9")], &[], &seen, "lan");
        let order: Vec<_> = d.iter().map(|x| x.mac).collect();
        assert_eq!(order, vec![mac(1), mac(7), mac(9)]);
        assert_eq!(d[2].last_seen, Some(4_000));
        assert_eq!(d[1].last_seen, None);
    }
}
