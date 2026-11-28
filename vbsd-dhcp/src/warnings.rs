//! Plain-words warnings about the DHCP setup: things that are allowed but probably not meant.

use crate::model::{usage, Model};
use crate::setup::SetupState;
use crate::subnets::Subnet4;

/// Warnings for the whole setup.
#[must_use]
pub fn warnings(m: &Model) -> Vec<String> {
    let mut w = Vec::new();
    if m.setup == SetupState::Needed {
        w.push("Your subnets are written inside the Kea config. Press S so that vbsd-dhcp can manage them (it shows the change first and keeps a backup).".to_string());
    }
    let Ok(subnets) = &m.subnets else { return w };
    if m.fatal.is_none() && m.interfaces.is_empty() {
        w.push("Kea listens on no interface, so it answers nobody. Add one in \"Listening\".".to_string());
    }
    for s in subnets {
        w.extend(subnet_warnings(s, m));
    }
    w
}

fn subnet_warnings(s: &Subnet4, m: &Model) -> Vec<String> {
    let mut w = Vec::new();
    let id = s.id;
    let net = s.cidr();
    if let Some(c) = net {
        if !m.addrs.is_empty() {
            let here: Vec<&str> = m.addrs.iter().filter(|a| c.contains(a.addr)).map(|a| a.iface.as_str()).collect();
            if here.is_empty() && s.interface.is_none() {
                w.push(format!("Subnet {id} ({}): no interface of this router has an address in it, so Kea will not serve it (unless requests arrive through a relay).", s.subnet));
            }
            if m.fatal.is_none() {
                for i in &here {
                    if !m.interfaces.iter().any(|l| l == i) {
                        w.push(format!("Subnet {id} ({}): {i} has an address in it but Kea does not listen on {i}. Add it in \"Listening\".", s.subnet));
                    }
                }
            }
        }
        if s.routers.is_empty() && !m.global_options.iter().any(|o| o == "routers") {
            w.push(format!("Subnet {id} ({}): no router is set, so clients get no gateway.", s.subnet));
        }
        for r in &s.routers {
            if !c.contains(*r) {
                w.push(format!("Subnet {id}: the router {r} is not inside {}.", s.subnet));
            }
        }
        let outside: Vec<String> = m.reservations.get(&s.id).map(|l| l.iter().filter(|a| !c.contains(**a)).map(ToString::to_string).collect()).unwrap_or_default();
        if !outside.is_empty() {
            w.push(format!(
                "Subnet {id}: {} reservation(s) are outside {} (for example {}); Kea refuses a subnet whose reservations are outside it. Move or remove them first (vbsd-devices).",
                outside.len(),
                s.subnet,
                outside.first().cloned().unwrap_or_default()
            ));
        }
        let in_pool: Vec<String> = m
            .reservations
            .get(&s.id)
            .map(|l| l.iter().filter(|a| c.contains(**a) && s.pools.iter().any(|p| u32::from(**a) >= u32::from(p.start) && u32::from(**a) <= u32::from(p.end))).map(ToString::to_string).collect())
            .unwrap_or_default();
        if !in_pool.is_empty() {
            w.push(format!(
                "Subnet {id}: {} reserved address(es) are inside a pool (for example {}); Kea may hand a reserved address to another device. Keep reservations outside the pools.",
                in_pool.len(),
                in_pool.first().cloned().unwrap_or_default()
            ));
        }
        for p in &s.pools {
            if s.routers.iter().any(|r| u32::from(*r) >= u32::from(p.start) && u32::from(*r) <= u32::from(p.end)) {
                w.push(format!("Subnet {id}: the router's address is inside the pool {} - {}, so Kea could hand it to a client.", p.start, p.end));
            }
        }
    }
    if s.pools.is_empty() {
        w.push(format!("Subnet {id} ({}): no pool, so Kea hands out no addresses here (only reservations are served).", s.subnet));
    }
    if s.dns.is_empty() && !m.global_options.iter().any(|o| o == "domain-name-servers") {
        w.push(format!("Subnet {id} ({}): no DNS server is set, so clients get none from this subnet (unless your Kea config sets one for every subnet).", s.subnet));
    }
    let u = usage(s, &m.leases);
    if u.size > 0 && u.percent() >= 90 {
        w.push(format!("Subnet {id}: the pool is {}% used ({} of {}); new devices may not get an address.", u.percent(), u.used, u.size));
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leases::Lease;
    use crate::model::Addr;
    use crate::net::Mac;
    use crate::subnets::Pool;
    use serde_json::Map;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn good() -> Subnet4 {
        let mut s = Subnet4::new(1, "192.0.2.0/24");
        s.pools.push(Pool { start: ip("192.0.2.100"), end: ip("192.0.2.199"), extra: Map::new() });
        s.routers = vec![ip("192.0.2.1")];
        s.dns = vec![ip("192.0.2.1")];
        s
    }

    fn model(subnets: Vec<Subnet4>) -> Model {
        Model {
            main: String::new(),
            main_sha: String::new(),
            dir: PathBuf::from("/k"),
            setup: SetupState::Done,
            subnets: Ok(subnets),
            subnets_sha: String::new(),
            subnets_text: String::new(),
            interfaces: vec!["em0".into()],
            global_options: Vec::new(),
            reservations: std::collections::BTreeMap::new(),
            addrs: vec![Addr { iface: "em0".into(), addr: ip("192.0.2.1"), prefix: 24 }],
            leases: Vec::new(),
            fatal: None,
        }
    }

    fn said(m: &Model) -> String {
        warnings(m).join("\n")
    }

    #[test]
    fn a_good_setup_has_nothing_to_say() {
        assert_eq!(said(&model(vec![good()])), "");
    }

    #[test]
    fn the_setup_nudge_and_no_listening_interface() {
        let mut m = model(vec![good()]);
        m.setup = SetupState::Needed;
        assert!(said(&m).contains("Press S"));
        let mut m = model(vec![good()]);
        m.interfaces.clear();
        assert!(said(&m).contains("listens on no interface"));
        m.fatal = Some("x".into());
        assert!(!said(&m).contains("listens on no interface"), "nothing is claimed when the config could not be read");
    }

    #[test]
    fn a_subnet_no_interface_is_in_or_that_kea_does_not_listen_on() {
        let mut s = good();
        s.subnet = "198.51.100.0/24".into();
        s.routers = vec![ip("198.51.100.1")];
        s.pools = vec![Pool { start: ip("198.51.100.100"), end: ip("198.51.100.150"), extra: Map::new() }];
        let m = model(vec![s.clone()]);
        assert!(said(&m).contains("no interface of this router has an address in it"));
        s.interface = Some("em9".into());
        assert!(!said(&model(vec![s])).contains("no interface of this router"), "a subnet bound to an interface is not claimed to be unserved");
        let mut m = model(vec![good()]);
        m.addrs.push(Addr { iface: "em1".into(), addr: ip("192.0.2.2"), prefix: 24 });
        assert!(said(&m).contains("em1 has an address in it but Kea does not listen on em1"));
    }

    #[test]
    fn missing_router_dns_pool_and_a_router_outside_or_inside_the_pool() {
        let mut s = good();
        s.routers.clear();
        s.dns.clear();
        s.pools.clear();
        let w = said(&model(vec![s]));
        for t in ["no router is set", "no DNS server is set", "no pool"] {
            assert!(w.contains(t), "{t} in {w}");
        }
        let mut s = good();
        s.routers = vec![ip("10.0.0.1")];
        assert!(said(&model(vec![s])).contains("is not inside 192.0.2.0/24"));
        let mut s = good();
        s.routers = vec![ip("192.0.2.150")];
        assert!(said(&model(vec![s])).contains("inside the pool"));
    }

    #[test]
    fn an_option_set_for_every_subnet_silences_the_warning_about_it() {
        let mut s = good();
        s.routers.clear();
        s.dns.clear();
        let mut m = model(vec![s]);
        assert!(said(&m).contains("no router is set") && said(&m).contains("no DNS server is set"));
        m.global_options = vec!["routers".into(), "domain-name-servers".into()];
        assert_eq!(said(&m), "");
    }

    #[test]
    fn reservations_outside_the_network_are_flagged_before_kea_refuses_them() {
        let mut m = model(vec![good()]);
        m.reservations.insert(1, vec![ip("192.0.2.20"), ip("198.51.100.7"), ip("198.51.100.8")]);
        let w = said(&m);
        assert!(w.contains("2 reservation(s) are outside 192.0.2.0/24 (for example 198.51.100.7)"), "{w}");
        m.reservations.insert(1, vec![ip("192.0.2.20")]);
        assert_eq!(said(&m), "");
        m.reservations.insert(2, vec![ip("10.0.0.1")]);
        assert_eq!(said(&m), "", "reservations of another subnet id are not this subnet's");
    }

    #[test]
    fn a_reserved_address_inside_a_pool_is_flagged_and_one_outside_is_not() {
        let mut m = model(vec![good()]);
        m.reservations.insert(1, vec![ip("192.0.2.20"), ip("192.0.2.150"), ip("192.0.2.151")]);
        let w = said(&m);
        assert!(w.contains("2 reserved address(es) are inside a pool (for example 192.0.2.150)"), "{w}");
        m.reservations.insert(1, vec![ip("192.0.2.20"), ip("192.0.2.250")]);
        assert_eq!(said(&m), "", "outside the pool 192.0.2.100 - 192.0.2.199 is fine");
        m.reservations.insert(1, vec![ip("192.0.2.100"), ip("192.0.2.199")]);
        assert!(said(&m).contains("2 reserved address(es)"), "the ends of a pool count");
    }

    #[test]
    fn a_nearly_full_pool_is_flagged() {
        let mut s = good();
        s.pools = vec![Pool { start: ip("192.0.2.100"), end: ip("192.0.2.109"), extra: Map::new() }];
        let mut m = model(vec![s]);
        m.leases = (100..109).map(|n| Lease { ip: ip(&format!("192.0.2.{n}")), mac: Mac([0, 0, 0, 0, 0, n]), hostname: None, expires: 9, subnet_id: 1 }).collect();
        assert!(said(&m).contains("90% used (9 of 10)"));
        m.leases.truncate(8);
        assert!(!said(&m).contains("used"));
    }

    #[test]
    fn unreadable_subnets_give_only_the_setup_nudge() {
        let mut m = model(vec![]);
        m.subnets = Err("nope".into());
        m.setup = SetupState::Needed;
        let w = warnings(&m);
        assert_eq!(w.len(), 1);
    }
}
