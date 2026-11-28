//! Plain-words warnings about a set of settings: things that are allowed but probably not meant.

use crate::dnsconf::{DnsConf, Record, ZoneKind};
use crate::model::{Addr, System};

fn within(name: &str, domain: &str) -> bool {
    name == domain || name.ends_with(&format!(".{domain}"))
}

/// What is likely wrong with `c`. `system` and `addrs` are what was read from the router; when a
/// read failed the checks that need it are skipped.
#[must_use]
pub fn warnings(c: &DnsConf, system: Option<&System>, addrs: &[Addr]) -> Vec<String> {
    let mut w = Vec::new();
    if !c.listen.is_empty() && c.access.is_empty() {
        w.push("It listens on an address but no network is allowed to ask it, so only this router can use it. Add the networks in \"Who may ask\".".to_string());
    }
    if c.listen.is_empty() && !c.access.is_empty() {
        w.push("Networks are allowed to ask, but it listens only on the router itself. Add the router's address in \"Who may ask\" so they can reach it.".to_string());
    }
    if !addrs.is_empty() {
        for a in &c.listen {
            if !addrs.iter().any(|x| x.addr == *a) && a != "0.0.0.0" && a != "::" {
                w.push(format!("{a} is not an address of this router, so the resolver cannot listen on it."));
            }
        }
    }
    // IPv6 clients cannot reach a resolver that listens on IPv4 addresses only.
    let has_global_v6 = addrs.iter().any(Addr::is_global_v6);
    let listens_v6 = c.listen.iter().any(|a| a.contains(':'));
    if has_global_v6 && !c.listen.is_empty() && !listens_v6 {
        let first = addrs.iter().find(|a| a.is_global_v6()).map(|a| a.addr.clone()).unwrap_or_default();
        w.push(format!("This router has the IPv6 address {first}, but the resolver listens on IPv4 addresses only, so IPv6 clients cannot ask it. Add {first} in \"Who may ask\" (listen on an address)."));
    }
    if let Some(sys) = system {
        if sys.claims_everything && c.forwards.iter().any(|f| f.zone == ".") {
            w.push(format!(
                "The system already sends everything to {}, and the resolver ignores a second \"everything\" upstream, so this one cannot be saved. Forward particular domains here, or change the system's forwarders.",
                if sys.forwarders.is_empty() { "its own servers".to_string() } else { sys.forwarders.join(", ") }
            ));
        }
    }
    for z in c.zones.iter().filter(|z| z.kind == ZoneKind::Static) {
        let has = c.records.iter().any(|r| match r {
            Record::Host { name, .. } | Record::Cname { name, .. } => within(name, &z.name),
        });
        if !has {
            w.push(format!("The zone {} is \"only the listed names exist\" but lists no names, so every name under it answers \"no such name\".", z.name));
        }
    }
    for b in &c.blocked {
        let clash = c.records.iter().any(|r| match r {
            Record::Host { name, .. } | Record::Cname { name, .. } => within(name, b),
        });
        if clash {
            w.push(format!("{b} is blocked, but you also list a name under it; the block wins for names you did not list and the listed name is still answered."));
        }
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconf::{Access, Action, Forward, LocalZone, Upstream};

    fn addr(a: &str) -> Addr {
        Addr { iface: "em0".into(), addr: a.into(), prefix: 24 }
    }

    fn allow(n: &str) -> Access {
        Access { net: n.into(), action: Action::Allow }
    }

    #[test]
    fn nothing_to_say_about_good_settings() {
        let c = DnsConf { listen: vec!["192.0.2.1".into()], access: vec![allow("192.0.2.0/24")], ..DnsConf::default() };
        assert!(warnings(&c, Some(&System::default()), &[addr("192.0.2.1")]).is_empty());
        assert!(warnings(&DnsConf::default(), None, &[]).is_empty());
    }

    #[test]
    fn listening_without_access_and_access_without_listening() {
        let a = DnsConf { listen: vec!["192.0.2.1".into()], ..DnsConf::default() };
        assert!(warnings(&a, None, &[]).iter().any(|m| m.contains("no network is allowed")));
        let b = DnsConf { access: vec![allow("192.0.2.0/24")], ..DnsConf::default() };
        assert!(warnings(&b, None, &[]).iter().any(|m| m.contains("only on the router itself")));
    }

    #[test]
    fn a_listen_address_the_router_does_not_have_is_named() {
        let c = DnsConf { listen: vec!["192.0.2.9".into(), "0.0.0.0".into()], access: vec![allow("192.0.2.0/24")], ..DnsConf::default() };
        let w = warnings(&c, None, &[addr("192.0.2.1")]);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("192.0.2.9"));
        assert!(warnings(&c, None, &[]).is_empty(), "no addresses read: no claim");
    }

    #[test]
    fn a_router_with_ipv6_but_a_resolver_listening_on_ipv4_only_is_told() {
        let c = DnsConf { listen: vec!["192.0.2.1".into()], access: vec![allow("192.0.2.0/24")], ..DnsConf::default() };
        let addrs = [addr("192.0.2.1"), addr("2001:db8:1::1")];
        let w = warnings(&c, None, &addrs);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("2001:db8:1::1") && w[0].contains("IPv6 clients cannot ask it"));
        let both = DnsConf { listen: vec!["192.0.2.1".into(), "2001:db8:1::1".into()], access: vec![allow("192.0.2.0/24")], ..DnsConf::default() };
        assert!(warnings(&both, None, &addrs).is_empty());
        let wild = DnsConf { listen: vec!["::".into()], access: vec![allow("::/0")], ..DnsConf::default() };
        assert!(warnings(&wild, None, &addrs).iter().all(|m| !m.contains("IPv6 clients")));
        // loopback and link-local IPv6 do not count, and a router with no IPv6 is not told
        assert!(warnings(&c, None, &[addr("192.0.2.1"), addr("::1"), addr("fe80::1")]).is_empty());
        assert!(warnings(&DnsConf::default(), None, &addrs).is_empty(), "not listening at all is another warning's business");
    }

    #[test]
    fn a_second_everything_upstream_is_explained() {
        let c = DnsConf { forwards: vec![Forward { zone: ".".into(), tls: false, servers: vec![Upstream { addr: "192.0.2.9".into(), port: None, tls_name: None }] }], ..DnsConf::default() };
        let sys = System { claims_everything: true, forwarders: vec!["192.0.2.53".into()], other_files: vec![] };
        let w = warnings(&c, Some(&sys), &[]);
        assert!(w.iter().any(|m| m.contains("192.0.2.53") && m.contains("cannot be saved")), "{w:?}");
        assert!(warnings(&c, Some(&System::default()), &[]).is_empty());
    }

    #[test]
    fn an_empty_static_zone_and_a_clashing_block() {
        let c = DnsConf { zones: vec![LocalZone { name: "home.example".into(), kind: ZoneKind::Static }], ..DnsConf::default() };
        assert!(warnings(&c, None, &[]).iter().any(|m| m.contains("home.example") && m.contains("lists no names")));
        let c = DnsConf {
            zones: vec![LocalZone { name: "home.example".into(), kind: ZoneKind::Static }],
            records: vec![Record::Host { name: "nas.home.example".into(), addr: "192.0.2.5".into(), ptr: false }],
            blocked: vec!["home.example".into()],
            ..DnsConf::default()
        };
        let w = warnings(&c, None, &[]);
        assert!(w.iter().any(|m| m.contains("is blocked, but you also list")), "{w:?}");
        assert!(!w.iter().any(|m| m.contains("lists no names")));
        let t = DnsConf { zones: vec![LocalZone { name: "lab.example".into(), kind: ZoneKind::Transparent }], ..DnsConf::default() };
        assert!(warnings(&t, None, &[]).is_empty(), "a transparent zone may be empty");
        let near = DnsConf { zones: vec![LocalZone { name: "home.example".into(), kind: ZoneKind::Static }], records: vec![Record::Host { name: "nothome.example".into(), addr: "192.0.2.5".into(), ptr: false }], ..DnsConf::default() };
        assert!(warnings(&near, None, &[]).iter().any(|m| m.contains("lists no names")), "a name that only ends the same is not under the zone");
    }
}
