//! The rules for changing a subnet's reservations, and how the managed file is written.
//! Everything here is pure: it decides and renders, it never touches a file.

use crate::kea_conf::{Reservation, Subnet};
use crate::leases::Lease;
use crate::net::Mac;
use serde_json::{Map, Value};
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Edit {
    Add(Reservation),
    /// Replace the reservation of `mac` by `new` (the address, name or even the MAC may change).
    Change { mac: Mac, new: Reservation },
    Remove(Mac),
}

/// What the rules need to know besides the reservations themselves.
pub struct Ctx<'a> {
    pub subnet: &'a Subnet,
    pub leases: &'a [Lease],
}

/// Something worth saying that does not stop the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// The address is inside the dynamic pool, so DHCP may give it to someone else first.
    InPool,
    /// The address is currently leased to another device.
    LeasedToOther(Mac),
    /// The name already points at another address in the names backend.
    NameElsewhere { name: String, ip: std::net::Ipv4Addr },
}

impl Warning {
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Warning::InPool => "this address is inside the dynamic pool: DHCP may give it to another device first".into(),
            Warning::LeasedToOther(mac) => format!("this address is leased to {mac} right now; that device keeps it until the lease runs out"),
            Warning::NameElsewhere { name, ip } => format!("the name {name} already points at {ip}; it will answer with both addresses"),
        }
    }
}

/// Why a change is refused, in plain words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditError(pub String);

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EditError {}

fn refuse<T>(message: impl Into<String>) -> Result<T, EditError> {
    Err(EditError(message.into()))
}

fn check_address(res: &Reservation, others: &[&Reservation], ctx: &Ctx) -> Result<Vec<Warning>, EditError> {
    let (ip, cidr) = (res.ip, ctx.subnet.cidr);
    if !cidr.contains(ip) {
        return refuse(format!("{ip} is not inside the subnet {cidr}"));
    }
    if ip == cidr.network() {
        return refuse(format!("{ip} is the network address of {cidr}"));
    }
    if ip == cidr.broadcast() {
        return refuse(format!("{ip} is the broadcast address of {cidr}"));
    }
    if ctx.subnet.router == Some(ip) {
        return refuse(format!("{ip} is the router's own address"));
    }
    if let Some(other) = others.iter().find(|o| o.ip == ip) {
        return refuse(format!("{ip} is already reserved for {}", other.mac));
    }
    let mut warnings = Vec::new();
    if ctx.subnet.pools.iter().any(|(a, b)| *a <= ip && ip <= *b) {
        warnings.push(Warning::InPool);
    }
    if let Some(l) = ctx.leases.iter().find(|l| l.ip == ip && l.mac != res.mac) {
        warnings.push(Warning::LeasedToOther(l.mac));
    }
    Ok(warnings)
}

/// Apply one edit to a subnet's reservations, or say why it cannot be done.
///
/// # Errors
/// An [`EditError`] for an address outside the subnet, the network, broadcast or router address,
/// a duplicate MAC or address, an unknown MAC, or a subnet with reservations vbsd-devices does not manage.
pub fn apply_edit(current: &[Reservation], edit: &Edit, ctx: &Ctx) -> Result<(Vec<Reservation>, Vec<Warning>), EditError> {
    if ctx.subnet.unmanaged_reservations > 0 {
        return refuse(format!(
            "subnet {} has {} reservation(s) by client-id or without an address, which vbsd-devices does not manage; it will not change this subnet",
            ctx.subnet.id, ctx.subnet.unmanaged_reservations
        ));
    }
    let mut list = current.to_vec();
    let warnings = match edit {
        Edit::Add(new) => {
            if list.iter().any(|r| r.mac == new.mac) {
                return refuse(format!("{} already has a reservation", new.mac));
            }
            let others: Vec<&Reservation> = current.iter().collect();
            let w = check_address(new, &others, ctx)?;
            list.push(new.clone());
            w
        }
        Edit::Change { mac, new } => {
            let Some(at) = list.iter().position(|r| r.mac == *mac) else {
                return refuse(format!("there is no reservation for {mac}"));
            };
            let others: Vec<&Reservation> = current.iter().filter(|r| r.mac != *mac).collect();
            if new.mac != *mac && others.iter().any(|r| r.mac == new.mac) {
                return refuse(format!("{} already has a reservation", new.mac));
            }
            let w = check_address(new, &others, ctx)?;
            if let Some(slot) = list.get_mut(at) {
                *slot = new.clone();
            }
            w
        }
        Edit::Remove(mac) => {
            let before = list.len();
            list.retain(|r| r.mac != *mac);
            if list.len() == before {
                return refuse(format!("there is no reservation for {mac}"));
            }
            Vec::new()
        }
    };
    Ok((list, warnings))
}

fn to_value(r: &Reservation) -> Value {
    let mut o = Map::new();
    o.insert("hw-address".into(), Value::String(r.mac.to_string()));
    o.insert("ip-address".into(), Value::String(r.ip.to_string()));
    if let Some(h) = &r.hostname {
        o.insert("hostname".into(), Value::String(h.clone()));
    }
    for (k, v) in &r.extra {
        o.insert(k.clone(), v.clone());
    }
    Value::Object(o)
}

/// The text of a managed reservations file: a JSON array, two-space indent, no comments, ending
/// in a newline. The same list always gives the same text.
#[must_use]
pub fn render(res: &[Reservation]) -> String {
    let items: Vec<Value> = res.iter().map(to_value).collect();
    let mut text = serde_json::to_string_pretty(&Value::Array(items)).unwrap_or_else(|_| "[]".into());
    text.push('\n');
    text
}

/// One line per change, for the preview before anything is applied.
#[must_use]
pub fn preview_lines(edit: &Edit, subnet_id: u32) -> Vec<String> {
    let who = |r: &Reservation| {
        let base = match &r.hostname {
            Some(h) => format!("{h} {} -> {}", r.mac, r.ip),
            None => format!("{} -> {}", r.mac, r.ip),
        };
        match crate::devices::comment_of(&r.extra) {
            Some(c) => format!("{base} \"{c}\""),
            None => base,
        }
    };
    vec![match edit {
        Edit::Add(r) => format!("Kea  + reservation {} (subnet {subnet_id})", who(r)),
        Edit::Change { mac, new } => format!("Kea  ~ reservation {mac} becomes {} (subnet {subnet_id})", who(new)),
        Edit::Remove(mac) => format!("Kea  - reservation {mac} (subnet {subnet_id})"),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kea_conf::parse;
    use std::io;
    use std::path::Path;

    fn subnet() -> Subnet {
        let text = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24",
          "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
          "option-data": [ { "name": "routers", "data": "192.0.2.1" } ] } ] } }"#;
        parse(text, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap().subnets.remove(0)
    }

    fn mac(n: u8) -> Mac {
        format!("aa:bb:cc:00:00:{n:02x}").parse().unwrap()
    }

    fn r(n: u8, ip: &str, host: Option<&str>) -> Reservation {
        Reservation { mac: mac(n), ip: ip.parse().unwrap(), hostname: host.map(str::to_string), extra: serde_json::Map::new() }
    }

    fn lease(n: u8, ip: &str) -> Lease {
        Lease { ip: ip.parse().unwrap(), mac: mac(n), hostname: None, expires: 9_999, subnet_id: 1 }
    }

    fn msg(e: Result<(Vec<Reservation>, Vec<Warning>), EditError>) -> String {
        e.unwrap_err().to_string()
    }

    #[test]
    fn add_refuses_duplicate_mac_and_ip() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let cur = vec![r(1, "192.0.2.20", Some("printer"))];
        assert!(msg(apply_edit(&cur, &Edit::Add(r(1, "192.0.2.21", None)), &ctx)).contains("already"));
        assert!(msg(apply_edit(&cur, &Edit::Add(r(2, "192.0.2.20", None)), &ctx)).contains("192.0.2.20"));
    }

    #[test]
    fn add_refuses_outside_subnet_network_broadcast_and_router() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        for (ip, word) in [("203.0.113.5", "not inside"), ("192.0.2.0", "network address"), ("192.0.2.255", "broadcast"), ("192.0.2.1", "router")] {
            let e = msg(apply_edit(&[], &Edit::Add(r(1, ip, None)), &ctx));
            assert!(e.contains(word), "{ip}: {e}");
        }
    }

    #[test]
    fn add_inside_pool_warns_but_succeeds() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let (list, warnings) = apply_edit(&[], &Edit::Add(r(1, "192.0.2.150", None)), &ctx).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(warnings, vec![Warning::InPool]);
    }

    #[test]
    fn add_for_an_ip_leased_to_another_mac_warns() {
        let s = subnet();
        let leases = [lease(7, "192.0.2.20")];
        let ctx = Ctx { subnet: &s, leases: &leases };
        let (_, w) = apply_edit(&[], &Edit::Add(r(1, "192.0.2.20", None)), &ctx).unwrap();
        assert_eq!(w, vec![Warning::LeasedToOther(mac(7))]);
        let (_, w) = apply_edit(&[], &Edit::Add(r(7, "192.0.2.20", None)), &ctx).unwrap();
        assert!(w.is_empty(), "a lease held by the same device is no conflict");
    }

    #[test]
    fn change_replaces_in_place_and_can_move_the_ip() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let cur = vec![r(1, "192.0.2.20", Some("printer")), r(2, "192.0.2.30", None)];
        let (list, _) = apply_edit(&cur, &Edit::Change { mac: mac(1), new: r(1, "192.0.2.21", Some("printer")) }, &ctx).unwrap();
        assert_eq!(list[0].ip.to_string(), "192.0.2.21");
        assert_eq!(list[1], cur[1]);
        assert!(msg(apply_edit(&cur, &Edit::Change { mac: mac(1), new: r(1, "192.0.2.30", None) }, &ctx)).contains("192.0.2.30"));
        assert!(msg(apply_edit(&cur, &Edit::Change { mac: mac(1), new: r(2, "192.0.2.40", None) }, &ctx)).contains("already"));
    }

    #[test]
    fn change_keeps_the_fields_it_does_not_know() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let mut old = r(1, "192.0.2.20", None);
        old.extra.insert("client-classes".into(), serde_json::json!(["printers"]));
        let mut new = r(1, "192.0.2.21", None);
        new.extra = old.extra.clone();
        let (list, _) = apply_edit(&[old], &Edit::Change { mac: mac(1), new }, &ctx).unwrap();
        assert!(list[0].extra.contains_key("client-classes"));
    }

    #[test]
    fn change_and_remove_need_an_existing_mac() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let cur = vec![r(1, "192.0.2.20", None)];
        assert!(msg(apply_edit(&cur, &Edit::Remove(mac(9)), &ctx)).contains("no reservation"));
        assert!(msg(apply_edit(&cur, &Edit::Change { mac: mac(9), new: r(9, "192.0.2.50", None) }, &ctx)).contains("no reservation"));
        let (list, _) = apply_edit(&cur, &Edit::Remove(mac(1)), &ctx).unwrap();
        assert!(list.is_empty());
    }

    #[test]
    fn a_subnet_with_reservations_vbsd_devices_does_not_manage_is_refused() {
        let mut s = subnet();
        s.unmanaged_reservations = 1;
        let ctx = Ctx { subnet: &s, leases: &[] };
        assert!(msg(apply_edit(&[], &Edit::Add(r(1, "192.0.2.20", None)), &ctx)).contains("does not manage"));
    }

    #[test]
    fn render_is_stable_and_round_trips_through_kea_conf_parse() {
        let mut a = r(1, "192.0.2.20", Some("printer"));
        a.extra.insert("client-classes".into(), serde_json::json!(["printers"]));
        let list = vec![a, r(2, "192.0.2.30", None)];
        let text = render(&list);
        assert_eq!(text, render(&list), "stable");
        assert!(text.ends_with("]\n") && !text.contains('#'));
        let cfg = format!(r#"{{ "Dhcp4": {{ "subnet4": [ {{ "subnet": "192.0.2.0/24", "reservations": {text} }} ] }} }}"#);
        let back = parse(&cfg, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap();
        assert_eq!(back.subnets[0].reservations, list);
    }

    #[test]
    fn render_of_empty_list_is_valid_json() {
        let text = render(&[]);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), serde_json::json!([]));
    }

    #[test]
    fn preview_lines_say_one_thing_per_change() {
        let add = preview_lines(&Edit::Add(r(1, "192.0.2.20", Some("printer"))), 1);
        assert_eq!(add, vec!["Kea  + reservation printer aa:bb:cc:00:00:01 -> 192.0.2.20 (subnet 1)".to_string()]);
        let rm = preview_lines(&Edit::Remove(mac(1)), 1);
        assert_eq!(rm, vec!["Kea  - reservation aa:bb:cc:00:00:01 (subnet 1)".to_string()]);
        let ch = preview_lines(&Edit::Change { mac: mac(1), new: r(1, "192.0.2.21", None) }, 2);
        assert!(ch[0].starts_with("Kea  ~ reservation aa:bb:cc:00:00:01 becomes") && ch[0].contains("192.0.2.21") && ch[0].contains("subnet 2"), "{ch:?}");
    }
}
