//! Changing the settings in memory: what each form asks, how its answers become new subnets or a new
//! interface list, and what a row of each section stands for. Pure; the helper writes the files.

use crate::model::Addr;
use crate::net::Cidr;
use crate::subnets::{self, Pool, Subnet4};
use serde_json::Map;
use std::net::Ipv4Addr;

/// The parts of the screen that list things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Overview,
    Subnets,
    Listening,
}

pub const SECTIONS: [Section; 3] = [Section::Overview, Section::Subnets, Section::Listening];

impl Section {
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Section::Overview => "Overview",
            Section::Subnets => "Subnets",
            Section::Listening => "Listening",
        }
    }
}

/// What a form edits; `Some(i)` edits that entry, `None` adds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Subnet(Option<usize>),
    Interface,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub label: &'static str,
    pub hint: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormSpec {
    pub title: String,
    pub fields: Vec<Field>,
}

fn field(label: &'static str, hint: &str, value: &str) -> Field {
    Field { label, hint: hint.to_string(), value: value.to_string() }
}

/// A lease time for people: `1h`, `30m`, `2d`, or plain seconds.
#[must_use]
pub fn show_lifetime(secs: Option<u32>) -> String {
    match secs {
        None => String::new(),
        Some(s) if s >= 86_400 && s % 86_400 == 0 => format!("{}d", s / 86_400),
        Some(s) if s >= 3_600 && s % 3_600 == 0 => format!("{}h", s / 3_600),
        Some(s) if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        Some(s) => s.to_string(),
    }
}

/// # Errors
/// A sentence when the text is not a time.
pub fn parse_lifetime(text: &str) -> Result<Option<u32>, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    let bad = || format!("{t:?} is not a lease time (like 1h, 30m, 2d or a number of seconds)");
    let (num, mult) = match t.chars().last() {
        Some('d') => (&t[..t.len() - 1], 86_400u32),
        Some('h') => (&t[..t.len() - 1], 3_600),
        Some('m') => (&t[..t.len() - 1], 60),
        Some('s') => (&t[..t.len() - 1], 1),
        _ => (t, 1),
    };
    let n: u32 = num.trim().parse().map_err(|_| bad())?;
    n.checked_mul(mult).map(Some).ok_or_else(bad)
}

fn addr_list_text(a: &[Ipv4Addr]) -> String {
    a.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn pools_text(p: &[Pool]) -> String {
    p.iter().map(|p| format!("{} - {}", p.start, p.end)).collect::<Vec<_>>().join(", ")
}

fn parse_addrs(text: &str, what: &str) -> Result<Vec<Ipv4Addr>, String> {
    text.split([',', ' ']).map(str::trim).filter(|t| !t.is_empty()).map(|t| t.parse().map_err(|_| format!("{t:?} is not an IPv4 address ({what})"))).collect()
}

fn parse_pools(text: &str) -> Result<Vec<(Ipv4Addr, Ipv4Addr)>, String> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let bad = || format!("{part:?} is not a pool like 192.0.2.100 - 192.0.2.199");
        let (a, b) = part.split_once('-').ok_or_else(bad)?;
        out.push((a.trim().parse().map_err(|_| bad())?, b.trim().parse().map_err(|_| bad())?));
    }
    Ok(out)
}

/// The suggestion for a new subnet: the first address of this router (an interface) that no subnet
/// covers yet becomes the network, the router and the DNS server; the pool is the middle of the range.
#[must_use]
pub fn suggest(existing: &[Subnet4], addrs: &[Addr]) -> Option<Subnet4> {
    let a = addrs.iter().find(|a| !existing.iter().any(|s| s.cidr().is_some_and(|c| c.contains(a.addr))))?;
    let net = a.network()?;
    let size = 1u64 << (32 - u32::from(net.len));
    let base = u64::from(u32::from(net.network()));
    let at = |n: u64| Ipv4Addr::from(u32::try_from(base + n).unwrap_or(u32::MAX));
    let mut s = Subnet4::new(subnets::next_id(existing), &format!("{}/{}", net.network(), net.len));
    if size >= 8 {
        s.pools.push(Pool { start: at(size * 100 / 256), end: at(size * 200 / 256 - 1), extra: Map::new() });
    }
    s.routers = vec![a.addr];
    s.dns = vec![a.addr];
    Some(s)
}

/// The form for a subnet, filled with the subnet being edited or with a suggestion for a new one.
#[must_use]
pub fn spec(kind: Kind, subnets: &[Subnet4], addrs: &[Addr], interfaces: &[String]) -> FormSpec {
    match kind {
        Kind::Subnet(at) => {
            let cur = at.and_then(|i| subnets.get(i)).cloned().or_else(|| if at.is_none() { suggest(subnets, addrs) } else { None }).unwrap_or_else(|| Subnet4::new(0, ""));
            FormSpec {
                title: if at.is_some() { format!("Change subnet {}", cur.id) } else { "Add a subnet".to_string() },
                fields: vec![
                    field("Network", "like 192.0.2.0/24; the router has an address in it", &cur.subnet),
                    field("Pools", "addresses handed out, like 192.0.2.100 - 192.0.2.199 (several: separate with commas)", &pools_text(&cur.pools)),
                    field("Router", "the gateway clients are told to use", &addr_list_text(&cur.routers)),
                    field("DNS servers", "who clients ask for names, separated by commas", &addr_list_text(&cur.dns)),
                    field("Domain", "the search domain clients get, like home.example (optional)", cur.domain.as_deref().unwrap_or("")),
                    field("Time servers", "NTP servers clients get (optional)", &addr_list_text(&cur.ntp)),
                    field("Lease time", "how long a lease lasts: 1h, 30m, 2d or seconds (empty: Kea's own default)", &show_lifetime(cur.lifetime)),
                    field("Interface", "only if this subnet must be served on one interface (optional)", cur.interface.as_deref().unwrap_or("")),
                ],
            }
        }
        Kind::Interface => {
            // Only an interface that has an address in one of the subnets: never guess at an
            // interface that may face somewhere Kea should not answer.
            let free = addrs
                .iter()
                .filter(|a| !interfaces.contains(&a.iface) && subnets.iter().any(|s| s.cidr().is_some_and(|c| c.contains(a.addr))))
                .map(|a| a.iface.clone())
                .next()
                .unwrap_or_default();
            FormSpec { title: "Listen on an interface".into(), fields: vec![field("Interface", "an interface of this router, like em1", &free)] }
        }
    }
}

/// The subnets after the form's answers (in field order), or the sentence saying what to fix.
///
/// # Errors
/// A sentence naming each wrong value.
pub fn build_subnet(at: Option<usize>, answers: &[String], current: &[Subnet4]) -> Result<Vec<Subnet4>, String> {
    let a = |i: usize| answers.get(i).map_or("", |s| s.trim());
    let mut all = current.to_vec();
    let id = match at {
        Some(i) => all.get(i).ok_or("that subnet is gone; reload and try again")?.id,
        None => subnets::next_id(current),
    };
    let net: Cidr = a(0).parse()?;
    let mut s = at.and_then(|i| all.get(i).cloned()).unwrap_or_else(|| Subnet4::new(id, ""));
    s.subnet = format!("{}/{}", net.addr, net.len);
    let old = s.pools.clone();
    let ranges = parse_pools(a(1))?;
    let count = ranges.len();
    s.pools = ranges.into_iter().enumerate().map(|(i, (x, y))| Pool { start: x, end: y, extra: subnets::carry_extras(&old, i, count, (x, y)) }).collect();
    s.routers = parse_addrs(a(2), "router")?;
    s.dns = parse_addrs(a(3), "DNS server")?;
    s.domain = Some(a(4).to_ascii_lowercase()).filter(|d| !d.is_empty());
    s.ntp = parse_addrs(a(5), "time server")?;
    s.lifetime = parse_lifetime(a(6))?;
    s.interface = Some(a(7).to_string()).filter(|d| !d.is_empty());
    match at {
        Some(i) => {
            if let Some(slot) = all.get_mut(i) {
                *slot = s;
            }
        }
        None => all.push(s),
    }
    let problems = subnets::problems(&all);
    if problems.is_empty() {
        Ok(all)
    } else {
        Err(problems.join("; "))
    }
}

/// The interface list after adding `name`.
///
/// # Errors
/// A sentence when the name is not usable or already listed.
pub fn add_interface(name: &str, current: &[String]) -> Result<Vec<String>, String> {
    let n = name.trim();
    if !crate::admin::valid_interface(n) {
        return Err(format!("{n:?} is not an interface name (letters, digits, _ and .)"));
    }
    if current.iter().any(|c| c == n) {
        return Err(format!("Kea already listens on {n}"));
    }
    let mut v = current.to_vec();
    v.push(n.to_string());
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn addr(iface: &str, a: &str, prefix: u8) -> Addr {
        Addr { iface: iface.into(), addr: ip(a), prefix }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    fn one() -> Vec<Subnet4> {
        let mut a = Subnet4::new(1, "192.0.2.0/24");
        a.pools.push(Pool { start: ip("192.0.2.100"), end: ip("192.0.2.199"), extra: Map::new() });
        a.routers = vec![ip("192.0.2.1")];
        a.dns = vec![ip("192.0.2.1")];
        a.lifetime = Some(3600);
        vec![a]
    }

    #[test]
    fn lease_times_are_read_and_shown_the_same_way() {
        for (text, secs) in [("1h", 3600), ("30m", 1800), ("2d", 172_800), ("90", 90), ("45s", 45), (" 2 h ", 7200)] {
            assert_eq!(parse_lifetime(text).unwrap(), Some(secs), "{text}");
        }
        assert_eq!(parse_lifetime("").unwrap(), None);
        for bad in ["x", "1x", "-5", "1.5h", "h", "99999999999d"] {
            assert!(parse_lifetime(bad).is_err(), "{bad}");
        }
        for secs in [3600, 1800, 172_800, 90, 45, 86_400 + 60] {
            assert_eq!(parse_lifetime(&show_lifetime(Some(secs))).unwrap(), Some(secs));
        }
        assert_eq!(show_lifetime(None), "");
        assert_eq!(show_lifetime(Some(7200)), "2h");
    }

    #[test]
    fn a_new_subnet_is_suggested_from_an_address_no_subnet_covers() {
        let addrs = vec![addr("em0", "192.0.2.1", 24), addr("em1", "198.51.100.1", 24), addr("em2", "203.0.113.1", 25)];
        let sug = suggest(&one(), &addrs).unwrap();
        assert_eq!((sug.id, sug.subnet.as_str()), (2, "198.51.100.0/24"));
        assert_eq!((sug.pools[0].start, sug.pools[0].end), (ip("198.51.100.100"), ip("198.51.100.199")));
        assert_eq!((sug.routers.clone(), sug.dns.clone()), (vec![ip("198.51.100.1")], vec![ip("198.51.100.1")]));
        let small = suggest(&[], &[addr("em2", "203.0.113.1", 25)]).unwrap();
        assert_eq!((small.pools[0].start, small.pools[0].end), (ip("203.0.113.50"), ip("203.0.113.99")));
        assert!(suggest(&one(), &[addr("em0", "192.0.2.1", 24)]).is_none());
        assert!(suggest(&[], &[]).is_none());
        let tiny = suggest(&[], &[addr("em3", "203.0.113.1", 30)]).unwrap();
        assert!(tiny.pools.is_empty(), "a /30 has no room for a pool worth suggesting");
    }

    #[test]
    fn the_form_asks_for_everything_and_is_prefilled_when_editing() {
        let f = spec(Kind::Subnet(Some(0)), &one(), &[], &[]);
        let vals: Vec<&str> = f.fields.iter().map(|x| x.value.as_str()).collect();
        assert_eq!(vals, ["192.0.2.0/24", "192.0.2.100 - 192.0.2.199", "192.0.2.1", "192.0.2.1", "", "", "1h", ""]);
        assert_eq!(f.title, "Change subnet 1");
        let new = spec(Kind::Subnet(None), &one(), &[addr("em1", "198.51.100.1", 24)], &[]);
        assert_eq!(new.fields[0].value, "198.51.100.0/24");
        assert_eq!(new.title, "Add a subnet");
        let empty = spec(Kind::Subnet(None), &[], &[], &[]);
        assert!(empty.fields.iter().all(|x| x.value.is_empty()));
    }

    #[test]
    fn answers_become_a_changed_subnet_and_the_rest_is_untouched() {
        let mut cur = one();
        cur.push(Subnet4::new(2, "198.51.100.0/24"));
        let ans = s(&["192.0.2.0/24", "192.0.2.50 - 192.0.2.150, 192.0.2.160 - 192.0.2.170", "192.0.2.254", "192.0.2.1, 198.51.100.53", "Home.Example", "192.0.2.9", "2h", "em1"]);
        let out = build_subnet(Some(0), &ans, &cur).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[1], cur[1]);
        let a = &out[0];
        assert_eq!((a.id, a.pools.len(), a.routers.clone(), a.dns.len(), a.domain.as_deref(), a.ntp.len(), a.lifetime, a.interface.as_deref()), (1, 2, vec![ip("192.0.2.254")], 2, Some("home.example"), 1, Some(7200), Some("em1")));
    }

    #[test]
    fn adding_gets_the_next_id_and_empty_optional_fields_stay_unset() {
        let ans = s(&["198.51.100.0/24", "198.51.100.100 - 198.51.100.150", "198.51.100.1", "", "", "", "", ""]);
        let out = build_subnet(None, &ans, &one()).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!((out[1].id, out[1].domain.clone(), out[1].lifetime, out[1].interface.clone()), (2, None, None, None));
        assert!(out[1].dns.is_empty());
    }

    #[test]
    fn a_pool_that_did_not_change_keeps_its_class_when_a_subnet_is_edited() {
        let mut cur = one();
        cur[0].pools[0].extra.insert("client-class".into(), "voip".into());
        let ans = s(&["192.0.2.0/24", "192.0.2.100 - 192.0.2.199", "192.0.2.1", "192.0.2.1", "", "", "1h", ""]);
        let out = build_subnet(Some(0), &ans, &cur).unwrap();
        assert_eq!(out[0].pools[0].extra.get("client-class").unwrap(), "voip");
    }

    #[test]
    fn editing_the_end_of_a_pool_keeps_its_class() {
        let mut cur = one();
        cur[0].pools[0].extra.insert("client-class".into(), "voip".into());
        let ans = s(&["192.0.2.0/24", "192.0.2.100 - 192.0.2.150", "192.0.2.1", "192.0.2.1", "", "", "1h", ""]);
        let out = build_subnet(Some(0), &ans, &cur).unwrap();
        assert_eq!(out[0].pools[0].extra.get("client-class").unwrap(), "voip");
    }

    #[test]
    fn wrong_answers_come_back_as_sentences() {
        let good = s(&["198.51.100.0/24", "198.51.100.100 - 198.51.100.150", "198.51.100.1", "", "", "", "", ""]);
        let mut bad = good.clone();
        bad[0] = "198.51.100.0/33".into();
        assert!(build_subnet(None, &bad, &one()).unwrap_err().contains("not a network"));
        let mut bad = good.clone();
        bad[1] = "198.51.100.100".into();
        assert!(build_subnet(None, &bad, &one()).unwrap_err().contains("not a pool"));
        let mut bad = good.clone();
        bad[2] = "gateway".into();
        assert!(build_subnet(None, &bad, &one()).unwrap_err().contains("not an IPv4 address (router)"));
        let mut bad = good.clone();
        bad[6] = "soon".into();
        assert!(build_subnet(None, &bad, &one()).unwrap_err().contains("not a lease time"));
        let mut bad = good.clone();
        bad[1] = "10.0.0.1 - 10.0.0.9".into();
        assert!(build_subnet(None, &bad, &one()).unwrap_err().contains("not inside"));
        let mut bad = good.clone();
        bad[0] = "192.0.2.128/25".into();
        bad[1] = String::new();
        assert!(build_subnet(None, &bad, &one()).unwrap_err().contains("overlap"));
        assert!(build_subnet(Some(9), &good, &one()).unwrap_err().contains("gone"));
    }

    #[test]
    fn interfaces_are_added_once_and_only_with_usable_names() {
        assert_eq!(add_interface(" em1 ", &s(&["em0"])).unwrap(), s(&["em0", "em1"]));
        assert!(add_interface("em0", &s(&["em0"])).unwrap_err().contains("already"));
        for bad in ["", "em 1", "em1;x", "a\"b"] {
            assert!(add_interface(bad, &[]).is_err(), "{bad:?}");
        }
        let addrs = [addr("em0", "192.0.2.1", 24), addr("em1", "198.51.100.1", 24), addr("em2", "203.0.113.1", 24)];
        let mut second = Subnet4::new(2, "198.51.100.0/24");
        second.routers.push(ip("198.51.100.1"));
        let f = spec(Kind::Interface, &[one().remove(0), second], &addrs, &s(&["em0"]));
        assert_eq!(f.fields[0].value, "em1", "the interface of a subnet that is not listened on yet");
        assert_eq!(spec(Kind::Interface, &[], &addrs, &[]).fields[0].value, "", "with no subnet nothing is suggested");
        assert_eq!(spec(Kind::Interface, &one(), &addrs, &s(&["em0"])).fields[0].value, "", "an interface no subnet uses is never suggested");
    }
}
