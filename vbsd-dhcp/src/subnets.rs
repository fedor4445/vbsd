//! The subnets of a Kea DHCPv4 server, as vbsd-dhcp edits them: what the file `subnets.json` says
//! (read and written in one fixed layout), what a person may change, and what is wrong with a set of
//! subnets. Pure: no files, no programs.
//!
//! A subnet keeps every key this tool does not know, so a change never loses part of the person's
//! own configuration: unknown keys, other options, and the reservations (an include line that
//! vbsd-devices owns, or reservations written inline) pass through untouched.

use crate::kea_conf::strip_comments;
use crate::net::Cidr;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::net::Ipv4Addr;

/// The first line of the file the tool writes.
pub const MARK: &str = "// vbsd-dhcp: written by vbsd-dhcp; to leave it, press E (eject) in the program";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    /// Keys of the pool this tool does not know (`client-class`, `option-data`, ...).
    pub extra: Map<String, Value>,
}

/// Where a subnet's reservations come from; never edited here (vbsd-devices does that).
#[derive(Debug, Clone, PartialEq)]
pub enum Reservations {
    None,
    /// `<?include "FILE"?>`
    Include(String),
    /// Written inline in the subnet.
    Inline(Value),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Subnet4 {
    pub id: u32,
    /// `192.0.2.0/24`
    pub subnet: String,
    pub interface: Option<String>,
    pub lifetime: Option<u32>,
    pub pools: Vec<Pool>,
    pub routers: Vec<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub ntp: Vec<Ipv4Addr>,
    /// Options this tool does not manage, as written.
    pub other_options: Vec<Value>,
    pub reservations: Reservations,
    /// Every other key of the subnet.
    pub extra: Map<String, Value>,
}

/// The part of a subnet a person edits: all the tool sends to the helper (never keys it does not
/// manage, never an include path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubnetReq {
    pub id: u32,
    pub subnet: String,
    pub interface: Option<String>,
    pub lifetime: Option<u32>,
    pub pools: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub routers: Vec<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub ntp: Vec<Ipv4Addr>,
}

impl Subnet4 {
    /// A new, empty subnet.
    #[must_use]
    pub fn new(id: u32, subnet: &str) -> Self {
        Subnet4 {
            id,
            subnet: subnet.to_string(),
            interface: None,
            lifetime: None,
            pools: Vec::new(),
            routers: Vec::new(),
            dns: Vec::new(),
            domain: None,
            ntp: Vec::new(),
            other_options: Vec::new(),
            reservations: Reservations::None,
            extra: Map::new(),
        }
    }

    #[must_use]
    pub fn req(&self) -> SubnetReq {
        SubnetReq {
            id: self.id,
            subnet: self.subnet.clone(),
            interface: self.interface.clone(),
            lifetime: self.lifetime,
            pools: self.pools.iter().map(|p| (p.start, p.end)).collect(),
            routers: self.routers.clone(),
            dns: self.dns.clone(),
            domain: self.domain.clone(),
            ntp: self.ntp.clone(),
        }
    }

    #[must_use]
    pub fn cidr(&self) -> Option<Cidr> {
        self.subnet.parse().ok()
    }
}

/// The settings of the old pool that a pool of the new list stands for (`client-class`, ...): the
/// pool with the same range; else, when the number of pools did not change, the pool at the same
/// position (the range was edited); else none.
#[must_use]
pub fn carry_extras(old: &[Pool], index: usize, new_len: usize, range: (Ipv4Addr, Ipv4Addr)) -> Map<String, Value> {
    if let Some(o) = old.iter().find(|o| (o.start, o.end) == range) {
        return o.extra.clone();
    }
    if old.len() == new_len {
        return old.get(index).map(|o| o.extra.clone()).unwrap_or_default();
    }
    Map::new()
}

/// The subnets after applying the requests to the current ones: a request for a known id changes
/// only the keys the tool manages and keeps the rest; a new id starts empty; a subnet with no
/// request is gone.
#[must_use]
pub fn merge(current: &[Subnet4], reqs: &[SubnetReq]) -> Vec<Subnet4> {
    reqs.iter()
        .map(|r| {
            let mut s = current.iter().find(|c| c.id == r.id).cloned().unwrap_or_else(|| Subnet4::new(r.id, &r.subnet));
            let old_pools = s.pools.clone();
            s.subnet.clone_from(&r.subnet);
            s.interface.clone_from(&r.interface);
            s.lifetime = r.lifetime;
            s.pools = r.pools.iter().enumerate().map(|(i, (a, b))| Pool { start: *a, end: *b, extra: carry_extras(&old_pools, i, r.pools.len(), (*a, *b)) }).collect();
            s.routers.clone_from(&r.routers);
            s.dns.clone_from(&r.dns);
            s.domain.clone_from(&r.domain);
            s.ntp.clone_from(&r.ntp);
            s
        })
        .collect()
}

#[must_use]
pub fn next_id(subnets: &[Subnet4]) -> u32 {
    subnets.iter().map(|s| s.id).max().unwrap_or(0).saturating_add(1)
}

const INCLUDE_MARK: &str = "@@include:";

/// Replace each `<?include "FILE"?>` by a string `"@@include:FILE"` so the text parses as JSON.
fn mark_includes(text: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("<?include") {
        let (before, after) = rest.split_at(at);
        out.push_str(before);
        let bad = || "an include directive is not written as <?include \"file\"?>".to_string();
        let after = after.strip_prefix("<?include").ok_or_else(bad)?.trim_start();
        let after = after.strip_prefix('"').ok_or_else(bad)?;
        let (path, after) = after.split_once('"').ok_or_else(bad)?;
        let after = after.trim_start().strip_prefix("?>").ok_or_else(bad)?;
        out.push_str(&serde_json::to_string(&format!("{INCLUDE_MARK}{path}")).map_err(|e| e.to_string())?);
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

fn pool_range(text: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let bad = || format!("{text:?} is not a pool like 192.0.2.10 - 192.0.2.20");
    if text.contains('/') {
        let c: Cidr = text.parse()?;
        return Ok((c.network(), c.broadcast()));
    }
    let (a, b) = text.split_once('-').ok_or_else(bad)?;
    Ok((a.trim().parse().map_err(|_| bad())?, b.trim().parse().map_err(|_| bad())?))
}

fn addr_list(data: &str, what: &str, id: u32) -> Result<Vec<Ipv4Addr>, String> {
    data.split(',').map(str::trim).filter(|t| !t.is_empty()).map(|t| t.parse().map_err(|_| format!("subnet {id}: {t:?} in {what} is not an IPv4 address"))).collect()
}

fn from_value(v: &Value, index: usize, number_missing: bool) -> Result<Subnet4, String> {
    let obj = v.as_object().ok_or_else(|| format!("subnet {} is not an object", index + 1))?;
    let id = match obj.get("id") {
        Some(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| format!("subnet {} has an \"id\" that is not a number", index + 1))?,
        None if number_missing => u32::try_from(index + 1).unwrap_or(u32::MAX),
        None => return Err(format!("subnet {} has no numeric \"id\"; vbsd-dhcp needs one on every subnet", index + 1)),
    };
    let subnet = obj.get("subnet").and_then(Value::as_str).ok_or_else(|| format!("subnet {id} has no \"subnet\""))?.to_string();
    let mut s = Subnet4::new(id, &subnet);
    let mut extra = obj.clone();
    for k in ["id", "subnet"] {
        extra.remove(k);
    }
    if let Some(v) = extra.remove("interface") {
        s.interface = Some(v.as_str().ok_or_else(|| format!("subnet {id}: \"interface\" is not a name"))?.to_string());
    }
    if let Some(v) = extra.remove("valid-lifetime") {
        s.lifetime = Some(v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| format!("subnet {id}: \"valid-lifetime\" is not a number of seconds"))?);
    }
    if let Some(v) = extra.remove("pools") {
        for p in v.as_array().ok_or_else(|| format!("subnet {id}: \"pools\" is not a list"))? {
            let mut po = p.as_object().ok_or_else(|| format!("subnet {id}: a pool is not an object"))?.clone();
            let text = po.remove("pool").and_then(|t| t.as_str().map(str::to_string)).ok_or_else(|| format!("subnet {id}: a pool has no \"pool\""))?;
            let (start, end) = pool_range(&text).map_err(|e| format!("subnet {id}: {e}"))?;
            s.pools.push(Pool { start, end, extra: po });
        }
    }
    if let Some(v) = extra.remove("option-data") {
        for o in v.as_array().ok_or_else(|| format!("subnet {id}: \"option-data\" is not a list"))? {
            let name = o.get("name").and_then(Value::as_str);
            let known = matches!(name, Some("routers" | "domain-name-servers" | "domain-name" | "ntp-servers"));
            if !known {
                s.other_options.push(o.clone());
                continue;
            }
            let name = name.unwrap_or_default();
            if o.as_object().is_some_and(|m| m.keys().any(|k| k != "name" && k != "data")) {
                return Err(format!("subnet {id}: the option {name} has settings besides name and data, which vbsd-dhcp does not manage"));
            }
            let data = o.get("data").and_then(Value::as_str).ok_or_else(|| format!("subnet {id}: the option {name} has no data"))?;
            match name {
                "routers" => s.routers = addr_list(data, name, id)?,
                "domain-name-servers" => s.dns = addr_list(data, name, id)?,
                "ntp-servers" => s.ntp = addr_list(data, name, id)?,
                _ => s.domain = Some(data.to_string()),
            }
        }
    }
    if let Some(v) = extra.remove("reservations") {
        s.reservations = match &v {
            Value::String(t) if t.starts_with(INCLUDE_MARK) => Reservations::Include(t.trim_start_matches(INCLUDE_MARK).to_string()),
            _ => Reservations::Inline(v),
        };
    }
    if extra.values().any(|v| v.to_string().contains(INCLUDE_MARK)) {
        return Err(format!("subnet {id}: an include line is in a place vbsd-dhcp does not manage"));
    }
    s.extra = extra;
    Ok(s)
}

/// Read a list of subnets as Kea would (comments allowed, `<?include?>` lines allowed for each
/// subnet's reservations).
///
/// # Errors
/// A sentence naming the first thing that cannot be read.
pub fn parse(text: &str) -> Result<Vec<Subnet4>, String> {
    parse_inner(text, false)
}

/// Like [`parse`], but a subnet with no `"id"` gets its position (from 1), which is what Kea does.
///
/// # Errors
/// A sentence naming the first thing that cannot be read.
pub fn parse_numbering(text: &str) -> Result<Vec<Subnet4>, String> {
    parse_inner(text, true)
}

fn parse_inner(text: &str, number_missing: bool) -> Result<Vec<Subnet4>, String> {
    let marked = mark_includes(&strip_comments(text))?;
    let v: Value = serde_json::from_str(&marked).map_err(|e| format!("the subnet list is not valid JSON: {e}"))?;
    v.as_array().ok_or("the subnet list is not a JSON list")?.iter().enumerate().map(|(i, s)| from_value(s, i, number_missing)).collect()
}

fn j(v: &impl Serialize) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

fn indent_block(v: &Value, pad: &str) -> String {
    let pretty = serde_json::to_string_pretty(v).unwrap_or_default();
    pretty.lines().enumerate().map(|(i, l)| if i == 0 { l.to_string() } else { format!("{pad}{l}") }).collect::<Vec<_>>().join("\n")
}

fn join_addrs(a: &[Ipv4Addr]) -> String {
    a.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn render_subnet(s: &Subnet4) -> String {
    let pad = "        ";
    let mut members: Vec<String> = vec![format!("\"id\": {}", s.id), format!("\"subnet\": {}", j(&s.subnet))];
    if let Some(i) = &s.interface {
        members.push(format!("\"interface\": {}", j(i)));
    }
    if let Some(l) = s.lifetime {
        members.push(format!("\"valid-lifetime\": {l}"));
    }
    if !s.pools.is_empty() {
        let items: Vec<String> = s
            .pools
            .iter()
            .map(|p| {
                let text = format!("{} - {}", p.start, p.end);
                if p.extra.is_empty() {
                    format!("{pad}    {{ \"pool\": {} }}", j(&text))
                } else {
                    let mut m = p.extra.clone();
                    m.insert("pool".into(), Value::String(text));
                    format!("{pad}    {}", j(&Value::Object(m)))
                }
            })
            .collect();
        members.push(format!("\"pools\": [\n{}\n{pad}]", items.join(",\n")));
    }
    let mut opts: Vec<String> = Vec::new();
    let mut opt = |name: &str, data: String| opts.push(format!("{pad}    {{ \"name\": {}, \"data\": {} }}", j(&name), j(&data)));
    if !s.routers.is_empty() {
        opt("routers", join_addrs(&s.routers));
    }
    if !s.dns.is_empty() {
        opt("domain-name-servers", join_addrs(&s.dns));
    }
    if let Some(d) = &s.domain {
        opt("domain-name", d.clone());
    }
    if !s.ntp.is_empty() {
        opt("ntp-servers", join_addrs(&s.ntp));
    }
    opts.extend(s.other_options.iter().map(|o| format!("{pad}    {}", j(o))));
    if !opts.is_empty() {
        members.push(format!("\"option-data\": [\n{}\n{pad}]", opts.join(",\n")));
    }
    match &s.reservations {
        Reservations::None => {}
        Reservations::Include(path) => members.push(format!("\"reservations\": <?include \"{path}\"?>")),
        Reservations::Inline(v) => members.push(format!("\"reservations\": {}", indent_block(v, pad))),
    }
    for (k, v) in &s.extra {
        members.push(format!("{}: {}", j(k), indent_block(v, pad)));
    }
    format!("    {{\n{}\n    }}", members.iter().map(|m| format!("{pad}{m}")).collect::<Vec<_>>().join(",\n"))
}

/// The subnets as a JSON list, with no mark line (this goes inline in a config).
#[must_use]
pub fn render_inline(subnets: &[Subnet4]) -> String {
    if subnets.is_empty() {
        return "[\n]".to_string();
    }
    format!("[\n{}\n]", subnets.iter().map(render_subnet).collect::<Vec<_>>().join(",\n"))
}

/// The text of the file for these subnets.
#[must_use]
pub fn render(subnets: &[Subnet4]) -> String {
    format!("{MARK}\n{}\n", render_inline(subnets))
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.len() <= 253 && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
}

fn valid_interface(n: &str) -> bool {
    crate::admin::valid_interface(n)
}

/// Every reason these subnets cannot be written, in plain words; empty when they are fine.
#[must_use]
pub fn problems(subnets: &[Subnet4]) -> Vec<String> {
    let mut p = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for s in subnets {
        let id = s.id;
        if id == 0 {
            p.push("a subnet id cannot be 0".to_string());
        }
        if !ids.insert(id) {
            p.push(format!("subnet id {id} is used twice"));
        }
        let Some(c) = s.cidr() else {
            p.push(format!("subnet {id}: {:?} is not a network like 192.0.2.0/24", s.subnet));
            continue;
        };
        if c.len == 0 || c.len > 30 {
            p.push(format!("subnet {id}: {} is not a network a DHCP server can serve (use a prefix from /1 to /30)", s.subnet));
        }
        if c.network() != c.addr {
            p.push(format!("subnet {id}: {} has host bits set; the network is {}/{}", s.subnet, c.network(), c.len));
        }
        for pool in &s.pools {
            if u32::from(pool.start) > u32::from(pool.end) {
                p.push(format!("subnet {id}: the pool {} - {} runs backwards", pool.start, pool.end));
            }
            if !c.contains(pool.start) || !c.contains(pool.end) {
                p.push(format!("subnet {id}: the pool {} - {} is not inside {}", pool.start, pool.end, s.subnet));
            }
        }
        for (i, a) in s.pools.iter().enumerate() {
            for b in s.pools.iter().skip(i + 1) {
                if u32::from(a.start) <= u32::from(b.end) && u32::from(b.start) <= u32::from(a.end) {
                    p.push(format!("subnet {id}: the pools {} - {} and {} - {} overlap", a.start, a.end, b.start, b.end));
                }
            }
        }
        if s.lifetime == Some(0) {
            p.push(format!("subnet {id}: a lease time of 0 seconds is not usable"));
        }
        if let Some(d) = &s.domain {
            if !valid_domain(d) {
                p.push(format!("subnet {id}: {d:?} is not a domain name"));
            }
        }
        if let Some(i) = &s.interface {
            if !valid_interface(i) {
                p.push(format!("subnet {id}: {i:?} is not an interface name"));
            }
        }
        for (what, list) in [("router", &s.routers), ("DNS server", &s.dns), ("time server", &s.ntp)] {
            let mut seen = std::collections::BTreeSet::new();
            for &a in list {
                if !seen.insert(a) {
                    p.push(format!("subnet {id}: the {what} {a} is listed twice"));
                }
            }
        }
    }
    for (i, a) in subnets.iter().enumerate() {
        for b in subnets.iter().skip(i + 1) {
            if let (Some(x), Some(y)) = (a.cidr(), b.cidr()) {
                if x.contains(y.network()) || y.contains(x.network()) {
                    p.push(format!("subnets {} and {} overlap ({} and {})", a.id, b.id, a.subnet, b.subnet));
                }
            }
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
// a note
[
  { "id": 1, "subnet": "192.0.2.0/24", "valid-lifetime": 3600, "interface": "em1",
    "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" }, { "pool": "192.0.2.208/28", "client-class": "voip" } ],
    "option-data": [ { "name": "routers", "data": "192.0.2.1" },
                     { "name": "domain-name-servers", "data": "192.0.2.1, 198.51.100.53" },
                     { "name": "domain-name", "data": "home.example" },
                     { "name": "tftp-server-name", "data": "192.0.2.9" } ],
    "reservations": <?include "/usr/local/etc/kea/reservations-1.json"?>,
    "user-context": { "note": "main lan", "n": [1, 2] } },
  { "id": 2, "subnet": "198.51.100.0/24", "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "198.51.100.5" } ] }
]
"#;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn reading_keeps_what_the_tool_manages_and_what_it_does_not() {
        let s = parse(FILE).unwrap();
        assert_eq!(s.len(), 2);
        let a = &s[0];
        assert_eq!((a.id, a.subnet.as_str(), a.lifetime, a.interface.as_deref()), (1, "192.0.2.0/24", Some(3600), Some("em1")));
        assert_eq!(a.pools.len(), 2);
        assert_eq!((a.pools[1].start, a.pools[1].end), (ip("192.0.2.208"), ip("192.0.2.223")));
        assert_eq!(a.pools[1].extra.get("client-class").unwrap(), "voip");
        assert_eq!((a.routers.clone(), a.dns.clone(), a.domain.clone()), (vec![ip("192.0.2.1")], vec![ip("192.0.2.1"), ip("198.51.100.53")], Some("home.example".into())));
        assert_eq!(a.other_options.len(), 1);
        assert_eq!(a.reservations, Reservations::Include("/usr/local/etc/kea/reservations-1.json".into()));
        assert_eq!(a.extra.get("user-context").unwrap()["note"], "main lan");
        assert!(matches!(s[1].reservations, Reservations::Inline(_)));
    }

    #[test]
    fn writing_then_reading_gives_the_same_subnets() {
        let s = parse(FILE).unwrap();
        let text = render(&s);
        assert!(text.starts_with(MARK));
        assert_eq!(parse(&text).unwrap(), s);
        assert_eq!(render(&parse(&text).unwrap()), text, "the layout is stable");
    }

    #[test]
    fn the_layout_is_fixed_and_readable() {
        let mut s = Subnet4::new(7, "10.0.0.0/24");
        s.pools.push(Pool { start: ip("10.0.0.10"), end: ip("10.0.0.99"), extra: Map::new() });
        s.routers.push(ip("10.0.0.1"));
        s.reservations = Reservations::Include("/k/reservations-7.json".into());
        let want = format!(
            "{MARK}\n[\n    {{\n        \"id\": 7,\n        \"subnet\": \"10.0.0.0/24\",\n        \"pools\": [\n            {{ \"pool\": \"10.0.0.10 - 10.0.0.99\" }}\n        ],\n        \"option-data\": [\n            {{ \"name\": \"routers\", \"data\": \"10.0.0.1\" }}\n        ],\n        \"reservations\": <?include \"/k/reservations-7.json\"?>\n    }}\n]\n"
        );
        assert_eq!(render(&[s]), want);
        assert_eq!(render(&[]), format!("{MARK}\n[\n]\n"));
    }

    #[test]
    fn an_option_with_extra_settings_is_refused_not_dropped() {
        let t = r#"[ { "id": 1, "subnet": "192.0.2.0/24", "option-data": [ { "name": "routers", "data": "192.0.2.1", "always-send": true } ] } ]"#;
        let e = parse(t).unwrap_err();
        assert!(e.contains("routers") && e.contains("does not manage"), "{e}");
    }

    #[test]
    fn unreadable_things_are_named() {
        assert!(parse("[ { \"subnet\": \"192.0.2.0/24\" } ]").unwrap_err().contains("no numeric \"id\""));
        assert!(parse("[ { \"id\": 1 } ]").unwrap_err().contains("no \"subnet\""));
        assert!(parse("{}").unwrap_err().contains("not a JSON list"));
        assert!(parse("[ { \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"pools\": [ { \"pool\": \"nonsense\" } ] } ]").unwrap_err().contains("not a pool"));
        assert!(parse("[ { \"id\": 1, \"subnet\": \"x\", \"option-data\": [ { \"name\": \"routers\", \"data\": \"a.b\" } ] } ]").unwrap_err().contains("not an IPv4 address"));
        assert!(parse("[ { \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"x\": <?include \"/y\"?> } ]").unwrap_err().contains("include line"));
        assert!(parse("[").is_err());
    }

    #[test]
    fn a_request_changes_only_the_managed_keys() {
        let cur = parse(FILE).unwrap();
        let mut req: Vec<SubnetReq> = cur.iter().map(Subnet4::req).collect();
        req[0].routers = vec![ip("192.0.2.254")];
        req[0].lifetime = Some(7200);
        let merged = merge(&cur, &req);
        assert_eq!(merged[0].routers, vec![ip("192.0.2.254")]);
        assert_eq!(merged[0].lifetime, Some(7200));
        assert_eq!(merged[0].reservations, cur[0].reservations, "reservations are never touched");
        assert_eq!(merged[0].extra, cur[0].extra);
        assert_eq!(merged[0].other_options, cur[0].other_options);
        assert_eq!(merged[0].pools[1].extra, cur[0].pools[1].extra, "a pool that did not change keeps its class");
        assert_eq!(merged[1], cur[1]);
    }

    #[test]
    fn editing_a_pools_range_keeps_its_class_and_adding_a_pool_does_not_borrow_one() {
        let cur = parse(FILE).unwrap();
        let mut req: Vec<SubnetReq> = cur.iter().map(Subnet4::req).collect();
        req[0].pools[1].1 = ip("192.0.2.230");
        let m = merge(&cur, &req);
        assert_eq!(m[0].pools[1].extra.get("client-class").unwrap(), "voip", "the end address changed, the class stays");
        req[0].pools.push((ip("192.0.2.240"), ip("192.0.2.250")));
        let m = merge(&cur, &req);
        assert!(m[0].pools[2].extra.is_empty());
        assert!(m[0].pools[1].extra.is_empty(), "with a different number of pools an edited range is not matched by position");
        assert_eq!(m[0].pools[0].extra, cur[0].pools[0].extra);
    }

    #[test]
    fn a_new_id_starts_empty_and_a_missing_one_is_removed() {
        let cur = parse(FILE).unwrap();
        let mut req = vec![cur[1].req()];
        req.push(SubnetReq { id: 9, subnet: "10.9.0.0/24".into(), interface: None, lifetime: None, pools: vec![], routers: vec![], dns: vec![], domain: None, ntp: vec![] });
        let m = merge(&cur, &req);
        assert_eq!(m.iter().map(|s| s.id).collect::<Vec<_>>(), [2, 9]);
        assert_eq!(m[1].reservations, Reservations::None);
        assert_eq!(next_id(&cur), 3);
        assert_eq!(next_id(&[]), 1);
    }

    #[test]
    fn a_request_cannot_carry_an_include_path_or_unknown_keys() {
        let bad = r#"{"id":1,"subnet":"192.0.2.0/24","interface":null,"lifetime":null,"pools":[],"routers":[],"dns":[],"domain":null,"ntp":[],"reservations":"/etc/master.passwd"}"#;
        assert!(serde_json::from_str::<SubnetReq>(bad).is_err());
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn problems_are_named_in_plain_words() {
        let mut a = Subnet4::new(1, "192.0.2.0/24");
        a.pools.push(Pool { start: ip("192.0.2.200"), end: ip("192.0.2.100"), extra: Map::new() });
        a.pools.push(Pool { start: ip("198.51.100.1"), end: ip("198.51.100.9"), extra: Map::new() });
        a.domain = Some("bad name".into());
        a.lifetime = Some(0);
        a.dns = vec![ip("192.0.2.1"), ip("192.0.2.1")];
        let mut b = Subnet4::new(1, "192.0.2.128/25");
        b.interface = Some("em 0".into());
        let c = Subnet4::new(3, "192.0.2.5/24");
        let d = Subnet4::new(4, "10.0.0.0/31");
        let e = Subnet4::new(5, "nonsense");
        let p = problems(&[a, b, c, d, e]).join("\n");
        for w in ["runs backwards", "is not inside", "bad name", "0 seconds", "listed twice", "id 1 is used twice", "not an interface name", "host bits", "/1 to /30", "not a network like", "overlap"] {
            assert!(p.contains(w), "{w} missing from:\n{p}");
        }
    }

    #[test]
    fn overlapping_pools_and_a_fine_set_of_subnets() {
        let mut a = Subnet4::new(1, "192.0.2.0/24");
        a.pools.push(Pool { start: ip("192.0.2.10"), end: ip("192.0.2.50"), extra: Map::new() });
        a.pools.push(Pool { start: ip("192.0.2.50"), end: ip("192.0.2.60"), extra: Map::new() });
        assert!(problems(std::slice::from_ref(&a)).join(" ").contains("pools 192.0.2.10 - 192.0.2.50 and 192.0.2.50 - 192.0.2.60 overlap"));
        a.pools.pop();
        let b = Subnet4::new(2, "198.51.100.0/24");
        assert!(problems(&[a, b]).is_empty());
        assert!(problems(&[]).is_empty());
    }
}
