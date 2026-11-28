//! A tolerant reader for the Kea DHCPv4 config: JSON with comments and include directives.

use crate::net::{Cidr, Mac};
use serde_json::{Map, Value};
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// A problem with the Kea config, worded for the person reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfError(pub String);

impl fmt::Display for ConfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfError {}

fn fail<T>(message: impl Into<String>) -> Result<T, ConfError> {
    Err(ConfError(message.into()))
}

/// One DHCP reservation. Fields vbsd-dhcp does not know (`client-classes`, `option-data`, ...)
/// are kept in `extra`, so rewriting a reservation never loses them.
#[derive(Debug, Clone, PartialEq)]
pub struct Reservation {
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Subnet {
    /// Kea's subnet id; the position (from 1) when the config gives none.
    pub id: u32,
    pub cidr: Cidr,
    pub pools: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// The first address of the `routers` option, from the subnet or else the global options.
    pub router: Option<Ipv4Addr>,
    /// Reservations keyed by MAC address with an IPv4 address.
    pub reservations: Vec<Reservation>,
    /// Reservations by another identifier (client-id, duid, flex-id) or without an address:
    /// vbsd-dhcp does not manage these and will not touch a subnet that has them.
    pub unmanaged_reservations: usize,
    /// The IPv4 addresses of those unmanaged reservations that have one (by client-id, duid, ...).
    pub unmanaged_ips: Vec<Ipv4Addr>,
    /// Set when the reservations come from an include file (the tool's managed file).
    pub reservations_include: Option<PathBuf>,
}

/// The parts of the Kea DHCPv4 config vbsd-dhcp needs. Subnets inside shared networks are not read.
#[derive(Debug, Clone, PartialEq)]
pub struct KeaConf {
    pub interfaces: Vec<String>,
    pub subnets: Vec<Subnet>,
    pub lease_file: Option<PathBuf>,
}

/// Remove `#`, `//` and `/* */` comments outside strings. Line breaks are kept, so line
/// numbers in later error messages stay right.
#[must_use]
pub fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '#' => skip_line(&mut chars),
            '/' => match chars.peek() {
                Some('/') => skip_line(&mut chars),
                Some('*') => {
                    chars.next();
                    let mut previous = ' ';
                    for n in chars.by_ref() {
                        if n == '\n' {
                            out.push('\n');
                        }
                        if previous == '*' && n == '/' {
                            break;
                        }
                        previous = n;
                    }
                    out.push(' ');
                }
                _ => out.push('/'),
            },
            _ => out.push(c),
        }
    }
    out
}

fn skip_line(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.peek().is_some_and(|&n| n != '\n') {
        chars.next();
    }
}

const MAX_DEPTH: u8 = 8;

fn short(e: &serde_json::Error) -> String {
    let text = e.to_string();
    text.split(" at line ").next().unwrap_or(&text).to_string()
}

/// Replace every `<?include "file"?>` by the file's text. An include in the value position of
/// `"reservations"` is wrapped as `{"$include": path, "items": [...]}` (and checked on its own,
/// so a broken file is reported with its own name and line) so the caller can remember the file.
fn expand(text: &str, read: &dyn Fn(&Path) -> io::Result<String>, depth: u8) -> Result<String, ConfError> {
    if depth > MAX_DEPTH {
        return fail("include files are nested too deep (is there a loop of includes?)");
    }
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("<?include") {
        let (before, after) = rest.split_at(at);
        out.push_str(before);
        let malformed = || ConfError("an include directive is not written as <?include \"file\"?>".into());
        let after = after.strip_prefix("<?include").ok_or_else(malformed)?.trim_start();
        let after = after.strip_prefix('"').ok_or_else(malformed)?;
        let (path_text, after) = after.split_once('"').ok_or_else(malformed)?;
        let after = after.trim_start().strip_prefix("?>").ok_or_else(malformed)?;
        let path = Path::new(path_text);
        let raw = read(path).map_err(|e| ConfError(format!("cannot read the included file {}: {e}", path.display())))?;
        let inner = expand(&strip_comments(&raw), read, depth + 1)?;
        let value_position = out.trim_end().strip_suffix(':').is_some_and(|b| b.trim_end().ends_with("\"reservations\""));
        let flat = inner.replace(['\n', '\r'], " ");
        if value_position {
            serde_json::from_str::<Value>(&inner)
                .map_err(|e| ConfError(format!("{}:{}:{}: {}", path.display(), e.line(), e.column(), short(&e))))?;
            let quoted = serde_json::to_string(path_text).unwrap_or_default();
            out.push_str(&format!("{{\"$include\":{quoted},\"items\":{flat}}}"));
        } else {
            out.push_str(&flat);
        }
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

/// Read a Kea DHCPv4 config. `read_include` reads an included file (the caller decides how).
///
/// # Errors
/// A plain-words [`ConfError`] naming the file and line for anything that cannot be read.
pub fn parse(text: &str, read_include: &dyn Fn(&Path) -> io::Result<String>) -> Result<KeaConf, ConfError> {
    let expanded = expand(&strip_comments(text), read_include, 0)?;
    let root: Value = serde_json::from_str(&expanded).map_err(|e| {
        ConfError(format!("the Kea config is not valid JSON: {} (line {}, column {})", short(&e), e.line(), e.column()))
    })?;
    let Some(dhcp) = root.get("Dhcp4") else {
        return fail("the Kea config has no Dhcp4 section");
    };
    let interfaces = dhcp
        .pointer("/interfaces-config/interfaces")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    // Only a memfile store is a file; for a database `name` is the database's name.
    let lease_file = dhcp
        .pointer("/lease-database")
        .filter(|l| l.get("type").and_then(Value::as_str) == Some("memfile"))
        .map(|l| l.get("name").and_then(Value::as_str).map_or_else(|| PathBuf::from(KEA_DEFAULT_LEASES), PathBuf::from));
    let global_router = routers(dhcp.get("option-data"));
    let mut subnets = Vec::new();
    for (index, v) in dhcp.get("subnet4").and_then(Value::as_array).into_iter().flatten().enumerate() {
        subnets.push(subnet(v, index, global_router)?);
    }
    Ok(KeaConf { interfaces, subnets, lease_file })
}

/// Read a managed reservations file (a JSON list, `#` and `//` comments allowed) on its own.
///
/// # Errors
/// A [`ConfError`] if the text is not a list of reservations.
pub fn parse_reservations(text: &str) -> Result<Vec<Reservation>, ConfError> {
    let wrapped = format!("{{ \"Dhcp4\": {{ \"subnet4\": [ {{ \"subnet\": \"0.0.0.0/0\", \"reservations\":\n{text}\n }} ] }} }}");
    let conf = parse(&wrapped, &|p: &Path| Err(io::Error::new(io::ErrorKind::NotFound, format!("no includes here: {}", p.display()))))?;
    Ok(conf.subnets.into_iter().next().map(|s| s.reservations).unwrap_or_default())
}

/// Where Kea keeps a memfile lease store that names no file (the FreeBSD package default).
const KEA_DEFAULT_LEASES: &str = "/var/db/kea/kea-leases4.csv";

fn routers(option_data: Option<&Value>) -> Option<Ipv4Addr> {
    option_data?
        .as_array()?
        .iter()
        .find(|o| o.get("name").and_then(Value::as_str) == Some("routers"))?
        .get("data")?
        .as_str()?
        .split(',')
        .next()?
        .trim()
        .parse()
        .ok()
}

fn subnet(v: &Value, index: usize, global_router: Option<Ipv4Addr>) -> Result<Subnet, ConfError> {
    let where_ = format!("Dhcp4.subnet4[{index}]");
    let id = v.get("id").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).unwrap_or_else(|| u32::try_from(index + 1).unwrap_or(u32::MAX));
    let Some(text) = v.get("subnet").and_then(Value::as_str) else {
        return fail(format!("{where_} has no \"subnet\""));
    };
    let cidr: Cidr = text.parse().map_err(|e| ConfError(format!("{where_}: {e}")))?;
    let mut pools = Vec::new();
    for p in v.get("pools").and_then(Value::as_array).into_iter().flatten() {
        if let Some(text) = p.get("pool").and_then(Value::as_str) {
            pools.push(pool(text).map_err(|e| ConfError(format!("{where_}: {e}")))?);
        }
    }
    let router = routers(v.get("option-data")).or(global_router);
    let (items, include) = match v.get("reservations") {
        Some(Value::Object(o)) if o.contains_key("$include") => (
            o.get("items").and_then(Value::as_array).cloned().unwrap_or_default(),
            o.get("$include").and_then(Value::as_str).map(PathBuf::from),
        ),
        Some(Value::Array(a)) => (a.clone(), None),
        _ => (Vec::new(), None),
    };
    let mut reservations = Vec::new();
    let mut unmanaged = 0;
    let mut unmanaged_ips = Vec::new();
    for item in &items {
        if let Some(r) = reservation(item).map_err(|e| ConfError(format!("{where_}: {e}")))? {
            reservations.push(r);
        } else {
            unmanaged += 1;
            if let Some(ip) = item.get("ip-address").and_then(Value::as_str).and_then(|t| t.parse().ok()) {
                unmanaged_ips.push(ip);
            }
        }
    }
    Ok(Subnet { id, cidr, pools, router, reservations, unmanaged_reservations: unmanaged, unmanaged_ips, reservations_include: include })
}

fn pool(text: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    if text.contains('/') {
        let c: Cidr = text.parse()?;
        return Ok((c.network(), c.broadcast()));
    }
    let (a, b) = text.split_once('-').ok_or_else(|| format!("{text:?} is not a pool like 192.0.2.10 - 192.0.2.20"))?;
    let bad = || format!("{text:?} is not a pool like 192.0.2.10 - 192.0.2.20");
    Ok((a.trim().parse().map_err(|_| bad())?, b.trim().parse().map_err(|_| bad())?))
}

/// `Ok(None)` for a reservation vbsd-dhcp does not manage (no MAC or no IPv4 address).
fn reservation(v: &Value) -> Result<Option<Reservation>, String> {
    let Some(obj) = v.as_object() else {
        return Ok(None);
    };
    let (Some(mac), Some(ip)) = (obj.get("hw-address").and_then(Value::as_str), obj.get("ip-address").and_then(Value::as_str)) else {
        return Ok(None);
    };
    // An address of another kind (not six bytes) is a reservation this tool does not manage, not a
    // reason to refuse the whole config.
    let Ok(mac) = mac.parse::<Mac>() else {
        return Ok(None);
    };
    let ip: Ipv4Addr = ip.parse().map_err(|_| format!("{ip:?} is not an IPv4 address"))?;
    let hostname = obj.get("hostname").and_then(Value::as_str).map(str::to_string);
    let mut extra = obj.clone();
    for key in ["hw-address", "ip-address", "hostname"] {
        extra.remove(key);
    }
    Ok(Some(Reservation { mac, ip, hostname, extra }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io;

    fn no_includes(_: &Path) -> io::Result<String> {
        Err(io::Error::new(io::ErrorKind::NotFound, "no such file"))
    }

    fn parse_plain(text: &str) -> KeaConf {
        parse(text, &no_includes).unwrap_or_else(|e| panic!("{e}"))
    }

    const TWO_SUBNETS: &str = r#"
    // top comment
    { "Dhcp4": {
      "interfaces-config": { "interfaces": [ "vtnet0", "vtnet1" ] },   # trailing note
      "lease-database": { "type": "memfile", "persist": true, "name": "/var/db/kea/kea-leases4.csv" },
      "option-data": [ { "name": "domain-name-servers", "data": "192.0.2.1" } ],
      "subnet4": [
        { "id": 10, "subnet": "192.0.2.0/24",
          "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
          "option-data": [ { "name": "routers", "data": "192.0.2.1" } ],
          "reservations": [
            { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" },
            { "hw-address": "aa:bb:cc:00:00:02", "ip-address": "192.0.2.30" }
          ] },
        { "subnet": "198.51.100.0/24", "pools": [ { "pool": "198.51.100.64/28" } ] }
      ] } }
    "#;

    #[test]
    fn a_hardware_address_of_another_kind_is_counted_as_unmanaged_not_an_error() {
        let c = parse_plain(r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "reservations": [
            { "hw-address": "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33", "ip-address": "192.0.2.20" },
            { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.21" } ] } ] } }"#);
        assert_eq!(c.subnets[0].reservations.len(), 1);
        assert_eq!(c.subnets[0].unmanaged_reservations, 1);
        assert_eq!(c.subnets[0].unmanaged_ips, vec!["192.0.2.20".parse::<Ipv4Addr>().unwrap()], "its address is still known");
    }

    #[test]
    fn comments_are_stripped_but_not_inside_strings() {
        let src = "{ \"a\": \"x # y // z /* w */\", /* gone */ \"b\": 1 } # tail\n// whole line\n";
        let out = strip_comments(src);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["a"], "x # y // z /* w */");
        assert_eq!(v["b"], 1);
        assert_eq!(out.matches('\n').count(), src.matches('\n').count(), "line numbers must survive");
    }

    #[test]
    fn a_block_comment_over_several_lines_keeps_the_line_count() {
        let src = "{\n/* one\ntwo\nthree */\n\"a\": 1 }";
        assert_eq!(strip_comments(src).matches('\n').count(), 4);
    }

    #[test]
    fn subnets_pools_router_and_ids_are_read() {
        let c = parse_plain(TWO_SUBNETS);
        assert_eq!(c.interfaces, vec!["vtnet0", "vtnet1"]);
        assert_eq!(c.lease_file.as_deref(), Some(Path::new("/var/db/kea/kea-leases4.csv")));
        assert_eq!(c.subnets.len(), 2);
        let s = &c.subnets[0];
        assert_eq!(s.id, 10);
        assert_eq!(s.cidr.to_string(), "192.0.2.0/24");
        assert_eq!(s.pools, vec![("192.0.2.100".parse().unwrap(), "192.0.2.199".parse().unwrap())]);
        assert_eq!(s.router, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(s.reservations.len(), 2);
        assert_eq!(s.reservations[0].hostname.as_deref(), Some("printer"));
        assert_eq!(s.reservations[0].mac.to_string(), "aa:bb:cc:00:00:01");
        let t = &c.subnets[1];
        assert_eq!(t.id, 2, "a subnet without an id gets its position");
        assert_eq!(t.pools, vec![("198.51.100.64".parse().unwrap(), "198.51.100.79".parse().unwrap())]);
        assert!(t.reservations.is_empty() && t.reservations_include.is_none());
    }

    fn with_files(files: &[(&str, &str)]) -> impl Fn(&Path) -> io::Result<String> {
        let map: HashMap<String, String> = files.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect();
        move |p: &Path| map.get(p.to_str().unwrap()).cloned().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
    }

    const INCLUDING: &str = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24",
        "reservations": <?include "/etc/kea/reservations-1.json"?> } ] } }"#;

    #[test]
    fn an_included_reservations_file_is_expanded_and_remembered() {
        let read = with_files(&[("/etc/kea/reservations-1.json", "# managed\n[ {\"hw-address\":\"aa:bb:cc:00:00:01\",\"ip-address\":\"192.0.2.20\"} ]\n")]);
        let c = parse(INCLUDING, &read).unwrap();
        let s = &c.subnets[0];
        assert_eq!(s.reservations_include.as_deref(), Some(Path::new("/etc/kea/reservations-1.json")));
        assert_eq!(s.reservations.len(), 1);
    }

    #[test]
    fn a_database_lease_store_is_not_a_lease_file() {
        for kind in ["mysql", "postgresql"] {
            let text = format!(r#"{{ "Dhcp4": {{ "lease-database": {{ "type": "{kind}", "name": "kea" }}, "subnet4": [] }} }}"#);
            assert_eq!(parse_plain(&text).lease_file, None, "{kind}");
        }
        let memfile = r#"{ "Dhcp4": { "lease-database": { "type": "memfile", "name": "/var/db/kea/l.csv" }, "subnet4": [] } }"#;
        assert_eq!(parse_plain(memfile).lease_file.as_deref(), Some(Path::new("/var/db/kea/l.csv")));
    }

    #[test]
    fn a_memfile_without_a_name_uses_keas_default_lease_file() {
        let text = r#"{ "Dhcp4": { "lease-database": { "type": "memfile", "lfc-interval": 3600 }, "subnet4": [] } }"#;
        assert_eq!(parse_plain(text).lease_file.as_deref(), Some(Path::new("/var/db/kea/kea-leases4.csv")));
        let none = r#"{ "Dhcp4": { "subnet4": [] } }"#;
        assert_eq!(parse_plain(none).lease_file, None, "no lease-database section, nothing to read");
    }

    #[test]
    fn unknown_reservation_fields_are_kept() {
        let c = parse_plain(
            r#"{ "Dhcp4": { "subnet4": [ { "subnet": "192.0.2.0/24", "reservations": [
              { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20",
                "client-classes": ["printers"], "option-data": [ { "name": "routers", "data": "192.0.2.2" } ] } ] } ] } }"#,
        );
        let extra = &c.subnets[0].reservations[0].extra;
        assert_eq!(extra["client-classes"][0], "printers");
        assert!(extra.contains_key("option-data"));
        assert!(!extra.contains_key("hw-address") && !extra.contains_key("ip-address") && !extra.contains_key("hostname"));
    }

    #[test]
    fn reservations_by_other_identifiers_are_counted_not_dropped_silently() {
        let c = parse_plain(
            r#"{ "Dhcp4": { "subnet4": [ { "subnet": "192.0.2.0/24", "reservations": [
              { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20" },
              { "client-id": "01:02:03", "ip-address": "192.0.2.21" },
              { "hw-address": "aa:bb:cc:00:00:03" } ] } ] } }"#,
        );
        assert_eq!(c.subnets[0].reservations.len(), 1);
        assert_eq!(c.subnets[0].unmanaged_reservations, 2);
    }

    #[test]
    fn a_broken_included_file_names_the_file_and_line() {
        let read = with_files(&[("/etc/kea/reservations-1.json", "[ {oops")]);
        let e = parse(INCLUDING, &read).unwrap_err().to_string();
        assert!(e.contains("/etc/kea/reservations-1.json:1"), "{e}");
    }

    #[test]
    fn a_missing_included_file_is_said_in_words() {
        let e = parse(INCLUDING, &no_includes).unwrap_err().to_string();
        assert!(e.contains("cannot read") && e.contains("reservations-1.json"), "{e}");
    }

    #[test]
    fn a_broken_main_file_says_where() {
        let e = parse("{ \"Dhcp4\": {\n  \"subnet4\": [ { \"subnet\": } ] } }", &no_includes).unwrap_err().to_string();
        assert!(e.contains("line 2"), "{e}");
    }

    #[test]
    fn no_dhcp4_section_and_bad_subnets_are_refused_in_words() {
        assert!(parse("{ \"Dhcp6\": {} }", &no_includes).unwrap_err().to_string().contains("Dhcp4"));
        let e = parse(r#"{ "Dhcp4": { "subnet4": [ { "subnet": "nonsense" } ] } }"#, &no_includes).unwrap_err().to_string();
        assert!(e.contains("nonsense"), "{e}");
    }

    #[test]
    fn an_include_loop_is_refused() {
        let read = with_files(&[("/a.json", "<?include \"/a.json\"?>")]);
        let e = parse("{ \"Dhcp4\": { \"x\": <?include \"/a.json\"?> } }", &read).unwrap_err().to_string();
        assert!(e.contains("too deep") || e.contains("loop"), "{e}");
    }
}
