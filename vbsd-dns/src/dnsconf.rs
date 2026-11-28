//! The one file vbsd-dns owns, `vbsd-dns.conf`, in Unbound's own syntax: its model, a writer and a
//! reader for exactly what the writer makes. Pure: no files, no programs.
//!
//! A file with a line this reader does not know (someone edited it by hand) is refused, never
//! rewritten, so a hand edit is never lost.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// The first line of the file the tool writes.
pub const MARK: &str = "# vbsd-dns: written by vbsd-dns; edit it with the tool (or remove this file to leave)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Refuse,
}

impl Action {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Deny => "deny",
            Action::Refuse => "refuse",
        }
    }

    fn from_word(w: &str) -> Option<Self> {
        match w {
            "allow" => Some(Action::Allow),
            "deny" => Some(Action::Deny),
            "refuse" => Some(Action::Refuse),
            _ => None,
        }
    }
}

/// Who may ask the resolver: a network in CIDR form and what happens to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub net: String,
    pub action: Action,
}

/// One upstream server: an address, optionally a port, and for DNS over TLS the name its
/// certificate must carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub addr: String,
    pub port: Option<u16>,
    pub tls_name: Option<String>,
}

/// Where queries for a zone (`.` is everything) go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub zone: String,
    /// DNS over TLS to the servers.
    pub tls: bool,
    pub servers: Vec<Upstream>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZoneKind {
    /// Names the person lists are answered here; any other name under it is "no such name".
    Static,
    /// Names the person lists are answered here; other names under it are asked as usual.
    Transparent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalZone {
    pub name: String,
    pub kind: ZoneKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum Record {
    /// A or AAAA, by the kind of address. `ptr` also makes the reverse record.
    Host { name: String, addr: String, ptr: bool },
    Cname { name: String, target: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConf {
    /// Addresses to listen on (empty: Unbound's own default).
    pub listen: Vec<String>,
    pub port: Option<u16>,
    pub access: Vec<Access>,
    pub zones: Vec<LocalZone>,
    /// Domains answered "no such name".
    pub blocked: Vec<String>,
    pub records: Vec<Record>,
    pub forwards: Vec<Forward>,
}

fn label_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// A domain name without its trailing dot: dot-separated labels of letters, digits, `-` and `_`.
#[must_use]
pub fn valid_domain(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && name.split('.').all(label_ok)
}

/// A name that may carry a leading `*.` nowhere: Unbound does not take wildcards in `local-data`.
#[must_use]
pub fn valid_host_name(name: &str) -> bool {
    valid_domain(name)
}

/// An IPv4 or IPv6 address (no prefix, no zone).
#[must_use]
pub fn valid_ip(addr: &str) -> bool {
    !addr.contains('%') && addr.parse::<IpAddr>().is_ok()
}

/// A network `ADDRESS/BITS`, bits within the address family.
#[must_use]
pub fn valid_cidr(net: &str) -> bool {
    let Some((a, bits)) = net.split_once('/') else {
        return false;
    };
    let Ok(ip) = a.parse::<IpAddr>() else {
        return false;
    };
    let Ok(b) = bits.parse::<u8>() else {
        return false;
    };
    a.bytes().all(|c| c != b'%') && !bits.starts_with('+') && b <= if ip.is_ipv4() { 32 } else { 128 }
}

/// A certificate name for DNS over TLS: a domain name.
#[must_use]
pub fn valid_tls_name(name: &str) -> bool {
    valid_domain(name)
}

fn norm(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}


impl DnsConf {
    /// Every reason this settings value cannot be written; empty when it is fine.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        for a in &self.listen {
            if !valid_ip(a) {
                p.push(format!("{a:?} is not an address to listen on"));
            }
        }
        if self.port == Some(0) {
            p.push("port 0 is not a port".to_string());
        }
        for a in &self.access {
            if !valid_cidr(&a.net) {
                p.push(format!("{:?} is not a network like 192.0.2.0/24 or 2001:db8::/32", a.net));
            }
        }
        for z in &self.zones {
            if !valid_domain(&z.name) {
                p.push(format!("{:?} is not a domain name", z.name));
            }
        }
        for b in &self.blocked {
            if !valid_domain(b) {
                p.push(format!("{b:?} is not a domain name"));
            }
        }
        for r in &self.records {
            match r {
                Record::Host { name, addr, .. } => {
                    if !valid_host_name(name) {
                        p.push(format!("{name:?} is not a host name"));
                    }
                    if !valid_ip(addr) {
                        p.push(format!("{addr:?} is not an IPv4 or IPv6 address"));
                    }
                }
                Record::Cname { name, target } => {
                    if !valid_host_name(name) {
                        p.push(format!("{name:?} is not a host name"));
                    }
                    if !valid_domain(target) {
                        p.push(format!("{target:?} is not a domain name"));
                    }
                }
            }
        }
        for f in &self.forwards {
            if f.zone != "." && !valid_domain(&f.zone) {
                p.push(format!("{:?} is not a domain name (or . for everything)", f.zone));
            }
            if f.servers.is_empty() {
                p.push(format!("forwarding for {} has no server", f.zone));
            }
            for s in &f.servers {
                if !valid_ip(&s.addr) {
                    p.push(format!("{:?} is not an upstream address", s.addr));
                }
                if s.port == Some(0) {
                    p.push("port 0 is not a port".to_string());
                }
                match (&s.tls_name, f.tls) {
                    (Some(n), true) if !valid_tls_name(n) => p.push(format!("{n:?} is not a certificate name")),
                    (None, true) => p.push(format!("the server {} needs a certificate name for DNS over TLS", s.addr)),
                    (Some(_), false) => p.push(format!("the server {} has a certificate name but DNS over TLS is off", s.addr)),
                    _ => {}
                }
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for f in &self.forwards {
            if !seen.insert(if f.zone == "." { ".".to_string() } else { norm(&f.zone) }) {
                p.push(format!("{} is forwarded twice", f.zone));
            }
        }
        let mut names = std::collections::BTreeSet::new();
        for z in &self.zones {
            if !names.insert(("zone", norm(&z.name))) {
                p.push(format!("the zone {} is listed twice", z.name));
            }
        }
        for b in &self.blocked {
            if !names.insert(("block", norm(b))) {
                p.push(format!("{b} is blocked twice"));
            }
        }
        for b in &self.blocked {
            if self.zones.iter().any(|z| norm(&z.name) == norm(b)) {
                p.push(format!("{b} is both a local zone and a blocked domain; keep one of them"));
            }
        }
        let mut hosts = std::collections::BTreeSet::new();
        for r in &self.records {
            let (n, key) = match r {
                Record::Host { name, addr, .. } => (name, format!("host {} {}", norm(name), addr.to_ascii_lowercase())),
                Record::Cname { name, .. } => (name, format!("cname {}", norm(name))),
            };
            let _ = n;
            if !hosts.insert(key.clone()) {
                p.push(format!("{} is listed twice", key.split_whitespace().nth(1).unwrap_or("")));
            }
        }
        p
    }
}

fn dot(name: &str) -> String {
    format!("{}.", norm(name))
}

fn is_v6(addr: &str) -> bool {
    addr.contains(':')
}

/// The text of the file.
///
/// # Errors
/// All the reasons the settings cannot be written, in one sentence.
pub fn render(conf: &DnsConf) -> Result<String, String> {
    let problems = conf.problems();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let mut s = format!("{MARK}\nserver:\n");
    for a in &conf.listen {
        s.push_str(&format!("\tinterface: {a}\n"));
    }
    if let Some(p) = conf.port {
        s.push_str(&format!("\tport: {p}\n"));
    }
    for a in &conf.access {
        s.push_str(&format!("\taccess-control: {} {}\n", a.net, a.action.word()));
    }
    for z in &conf.zones {
        let kind = match z.kind {
            ZoneKind::Static => "static",
            ZoneKind::Transparent => "transparent",
        };
        s.push_str(&format!("\tlocal-zone: \"{}\" {kind}\n", dot(&z.name)));
    }
    for b in &conf.blocked {
        s.push_str(&format!("\tlocal-zone: \"{}\" always_nxdomain\n", dot(b)));
    }
    for r in &conf.records {
        match r {
            Record::Host { name, addr, ptr } => {
                let ty = if is_v6(addr) { "AAAA" } else { "A" };
                s.push_str(&format!("\tlocal-data: \"{} IN {ty} {addr}\"\n", dot(name)));
                if *ptr {
                    s.push_str(&format!("\tlocal-data-ptr: \"{addr} {}\"\n", dot(name)));
                }
            }
            Record::Cname { name, target } => s.push_str(&format!("\tlocal-data: \"{} IN CNAME {}\"\n", dot(name), dot(target))),
        }
    }
    for f in &conf.forwards {
        s.push_str("forward-zone:\n");
        s.push_str(&format!("\tname: \"{}\"\n", if f.zone == "." { ".".to_string() } else { dot(&f.zone) }));
        if f.tls {
            s.push_str("\tforward-tls-upstream: yes\n");
        }
        for u in &f.servers {
            let mut a = u.addr.clone();
            if let Some(p) = u.port {
                a.push_str(&format!("@{p}"));
            }
            if let Some(n) = &u.tls_name {
                a.push_str(&format!("#{n}"));
            }
            s.push_str(&format!("\tforward-addr: {a}\n"));
        }
    }
    Ok(s)
}

fn unquote(v: &str) -> Option<&str> {
    v.strip_prefix('"')?.strip_suffix('"')
}

/// Read a file the tool wrote.
///
/// # Errors
/// A sentence naming the first line it does not understand.
pub fn parse(text: &str) -> Result<DnsConf, String> {
    let mut lines = text.lines().enumerate();
    match lines.next() {
        Some((_, l)) if l == MARK => {}
        _ => return Err("the file does not start with the vbsd-dns mark; vbsd-dns will not take over a file it did not write".to_string()),
    }
    let mut conf = DnsConf::default();
    let mut section = "";
    for (i, line) in lines {
        let n = i + 1;
        let bad = || format!("line {n} is not something vbsd-dns writes: {line:?}; it was edited by hand, so vbsd-dns will not rewrite the file");
        if line.is_empty() {
            continue;
        }
        if line == "server:" {
            section = "server";
            continue;
        }
        if line == "forward-zone:" {
            section = "forward";
            conf.forwards.push(Forward { zone: String::new(), tls: false, servers: Vec::new() });
            continue;
        }
        let body = line.strip_prefix('\t').ok_or_else(bad)?;
        let (key, value) = body.split_once(": ").ok_or_else(bad)?;
        match (section, key) {
            ("server", "interface") => conf.listen.push(value.to_string()),
            ("server", "port") => conf.port = Some(value.parse().map_err(|_| bad())?),
            ("server", "access-control") => {
                let (net, act) = value.split_once(' ').ok_or_else(bad)?;
                conf.access.push(Access { net: net.to_string(), action: Action::from_word(act).ok_or_else(bad)? });
            }
            ("server", "local-zone") => {
                let (name, kind) = value.rsplit_once(' ').ok_or_else(bad)?;
                let name = norm(unquote(name).ok_or_else(bad)?);
                match kind {
                    "static" => conf.zones.push(LocalZone { name, kind: ZoneKind::Static }),
                    "transparent" => conf.zones.push(LocalZone { name, kind: ZoneKind::Transparent }),
                    "always_nxdomain" => conf.blocked.push(name),
                    _ => return Err(bad()),
                }
            }
            ("server", "local-data") => {
                let w: Vec<&str> = unquote(value).ok_or_else(bad)?.split(' ').collect();
                match w.as_slice() {
                    [name, "IN", "A" | "AAAA", addr] => conf.records.push(Record::Host { name: norm(name), addr: (*addr).to_string(), ptr: false }),
                    [name, "IN", "CNAME", target] => conf.records.push(Record::Cname { name: norm(name), target: norm(target) }),
                    _ => return Err(bad()),
                }
            }
            ("server", "local-data-ptr") => {
                let w: Vec<&str> = unquote(value).ok_or_else(bad)?.split(' ').collect();
                let [addr, name] = w.as_slice() else {
                    return Err(bad());
                };
                let name = norm(name);
                let host = conf.records.iter_mut().find_map(|r| match r {
                    Record::Host { name: n, addr: a, ptr } if *n == name && a == addr => Some(ptr),
                    _ => None,
                });
                *host.ok_or_else(bad)? = true;
            }
            ("forward", "name") => {
                let z = unquote(value).ok_or_else(bad)?;
                let f = conf.forwards.last_mut().ok_or_else(bad)?;
                f.zone = if z == "." { ".".to_string() } else { norm(z) };
            }
            ("forward", "forward-tls-upstream") if value == "yes" => conf.forwards.last_mut().ok_or_else(bad)?.tls = true,
            ("forward", "forward-addr") => {
                let (rest, tls_name) = match value.split_once('#') {
                    Some((r, n)) => (r, Some(n.to_string())),
                    None => (value, None),
                };
                let (addr, port) = match rest.split_once('@') {
                    Some((a, p)) => (a, Some(p.parse().map_err(|_| bad())?)),
                    None => (rest, None),
                };
                conf.forwards.last_mut().ok_or_else(bad)?.servers.push(Upstream { addr: addr.to_string(), port, tls_name });
            }
            _ => return Err(bad()),
        }
    }
    Ok(conf)
}

/// The settings of a file that does not exist yet.
#[must_use]
pub fn empty_text() -> String {
    render(&DnsConf::default()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DnsConf {
        DnsConf {
            listen: vec!["192.0.2.1".into(), "2001:db8::1".into()],
            port: Some(5353),
            access: vec![Access { net: "192.0.2.0/24".into(), action: Action::Allow }, Access { net: "2001:db8::/32".into(), action: Action::Allow }],
            zones: vec![LocalZone { name: "home.example".into(), kind: ZoneKind::Static }, LocalZone { name: "lab.example".into(), kind: ZoneKind::Transparent }],
            blocked: vec!["ads.example".into()],
            records: vec![
                Record::Host { name: "nas.home.example".into(), addr: "192.0.2.5".into(), ptr: true },
                Record::Host { name: "nas6.home.example".into(), addr: "2001:db8::5".into(), ptr: false },
                Record::Cname { name: "files.home.example".into(), target: "nas.home.example".into() },
            ],
            forwards: vec![
                Forward { zone: ".".into(), tls: true, servers: vec![Upstream { addr: "198.51.100.53".into(), port: Some(853), tls_name: Some("dns.example".into()) }] },
                Forward { zone: "corp.example".into(), tls: false, servers: vec![Upstream { addr: "192.0.2.53".into(), port: None, tls_name: None }] },
            ],
        }
    }

    #[test]
    fn renders_unbound_syntax() {
        let t = render(&sample()).unwrap();
        let want = "\
# vbsd-dns: written by vbsd-dns; edit it with the tool (or remove this file to leave)
server:
\tinterface: 192.0.2.1
\tinterface: 2001:db8::1
\tport: 5353
\taccess-control: 192.0.2.0/24 allow
\taccess-control: 2001:db8::/32 allow
\tlocal-zone: \"home.example.\" static
\tlocal-zone: \"lab.example.\" transparent
\tlocal-zone: \"ads.example.\" always_nxdomain
\tlocal-data: \"nas.home.example. IN A 192.0.2.5\"
\tlocal-data-ptr: \"192.0.2.5 nas.home.example.\"
\tlocal-data: \"nas6.home.example. IN AAAA 2001:db8::5\"
\tlocal-data: \"files.home.example. IN CNAME nas.home.example.\"
forward-zone:
\tname: \".\"
\tforward-tls-upstream: yes
\tforward-addr: 198.51.100.53@853#dns.example
forward-zone:
\tname: \"corp.example.\"
\tforward-addr: 192.0.2.53
";
        assert_eq!(t, want);
    }

    #[test]
    fn parse_reads_back_what_render_wrote() {
        let c = sample();
        assert_eq!(parse(&render(&c).unwrap()).unwrap(), c);
    }

    #[test]
    fn empty_settings_round_trip() {
        let c = DnsConf::default();
        assert_eq!(parse(&render(&c).unwrap()).unwrap(), c);
        assert_eq!(empty_text(), render(&c).unwrap());
    }

    #[test]
    fn a_hand_edited_line_is_refused() {
        let mut t = render(&sample()).unwrap();
        t.push_str("\tprefetch: yes\n");
        let e = parse(&t).unwrap_err();
        assert!(e.contains("edited by hand"), "{e}");
        assert!(e.contains("prefetch"), "{e}");
    }

    #[test]
    fn a_file_without_the_mark_is_not_taken_over() {
        assert!(parse("server:\n\tinterface: 192.0.2.1\n").unwrap_err().contains("did not write"));
        assert!(parse("").is_err());
    }

    #[test]
    fn bad_values_are_refused_with_the_value_named() {
        let mut c = sample();
        c.listen.push("not-an-ip".into());
        c.access.push(Access { net: "192.0.2.0/33".into(), action: Action::Deny });
        c.records.push(Record::Host { name: "bad name".into(), addr: "192.0.2.9".into(), ptr: false });
        c.blocked.push("-x.example".into());
        let e = render(&c).unwrap_err();
        for w in ["not-an-ip", "192.0.2.0/33", "bad name", "-x.example"] {
            assert!(e.contains(w), "{w} missing from {e}");
        }
    }

    #[test]
    fn text_that_could_inject_a_line_is_refused() {
        let mut c = DnsConf::default();
        c.records.push(Record::Host { name: "a.example\n\tserver:".into(), addr: "192.0.2.9".into(), ptr: false });
        assert!(render(&c).is_err());
        let mut c = DnsConf::default();
        c.forwards.push(Forward { zone: ".".into(), tls: true, servers: vec![Upstream { addr: "192.0.2.1".into(), port: None, tls_name: Some("x.example\nport: 1".into()) }] });
        assert!(render(&c).is_err());
    }

    #[test]
    fn tls_needs_a_certificate_name_and_plain_must_not_have_one() {
        let up = |n: Option<&str>| Upstream { addr: "192.0.2.1".into(), port: None, tls_name: n.map(Into::into) };
        let f = |tls, n| DnsConf { forwards: vec![Forward { zone: ".".into(), tls, servers: vec![up(n)] }], ..DnsConf::default() };
        assert!(render(&f(true, None)).unwrap_err().contains("certificate name"));
        assert!(render(&f(false, Some("dns.example"))).is_err());
        assert!(render(&f(true, Some("dns.example"))).is_ok());
        assert!(render(&f(false, None)).is_ok());
    }

    #[test]
    fn duplicates_and_empty_forwarding_are_refused() {
        let mut c = sample();
        c.forwards.push(Forward { zone: ".".into(), tls: false, servers: vec![Upstream { addr: "192.0.2.1".into(), port: None, tls_name: None }] });
        assert!(render(&c).unwrap_err().contains("forwarded twice"));
        let mut c = sample();
        c.forwards[1].servers.clear();
        assert!(render(&c).unwrap_err().contains("no server"));
        let mut c = sample();
        c.records.push(c.records[0].clone());
        assert!(render(&c).unwrap_err().contains("listed twice"));
    }

    #[test]
    fn names_that_differ_only_in_case_are_the_same_name() {
        let up = |z: &str| Forward { zone: z.into(), tls: false, servers: vec![Upstream { addr: "192.0.2.1".into(), port: None, tls_name: None }] };
        let c = DnsConf { forwards: vec![up("Corp.Example"), up("corp.example")], ..DnsConf::default() };
        assert!(render(&c).unwrap_err().contains("forwarded twice"));
        let c = DnsConf { zones: vec![LocalZone { name: "Home.Example".into(), kind: ZoneKind::Static }], blocked: vec!["home.example".into()], ..DnsConf::default() };
        assert!(render(&c).unwrap_err().contains("both a local zone and a blocked domain"));
        let ok = DnsConf { zones: vec![LocalZone { name: "home.example".into(), kind: ZoneKind::Static }], blocked: vec!["ads.example".into()], ..DnsConf::default() };
        assert!(render(&ok).is_ok());
    }

    #[test]
    fn names_are_written_lower_case_with_one_dot() {
        let c = DnsConf { records: vec![Record::Host { name: "NAS.Home.Example".into(), addr: "192.0.2.5".into(), ptr: false }], ..DnsConf::default() };
        let t = render(&c).unwrap();
        assert!(t.contains("\"nas.home.example. IN A 192.0.2.5\""), "{t}");
    }

    #[test]
    fn validators() {
        assert!(valid_domain("a-b.example") && valid_domain("_dmarc.example") && !valid_domain("a..b") && !valid_domain("") && !valid_domain("a b"));
        assert!(valid_ip("2001:db8::1") && valid_ip("192.0.2.1") && !valid_ip("fe80::1%em0") && !valid_ip("192.0.2"));
        assert!(valid_cidr("0.0.0.0/0") && valid_cidr("::/0") && !valid_cidr("::/129") && !valid_cidr("192.0.2.1") && !valid_cidr("192.0.2.0/+8"));
    }
}
