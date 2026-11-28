//! Changing the settings in memory: what each form asks, how its answers become a new settings
//! value, and what a row of each section stands for. Pure; the helper writes the file.

use crate::dnsconf::{Access, Action, DnsConf, Forward, LocalZone, Record, Upstream, ZoneKind};
use crate::model::Addr;

/// The parts of the screen that list things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Overview,
    Names,
    Upstreams,
    Blocked,
    Access,
}

pub const SECTIONS: [Section; 5] = [Section::Overview, Section::Names, Section::Upstreams, Section::Blocked, Section::Access];

impl Section {
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Section::Overview => "Overview",
            Section::Names => "Local names",
            Section::Upstreams => "Upstreams",
            Section::Blocked => "Blocked",
            Section::Access => "Who may ask",
        }
    }
}

/// One row of a list, standing for one thing in the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    Zone(usize),
    Record(usize),
    Forward(usize),
    Blocked(usize),
    Access(usize),
    Listen(usize),
    Port,
}

/// The rows of a section, each with its columns.
#[must_use]
pub fn rows(section: Section, c: &DnsConf) -> Vec<(Item, Vec<String>)> {
    match section {
        Section::Overview => Vec::new(),
        Section::Names => {
            let mut v: Vec<(Item, Vec<String>)> = c
                .zones
                .iter()
                .enumerate()
                .map(|(i, z)| (Item::Zone(i), vec!["zone".into(), z.name.clone(), match z.kind { ZoneKind::Static => "only the listed names exist".into(), ZoneKind::Transparent => "other names are asked as usual".into() }]))
                .collect();
            v.extend(c.records.iter().enumerate().map(|(i, r)| match r {
                Record::Host { name, addr, ptr } => (Item::Record(i), vec![if addr.contains(':') { "AAAA" } else { "A" }.into(), name.clone(), format!("{addr}{}", if *ptr { "  (+ reverse)" } else { "" })]),
                Record::Cname { name, target } => (Item::Record(i), vec!["CNAME".into(), name.clone(), target.clone()]),
            }));
            v
        }
        Section::Upstreams => c
            .forwards
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let servers = f.servers.iter().map(upstream_text).collect::<Vec<_>>().join(", ");
                (Item::Forward(i), vec![if f.zone == "." { "everything".into() } else { f.zone.clone() }, if f.tls { "TLS".into() } else { "plain".into() }, servers])
            })
            .collect(),
        Section::Blocked => c.blocked.iter().enumerate().map(|(i, b)| (Item::Blocked(i), vec![b.clone(), "no such name".into()])).collect(),
        Section::Access => {
            let mut v: Vec<(Item, Vec<String>)> = c.listen.iter().enumerate().map(|(i, a)| (Item::Listen(i), vec!["listens on".into(), a.clone()])).collect();
            v.push((Item::Port, vec!["port".into(), c.port.map_or("53 (default)".to_string(), |p| p.to_string())]));
            v.extend(c.access.iter().enumerate().map(|(i, a)| (Item::Access(i), vec![a.action.word().into(), a.net.clone()])));
            v
        }
    }
}

fn upstream_text(u: &Upstream) -> String {
    let mut s = u.addr.clone();
    if let Some(p) = u.port {
        s.push_str(&format!("@{p}"));
    }
    if let Some(n) = &u.tls_name {
        s.push_str(&format!("#{n}"));
    }
    s
}

/// What a form edits; `Some(i)` edits that entry, `None` adds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Host(Option<usize>),
    Cname(Option<usize>),
    Zone(Option<usize>),
    Block(Option<usize>),
    Upstream(Option<usize>),
    Access(Option<usize>),
    Listen(Option<usize>),
    Port,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub label: &'static str,
    pub hint: String,
    pub value: String,
    /// When set, the value is one of these words (Space or the arrows cycle through them).
    pub choices: Option<Vec<&'static str>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormSpec {
    pub title: String,
    pub fields: Vec<Field>,
}

fn field(label: &'static str, hint: &str, value: &str) -> Field {
    Field { label, hint: hint.to_string(), value: value.to_string(), choices: None }
}

fn choice(label: &'static str, hint: &str, choices: &[&'static str], value: &str) -> Field {
    Field { label, hint: hint.to_string(), value: value.to_string(), choices: Some(choices.to_vec()) }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// The form for `kind`, filled with the entry being edited, or with a suggestion from the machine's
/// own addresses for a new one.
#[must_use]
#[allow(clippy::many_single_char_names)]
pub fn spec(kind: Kind, c: &DnsConf, addrs: &[Addr]) -> FormSpec {
    let lan = addrs.iter().find(|a| !a.is_v6() && !a.addr.starts_with("127.")).or_else(|| addrs.iter().find(|a| !a.addr.starts_with("127.") && a.addr != "::1"));
    match kind {
        Kind::Host(i) => {
            let cur = i.and_then(|i| match c.records.get(i) {
                Some(Record::Host { name, addr, ptr }) => Some((name.clone(), addr.clone(), *ptr)),
                _ => None,
            });
            let (n, a, p) = cur.unwrap_or_default();
            FormSpec {
                title: if i.is_some() { "Change a name".into() } else { "Add a name".into() },
                fields: vec![
                    field("Name", "the full name, like nas.home.example", &n),
                    field("Address", "an IPv4 or IPv6 address", &a),
                    choice("Reverse name", "also answer \"which name is this address?\"", &["yes", "no"], yes_no(p || i.is_none())),
                ],
            }
        }
        Kind::Cname(i) => {
            let (n, t) = i
                .and_then(|i| match c.records.get(i) {
                    Some(Record::Cname { name, target }) => Some((name.clone(), target.clone())),
                    _ => None,
                })
                .unwrap_or_default();
            FormSpec { title: if i.is_some() { "Change an alias".into() } else { "Add an alias".into() }, fields: vec![field("Alias", "the extra name, like files.home.example", &n), field("Points to", "the name it is another name for", &t)] }
        }
        Kind::Zone(i) => {
            let (n, k) = i.and_then(|i| c.zones.get(i)).map_or((String::new(), ZoneKind::Static), |z| (z.name.clone(), z.kind));
            FormSpec {
                title: if i.is_some() { "Change a local zone".into() } else { "Add a local zone".into() },
                fields: vec![
                    field("Zone", "a domain you answer yourself, like home.example", &n),
                    choice("Other names", "static: any name not listed does not exist; transparent: other names are asked as usual", &["static", "transparent"], if k == ZoneKind::Transparent { "transparent" } else { "static" }),
                ],
            }
        }
        Kind::Block(i) => {
            let d = i.and_then(|i| c.blocked.get(i)).cloned().unwrap_or_default();
            FormSpec { title: if i.is_some() { "Change a blocked domain".into() } else { "Block a domain".into() }, fields: vec![field("Domain", "it and everything under it answers \"no such name\"", &d)] }
        }
        Kind::Upstream(i) => {
            let f = i.and_then(|i| c.forwards.get(i));
            let servers = f.map(|f| f.servers.iter().map(upstream_text).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            FormSpec {
                title: if i.is_some() { "Change an upstream".into() } else { "Add an upstream".into() },
                fields: vec![
                    field("For", "leave empty for everything, or a domain like corp.example", f.map_or("", |f| if f.zone == "." { "" } else { f.zone.as_str() })),
                    field("Servers", "address[@port][#certificate-name], separated by commas", &servers),
                    choice("Encrypted", "DNS over TLS: every server needs a certificate name", &["no", "yes"], yes_no(f.is_some_and(|f| f.tls))),
                ],
            }
        }
        Kind::Access(i) => {
            let (n, a) = i.and_then(|i| c.access.get(i)).map_or_else(|| (lan.and_then(Addr::network).unwrap_or_default(), Action::Allow), |a| (a.net.clone(), a.action));
            FormSpec {
                title: if i.is_some() { "Change a rule".into() } else { "Allow or refuse a network".into() },
                fields: vec![field("Network", "like 192.0.2.0/24 or 2001:db8::/32", &n), choice("Action", "allow answers it; refuse says no politely; deny ignores it", &["allow", "refuse", "deny"], a.word())],
            }
        }
        Kind::Listen(i) => {
            // A new entry suggests the first address of the router that is not listed yet: the IPv4 one,
            // then the IPv6 one.
            let next = addrs.iter().filter(|a| !a.addr.starts_with("127.") && (!a.is_v6() || a.is_global_v6())).find(|a| !c.listen.contains(&a.addr));
            let a = i.and_then(|i| c.listen.get(i)).cloned().unwrap_or_else(|| next.or(lan).map(|l| l.addr.clone()).unwrap_or_default());
            FormSpec { title: if i.is_some() { "Change a listening address".into() } else { "Listen on an address".into() }, fields: vec![field("Address", "an address of this router (its own, not a network)", &a)] }
        }
        Kind::Port => FormSpec { title: "Port".into(), fields: vec![field("Port", "leave empty for the usual 53", &c.port.map(|p| p.to_string()).unwrap_or_default())] },
    }
}

/// A name as the file keeps it: no trailing dot, lower case.
fn name(text: &str) -> String {
    text.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_servers(text: &str, tls: bool) -> Result<Vec<Upstream>, String> {
    let mut v = Vec::new();
    for tok in text.split([',', ' ']).map(str::trim).filter(|t| !t.is_empty()) {
        let (rest, tls_name) = match tok.split_once('#') {
            Some((r, n)) => (r, Some(name(n))),
            None => (tok, None),
        };
        let (addr, port) = match rest.split_once('@') {
            Some((a, p)) => (a, Some(p.parse::<u16>().map_err(|_| format!("{p:?} is not a port"))?)),
            None => (rest, None),
        };
        v.push(Upstream { addr: addr.to_string(), port, tls_name: if tls { tls_name } else { None } });
    }
    if !tls && text.contains('#') {
        return Err("a certificate name (#name) only makes sense when Encrypted is yes".to_string());
    }
    Ok(v)
}

fn put<T>(list: &mut Vec<T>, at: Option<usize>, item: T) -> Result<(), String> {
    match at {
        Some(i) => *list.get_mut(i).ok_or("that entry is gone; reload and try again")? = item,
        None => list.push(item),
    }
    Ok(())
}

/// The settings after the form's answers (in field order), or the sentence saying what to fix.
///
/// # Errors
/// A sentence naming each wrong value.
#[allow(clippy::many_single_char_names)]
pub fn build(kind: Kind, answers: &[String], c: &DnsConf) -> Result<DnsConf, String> {
    let a = |i: usize| answers.get(i).map_or("", |s| s.trim());
    let mut n = c.clone();
    match kind {
        Kind::Host(at) => put(&mut n.records, at, Record::Host { name: name(a(0)), addr: a(1).to_ascii_lowercase(), ptr: a(2) == "yes" })?,
        Kind::Cname(at) => put(&mut n.records, at, Record::Cname { name: name(a(0)), target: name(a(1)) })?,
        Kind::Zone(at) => put(&mut n.zones, at, LocalZone { name: name(a(0)), kind: if a(1) == "transparent" { ZoneKind::Transparent } else { ZoneKind::Static } })?,
        Kind::Block(at) => put(&mut n.blocked, at, name(a(0)))?,
        Kind::Upstream(at) => {
            let tls = a(2) == "yes";
            let zone = if a(0).is_empty() || a(0) == "." { ".".to_string() } else { name(a(0)) };
            put(&mut n.forwards, at, Forward { zone, tls, servers: parse_servers(a(1), tls)? })?;
        }
        Kind::Access(at) => put(&mut n.access, at, Access { net: a(0).to_ascii_lowercase(), action: if a(1) == "refuse" { Action::Refuse } else if a(1) == "deny" { Action::Deny } else { Action::Allow } })?,
        Kind::Listen(at) => put(&mut n.listen, at, a(0).to_ascii_lowercase())?,
        Kind::Port => n.port = if a(0).is_empty() { None } else { Some(a(0).parse::<u16>().map_err(|_| format!("{:?} is not a port", a(0)))?) },
    }
    let problems = n.problems();
    if problems.is_empty() {
        Ok(n)
    } else {
        Err(problems.join("; "))
    }
}

/// The form that edits this row, if it can be edited.
#[must_use]
pub fn kind_of(item: Item, c: &DnsConf) -> Kind {
    match item {
        Item::Zone(i) => Kind::Zone(Some(i)),
        Item::Record(i) => match c.records.get(i) {
            Some(Record::Cname { .. }) => Kind::Cname(Some(i)),
            _ => Kind::Host(Some(i)),
        },
        Item::Forward(i) => Kind::Upstream(Some(i)),
        Item::Blocked(i) => Kind::Block(Some(i)),
        Item::Access(i) => Kind::Access(Some(i)),
        Item::Listen(i) => Kind::Listen(Some(i)),
        Item::Port => Kind::Port,
    }
}

/// The settings without this row (the port goes back to the default).
#[must_use]
pub fn remove(item: Item, c: &DnsConf) -> DnsConf {
    let mut n = c.clone();
    let cut = |len: usize, i: usize| i < len;
    match item {
        Item::Zone(i) if cut(n.zones.len(), i) => {
            n.zones.remove(i);
        }
        Item::Record(i) if cut(n.records.len(), i) => {
            n.records.remove(i);
        }
        Item::Forward(i) if cut(n.forwards.len(), i) => {
            n.forwards.remove(i);
        }
        Item::Blocked(i) if cut(n.blocked.len(), i) => {
            n.blocked.remove(i);
        }
        Item::Access(i) if cut(n.access.len(), i) => {
            n.access.remove(i);
        }
        Item::Listen(i) if cut(n.listen.len(), i) => {
            n.listen.remove(i);
        }
        Item::Port => n.port = None,
        _ => {}
    }
    n
}

/// Lines that go in and come out between two versions of the file, for the preview.
#[must_use]
#[allow(clippy::indexing_slicing)] // every index is below the lengths the loops stop at
pub fn diff(old: &str, new: &str) -> Vec<String> {
    let o: Vec<&str> = old.lines().collect();
    let n: Vec<&str> = new.lines().collect();
    // Longest common subsequence by lines: the files are short.
    let mut lcs = vec![vec![0usize; n.len() + 1]; o.len() + 1];
    for i in (0..o.len()).rev() {
        for j in (0..n.len()).rev() {
            lcs[i][j] = if o[i] == n[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < o.len() || j < n.len() {
        if i < o.len() && j < n.len() && o[i] == n[j] {
            i += 1;
            j += 1;
        } else if j < n.len() && (i == o.len() || lcs[i][j + 1] >= lcs[i + 1][j]) {
            out.push(format!("+ {}", n[j]));
            j += 1;
        } else {
            out.push(format!("- {}", o[i]));
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf() -> DnsConf {
        DnsConf {
            listen: vec!["192.0.2.1".into()],
            access: vec![Access { net: "192.0.2.0/24".into(), action: Action::Allow }],
            zones: vec![LocalZone { name: "home.example".into(), kind: ZoneKind::Static }],
            blocked: vec!["ads.example".into()],
            records: vec![Record::Host { name: "nas.home.example".into(), addr: "192.0.2.5".into(), ptr: true }, Record::Cname { name: "files.home.example".into(), target: "nas.home.example".into() }],
            forwards: vec![Forward { zone: ".".into(), tls: false, servers: vec![Upstream { addr: "192.0.2.53".into(), port: None, tls_name: None }] }],
            ..DnsConf::default()
        }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn rows_show_what_each_thing_is() {
        let c = conf();
        let names = rows(Section::Names, &c);
        assert_eq!(names[0].1, ["zone", "home.example", "only the listed names exist"]);
        assert_eq!(names[1].1, ["A", "nas.home.example", "192.0.2.5  (+ reverse)"]);
        assert_eq!(names[2].1, ["CNAME", "files.home.example", "nas.home.example"]);
        assert_eq!(rows(Section::Upstreams, &c)[0].1, ["everything", "plain", "192.0.2.53"]);
        assert_eq!(rows(Section::Blocked, &c)[0].1, ["ads.example", "no such name"]);
        let acc = rows(Section::Access, &c);
        assert_eq!(acc[0].1, ["listens on", "192.0.2.1"]);
        assert_eq!(acc[1].1, ["port", "53 (default)"]);
        assert_eq!(acc[2].1, ["allow", "192.0.2.0/24"]);
        assert!(rows(Section::Overview, &c).is_empty());
    }

    #[test]
    fn adding_a_host_normalises_the_name_and_asks_for_the_reverse_by_default() {
        let f = spec(Kind::Host(None), &DnsConf::default(), &[]);
        assert_eq!(f.fields[2].value, "yes");
        let n = build(Kind::Host(None), &s(&["NAS2.Home.Example.", "192.0.2.6", "yes"]), &conf()).unwrap();
        assert_eq!(n.records[2], Record::Host { name: "nas2.home.example".into(), addr: "192.0.2.6".into(), ptr: true });
    }

    #[test]
    fn editing_replaces_in_place_and_a_gone_entry_is_refused() {
        let n = build(Kind::Host(Some(0)), &s(&["nas.home.example", "192.0.2.50", "no"]), &conf()).unwrap();
        assert_eq!(n.records[0], Record::Host { name: "nas.home.example".into(), addr: "192.0.2.50".into(), ptr: false });
        assert_eq!(n.records.len(), 2);
        assert!(build(Kind::Host(Some(9)), &s(&["a.example", "192.0.2.1", "no"]), &conf()).unwrap_err().contains("gone"));
        let f = spec(Kind::Host(Some(0)), &conf(), &[]);
        assert_eq!((f.fields[0].value.as_str(), f.fields[1].value.as_str(), f.fields[2].value.as_str()), ("nas.home.example", "192.0.2.5", "yes"));
    }

    #[test]
    fn wrong_values_come_back_as_sentences_and_change_nothing() {
        let e = build(Kind::Host(None), &s(&["bad name", "999.1.1.1", "no"]), &conf()).unwrap_err();
        assert!(e.contains("bad name") && e.contains("999.1.1.1"), "{e}");
        assert!(build(Kind::Port, &s(&["http"]), &conf()).unwrap_err().contains("not a port"));
        assert!(build(Kind::Port, &s(&["70000"]), &conf()).is_err());
        assert!(build(Kind::Host(None), &s(&["nas.home.example", "192.0.2.5", "no"]), &conf()).unwrap_err().contains("twice"));
    }

    #[test]
    fn an_empty_for_field_means_everything_and_shows_empty_again_when_edited() {
        let n = build(Kind::Upstream(None), &s(&["", "192.0.2.9", "no"]), &DnsConf::default()).unwrap();
        assert_eq!(n.forwards[0].zone, ".");
        assert_eq!(spec(Kind::Upstream(Some(0)), &n, &[]).fields[0].value, "");
        assert_eq!(spec(Kind::Upstream(None), &n, &[]).fields[0].value, "", "a new one starts empty too");
        let n2 = build(Kind::Upstream(None), &s(&[".", "192.0.2.9", "no"]), &DnsConf::default()).unwrap();
        assert_eq!(n2.forwards[0].zone, ".", "a typed dot still works");
    }

    #[test]
    fn upstream_servers_take_port_and_certificate_name() {
        let n = build(Kind::Upstream(None), &s(&["corp.example", "192.0.2.9@853#dns.example, 2001:db8::9", "yes"]), &conf());
        assert!(n.unwrap_err().contains("certificate name"), "the second server has none");
        let n = build(Kind::Upstream(None), &s(&["corp.example", "192.0.2.9@853#DNS.example", "yes"]), &conf()).unwrap();
        assert_eq!(n.forwards[1], Forward { zone: "corp.example".into(), tls: true, servers: vec![Upstream { addr: "192.0.2.9".into(), port: Some(853), tls_name: Some("dns.example".into()) }] });
        assert!(build(Kind::Upstream(None), &s(&["corp.example", "192.0.2.9#dns.example", "no"]), &conf()).is_err());
        assert!(build(Kind::Upstream(None), &s(&["corp.example", "", "no"]), &conf()).unwrap_err().contains("no server"));
        assert!(build(Kind::Upstream(None), &s(&["corp.example", "192.0.2.9@x", "no"]), &conf()).unwrap_err().contains("not a port"));
    }

    #[test]
    fn suggestions_come_from_the_machines_own_addresses() {
        let addrs = vec![Addr { iface: "lo0".into(), addr: "127.0.0.1".into(), prefix: 8 }, Addr { iface: "em1".into(), addr: "198.51.100.1".into(), prefix: 24 }];
        assert_eq!(spec(Kind::Listen(None), &DnsConf::default(), &addrs).fields[0].value, "198.51.100.1");
        let with_v6 = vec![addrs[0].clone(), addrs[1].clone(), Addr { iface: "em1".into(), addr: "2001:db8:1::1".into(), prefix: 64 }, Addr { iface: "lo0".into(), addr: "::1".into(), prefix: 128 }];
        let listening = DnsConf { listen: vec!["198.51.100.1".into()], ..DnsConf::default() };
        assert_eq!(spec(Kind::Listen(None), &listening, &with_v6).fields[0].value, "2001:db8:1::1", "the next entry suggests the IPv6 address not listed yet");
        let both = DnsConf { listen: vec!["198.51.100.1".into(), "2001:db8:1::1".into()], ..DnsConf::default() };
        assert_eq!(spec(Kind::Listen(None), &both, &with_v6).fields[0].value, "198.51.100.1", "everything listed: the old suggestion");
        assert_eq!(spec(Kind::Access(None), &DnsConf::default(), &addrs).fields[0].value, "198.51.100.0/24");
        assert_eq!(spec(Kind::Listen(None), &DnsConf::default(), &[]).fields[0].value, "");
    }

    #[test]
    fn removing_a_row_removes_only_it() {
        let c = conf();
        assert_eq!(remove(Item::Record(0), &c).records.len(), 1);
        assert!(matches!(remove(Item::Record(0), &c).records[0], Record::Cname { .. }));
        assert!(remove(Item::Zone(0), &c).zones.is_empty());
        assert!(remove(Item::Forward(0), &c).forwards.is_empty());
        assert!(remove(Item::Blocked(0), &c).blocked.is_empty());
        assert!(remove(Item::Access(0), &c).access.is_empty());
        assert!(remove(Item::Listen(0), &c).listen.is_empty());
        assert_eq!(remove(Item::Port, &DnsConf { port: Some(5353), ..conf() }).port, None);
        assert_eq!(remove(Item::Record(99), &c), c, "a row that is gone changes nothing");
    }

    #[test]
    fn kind_of_picks_the_form_for_a_row() {
        let c = conf();
        assert_eq!(kind_of(Item::Record(0), &c), Kind::Host(Some(0)));
        assert_eq!(kind_of(Item::Record(1), &c), Kind::Cname(Some(1)));
        assert_eq!(kind_of(Item::Port, &c), Kind::Port);
    }

    #[test]
    fn the_diff_shows_added_and_removed_lines_only() {
        let a = "a\nb\nc\n";
        let b = "a\nc\nd\n";
        assert_eq!(diff(a, b), ["- b", "+ d"]);
        assert!(diff(a, a).is_empty());
        assert_eq!(diff("", "x\n"), ["+ x"]);
    }
}
