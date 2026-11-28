//! "What happens to this packet?": walk the rules of pf.conf in pf's order for one packet and say which
//! line decides. Read-only and pure: it changes nothing and runs nothing.
//!
//! pf's rule: the whole list is read top to bottom, the LAST matching rule decides, unless a matching
//! rule says `quick`: then it decides at once. With no match at all pf lets the packet through. A
//! `pass` keeps state, so the replies need no rule of their own. A packet is checked on the way in (on
//! the card it arrives on) and, when it is forwarded, again on the way out (on the card it leaves by).
//!
//! The tool reads the lines it understands (`pass`/`block` with `in`/`out`, `quick`, `on`, a family,
//! `proto`, `from`/`to` with addresses, `(card)` and `(card:network)`, and ports) and the translations it
//! writes itself. A line it cannot read is never guessed: the answer then says that the line may change
//! the result.

use crate::rules::{Dir, Fam, Rule};
use std::net::IpAddr;

/// The protocol of the packet being tested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pro {
    Tcp,
    Udp,
    Icmp,
    Icmp6,
}

impl Pro {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Pro::Tcp => "tcp",
            Pro::Udp => "udp",
            Pro::Icmp => "icmp",
            Pro::Icmp6 => "icmp6",
        }
    }

    /// Whether the protocol has ports.
    #[must_use]
    pub fn has_ports(self) -> bool {
        matches!(self, Pro::Tcp | Pro::Udp)
    }
}

/// One packet, as the person describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The card it arrives on.
    pub arrive: String,
    /// The card it leaves by, when it is forwarded; `None` lets the tool work it out from the addresses.
    pub out: Option<String>,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub pro: Pro,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    /// For ping and the like: the ICMP type word (`echoreq` is a ping).
    pub icmp_type: Option<String>,
}

/// What the router has: the addresses on each card, and the card the default route leaves by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub cards: Vec<(String, Vec<(IpAddr, u8)>)>,
    pub default_out: Option<String>,
}

impl Facts {
    /// From the detected cards (`192.0.2.1/24` style addresses).
    #[must_use]
    pub fn from_detected(d: &[crate::nics::Detected]) -> Facts {
        let cards = d
            .iter()
            .filter(|c| !c.name.starts_with("lo") && !c.name.starts_with("pflog"))
            .map(|c| {
                let addrs = c
                    .addrs
                    .iter()
                    .filter_map(|a| {
                        let (ip, bits) = a.split_once('/')?;
                        Some((ip.parse().ok()?, bits.parse().ok()?))
                    })
                    .collect();
                (c.name.clone(), addrs)
            })
            .collect();
        Facts { cards, default_out: d.iter().find(|c| c.default_route).map(|c| c.name.clone()) }
    }

    fn addrs_of(&self, card: &str) -> &[(IpAddr, u8)] {
        self.cards.iter().find(|(n, _)| n == card).map_or(&[], |(_, a)| a.as_slice())
    }

    /// Is this one of the router's own addresses?
    fn is_router(&self, ip: IpAddr) -> bool {
        self.cards.iter().any(|(_, a)| a.iter().any(|(x, _)| *x == ip))
    }

    /// The card whose network holds `ip`.
    fn card_of(&self, ip: IpAddr) -> Option<&str> {
        self.cards.iter().find(|(_, a)| a.iter().any(|(x, bits)| in_net(ip, *x, *bits))).map(|(n, _)| n.as_str())
    }
}

pub(crate) fn in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits.min(32))) };
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - u32::from(bits.min(128))) };
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

fn fam_of(ip: IpAddr) -> Fam {
    if ip.is_ipv4() {
        Fam::V4
    } else {
        Fam::V6
    }
}

// ------------------------------------------------------------------ reading one pf line

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Net(IpAddr, u8),
    /// `(em1)`: the router's own addresses on the card.
    Router(String),
    /// `(em1:network)`: the networks of the card.
    Network(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Addr {
    Any,
    Of(Vec<Item>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ports {
    Any,
    Of(Vec<(u16, u16)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Filter {
    pass: bool,
    dir: Option<Dir>,
    quick: bool,
    cards: Option<Vec<String>>,
    fam: Option<Fam>,
    pros: Option<Vec<Pro>>,
    from: Addr,
    from_port: Ports,
    to: Addr,
    to_port: Ports,
    icmp: Option<Vec<String>>,
    /// An ICMP type the tool does not know by name or number: the line may or may not match a ping.
    icmp_unknown: bool,
}

const ICMP4: [(&str, &str); 14] = [("0", "echorep"), ("3", "unreach"), ("4", "squench"), ("5", "redir"), ("8", "echoreq"), ("9", "routeradv"), ("10", "routersol"), ("11", "timex"), ("12", "paramprob"), ("13", "timereq"), ("14", "timerep"), ("15", "inforeq"), ("16", "inforep"), ("17", "maskreq")];
const ICMP6: [(&str, &str); 11] = [("1", "unreach"), ("2", "toobig"), ("3", "timex"), ("4", "paramprob"), ("128", "echoreq"), ("129", "echorep"), ("133", "routersol"), ("134", "routeradv"), ("135", "neighbrsol"), ("136", "neighbradv"), ("137", "redir")];

/// An ICMP type word as pf accepts it, a name or a number, turned into the name; `None` when it is neither a
/// name nor a number this tool knows.
fn icmp_name(word: &str, v6: bool) -> Option<String> {
    let table: &[(&str, &str)] = if v6 { &ICMP6 } else { &ICMP4 };
    table.iter().find(|(n, w)| *n == word || *w == word).map(|(_, w)| (*w).to_string())
}

/// The words of a line: `{`, `}` and `,` stand alone, a trailing `# comment` is dropped.
fn words(line: &str) -> Vec<String> {
    let body = line.split_once('#').map_or(line, |(b, _)| b);
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in body.chars() {
        match c {
            '{' | '}' | ',' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                out.push(c.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct Cursor<'a> {
    w: &'a [String],
    i: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<&str> {
        self.w.get(self.i).map(String::as_str)
    }
    fn take(&mut self) -> Option<&str> {
        let r = self.w.get(self.i).map(String::as_str);
        self.i += 1;
        r
    }
    fn eat(&mut self, word: &str) -> bool {
        if self.peek() == Some(word) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    /// One word, or `{ a, b, c }`: the words inside.
    fn list(&mut self) -> Option<Vec<String>> {
        if self.eat("{") {
            let mut v = Vec::new();
            loop {
                v.push(self.take()?.to_string());
                match self.take()? {
                    "," => {}
                    "}" => return Some(v),
                    _ => return None,
                }
            }
        } else {
            Some(vec![self.take()?.to_string()])
        }
    }
}

fn item(w: &str) -> Option<Item> {
    if let Some(inner) = w.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
        return Some(match inner.split_once(':') {
            Some((card, "network")) if crate::rules::valid_iface(card) => Item::Network(card.to_string()),
            None if crate::rules::valid_iface(inner) => Item::Router(inner.to_string()),
            _ => return None,
        });
    }
    if let Some((a, p)) = w.split_once('/') {
        let ip: IpAddr = a.parse().ok()?;
        let bits: u8 = p.parse().ok()?;
        return (bits <= if ip.is_ipv4() { 32 } else { 128 }).then_some(Item::Net(ip, bits));
    }
    let ip: IpAddr = w.parse().ok()?;
    Some(Item::Net(ip, if ip.is_ipv4() { 32 } else { 128 }))
}

fn addr(c: &mut Cursor) -> Option<Addr> {
    let words = c.list()?;
    if words.as_slice() == ["any"] {
        return Some(Addr::Any);
    }
    words.iter().map(|w| item(w)).collect::<Option<Vec<_>>>().map(Addr::Of)
}

fn ports(c: &mut Cursor) -> Option<Ports> {
    if !c.eat("port") {
        return Some(Ports::Any);
    }
    let mut ranges = Vec::new();
    for word in c.list()? {
        let (low, high) = word.split_once(':').unwrap_or((word.as_str(), word.as_str()));
        ranges.push((low.parse().ok()?, high.parse().ok()?));
    }
    Some(Ports::Of(ranges))
}

fn pro(w: &str) -> Option<Pro> {
    match w {
        "tcp" => Some(Pro::Tcp),
        "udp" => Some(Pro::Udp),
        "icmp" => Some(Pro::Icmp),
        "icmp6" | "ipv6-icmp" => Some(Pro::Icmp6),
        _ => None,
    }
}

/// A `pass` or `block` line the tool can read completely; `None` otherwise.
fn filter(line: &str) -> Option<Filter> {
    let w = words(line);
    let mut c = Cursor { w: &w, i: 0 };
    let pass = match c.take()? {
        "pass" => true,
        "block" => false,
        _ => return None,
    };
    if !pass && matches!(c.peek(), Some("drop" | "return")) {
        c.i += 1;
    }
    let dir = if c.eat("in") {
        Some(Dir::In)
    } else if c.eat("out") {
        Some(Dir::Out)
    } else {
        None
    };
    c.eat("log");
    let quick = c.eat("quick");
    let cards = if c.eat("on") {
        let l = c.list()?;
        if !l.iter().all(|x| crate::rules::valid_iface(x)) {
            return None;
        }
        Some(l)
    } else {
        None
    };
    let fam = if c.eat("inet") {
        Some(Fam::V4)
    } else if c.eat("inet6") {
        Some(Fam::V6)
    } else {
        None
    };
    let pros = if c.eat("proto") { Some(c.list()?.iter().map(|x| pro(x)).collect::<Option<Vec<_>>>()?) } else { None };
    let (mut from, mut from_port, mut to, mut to_port) = (Addr::Any, Ports::Any, Addr::Any, Ports::Any);
    if c.eat("all") {
        // from any to any
    } else if c.eat("from") {
        from = addr(&mut c)?;
        from_port = ports(&mut c)?;
        if c.eat("to") {
            to = addr(&mut c)?;
            to_port = ports(&mut c)?;
        }
    }
    let mut icmp = None;
    let mut icmp_unknown = false;
    while let Some(word) = c.peek() {
        match word {
            "keep" | "no" | "modulate" | "synproxy" => {
                c.i += 1;
                if !c.eat("state") {
                    return None;
                }
            }
            "flags" => {
                c.i += 1;
                c.take()?;
            }
            "icmp-type" | "icmp6-type" => {
                let v6 = word == "icmp6-type";
                c.i += 1;
                let list = c.list()?;
                icmp_unknown |= list.iter().any(|t| icmp_name(t, v6).is_none());
                icmp = Some(list.iter().map(|t| icmp_name(t, v6).unwrap_or_else(|| t.clone())).collect());
            }
            _ => return None,
        }
    }
    Some(Filter { pass, dir, quick, cards, fam, pros, from, from_port, to, to_port, icmp, icmp_unknown })
}

// ------------------------------------------------------------------ matching

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Is {
    Yes,
    No,
    /// The packet does not say enough (for example the source port was left blank).
    Maybe,
}

fn addr_is(a: &Addr, ip: IpAddr, facts: &Facts) -> Is {
    match a {
        Addr::Any => Is::Yes,
        Addr::Of(items) => {
            let hit = items.iter().any(|it| match it {
                Item::Net(n, bits) => in_net(ip, *n, *bits),
                Item::Router(card) => facts.addrs_of(card).iter().any(|(x, _)| *x == ip),
                Item::Network(card) => facts.addrs_of(card).iter().any(|(x, bits)| in_net(ip, *x, *bits)),
            });
            if hit {
                Is::Yes
            } else {
                Is::No
            }
        }
    }
}

fn ports_is(p: &Ports, port: Option<u16>) -> Is {
    match (p, port) {
        (Ports::Any, _) => Is::Yes,
        (Ports::Of(_), None) => Is::Maybe,
        (Ports::Of(v), Some(x)) => {
            if v.iter().any(|(a, b)| (*a..=*b).contains(&x)) {
                Is::Yes
            } else {
                Is::No
            }
        }
    }
}

fn and(a: Is, b: Is) -> Is {
    match (a, b) {
        (Is::No, _) | (_, Is::No) => Is::No,
        (Is::Maybe, _) | (_, Is::Maybe) => Is::Maybe,
        _ => Is::Yes,
    }
}

fn filter_is(f: &Filter, dir: Dir, card: &str, p: &Packet, dst: IpAddr, dport: Option<u16>, facts: &Facts) -> Is {
    if f.dir.is_some_and(|d| d != dir) || f.cards.as_ref().is_some_and(|c| !c.iter().any(|x| x == card)) {
        return Is::No;
    }
    if f.fam.is_some_and(|x| x != fam_of(p.src)) || f.pros.as_ref().is_some_and(|l| !l.contains(&p.pro)) {
        return Is::No;
    }
    let mut r = and(addr_is(&f.from, p.src, facts), addr_is(&f.to, dst, facts));
    if !p.pro.has_ports() && (f.from_port != Ports::Any || f.to_port != Ports::Any) {
        return Is::No;
    }
    if p.pro.has_ports() {
        r = and(r, and(ports_is(&f.from_port, p.sport), ports_is(&f.to_port, dport)));
    }
    if let (Some(types), Some(t)) = (&f.icmp, &p.icmp_type) {
        if !types.iter().any(|x| x == t) {
            return if f.icmp_unknown { and(r, Is::Maybe) } else { Is::No };
        }
    }
    r
}

// ------------------------------------------------------------------ the walk

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Line number in pf.conf, from 1.
    pub line: usize,
    pub text: String,
    pub pass: bool,
}

/// What happened in one direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phase {
    pub dir: Dir,
    pub card: String,
    pub pass: bool,
    /// The line that decided; `None` when no line matched and pf's default (pass) applies.
    pub by: Option<Hit>,
    /// The packet is on a card pf is told to skip (`set skip on`).
    pub skipped: bool,
    /// Lines that might change the answer and cannot be settled: (line, why).
    pub uncertain: Vec<(usize, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub packet: Packet,
    /// What the destination became after a port forward, if one applied.
    pub translated: Option<String>,
    /// The destination (after a forward) is the router itself.
    pub to_router: bool,
    pub phases: Vec<Phase>,
    /// Said in words: the source rewriting that applies on the way out, a missing card, and so on.
    pub notes: Vec<String>,
}

impl Outcome {
    /// Gets through every check that could be made.
    #[must_use]
    pub fn passes(&self) -> bool {
        self.phases.iter().all(|p| p.pass)
    }

    /// The answer in plain words, line by line.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(t) = &self.translated {
            out.push(format!("first: {t}"));
        }
        for p in &self.phases {
            let way = if p.dir == Dir::In { "coming in on" } else { "going out on" };
            let verdict = if p.pass { "PASSES" } else { "BLOCKED" };
            let why = match (&p.by, p.skipped) {
                (_, true) => format!("pf is told to skip {} (set skip on), so it is not filtered", p.card),
                (Some(h), _) => format!("by line {}: {}", h.line, h.text),
                (None, _) => "no line matches, so pf lets it through (its default)".to_string(),
            };
            out.push(format!("{way} {}: {verdict} {why}", p.card));
            if !p.uncertain.is_empty() {
                let list: Vec<String> = p.uncertain.iter().map(|(n, w)| format!("line {n} ({w})")).collect();
                out.push(format!("  but these lines could change that: {}", list.join("; ")));
            }
        }
        out.extend(self.notes.iter().cloned());
        out
    }
}

fn card_skipped(text: &str, card: &str) -> bool {
    text.lines().any(|l| {
        let w = words(l);
        let mut c = Cursor { w: &w, i: 0 };
        c.eat("set") && c.eat("skip") && c.eat("on") && c.list().is_some_and(|v| v.iter().any(|x| x == card))
    })
}

/// Is the first word of a line one that may decide or change a packet's fate, which the tool cannot read?
fn may_matter(first: &str) -> bool {
    matches!(first, "pass" | "block" | "match" | "anchor" | "nat-anchor" | "rdr-anchor" | "binat-anchor" | "load" | "antispoof" | "nat" | "rdr" | "binat" | "include")
}

fn walk(text: &str, dir: Dir, card: &str, p: &Packet, dst: IpAddr, dport: Option<u16>, facts: &Facts) -> Phase {
    let mut phase = Phase { dir, card: card.to_string(), pass: true, by: None, skipped: false, uncertain: Vec::new() };
    if card_skipped(text, card) {
        phase.skipped = true;
        return phase;
    }
    let mut last: Option<Hit> = None;
    let mut decided_at = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let n = i + 1;
        let first = line.split_whitespace().next().unwrap_or_default();
        if line.is_empty() || line.starts_with('#') || !may_matter(first) {
            continue;
        }
        if first == "pass" || first == "block" {
            match filter(line) {
                None => phase.uncertain.push((n, "a line the tool cannot read".to_string())),
                Some(f) => match filter_is(&f, dir, card, p, dst, dport, facts) {
                    Is::No => {}
                    Is::Maybe => phase.uncertain.push((n, "it depends on a port you did not give".to_string())),
                    Is::Yes => {
                        last = Some(Hit { line: n, text: line.to_string(), pass: f.pass });
                        if f.quick {
                            decided_at = Some(n);
                            break;
                        }
                    }
                },
            }
        } else if first == "match" {
            // The tool's own translations are handled apart; any other `match` line is not read.
            if Rule::from_line(line).is_none() {
                phase.uncertain.push((n, "a match line the tool cannot read".to_string()));
            }
        } else {
            phase.uncertain.push((n, format!("a {first} line the tool cannot read")));
        }
    }
    // Lines after a quick decision never count; before it, an unread line could have matched first.
    if let Some(at) = decided_at {
        phase.uncertain.retain(|(n, _)| *n < at);
    }
    phase.pass = last.as_ref().is_none_or(|h| h.pass);
    phase.by = last;
    phase
}

/// Test one packet against the text of pf.conf.
#[must_use]
pub fn evaluate(text: &str, pkt: &Packet, facts: &Facts) -> Outcome {
    let mut dst = pkt.dst;
    let mut dport = pkt.dport;
    let mut notes = Vec::new();
    let mut translated = None;
    // Port forwards the tool wrote: the destination changes before the filter looks at it.
    for line in text.lines() {
        if let Some(Rule::Forward { ext, proto, port, to, to_port, .. }) = Rule::from_line(line.trim()) {
            let same_pro = matches!((proto, pkt.pro), (crate::rules::Proto::Tcp, Pro::Tcp) | (crate::rules::Proto::Udp, Pro::Udp));
            let to_router_addr = facts.addrs_of(&ext).iter().any(|(a, _)| *a == dst);
            if ext == pkt.arrive && same_pro && fam_of(to) == fam_of(dst) && to_router_addr && dport.is_some_and(|d| (port.from..=port.to).contains(&d)) {
                dst = to;
                if let Some(tp) = to_port {
                    dport = Some(tp);
                }
                translated = Some(format!("a port forward sends it on to {dst}{}", dport.map_or(String::new(), |d| format!(" port {d}"))));
                break;
            }
        }
    }
    let to_router = facts.is_router(dst);
    let mut phases = vec![walk(text, Dir::In, &pkt.arrive, pkt, dst, dport, facts)];
    if to_router {
        notes.push("it is for the router itself, so only the rules on the way in apply".to_string());
    } else if phases.first().is_some_and(|p| p.pass) {
        let out = pkt.out.clone().or_else(|| facts.card_of(dst).map(str::to_string)).or_else(|| facts.default_out.clone());
        match out {
            Some(card) => {
                phases.push(walk(text, Dir::Out, &card, pkt, dst, dport, facts));
                for line in text.lines() {
                    if let Some(Rule::Nat { ext, source, .. }) = Rule::from_line(line.trim()) {
                        if ext == card && fam_of(source.addr) == fam_of(pkt.src) && in_net(pkt.src, source.addr, source.prefix) {
                            notes.push(format!("its source address is replaced by the address of {ext} (NAT {source})"));
                            break;
                        }
                    }
                }
            }
            None => notes.push("it is forwarded, but the tool cannot tell which card it leaves by: say it in 'Leaves through' to test the way out".to_string()),
        }
    }
    if phases.iter().all(|p| p.pass) && phases.iter().any(|p| p.by.is_some() || p.skipped) {
        notes.push("a pass keeps state, so the replies come back without a rule of their own".to_string());
    }
    Outcome { packet: pkt.clone(), translated, to_router, phases, notes }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn facts() -> Facts {
        Facts {
            cards: vec![
                ("em0".into(), vec![(ip("203.0.113.10"), 24)]),
                ("em1".into(), vec![(ip("192.0.2.1"), 24)]),
                ("em2".into(), vec![(ip("198.51.100.1"), 24)]),
            ],
            default_out: Some("em0".into()),
        }
    }

    fn pkt(arrive: &str, src: &str, dst: &str, pro: Pro, dport: Option<u16>) -> Packet {
        Packet { arrive: arrive.into(), out: None, src: ip(src), dst: ip(dst), pro, sport: None, dport, icmp_type: Some("echoreq".into()) }
    }

    const PF: &str = "set skip on lo0\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\nmatch in on em0 inet proto tcp from any to (em0) port 8080 rdr-to 192.0.2.10 port 80\nblock in all\npass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80\nblock in on em1 inet all\npass in quick on em1 inet proto tcp from any to (em1) port 22\npass in quick on em2 inet proto { tcp, udp } from any to (em2) port 53\nblock in quick on em2 inet from (em2:network) to { 10.0.0.0/8, 192.168.0.0/16, 192.0.2.0/24 }\npass out on em0 inet all\n";

    #[test]
    fn a_line_is_read_in_its_parts_or_not_at_all() {
        let f = filter("pass in quick on em1 inet proto tcp from any to (em1) port 22").unwrap();
        assert!(f.pass && f.quick && f.dir == Some(Dir::In) && f.cards == Some(vec!["em1".into()]) && f.pros == Some(vec![Pro::Tcp]));
        assert_eq!(f.to_port, Ports::Of(vec![(22, 22)]));
        assert!(filter("block in on em1 inet all").is_some());
        assert!(filter("pass in quick on em1 inet proto { tcp, udp } from any to (em1) port 53 # dns").is_some());
        assert!(filter("pass in quick on em1 inet proto icmp all icmp-type { echoreq, unreach }").is_some());
        assert!(filter("pass in on $ext proto tcp to port 22").is_none(), "a macro is not read");
        assert!(filter("pass in from <trusted> to any").is_none(), "a table is not read");
        assert!(filter("pass in from ! 10.0.0.0/8 to any").is_none());
        assert!(filter("pass in proto tcp to any port ssh").is_none(), "port names are not read");
    }

    #[test]
    fn a_quick_pass_decides_at_once_and_the_line_is_named() {
        let o = evaluate(PF, &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(22)), &facts());
        assert!(o.passes() && o.to_router);
        let by = o.phases[0].by.as_ref().unwrap();
        assert_eq!(by.line, 7);
        assert!(by.text.contains("port 22"));
    }

    #[test]
    fn the_last_matching_rule_decides_when_none_is_quick() {
        let o = evaluate(PF, &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(80)), &facts());
        assert!(!o.passes(), "{:?}", o.lines());
        assert_eq!(o.phases[0].by.as_ref().unwrap().line, 6, "block in on em1 beats block in all by being last");
    }

    #[test]
    fn no_matching_line_means_pass_and_a_skipped_card_is_not_filtered() {
        let o = evaluate("pass out on em0 inet all\n", &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(22)), &facts());
        assert!(o.passes() && o.phases[0].by.is_none());
        assert!(o.lines()[0].contains("lets it through"));
        let o = evaluate(PF, &pkt("lo0", "127.0.0.1", "127.0.0.1", Pro::Tcp, Some(22)), &Facts::default());
        assert!(o.phases[0].skipped && o.passes());
    }

    #[test]
    fn a_port_forward_changes_the_destination_before_the_filter_looks() {
        let o = evaluate(PF, &pkt("em0", "198.18.0.5", "203.0.113.10", Pro::Tcp, Some(8080)), &facts());
        assert_eq!(o.translated.as_deref(), Some("a port forward sends it on to 192.0.2.10 port 80"));
        assert!(o.phases[0].pass, "{:?}", o.lines());
        assert_eq!(o.phases[0].by.as_ref().unwrap().line, 5);
        assert!(!o.to_router);
        assert_eq!(o.phases[1].card, "em1", "it leaves on the card whose network holds 192.0.2.10");
        // Without the forward the same packet to the router's own port 8080 is blocked.
        let o = evaluate(PF, &pkt("em0", "198.18.0.5", "203.0.113.10", Pro::Tcp, Some(9090)), &facts());
        assert!(!o.passes() && o.translated.is_none());
    }

    #[test]
    fn forwarded_traffic_is_checked_on_the_way_in_and_the_way_out() {
        let text = "block out on em0 inet all\npass in on em1 inet all\n";
        let o = evaluate(text, &pkt("em1", "192.0.2.77", "198.18.0.9", Pro::Tcp, Some(443)), &facts());
        assert_eq!(o.phases.len(), 2);
        assert!(o.phases[0].pass && !o.phases[1].pass && !o.passes());
        assert_eq!((o.phases[1].dir, o.phases[1].card.as_str()), (Dir::Out, "em0"), "off every card's network: the default route");
        let mut p = pkt("em1", "192.0.2.77", "198.18.0.9", Pro::Tcp, Some(443));
        p.out = Some("em2".into());
        assert!(evaluate(text, &p, &facts()).passes(), "em2 has no out rule");
    }

    #[test]
    fn nat_on_the_way_out_is_said() {
        let text = "pass in on em1 inet all\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\n";
        let o = evaluate(text, &pkt("em1", "192.0.2.77", "198.18.0.9", Pro::Tcp, Some(443)), &facts());
        assert!(o.notes.iter().any(|n| n.contains("source address is replaced") && n.contains("em0")), "{:?}", o.notes);
    }

    #[test]
    fn a_network_rule_with_this_networks_address_matches_the_cards_network() {
        let o = evaluate(PF, &pkt("em2", "198.51.100.50", "10.1.2.3", Pro::Tcp, Some(445)), &facts());
        assert!(!o.passes());
        let by = o.phases[0].by.as_ref().unwrap();
        assert_eq!(by.line, 9);
        // DNS to the router itself is a pass above the block.
        assert!(evaluate(PF, &pkt("em2", "198.51.100.50", "198.51.100.1", Pro::Udp, Some(53)), &facts()).passes());
    }

    #[test]
    fn a_line_that_cannot_be_read_is_reported_not_guessed() {
        let text = "block in all\npass in quick on $lan proto tcp to port 22\nanchor \"x\"\npass in quick on em1 inet all\n";
        let o = evaluate(text, &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(22)), &facts());
        assert!(o.passes());
        let lines: Vec<usize> = o.phases[0].uncertain.iter().map(|(n, _)| *n).collect();
        assert_eq!(lines, [2, 3], "only the unread lines before the quick pass can matter");
        let o = evaluate("pass in quick on em1 inet all\npass in $x\n", &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(22)), &facts());
        assert!(o.phases[0].uncertain.is_empty(), "after a quick decision nothing counts");
        let o = evaluate("pass in all\npass in on $x\n", &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(22)), &facts());
        assert_eq!(o.phases[0].uncertain.len(), 1, "after a non-quick decision a later line could override it");
        assert!(o.lines().iter().any(|l| l.contains("could change that")));
    }

    #[test]
    fn a_missing_source_port_is_a_maybe_not_a_match() {
        let text = "block in all\npass in quick on em1 inet proto udp from any port 68 to any port 67\n";
        let o = evaluate(text, &pkt("em1", "0.0.0.0", "255.255.255.255", Pro::Udp, Some(67)), &facts());
        assert!(!o.passes());
        assert_eq!(o.phases[0].uncertain.len(), 1);
        let mut p = pkt("em1", "0.0.0.0", "255.255.255.255", Pro::Udp, Some(67));
        p.sport = Some(68);
        assert!(evaluate(text, &p, &facts()).passes());
    }

    #[test]
    fn icmp_types_are_read_by_name_or_number_and_an_unknown_one_is_a_maybe() {
        let ping = pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Icmp, None);
        assert!(evaluate("block in all\npass in quick on em1 inet proto icmp icmp-type 8\n", &ping, &facts()).passes(), "8 is echoreq");
        assert!(!evaluate("block in all\npass in quick on em1 inet proto icmp icmp-type 3\n", &ping, &facts()).passes(), "3 is unreach, not a ping");
        let v6 = Packet { src: ip("2001:db8::5"), dst: ip("2001:db8::1"), pro: Pro::Icmp6, ..ping.clone() };
        assert!(evaluate("block in all\npass in quick on em1 inet6 proto icmp6 icmp6-type 128\n", &v6, &facts()).passes(), "128 is echoreq for icmp6");
        let o = evaluate("block in all\npass in quick on em1 inet proto icmp icmp-type 200\n", &ping, &facts());
        assert!(!o.passes() && o.phases[0].uncertain.len() == 1, "a type the tool does not know cannot be called a mismatch: {:?}", o.lines());
    }

    #[test]
    fn ping_matches_icmp_rules_by_type_and_never_port_rules() {
        let text = "block in all\npass in quick on em1 inet proto icmp all icmp-type { echoreq, unreach }\n";
        assert!(evaluate(text, &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Icmp, None), &facts()).passes());
        let mut p = pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Icmp, None);
        p.icmp_type = Some("timex".into());
        assert!(!evaluate(text, &p, &facts()).passes(), "a type that is not listed is not passed");
        assert!(!evaluate("block in all\npass in quick proto tcp to port 22\n", &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Icmp, None), &facts()).passes());
    }

    #[test]
    fn the_sample_file_of_the_tests_is_read_without_a_line_left_over() {
        let o = evaluate(crate::testutil::SAMPLE_PF, &pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(22)), &facts());
        assert!(o.phases[0].uncertain.is_empty() && o.passes());
    }

    #[test]
    fn whatever_the_file_says_the_walk_never_panics() {
        let vocab = [
            "pass", "block", "match", "in", "out", "quick", "on", "em1", "inet", "inet6", "proto", "tcp", "udp", "icmp", "{", "}", ",", "from", "to", "any", "all", "port", "22", "8000:8010", "(em1)", "(em1:network)", "10.0.0.0/8", "10.0.0.0/99", "::1", "!", "<t>", "$m", "#", "flags", "S/SA", "keep", "state", "icmp-type", "echoreq", "anchor", "set", "skip", "lo0", "\"", "(", ")", ":", "/", "0", "65536",
        ];
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let p = pkt("em1", "192.0.2.77", "192.0.2.1", Pro::Tcp, Some(22));
        for _ in 0..3000 {
            let n = next() % 14;
            let line: Vec<&str> = (0..n).map(|_| vocab[usize::try_from(next()).unwrap_or(0) % vocab.len()]).collect();
            let text = format!("{}\n{}\n", line.join(" "), line.join(""));
            let o = evaluate(&text, &p, &facts());
            let _ = o.lines();
        }
    }

    #[test]
    fn cidr_membership_is_exact_at_the_edges() {
        assert!(in_net(ip("192.0.2.255"), ip("192.0.2.0"), 24));
        assert!(!in_net(ip("192.0.3.0"), ip("192.0.2.0"), 24));
        assert!(in_net(ip("2001:db8:1::5"), ip("2001:db8:1::"), 64));
        assert!(!in_net(ip("2001:db8:2::5"), ip("2001:db8:1::"), 64));
        assert!(!in_net(ip("192.0.2.1"), ip("2001:db8::"), 32), "families never mix");
        assert!(in_net(ip("1.2.3.4"), ip("0.0.0.0"), 0));
    }
}
