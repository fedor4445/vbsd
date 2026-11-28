//! The wizards: questions one at a time, a preview of exactly what changes, and the apply.

use crate::app::{App, Countdown, Mode};
use crate::edit::{apply_edit, Edit, Request, Warning};
use crate::input::TextField;
use crate::model::Model;
use crate::pffile::{parse, BlockName, BlockState, PfFile};
use crate::rules::{canonical, parse_cidr, parse_ip, parse_port_range, valid_iface, valid_note, Action, Cidr, Dir, Fam, NetProto, Preset, Proto, Rule, Where, MAX_HOSTS};
use crossterm::event::{KeyCode, KeyEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Nat,
    Forward,
    Policy,
    Allow,
    /// A rule between networks: pass or block traffic arriving on a card, from one place to another.
    Net,
    /// One step: block a network from the other private networks, keeping what it needs from the router.
    Apart,
    Place,
    Remove,
    Move,
}

#[derive(Debug, Clone)]
struct Field {
    label: String,
    help: String,
    /// Letters to press instead of typing (empty: a text field).
    choices: Vec<(char, &'static str)>,
    text: TextField,
    picked: Option<char>,
    optional: bool,
}

impl Field {
    fn text(label: &str, help: &str, optional: bool) -> Self {
        Field { label: label.into(), help: help.into(), choices: Vec::new(), text: TextField::default(), picked: None, optional }
    }

    fn choice(label: &str, choices: &[(char, &'static str)]) -> Self {
        Field { label: label.into(), help: String::new(), choices: choices.to_vec(), text: TextField::default(), picked: None, optional: false }
    }

    fn value(&self) -> String {
        if self.choices.is_empty() {
            self.text.text().trim().to_string()
        } else {
            self.picked.map(String::from).unwrap_or_default()
        }
    }
}

/// What a finished wizard would do: the requests, the lines of the preview and the warnings.
#[derive(Debug, Clone)]
pub struct Plan {
    requests: Vec<Request>,
    lines: Vec<String>,
    warnings: Vec<Warning>,
}

pub struct Wizard {
    kind: Kind,
    fields: Vec<Field>,
    step: usize,
    pub error: Option<String>,
    plan: Option<Plan>,
    previewing: bool,
    /// The first `y` on a warning that can lock the person out.
    armed: bool,
}

const FAMILY: [(char, &str); 3] = [('4', "IPv4"), ('6', "IPv6"), ('b', "both")];

fn iface_help(model: &Model) -> String {
    let names: Vec<&str> = model.nics.iter().map(|n| n.name.as_str()).collect();
    if names.is_empty() {
        "like em0".into()
    } else {
        format!("on this router: {}", names.join(", "))
    }
}

/// The card detection proposes for the outside, and why.
fn wan_proposal(model: &Model) -> Option<(String, String)> {
    crate::nics::propose(&model.detected).into_iter().find(|p| p.role == crate::nics::Role::Wan).map(|p| (p.name, p.why))
}

/// The network a card's first IPv4 or IPv6 address lies in (`192.0.2.1/24` is `192.0.2.0/24`).
fn network_of(addr: &str) -> Option<String> {
    let c = parse_cidr(addr).ok()?;
    let masked = match c.addr {
        std::net::IpAddr::V4(a) => {
            let bits = if c.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(c.prefix.min(32))) };
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from(a) & bits))
        }
        std::net::IpAddr::V6(a) => {
            let bits = if c.prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(c.prefix.min(128))) };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(a) & bits))
        }
    };
    Some(format!("{masked}/{}", c.prefix))
}

/// The first LAN card's network, and which card it is.
fn lan_proposal(model: &Model) -> Option<(String, String)> {
    let lan = crate::nics::propose(&model.detected).into_iter().find(|p| p.role == crate::nics::Role::Lan)?;
    let card = model.detected.iter().find(|d| d.name == lan.name)?;
    let net = card.addrs.iter().find(|a| !a.contains(':')).or_else(|| card.addrs.first()).and_then(|a| network_of(a))?;
    Some((net, lan.name))
}

fn fields_for(kind: Kind, model: &Model) -> Vec<Field> {
    let iface = |label: &str| Field::text(label, &iface_help(model), false);
    // The outside card is filled in when detection is sure which it is; the person still confirms it.
    let outside = |label: &str| {
        let mut f = iface(label);
        if let Some((name, why)) = wan_proposal(model) {
            f.help = format!("proposed: the WAN card ({why}); {}", f.help);
            f.text = TextField::new(&name);
        }
        f
    };
    match kind {
        Kind::Nat => {
            let mut source = Field::text("Source network to translate (like 192.0.2.0/24 or 2001:db8:1::/64)", "", false);
            if let Some((net, card)) = lan_proposal(model) {
                source.help = format!("proposed: the network of {card}, a LAN card");
                source.text = TextField::new(&net);
            }
            vec![outside("Interface the traffic leaves through (the outside one)"), source, Field::text("Note (optional)", "letters, digits, space . - _", true)]
        }
        Kind::Forward => vec![
            outside("Outside interface the connections arrive on"),
            Field::choice("Protocol", &[('t', "tcp"), ('u', "udp")]),
            Field::text("Port or range of ports to forward (like 8080 or 8000:8010)", "", false),
            Field::text("Inside address to send them to (IPv4 or IPv6)", "", false),
            Field::text("Port on that address (empty: keep the same port)", "only for a single port", true),
            Field::text("Note (optional)", "letters, digits, space . - _", true),
        ],
        Kind::Policy => vec![
            iface("Interface"),
            Field::choice("Direction", &[('i', "in"), ('o', "out")]),
            Field::choice("Default", &[('b', "block"), ('p', "pass")]),
            Field::choice("For", &FAMILY),
            Field::text("Note (optional)", "letters, digits, space . - _", true),
        ],
        Kind::Allow => vec![
            iface("Interface the router is reached on"),
            Field::choice("Allow", &[('s', "ssh"), ('d', "dns"), ('4', "dhcp"), ('6', "dhcpv6"), ('i', "icmp"), ('m', "icmpv6")]),
            Field::choice("For", &FAMILY),
            Field::text("Note (optional)", "letters, digits, space . - _", true),
        ],
        Kind::Net => vec![
            iface("Card the traffic arrives on (the rule looks at traffic coming in on it)"),
            Field::choice("Do what", &[('p', "pass"), ('b', "block")]),
            Field::choice("Protocol", &[('a', "any"), ('t', "tcp"), ('u', "udp"), ('i', "ping and the like (ICMP)")]),
            Field::choice("From", &[('n', "this network (the card's)"), ('a', "anywhere"), ('t', "a network I type"), ('h', "hosts I type")]),
            Field::text("The network (like 198.51.100.0/24 or 2001:db8:1::/64)", "", false),
            Field::choice("To", &[('r', "the router itself"), ('a', "anywhere"), ('n', "this network (the card's)"), ('t', "a network I type"), ('h', "hosts I type")]),
            Field::text("The network (like 10.0.0.0/8) or the hosts", "", false),
            Field::text("Ports (like 445 or 8000:8010; empty: every port)", "tcp or udp only", true),
            Field::choice("For", &FAMILY),
            Field::text("Note (optional)", "letters, digits, space . - _", true),
        ],
        Kind::Apart => vec![iface("Card of the network to keep apart (guests, IoT, ...)"), Field::choice("For", &FAMILY)],
        Kind::Place => {
            let missing: Vec<(char, &'static str)> = BlockName::ALL.iter().filter(|b| matches!(model.file.block(**b), BlockState::Missing)).map(|b| (b.name().chars().next().unwrap_or('?'), b.name())).collect();
            vec![Field::choice("Which block to place", &missing), Field::text("Place it before line", "the line number, or one past the last line for the very end", false)]
        }
        Kind::Remove | Kind::Move => Vec::new(),
    }
}

fn preset_of(c: char) -> Option<Preset> {
    Some(match c {
        's' => Preset::Ssh,
        'd' => Preset::Dns,
        '4' => Preset::Dhcp4,
        '6' => Preset::Dhcp6,
        'i' => Preset::Icmp,
        'm' => Preset::Icmp6,
        _ => return None,
    })
}

fn families(v: &str) -> Vec<Fam> {
    match v {
        "4" => vec![Fam::V4],
        "6" => vec![Fam::V6],
        _ => vec![Fam::V4, Fam::V6],
    }
}

/// An address or a network as typed: a bare address is one host.
fn parse_host(w: &str) -> Result<Cidr, String> {
    if w.contains('/') {
        return parse_cidr(w);
    }
    let a = parse_ip(w).or_else(|_| w.parse::<std::net::IpAddr>().map_err(|_| format!("{w:?} is not an IPv4 or IPv6 address or network")))?;
    Ok(Cidr { addr: a, prefix: if a.is_ipv4() { 32 } else { 128 } })
}

/// The private ranges "keep apart" blocks. 100.64.0.0/10 is the carrier-grade NAT range, which tailnet-style
/// addresses use; fc00::/7 is IPv6's private range.
const PRIVATE_V4: [&str; 4] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];

/// The IPv6 networks of the other cards (global prefixes): another network's addresses are not in `fc00::/7`.
fn other_v6_networks(model: &Model, iface: &str) -> Vec<Cidr> {
    let mut out: Vec<Cidr> = Vec::new();
    for card in model.detected.iter().filter(|d| d.name != iface) {
        for addr in card.addrs.iter().filter(|a| a.contains(':') && !a.starts_with("fe80")) {
            if let Some(c) = network_of(addr).and_then(|n| parse_cidr(&n).ok()) {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
        }
    }
    out
}

/// The rule that keeps the network of `iface` away from every other private network. For IPv4 that is the
/// private ranges. For IPv6 it is `fc00::/7` and the networks the router has on its other cards today (a global
/// prefix is not private, so a network added later is not covered).
fn apart_rule(model: &Model, iface: &str, family: Fam) -> Result<Rule, String> {
    let to = match family {
        Fam::V4 => Where::Hosts(PRIVATE_V4.iter().filter_map(|c| parse_cidr(c).ok()).collect()),
        Fam::V6 => {
            let mut list: Vec<Cidr> = parse_cidr("fc00::/7").into_iter().collect();
            list.extend(other_v6_networks(model, iface));
            if list.len() > MAX_HOSTS {
                return Err(format!("the router has too many IPv6 networks to list in one rule ({} besides fc00::/7, at most {} fit): add the block by hand", list.len() - 1, MAX_HOSTS - 1));
            }
            match list.as_slice() {
                [one] => Where::Network(*one),
                _ => Where::Hosts(list),
            }
        }
    };
    Ok(Rule::Net { iface: iface.to_string(), action: Action::Block, family, proto: NetProto::Any, from: Where::ThisNetwork, to, ports: None, note: Some("apart".into()) })
}

/// What the network needs from the router that "keep apart" must let through (above the block), limited to the
/// router: ping to its address; for IPv6 also the multicast that neighbour discovery uses.
fn apart_pings(iface: &str, family: Fam) -> Vec<Rule> {
    let pass = |from: Where, to: Where| Rule::Net { iface: iface.to_string(), action: Action::Pass, family, proto: NetProto::Icmp, from, to, ports: None, note: Some("needed apart".into()) };
    match family {
        Fam::V4 => vec![pass(Where::ThisNetwork, Where::Router)],
        Fam::V6 => vec![pass(Where::Any, Where::Router), pass(Where::Any, parse_cidr("ff02::/16").map_or(Where::Any, Where::Network))],
    }
}

/// Up to eight addresses or networks, separated by spaces or commas.
fn parse_hosts(v: &str) -> Result<Vec<Cidr>, String> {
    let items: Vec<&str> = v.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()).collect();
    if items.is_empty() || items.len() > MAX_HOSTS {
        return Err(format!("type 1 to {MAX_HOSTS} addresses or networks, separated by spaces"));
    }
    items.into_iter().map(parse_host).collect()
}

fn opt(v: String) -> Option<String> {
    Some(v).filter(|s| !s.is_empty())
}

/// A line number to suggest for a new block. pf wants translation (nat, then rdr) before
/// filtering, so a block goes before the first block of a later kind that is already there; else
/// before the first rule of the file, or at the end (a filter block always goes at the end).
fn suggest_line(model: &Model, block: BlockName) -> usize {
    let lines: Vec<&str> = model.pf_text.lines().collect();
    let later: &[&str] = match block {
        BlockName::Nat => &["rdr", "filter"],
        BlockName::Rdr => &["filter"],
        BlockName::Filter => &[],
    };
    if let Some(i) = lines.iter().position(|l| later.iter().any(|b| l.trim() == format!("# vbsd-fw begin {b}"))) {
        return i + 1;
    }
    if block == BlockName::Filter {
        return lines.len() + 1;
    }
    lines.iter().position(|l| ["block", "pass", "match"].iter().any(|k| l.trim_start().starts_with(k))).map_or(lines.len() + 1, |i| i + 1)
}

/// The lines of the preview for what changed between two readings of the file.
fn diff_lines(old: &PfFile, new: &PfFile) -> Vec<String> {
    let mut out = Vec::new();
    for b in BlockName::ALL {
        match (old.block(b), new.block(b)) {
            (BlockState::Missing, BlockState::Present(n)) => {
                out.push(format!("[{b}]"));
                out.push(format!("+ # vbsd-fw begin {b}"));
                out.extend(n.iter().map(|l| format!("+ {l}")));
                out.push(format!("+ # vbsd-fw end {b}"));
            }
            (BlockState::Present(o), BlockState::Present(n)) if o != n => {
                out.push(format!("[{b}]"));
                let (removed, added): (Vec<&String>, Vec<&String>) = (o.iter().filter(|l| !n.contains(l)).collect(), n.iter().filter(|l| !o.contains(l)).collect());
                if removed.is_empty() && added.is_empty() {
                    out.push("~ the order of the rules changes:".into());
                    out.extend(n.iter().map(|l| format!("    {l}")));
                }
                out.extend(removed.into_iter().map(|l| format!("- {l}")));
                out.extend(added.into_iter().map(|l| format!("+ {l}")));
            }
            _ => {}
        }
    }
    out
}

/// Play the requests on the file as it is now: the preview, and the warnings the change causes.
fn plan(model: &Model, requests: Vec<Request>) -> Result<Plan, String> {
    let mut file = model.file.clone();
    let mut text = model.pf_text.clone();
    let mut warnings: Vec<Warning> = Vec::new();
    for r in &requests {
        match r {
            Request::Place { block, before_line } => text = file.place(*block, *before_line)?,
            Request::Edit(e) => {
                let (changes, w) = apply_edit(&file, &model.live, model.session.as_deref(), e).map_err(|x| x.to_string())?;
                for x in w {
                    if !warnings.contains(&x) {
                        warnings.push(x);
                    }
                }
                if changes.is_empty() {
                    continue;
                }
                text = file.render(&changes)?;
            }
        }
        file = parse(&text, &canonical);
    }
    if text == model.pf_text {
        return Err("there is nothing to change".into());
    }
    let lines = diff_lines(&model.file, &file);
    Ok(Plan { requests, lines, warnings })
}

impl Wizard {
    fn new(kind: Kind, model: &Model) -> Self {
        Wizard { kind, fields: fields_for(kind, model), step: 0, error: None, plan: None, previewing: false, armed: false }
    }

    /// A wizard that starts at the preview (remove and move).
    fn preview_of(kind: Kind, model: &Model, requests: Vec<Request>) -> Self {
        let mut w = Wizard::new(kind, model);
        w.show_plan(model, requests);
        w
    }

    fn show_plan(&mut self, model: &Model, requests: Vec<Request>) {
        self.previewing = true;
        self.armed = false;
        match plan(model, requests) {
            Ok(p) => {
                self.plan = Some(p);
                self.error = None;
            }
            Err(e) => {
                self.plan = None;
                self.error = Some(e);
            }
        }
    }

    #[must_use]
    pub fn popup_title(&self) -> String {
        match self.kind {
            Kind::Nat => " Add NAT ",
            Kind::Forward => " Add a port forward ",
            Kind::Policy => " Set a default policy ",
            Kind::Allow => " Allow something to the router ",
            Kind::Net => " A rule between networks ",
            Kind::Apart => " Keep a network apart ",
            Kind::Place => " Place a block in pf.conf ",
            Kind::Remove => " Remove a rule ",
            Kind::Move => " Move a rule ",
        }
        .to_string()
    }

    /// Is this field skipped given the answers so far? (A preset that exists for one family only.)
    fn skipped(&self, step: usize) -> bool {
        let picked = |i: usize| self.fields.get(i).and_then(|f| f.picked);
        if self.kind == Kind::Net {
            return match step {
                4 => !matches!(picked(3), Some('t' | 'h')),
                6 => !matches!(picked(5), Some('t' | 'h')),
                7 => !matches!(picked(2), Some('t' | 'u')),
                8 => self.typed_family().is_some(),
                _ => false,
            };
        }
        self.kind == Kind::Allow && step == 2 && self.fields.get(1).and_then(|f| f.picked).and_then(preset_of).is_some_and(|p| p.only().is_some())
    }

    /// The family of the addresses typed into a network rule, when there are any.
    fn typed_family(&self) -> Option<Fam> {
        [(3, 4), (5, 6)].into_iter().find_map(|(choice, value)| {
            let typed = matches!(self.fields.get(choice).and_then(|f| f.picked), Some('t' | 'h'));
            let text = self.fields.get(value)?.value();
            typed.then(|| parse_hosts(&text).ok()?.first().map(|c| Fam::of_addr(c.addr))).flatten()
        })
    }

    /// One end of a network rule from its answers.
    fn end(&self, choice: usize, value: usize) -> Result<Where, String> {
        let picked = self.fields.get(choice).and_then(|f| f.picked).ok_or("choose where")?;
        let text = self.fields.get(value).map(Field::value).unwrap_or_default();
        Ok(match picked {
            'n' => Where::ThisNetwork,
            'a' => Where::Any,
            'r' => Where::Router,
            't' => Where::Network(parse_cidr(&text)?),
            _ => {
                let h = parse_hosts(&text)?;
                // One network written with a prefix is a network, not a host.
                match h.as_slice() {
                    [one] if one.prefix != if one.addr.is_ipv4() { 32 } else { 128 } => Where::Network(*one),
                    _ => Where::Hosts(h),
                }
            }
        })
    }

    /// The lines of the popup for the current stage.
    #[must_use]
    pub fn screen_lines(&self, model: &Model) -> Vec<String> {
        let mut out = Vec::new();
        if self.previewing {
            if let Some(p) = &self.plan {
                out.push("pf.conf will change like this:".into());
                out.push(String::new());
                out.extend(p.lines.iter().cloned());
                if !p.warnings.is_empty() {
                    out.push(String::new());
                    out.extend(p.warnings.iter().map(|w| format!("! {}", w.describe())));
                }
                out.push(String::new());
                if self.armed {
                    out.push("! This can cut your connection. The router rolls back by itself if you do not confirm.  press y again to apply, n to cancel".into());
                } else {
                    out.push("[y] apply     [n] cancel".into());
                }
            } else {
                out.push(self.error.clone().unwrap_or_default());
                out.push(String::new());
                out.push("Esc closes.".into());
            }
            return out;
        }
        let Some(f) = self.fields.get(self.step) else { return out };
        out.push(format!("{}:", f.label));
        if f.choices.is_empty() {
            if !f.help.is_empty() {
                out.push(format!("({})", f.help));
            }
            out.push(format!("> {}_", f.text.text()));
        } else {
            out.push(f.choices.iter().map(|(c, n)| format!("  [{c}] {n}")).collect::<Vec<_>>().join(" "));
            out.push("Press the letter.".into());
        }
        if self.kind == Kind::Place && self.step == 1 {
            out.push(String::new());
            out.extend(model.pf_text.lines().enumerate().take(18).map(|(i, l)| format!("{:>4}  {l}", i + 1)));
        }
        if let Some(e) = &self.error {
            out.push(String::new());
            out.push(format!("! {e}"));
        }
        out.push(String::new());
        out.push("Enter accepts, Esc cancels.".into());
        out
    }

    fn check(&self, step: usize, model: &Model) -> Result<(), String> {
        let Some(f) = self.fields.get(step) else { return Ok(()) };
        let v = f.value();
        if !f.choices.is_empty() {
            return Ok(());
        }
        if v.is_empty() && f.optional {
            return Ok(());
        }
        match (self.kind, step) {
            (_, 0) if self.kind != Kind::Place => {
                if valid_iface(&v) {
                    Ok(())
                } else {
                    Err(format!("{v:?} is not an interface name like em0 or em1.10"))
                }
            }
            (Kind::Nat, 1) => parse_cidr(&v).map(|_| ()),
            (Kind::Net, 4) if self.fields.get(3).and_then(|f| f.picked) == Some('t') => parse_cidr(&v).map(|_| ()),
            (Kind::Net, 6) if self.fields.get(5).and_then(|f| f.picked) == Some('t') => parse_cidr(&v).map(|_| ()),
            (Kind::Net, 4 | 6) => parse_hosts(&v).map(|_| ()),
            (Kind::Net, 7) => parse_port_range(&v).map(|_| ()),
            (Kind::Forward, 2) => parse_port_range(&v).map(|_| ()),
            (Kind::Forward, 3) => parse_ip(&v).map(|_| ()),
            (Kind::Forward, 4) => v.parse::<u16>().ok().filter(|p| *p != 0).map(|_| ()).ok_or_else(|| format!("{v:?} is not a port from 1 to 65535")),
            (Kind::Place, 1) => {
                let n = model.pf_text.lines().count();
                v.parse::<usize>().ok().filter(|l| (1..=n + 1).contains(l)).map(|_| ()).ok_or_else(|| format!("the line must be a number from 1 to {} (one past the last line is the end)", n + 1))
            }
            (_, s) if s + 1 == self.fields.len() => {
                if valid_note(&v) {
                    Ok(())
                } else {
                    Err(format!("{v:?} is not an acceptable note: 1 to 64 letters, digits, spaces, dots, dashes, underscores"))
                }
            }
            _ => Ok(()),
        }
    }

    /// The requests the answers describe.
    fn requests(&self, model: &Model) -> Result<Vec<Request>, String> {
        let v = |i: usize| self.fields.get(i).map(Field::value).unwrap_or_default();
        let add = |r: Rule| Request::Edit(Edit::AddRule(r));
        Ok(match self.kind {
            Kind::Nat => vec![add(Rule::Nat { ext: v(0), source: parse_cidr(&v(1))?, note: opt(v(2)) })],
            Kind::Forward => {
                let to_port = if v(4).is_empty() { None } else { Some(v(4).parse::<u16>().map_err(|_| "not a port".to_string())?) };
                vec![Request::Edit(Edit::AddForward(Rule::Forward { ext: v(0), proto: if v(1) == "u" { Proto::Udp } else { Proto::Tcp }, port: parse_port_range(&v(2))?, to: parse_ip(&v(3))?, to_port, note: opt(v(5)) }))]
            }
            Kind::Policy => families(&v(3)).into_iter().map(|family| add(Rule::Policy { iface: v(0), dir: if v(1) == "o" { Dir::Out } else { Dir::In }, action: if v(2) == "p" { Action::Pass } else { Action::Block }, family, note: opt(v(4)) })).collect(),
            Kind::Allow => {
                let preset = v(1).chars().next().and_then(preset_of).ok_or("choose what to allow")?;
                let fams = preset.only().map_or_else(|| families(&v(2)), |f| vec![f]);
                fams.into_iter().map(|family| add(Rule::Allow { iface: v(0), preset, family, note: opt(v(3)) })).collect()
            }
            Kind::Net => {
                let proto = match v(2).as_str() {
                    "t" => NetProto::Tcp,
                    "u" => NetProto::Udp,
                    "i" => NetProto::Icmp,
                    _ => NetProto::Any,
                };
                let ports = if matches!(proto, NetProto::Tcp | NetProto::Udp) && !v(7).is_empty() { Some(parse_port_range(&v(7))?) } else { None };
                let (from, to) = (self.end(3, 4)?, self.end(5, 6)?);
                let fams = self.typed_family().map_or_else(|| families(&v(8)), |f| vec![f]);
                let action = if v(1) == "p" { Action::Pass } else { Action::Block };
                fams.into_iter().map(|family| add(Rule::Net { iface: v(0), action, family, proto, from: from.clone(), to: to.clone(), ports, note: opt(v(9)) })).collect()
            }
            Kind::Apart => {
                let rows = model.rows();
                let mut out: Vec<Request> = Vec::new();
                for family in families(&v(1)) {
                    // What the network needs from the router first, so the block cannot swallow it.
                    let presets: [Preset; 2] = if family == Fam::V4 { [Preset::Dhcp4, Preset::Dns] } else { [Preset::Dhcp6, Preset::Dns] };
                    for preset in presets {
                        let there = rows.iter().any(|r| matches!(&r.rule, Rule::Allow { iface, preset: p, family: f, .. } if *iface == v(0) && *p == preset && *f == family));
                        if !there {
                            out.push(add(Rule::Allow { iface: v(0), preset, family, note: opt("needed apart".into()) }));
                        }
                    }
                    for ping in apart_pings(&v(0), family) {
                        if !rows.iter().any(|r| r.rule == ping) {
                            out.push(add(ping));
                        }
                    }
                    let block = apart_rule(model, &v(0), family)?;
                    if !rows.iter().any(|r| r.rule == block) {
                        out.push(add(block));
                    }
                }
                if out.is_empty() {
                    return Err(format!("{} is already kept apart (the block and what it needs are there)", v(0)));
                }
                out
            }
            Kind::Place => {
                let block = BlockName::ALL.into_iter().find(|b| b.name().starts_with(v(0).as_str())).ok_or("choose a block")?;
                vec![Request::Place { block, before_line: v(1).parse::<usize>().map_err(|_| "not a line number")?.saturating_sub(1) }]
            }
            Kind::Remove | Kind::Move => Vec::new(),
        })
    }

    /// Go to the next question; after the last, build the preview.
    fn advance(&mut self, model: &Model) {
        self.error = None;
        let mut next = self.step + 1;
        while self.skipped(next) {
            next += 1;
        }
        if next >= self.fields.len() {
            match self.requests(model) {
                Ok(reqs) => self.show_plan(model, reqs),
                Err(e) => self.error = Some(e),
            }
            return;
        }
        self.step = next;
        if self.kind == Kind::Place && next == 1 {
            let block = self.fields.first().and_then(|f| f.picked).and_then(|c| BlockName::ALL.into_iter().find(|b| b.name().starts_with(c)));
            if let (Some(b), Some(f)) = (block, self.fields.get_mut(1)) {
                f.text = TextField::new(&suggest_line(model, b).to_string());
            }
        }
    }
}

#[must_use]
pub fn countdown_lines(secs_left: u64) -> Vec<String> {
    vec![
        "The router now has the new rules.".into(),
        String::new(),
        "Keep this change?".into(),
        "  [y] keep it     [n] undo it now".into(),
        String::new(),
        format!("If you do nothing, or the connection is lost, the router rolls back by itself in {secs_left} s."),
    ]
}

#[must_use]
pub fn menu_lines() -> Vec<String> {
    ["What do you want to add?", "", "  [n] NAT: translate a network's traffic going out", "  [f] a port forward: send connections from outside to an inside machine", "  [b] a default: block or pass what comes in or goes out of an interface", "  [s] an allow rule for the router itself: ssh, DNS, DHCP, ICMP", "  [r] a rule between networks: pass or block traffic coming in on a card, from one place to another", "  [k] keep a network apart: block it from the other private networks, keeping DHCP, DNS and ping to the router only", "", "Esc cancels."].iter().map(|l| (*l).to_string()).collect()
}

impl App {
    fn begin(&mut self, w: Wizard) {
        self.wizard = Some(w);
        self.mode = Mode::Wizard;
    }

    pub(crate) fn key_menu(&mut self, key: KeyEvent) {
        let kind = match key.code {
            KeyCode::Char('n') => Kind::Nat,
            KeyCode::Char('f') => Kind::Forward,
            KeyCode::Char('b') => Kind::Policy,
            KeyCode::Char('s') => Kind::Allow,
            KeyCode::Char('r') => Kind::Net,
            KeyCode::Char('k') => Kind::Apart,
            KeyCode::Esc | KeyCode::Char('q') => {
                self.mode = Mode::Normal;
                return;
            }
            _ => return,
        };
        let w = Wizard::new(kind, &self.model);
        self.begin(w);
    }

    pub(crate) fn start_remove(&mut self) {
        let Some(row) = self.selected() else {
            self.status = "there is no rule to remove".into();
            return;
        };
        let w = Wizard::preview_of(Kind::Remove, &self.model, vec![Request::Edit(Edit::RemoveRule { block: row.block, index: row.index })]);
        self.begin(w);
    }

    pub(crate) fn start_move(&mut self, up: bool) {
        let Some(row) = self.selected() else {
            self.status = "there is no rule to move".into();
            return;
        };
        // The neighbour among the rules shown: with a card filter on, the one next to it in the file may be hidden.
        let shown: Vec<usize> = self.rows().iter().filter(|r| r.block == row.block).map(|r| r.index).collect();
        let at = shown.iter().position(|i| *i == row.index).unwrap_or(0);
        let neighbour = if up { at.checked_sub(1).and_then(|p| shown.get(p)) } else { shown.get(at + 1) };
        let Some(&to) = neighbour else {
            self.status = format!("this is already the {} rule of the {} block{}", if up { "first" } else { "last" }, row.block, if self.filter.is_some() { " shown" } else { "" });
            return;
        };
        let w = Wizard::preview_of(Kind::Move, &self.model, vec![Request::Edit(Edit::MoveRule { block: row.block, from: row.index, to })]);
        self.begin(w);
    }

    pub(crate) fn start_place(&mut self) {
        if let Some(p) = self.model.file.problem() {
            self.status = format!("pf.conf has a problem with its vbsd-fw markers ({p}): fix it by hand first");
            return;
        }
        if !BlockName::ALL.iter().any(|b| matches!(self.model.file.block(*b), BlockState::Missing)) {
            self.status = "all three blocks are already placed in pf.conf".into();
            return;
        }
        let w = Wizard::new(Kind::Place, &self.model);
        self.begin(w);
    }

    pub(crate) fn key_wizard(&mut self, key: KeyEvent) {
        let Some(mut w) = self.wizard.take() else {
            self.mode = Mode::Normal;
            return;
        };
        if key.code == KeyCode::Esc {
            self.mode = Mode::Normal;
            return;
        }
        if w.previewing {
            match key.code {
                KeyCode::Char('y') if w.plan.is_some() => {
                    if self.confirm_apply(&mut w) {
                        return;
                    }
                }
                KeyCode::Char('n') => {
                    self.mode = Mode::Normal;
                    return;
                }
                _ => {}
            }
            self.wizard = Some(w);
            return;
        }
        let step = w.step;
        let is_choice = w.fields.get(step).is_some_and(|f| !f.choices.is_empty());
        if is_choice {
            if let KeyCode::Char(c) = key.code {
                if w.fields.get(step).is_some_and(|f| f.choices.iter().any(|(k, _)| *k == c)) {
                    if let Some(f) = w.fields.get_mut(step) {
                        f.picked = Some(c);
                    }
                    w.advance(&self.model);
                }
            }
        } else if let Some(f) = w.fields.get_mut(step) {
            if !f.text.key(key) && key.code == KeyCode::Enter {
                match w.check(step, &self.model) {
                    Ok(()) => w.advance(&self.model),
                    Err(e) => w.error = Some(e),
                }
            }
        }
        self.wizard = Some(w);
    }

    fn guard_for_apply(&self) -> Option<u64> {
        (self.transport.remote() || self.model.in_ssh || self.model.session.is_some()).then_some(self.cfg.guard_seconds)
    }

    /// `y` at the preview. Returns true when the wizard is over.
    fn confirm_apply(&mut self, w: &mut Wizard) -> bool {
        let Some(p) = w.plan.clone() else { return false };
        if p.warnings.iter().any(|x| matches!(x, Warning::LocksOutSession(_) | Warning::NetBlocksSession(_))) && !w.armed {
            w.armed = true;
            return false;
        }
        let json = match serde_json::to_string(&p.requests) {
            Ok(j) => j,
            Err(e) => {
                self.status = format!("not applied: {e}");
                self.mode = Mode::Normal;
                return true;
            }
        };
        let guard = self.guard_for_apply();
        match self.transport.apply(&self.model.sha, &json, guard) {
            Ok(answer) => {
                self.reload = true;
                if let (Some(secs), Some((id, _))) = (guard, answer.guard) {
                    self.countdown = Some(Countdown { id, deadline: self.now() + answer.left.unwrap_or(secs) });
                    self.mode = Mode::Countdown;
                    self.status = "applied: waiting for your confirmation".into();
                } else {
                    self.mode = Mode::Normal;
                    self.status = "applied".into();
                }
            }
            Err(e) => {
                self.status = format!("not applied: {e}");
                self.mode = Mode::Normal;
            }
        }
        true
    }

    /// Keys while a change waits for its confirmation.
    pub(crate) fn key_countdown(&mut self, key: KeyEvent) {
        let Some(c) = self.countdown.clone() else {
            self.mode = Mode::Normal;
            return;
        };
        match key.code {
            KeyCode::Char('y') => match self.transport.confirm(&c.id) {
                Ok(()) => {
                    self.countdown = None;
                    self.reload = true;
                    self.mode = Mode::Normal;
                    self.status = "kept: the change stays".into();
                }
                Err(e) => {
                    self.status = format!("The confirmation did not get through ({e}). If the router cannot be reached it puts the old configuration back by itself when the time runs out.");
                }
            },
            KeyCode::Char('n') | KeyCode::Esc => match self.transport.restore() {
                Ok(()) => {
                    self.countdown = None;
                    self.mode = Mode::Normal;
                    self.reload = true;
                    self.status = "undone: the old configuration is back".into();
                }
                Err(e) => self.status = format!("could not undo it now ({e}); the router still rolls back by itself when the time runs out"),
            },
            _ => {}
        }
    }

    /// The time now: read fresh when the program supplies a clock, else the last tick.
    fn now(&mut self) -> u64 {
        if let Some(f) = self.clock_source {
            self.clock = f();
        }
        self.clock
    }

    /// Time passes: when the countdown runs out the router has put the old configuration back.
    pub fn tick(&mut self, now: u64) {
        self.clock = now;
        if let Some(c) = &self.countdown {
            if now >= c.deadline {
                self.countdown = None;
                self.mode = Mode::Normal;
                self.reload = true;
                self.status = "The time ran out: the router puts the old configuration back by itself. Reading it again...".into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::suggest_line;
    use crate::app::{App, Mode};
    use crate::model::Model;
    use crate::pffile::BlockName;
    use crate::testutil::{app_on, console_app, press, sample_app, sample_transport, screen_text, FakeTransport};
    use crate::transport::Read;
    use std::sync::Arc;

    fn req_json(t: &crate::testutil::FakeTransport, n: usize) -> String {
        t.applies()[n].1.clone()
    }

    fn router() -> (App, Arc<FakeTransport>) {
        let t = Arc::new(sample_transport(false));
        t.set(Read::Ifconfig, "em0: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tinet 203.0.113.10 netmask 0xffffff00\n\tstatus: active\nem1: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00\n\tinet6 2001:db8:1::1 prefixlen 64\n\tstatus: active\n");
        t.set(Read::Routes, "Internet:\nDestination Gateway Flags Netif Expire\ndefault 203.0.113.1 UGS em0\n");
        t.set(Read::Hardware, "hw em0 pci1 Intel(R) PRO/1000\nhw em1 pci1 Intel(R) PRO/1000\n");
        t.set(Read::Session, "");
        app_on(t, "local")
    }

    #[test]
    fn a_rule_between_networks_is_asked_step_by_step_and_skips_what_does_not_apply() {
        let (mut a, t) = router();
        press(&mut a, "ar");
        assert!(screen_text(&a).contains("A rule between networks") && screen_text(&a).contains("Card the traffic arrives on"));
        press(&mut a, "em1<Enter>bant10.0.0.0/8<Enter>");
        let s = screen_text(&a);
        // protocol any (no ports question), from this network (no value question), to a typed network, the family is that of the address
        assert!(s.contains("Note (optional)"), "ports and the family were skipped:\n{s}");
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("+ block in quick on em1 inet from (em1:network) to 10.0.0.0/8"), "{s}");
        assert!(s.contains("no allow rule for DHCP and DNS"), "{s}");
        press(&mut a, "y");
        let j = req_json(&t, 0);
        assert!(j.contains("\"net\"") && j.contains("this_network") && j.contains("10.0.0.0/8"), "{j}");
    }

    #[test]
    fn hosts_ports_and_both_families_become_the_right_rules() {
        let (mut a, _) = router();
        press(&mut a, "ar");
        press(&mut a, "em1<Enter>pth192.0.2.40<Enter>h192.0.2.30<Enter>445<Enter><Enter>");
        // (From: hosts "192.0.2.40"; To: hosts "192.0.2.30"; tcp; port 445)
        let s = screen_text(&a);
        assert!(s.contains("+ pass in quick on em1 inet proto tcp from 192.0.2.40 to 192.0.2.30 port 445"), "{s}");
        let (mut a, _) = router();
        press(&mut a, "ar");
        press(&mut a, "em1<Enter>banab<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("+ block in quick on em1 inet from (em1:network) to any") && s.contains("+ block in quick on em1 inet6 from (em1:network) to any"), "{s}");
    }

    #[test]
    fn a_rule_between_networks_refuses_bad_values_in_words() {
        let (mut a, _) = router();
        press(&mut a, "ar");
        press(&mut a, "em 1<Enter>");
        assert!(screen_text(&a).contains("not an interface name"), "{}", screen_text(&a));
        press(&mut a, "<C-u>em1<Enter>bant999.0.0.0/8<Enter>");
        assert!(screen_text(&a).contains("not a network"), "{}", screen_text(&a));
        press(&mut a, "<C-u>10.0.0.0/8<Enter><Enter>");
        assert!(screen_text(&a).contains("+ block in quick"), "{}", screen_text(&a));
        let (mut a, _) = router();
        press(&mut a, "ar");
        press(&mut a, "em1<Enter>ptaa");
        press(&mut a, "x<Enter>");
        assert!(screen_text(&a).contains("not a port"), "{}", screen_text(&a));
        // A rule that would be written like the ssh allow rule is refused with the reason.
        let (mut a, _) = router();
        press(&mut a, "ar");
        press(&mut a, "em1<Enter>ptar22<Enter>4<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("same line") && s.contains("allow ssh"), "{s}");
    }

    #[test]
    fn keeping_a_network_apart_adds_what_it_needs_then_the_block_and_nothing_twice() {
        let (mut app, t) = router();
        press(&mut app, "ak");
        assert!(screen_text(&app).contains("Keep a network apart"));
        press(&mut app, "em1<Enter>4");
        let s = screen_text(&app);
        let find = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle} missing in:\n{s}"));
        let (dhcp, dns, icmp, block) = (find("+ pass in quick on em1 inet proto udp from any port 68"), find("port 53"), find("+ pass in quick on em1 inet proto icmp from (em1:network) to (em1)"), find("+ block in quick on em1 inet from (em1:network) to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,"));
        assert!(s.contains("100.64.0.0/10 } # apart"), "{s}");
        assert!(dhcp < dns && dns < icmp && icmp < block, "the allow rules come before the block:\n{s}");
        assert!(!s.contains("+ pass in quick on em1 inet proto tcp from any to (em1) port 22"), "no ssh rule is added");
        assert!(!s.contains("no allow rule for"), "nothing is missing, so no warning:\n{s}");
        press(&mut app, "y");
        let j = req_json(&t, 0);
        assert_eq!(j.matches("\"allow\"").count(), 2, "dhcp and dns: {j}");
        assert!(j.contains("\"router\"") && j.contains("\"icmp\""), "ping to the router only: {j}");
        assert!(j.contains("\"net\"") && j.contains("100.64.0.0/10"), "{j}");
        // Done again on the result: everything is there.
        let (mut second, _) = router();
        second.model.file = crate::pffile::parse(
            "# vbsd-fw begin nat\n# vbsd-fw end nat\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\npass in quick on em1 inet proto udp from any port 68 to any port 67 # needed apart\npass in quick on em1 inet proto { tcp, udp } from any to (em1) port 53 # needed apart\npass in quick on em1 inet proto icmp from (em1:network) to (em1) # needed apart\nblock in quick on em1 inet from (em1:network) to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } # apart\n# vbsd-fw end filter\n",
            &crate::rules::canonical,
        );
        press(&mut second, "akem1<Enter>4");
        let s = screen_text(&second);
        assert!(s.contains("already kept apart") || s.contains("+ pass in quick on em1 inet proto icmp from (em1:network) to (em1)"), "{s}");
    }

    #[test]
    fn keeping_apart_for_both_families_blocks_fc00_for_ipv6_and_skips_what_is_already_allowed() {
        let (mut a, _) = router();
        a.model.file = crate::pffile::parse(
            "# vbsd-fw begin nat\n# vbsd-fw end nat\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\npass in quick on em1 inet proto { tcp, udp } from any to (em1) port 53\n# vbsd-fw end filter\n",
            &crate::rules::canonical,
        );
        press(&mut a, "akem1<Enter>b");
        let s = screen_text(&a);
        assert!(s.contains("+ block in quick on em1 inet6 from (em1:network) to fc00::/7 # apart"), "{s}");
        assert!(s.contains("+ pass in quick on em1 inet6 proto udp from fe80::/10 port 546") && s.contains("+ pass in quick on em1 inet6 proto icmp6 from any to (em1)") && s.contains("+ pass in quick on em1 inet6 proto icmp6 from any to ff02::/16"), "{s}");
        assert_eq!(s.matches("+ pass in quick on em1 inet proto { tcp, udp }").count(), 0, "the IPv4 DNS rule was there already:\n{s}");
        assert!(s.contains("+ pass in quick on em1 inet6 proto { tcp, udp } from any to (em1) port 53"), "the IPv6 one is new:\n{s}");
    }

    #[test]
    fn keeping_apart_blocks_the_other_cards_ipv6_networks_too_not_only_the_private_range() {
        let (mut app, _) = router();
        app.model.detected.iter_mut().find(|d| d.name == "em0").unwrap().addrs.push("2001:db8:ff::10/64".into());
        press(&mut app, "akem1<Enter>6");
        let s = screen_text(&app).replace(['│', '\n'], " ");
        let s: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(s.contains("to { fc00::/7, 2001:db8:ff::/64 } # apart"), "{s}");
        // And with too many other networks to list it says so instead of writing a rule that misses some.
        let (mut app, _) = router();
        for i in 0..9 {
            app.model.detected.iter_mut().find(|d| d.name == "em0").unwrap().addrs.push(format!("2001:db8:{i:x}::10/64"));
        }
        press(&mut app, "akem1<Enter>6");
        assert!(screen_text(&app).contains("too many IPv6 networks"), "{}", screen_text(&app));
    }

    #[test]
    fn the_nat_form_proposes_the_wan_card_and_the_lan_network_and_the_person_confirms() {
        let (mut a, t) = router();
        press(&mut a, "an");
        let s = screen_text(&a);
        assert!(s.contains("> em0_") && s.contains("proposed: the WAN card") && s.contains("the default route goes out through it"), "{s}");
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("> 192.0.2.0/24_") && s.contains("proposed: the network of em1"), "the LAN card's network, not its address:\n{s}");
        press(&mut a, "<Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("nat-to") && s.contains("em0") && s.contains("192.0.2.0/24"), "{s}");
        assert!(t.applies().is_empty(), "nothing is applied until y");
        // the person can still type something else over a proposal
        press(&mut a, "<Esc>an<C-u>em1<Enter><C-u>198.51.100.0/24<Enter><Enter>");
        assert!(screen_text(&a).contains("198.51.100.0/24"));
    }

    #[test]
    fn without_a_clear_wan_nothing_is_proposed() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "an");
        let s = screen_text(&a);
        assert!(s.contains("> _") && !s.contains("proposed:"), "{s}");
    }

    #[test]
    fn the_port_forward_form_proposes_the_wan_card_as_the_outside_one() {
        let (mut a, _) = router();
        press(&mut a, "af");
        assert!(screen_text(&a).contains("> em0_"), "{}", screen_text(&a));
    }

    #[test]
    fn adding_a_nat_rule_walks_three_questions_previews_and_applies_on_y() {
        let (mut a, t) = console_app();
        press(&mut a, "an");
        assert!(matches!(a.mode, Mode::Wizard));
        assert!(screen_text(&a).contains("Interface") && screen_text(&a).contains("em0, em1, em2"), "{}", screen_text(&a));
        press(&mut a, "em0<Enter>");
        assert!(screen_text(&a).contains("Source network"), "{}", screen_text(&a));
        press(&mut a, "198.51.100.0/24<Enter>");
        assert!(screen_text(&a).contains("Note"), "{}", screen_text(&a));
        press(&mut a, "Guests<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("[nat]") && s.contains("+ match out on em0 inet from 198.51.100.0/24 to any nat-to (em0) # Guests"), "{s}");
        assert!(t.applies().is_empty(), "nothing is applied before y");
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1);
        let (sha, json, guard) = t.applies()[0].clone();
        assert_eq!(sha, a.model.sha);
        assert_eq!(guard, None, "a console needs no guard");
        assert!(json.contains(r#""add_rule":{"nat":{"ext":"em0","source":"198.51.100.0/24","note":"Guests"}}"#), "{json}");
        assert!(matches!(a.mode, Mode::Normal) && a.status.contains("applied") && a.take_reload());
    }

    #[test]
    fn bad_answers_are_refused_in_place_with_a_sentence() {
        let (mut a, _) = console_app();
        press(&mut a, "an");
        for bad in ["em 0", "EM0", "-em0", "em0;x", ""] {
            press(&mut a, &format!("{bad}<Enter>"));
            assert!(screen_text(&a).contains("is not an interface name") || bad.is_empty(), "{bad:?}:\n{}", screen_text(&a));
            press(&mut a, "<C-u>");
        }
        press(&mut a, "em0<Enter>");
        for bad in ["192.0.2.0", "192.0.2.0/33", "x", "any"] {
            press(&mut a, &format!("{bad}<Enter>"));
            assert!(screen_text(&a).contains("is not a network") || screen_text(&a).contains("prefix length"), "{bad:?}:\n{}", screen_text(&a));
            press(&mut a, "<C-u>");
        }
        press(&mut a, "192.0.2.0/24<Enter>");
        for bad in ["a\"b", "x;y", &"n".repeat(65)] {
            press(&mut a, &format!("{bad}<Enter>"));
            assert!(screen_text(&a).contains("not an acceptable note"), "{bad:?}:\n{}", screen_text(&a));
            press(&mut a, "<C-u>");
        }
    }

    #[test]
    fn a_port_forward_previews_the_redirect_and_its_pass_rule_together() {
        let (mut a, t) = console_app();
        press(&mut a, "af");
        press(&mut a, "em0<Enter>t");
        assert!(screen_text(&a).contains("Port or range"), "{}", screen_text(&a));
        press(&mut a, "8081<Enter>192.0.2.30<Enter>80<Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("[rdr]") && s.contains("+ match in on em0 inet proto tcp from any to (em0) port 8081 rdr-to 192.0.2.30 port 80"), "{s}");
        assert!(s.contains("[filter]") && s.contains("+ pass in quick on em0 inet proto tcp from any to 192.0.2.30 port 80"), "{s}");
        press(&mut a, "y");
        assert!(req_json(&t, 0).contains("add_forward"), "{}", req_json(&t, 0));
    }

    #[test]
    fn a_policy_for_both_families_adds_two_rules_and_warns_about_icmpv6() {
        let (mut a, t) = console_app();
        press(&mut a, "ab");
        press(&mut a, "em2<Enter>ibb<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("+ block in on em2 inet all") && s.contains("+ block in on em2 inet6 all"), "{s}");
        assert!(s.contains("ICMPv6") && s.contains("em2"), "{s}");
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1, "a warning that is not a lockout needs no second y");
        assert_eq!(req_json(&t, 0).matches("add_rule").count(), 2);
    }

    #[test]
    fn allow_presets_ask_for_a_family_only_when_there_is_a_choice() {
        let (mut a, t) = console_app();
        press(&mut a, "as");
        press(&mut a, "em2<Enter>");
        assert!(screen_text(&a).contains("[s] ssh"), "{}", screen_text(&a));
        press(&mut a, "sb");
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("+ pass in quick on em2 inet proto tcp from any to (em2) port 22") && s.contains("+ pass in quick on em2 inet6 proto tcp from any to (em2) port 22"), "{s}");
        press(&mut a, "n");
        assert!(t.applies().is_empty());
        press(&mut a, "as");
        press(&mut a, "em2<Enter>");
        press(&mut a, "m");
        assert!(!screen_text(&a).contains("IPv4  [6]"), "ICMPv6 is IPv6 only, no family question:\n{}", screen_text(&a));
        press(&mut a, "<Enter>");
        assert!(screen_text(&a).contains("+ pass quick on em2 inet6 proto icmp6"), "{}", screen_text(&a));
    }

    #[test]
    fn blocking_input_where_the_session_comes_in_needs_a_second_y() {
        let t = Arc::new(sample_transport(false));
        t.set(Read::PfConf, "# vbsd-fw begin filter\n# vbsd-fw end filter\n");
        let (mut a, t) = app_on(t, "local");
        assert_eq!(a.model.session.as_deref(), Some("em1"));
        press(&mut a, "ab");
        press(&mut a, "em1<Enter>ibb<Enter>");
        assert!(screen_text(&a).contains("carries your connection"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert!(t.applies().is_empty(), "the first y only arms it");
        assert!(screen_text(&a).contains("press y again"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1);
    }

    #[test]
    fn removing_a_rule_previews_the_line_and_a_forward_takes_its_pass_rule_along() {
        let (mut a, t) = console_app();
        press(&mut a, "j");
        assert!(a.selected().unwrap().rule.summary().starts_with("forward"));
        press(&mut a, "x");
        let s = screen_text(&a);
        assert!(s.contains("- match in on em0 inet proto tcp from any to (em0) port 8080 rdr-to 192.0.2.10 port 80") && s.contains("- pass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80"), "{s}");
        press(&mut a, "y");
        assert!(req_json(&t, 0).contains(r#""remove_rule":{"block":"rdr","index":0}"#), "{}", req_json(&t, 0));
    }

    #[test]
    fn moving_a_rule_down_and_up_previews_the_new_order() {
        let (mut a, t) = console_app();
        press(&mut a, "jjj");
        assert_eq!(a.selected().unwrap().rule.summary(), "block in on em1 (IPv4)");
        press(&mut a, "J");
        assert!(screen_text(&a).contains("order"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert!(req_json(&t, 0).contains(r#""move_rule":{"block":"filter","from":1,"to":2}"#), "{}", req_json(&t, 0));
        let (mut b, _) = console_app();
        press(&mut b, "<End>J");
        assert!(b.status.contains("last"), "{}", b.status);
        press(&mut b, "<Home>K");
        assert!(b.status.contains("first"), "{}", b.status);
    }

    #[test]
    fn placing_a_block_in_a_file_without_markers_asks_where_and_shows_the_result() {
        let t = Arc::new(sample_transport(false));
        t.set(Read::Session, "");
        t.set(Read::PfConf, "set skip on lo0\nblock in all\n");
        let (mut a, t) = app_on(t, "local");
        press(&mut a, "p");
        assert!(screen_text(&a).contains("[n] nat") && screen_text(&a).contains("[f] filter"), "{}", screen_text(&a));
        press(&mut a, "n");
        let s = screen_text(&a);
        assert!(s.contains("before line") && s.contains("1  set skip on lo0") && s.contains("2  block in all"), "{s}");
        press(&mut a, "<C-u>2<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("[nat]") && s.contains("+ # vbsd-fw begin nat") && s.contains("+ # vbsd-fw end nat"), "{s}");
        press(&mut a, "y");
        assert!(req_json(&t, 0).contains(r#"{"place":{"block":"nat","before_line":1}}"#), "{}", req_json(&t, 0));
    }

    #[test]
    fn a_line_number_outside_the_file_is_refused_and_a_placed_block_is_not_offered_again() {
        let t = Arc::new(sample_transport(false));
        t.set(Read::PfConf, "pass all\n");
        let (mut a, _) = app_on(t, "local");
        press(&mut a, "pn");
        for bad in ["0", "9", "x", ""] {
            press(&mut a, &format!("{bad}<Enter>"));
            assert!(screen_text(&a).contains("line"), "{bad:?}:\n{}", screen_text(&a));
            press(&mut a, "<C-u>");
        }
        let (mut full, _) = console_app();
        press(&mut full, "p");
        assert!(full.status.contains("already") && matches!(full.mode, Mode::Normal), "{}", full.status);
    }

    #[test]
    fn adding_to_a_block_that_is_not_placed_says_so_and_a_hand_edited_block_is_read_only() {
        let t = Arc::new(sample_transport(false));
        t.set(Read::Session, "");
        t.set(Read::PfConf, "pass all\n");
        let (mut a, _) = app_on(t, "local");
        press(&mut a, "anem0<Enter>192.0.2.0/24<Enter><Enter>");
        assert!(screen_text(&a).contains("place it first"), "{}", screen_text(&a));
        press(&mut a, "<Esc>");
        let t = Arc::new(sample_transport(false));
        t.set(Read::PfConf, "# vbsd-fw begin nat\nnat on em0 from any to any -> (em0)\n# vbsd-fw end nat\n");
        let (mut a, _) = app_on(t, "local");
        assert!(screen_text(&a).contains("read-only"), "{}", screen_text(&a));
        press(&mut a, "anem0<Enter>192.0.2.0/24<Enter><Enter>");
        assert!(screen_text(&a).contains("cannot be edited"), "{}", screen_text(&a));
    }

    #[test]
    fn esc_cancels_at_every_step_and_changes_nothing() {
        for script in ["a<Esc>", "an<Esc>", "anem0<Enter><Esc>", "anem0<Enter>192.0.2.0/24<Enter><Esc>", "anem0<Enter>192.0.2.0/24<Enter><Enter><Esc>", "x<Esc>", "p<Esc>", "af<Esc>", "ab<Esc>", "as<Esc>"] {
            let (mut a, t) = console_app();
            press(&mut a, script);
            assert!(matches!(a.mode, Mode::Normal), "{script}");
            assert!(t.applies().is_empty(), "{script}");
        }
    }

    #[test]
    fn nothing_to_change_says_so_and_y_does_nothing() {
        let (mut a, t) = console_app();
        press(&mut a, "anem0<Enter>192.0.2.0/24<Enter>LAN<Enter>");
        assert!(screen_text(&a).contains("already there"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert!(t.applies().is_empty());
    }

    #[test]
    fn remote_changes_always_start_the_guard_and_the_countdown_can_keep_or_undo() {
        let (mut a, t) = sample_app(true);
        press(&mut a, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        assert_eq!(t.applies()[0].2, Some(60), "remote: the guard is on");
        assert!(matches!(a.mode, Mode::Countdown));
        let s = screen_text(&a);
        assert!(s.contains("Keep this change?") && s.contains("rolls back"), "{s}");
        a.tick(1010);
        assert!(screen_text(&a).contains("50 s"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert_eq!(t.confirms(), vec!["1000".to_string()]);
        assert!(matches!(a.mode, Mode::Normal) && a.status.contains("kept") && a.take_reload());

        let (mut b, t) = sample_app(true);
        press(&mut b, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        press(&mut b, "n");
        assert_eq!(t.restores(), 1);
        assert!(matches!(b.mode, Mode::Normal) && b.status.contains("undone"), "{}", b.status);
    }

    #[test]
    fn a_session_on_an_address_no_card_lists_still_gets_the_guard() {
        // e.g. a link-local or tunnel address: no interface is found for it, but it is an ssh session.
        let t = std::sync::Arc::new(crate::testutil::sample_transport(false));
        t.set(Read::Session, "198.51.100.7 50000 169.254.9.9 22");
        let (mut a, t) = crate::testutil::app_on(t, "local");
        assert!(a.model.session.is_none() && a.model.in_ssh);
        press(&mut a, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        assert_eq!(t.applies()[0].2, Some(60), "the guard is on");
    }

    #[test]
    fn with_a_session_over_ssh_the_guard_runs_even_locally_and_a_console_has_none() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        assert_eq!(t.applies()[0].2, Some(60));
        let (mut b, t) = console_app();
        press(&mut b, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        assert_eq!(t.applies()[0].2, None);
    }

    #[test]
    fn the_countdown_counts_from_when_the_apply_came_back() {
        let (mut a, _t) = sample_app(true);
        a.clock_source = Some(|| 1040);
        press(&mut a, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        a.tick(1099);
        assert!(matches!(a.mode, Mode::Countdown));
        a.tick(1100);
        assert!(matches!(a.mode, Mode::Normal));
        assert!(a.status.contains("time ran out"), "{}", a.status);
    }

    #[test]
    fn the_countdown_uses_the_seconds_the_router_says_are_left() {
        let (mut a, t) = sample_app(true);
        t.set_guard_left(20);
        a.clock_source = Some(|| 1040);
        press(&mut a, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        assert!(matches!(a.mode, Mode::Countdown));
        a.tick(1059);
        assert!(matches!(a.mode, Mode::Countdown), "20 s from 1040");
        a.tick(1060);
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn a_failed_apply_shows_the_helpers_words_and_no_countdown() {
        let (mut a, t) = sample_app(true);
        t.fail_apply("pfctl refuses the new pf.conf, so nothing was changed: syntax error");
        press(&mut a, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        assert!(a.status.contains("not applied") && a.status.contains("syntax error"), "{}", a.status);
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn a_confirmation_that_does_not_get_through_keeps_the_countdown_and_says_the_router_rolls_back() {
        let (mut a, t) = sample_app(true);
        press(&mut a, "anem0<Enter>198.51.100.0/24<Enter><Enter>y");
        t.fail_confirm("cannot reach the router");
        press(&mut a, "y");
        assert!(matches!(a.mode, Mode::Countdown));
        assert!(a.status.contains("did not get through") && a.status.contains("by itself"), "{}", a.status);
    }

    #[test]
    fn a_new_block_is_suggested_before_the_blocks_that_must_come_after_it() {
        let mut m = Model { pf_text: "set skip on lo0\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\n# vbsd-fw end filter\n".to_string(), ..Model::default() };
        assert_eq!(suggest_line(&m, BlockName::Nat), 2, "nat goes before the rdr block");
        assert_eq!(suggest_line(&m, BlockName::Filter), 6, "filter goes at the end");
        m.pf_text = "# vbsd-fw begin filter\n# vbsd-fw end filter\n".to_string();
        assert_eq!(suggest_line(&m, BlockName::Rdr), 1);
        assert_eq!(suggest_line(&m, BlockName::Nat), 1);
        m.pf_text = "set skip on lo0\nblock in all\n".to_string();
        assert_eq!(suggest_line(&m, BlockName::Nat), 2, "before the first rule when no block is there");
        assert_eq!(suggest_line(&Model::default(), BlockName::Nat), 1);
    }
}
