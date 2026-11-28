//! Edit rules: what a change means for the three blocks, and what to warn about. Pure: nothing here
//! touches the system.

use crate::pffile::{BlockName, BlockState, PfFile};
use crate::rules::{Action, Cidr, Dir, Fam, NetProto, PortRange, Preset, Rule, Where};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The most rules this tool keeps in one file.
pub const MAX_RULES: usize = 200;

/// What the running system says that the warnings need.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Live {
    pub ifaces: Vec<LiveIface>,
    /// `pf_enable="YES"` is in rc.conf.
    pub pf_boot_enabled: bool,
    /// The address the tool's own ssh session comes from, when there is one.
    pub session_ip: Option<std::net::IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveIface {
    pub name: String,
    pub has_v4: bool,
    pub has_v6: bool,
    /// Every address the card has (the router's own).
    pub addrs: Vec<std::net::IpAddr>,
}

/// One thing the person can ask for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Edit {
    AddRule(Rule),
    /// A port forward and the pass rule it needs, together.
    AddForward(Rule),
    RemoveRule { block: BlockName, index: usize },
    MoveRule { block: BlockName, from: usize, to: usize },
}

/// What the helper is asked to do, in order: place a block, or make an edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Place { block: BlockName, before_line: usize },
    Edit(Edit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditError(pub String);

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EditError {}

fn err<T>(m: impl Into<String>) -> Result<T, EditError> {
    Err(EditError(m.into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// Input is blocked on the interface that carries the session and ssh is not allowed there.
    LocksOutSession(String),
    /// IPv6 input is blocked on this interface without allowing ICMPv6.
    Icmp6Dropped(String),
    /// A forward with no pass rule for its target (described as `tcp port 8080 on em0`).
    ForwardWithoutPass(String),
    NatWithoutAddress(String),
    PfNotEnabledAtBoot,
    /// A network rule that blocks on the card carrying the session and may match ssh to the router.
    NetBlocksSession(String),
    /// A network rule that an earlier rule already decides for every packet it would match.
    NetNeverReached(String),
    /// A network that is blocked, on a card with no allow rule for what it needs from the router (what is missing).
    NetNoServices(String, String),
    /// A network rule for a family the card has no address of (card, family word).
    NetNoAddress(String, String),
    /// An allow rule for ICMP that is not limited to the router sits above a block on the same card, so pings
    /// still get past the block (card, family word).
    NetAllowTooWide(String, String),
}

impl Warning {
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Warning::LocksOutSession(i) => format!("{i} carries your connection and this blocks its input without allowing ssh: a new connection would be refused (the automatic rollback covers it)"),
            Warning::Icmp6Dropped(i) => format!("IPv6 input on {i} is blocked without allowing ICMPv6: IPv6 stops working there (neighbour discovery needs it); add the ICMPv6 allow rule"),
            Warning::ForwardWithoutPass(d) => format!("the forward for {d} has no pass rule: the connections are redirected and then blocked"),
            Warning::NatWithoutAddress(i) => format!("{i} has no address of this kind yet: the translation has nothing to use until it gets one"),
            Warning::PfNotEnabledAtBoot => "pf is not enabled at boot (pf_enable is not YES in rc.conf): these rules are not loaded after a restart".into(),
            Warning::NetBlocksSession(i) => format!("{i} carries your connection and this block may match it (ssh to the router): a new connection could be refused (the automatic rollback covers it)"),
            Warning::NetNeverReached(d) => format!("this rule is never reached: an earlier rule already decides everything it would match ({d})"),
            Warning::NetNoServices(i, what) => format!("{i} has a block but no allow rule for {what} on it: the devices there may lose what they need from the router (add the allow rule above the block)"),
            Warning::NetAllowTooWide(i, fam) => format!("{i} has an allow rule for {fam} ICMP that is not limited to the router, and it sits above this block: pings still get through to the other networks (replace it by a rule that allows ping to the router only)"),
            Warning::NetNoAddress(i, fam) => format!("{i} has no {fam} address yet: the rule has nothing to match until it gets one"),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Rules {
    nat: Vec<Rule>,
    rdr: Vec<Rule>,
    filter: Vec<Rule>,
}

impl Rules {
    fn get(&self, b: BlockName) -> &Vec<Rule> {
        match b {
            BlockName::Nat => &self.nat,
            BlockName::Rdr => &self.rdr,
            BlockName::Filter => &self.filter,
        }
    }

    fn get_mut(&mut self, b: BlockName) -> &mut Vec<Rule> {
        match b {
            BlockName::Nat => &mut self.nat,
            BlockName::Rdr => &mut self.rdr,
            BlockName::Filter => &mut self.filter,
        }
    }
}

/// The rules of a block that can be edited.
fn editable(file: &PfFile, b: BlockName) -> Result<Vec<Rule>, EditError> {
    match file.block(b) {
        BlockState::Present(lines) => Ok(lines.iter().filter_map(|l| Rule::from_line(l)).collect()),
        BlockState::Missing => err(format!("the {b} block is not in pf.conf yet: place it first")),
        BlockState::Hand(why) => err(format!("the {b} block cannot be edited: {why}")),
    }
}

/// Every rule the file holds, for the warnings (blocks that cannot be edited count as empty).
fn read_all(file: &PfFile) -> Rules {
    let mut r = Rules::default();
    for b in BlockName::ALL {
        *r.get_mut(b) = editable(file, b).unwrap_or_default();
    }
    r
}

/// The pass rule a forward needs.
#[must_use]
pub fn pass_for(forward: &Rule) -> Option<Rule> {
    match forward {
        Rule::Forward { ext, proto, port, to, to_port, .. } => Some(Rule::ForwardPass { ext: ext.clone(), proto: *proto, to: *to, port: to_port.map_or(*port, |p| PortRange { from: p, to: p }), note: None }),
        _ => None,
    }
}

fn push_new(list: &mut Vec<Rule>, r: Rule) -> Result<(), EditError> {
    if list.contains(&r) {
        return err("that rule is already there");
    }
    list.push(r);
    Ok(())
}

/// Where a new filter rule goes. pf takes the first matching `quick` rule, so the router's own services (allow
/// rules) and forwards must come before the network rules that could catch them, and a new network rule goes after
/// the last of those and before the plain defaults.
fn insert_filter(list: &mut Vec<Rule>, r: Rule) {
    let is_net = |x: &Rule| matches!(x, Rule::Net { .. });
    // An exception (a pass) goes above the blocks of its card, or the block would swallow it.
    if let Rule::Net { action: Action::Pass, iface, family, .. } = &r {
        if let Some(p) = list.iter().position(|x| matches!(x, Rule::Net { action: Action::Block, iface: i, family: f, .. } if i == iface && f == family)) {
            list.insert(p, r);
            return;
        }
    }
    let at = if is_net(&r) {
        list.iter()
            .rposition(|x| matches!(x, Rule::Allow { .. } | Rule::ForwardPass { .. } | Rule::Net { .. }))
            .map(|p| p + 1)
            .or_else(|| list.iter().position(|x| matches!(x, Rule::Policy { .. })))
            .unwrap_or(list.len())
    } else if matches!(r, Rule::Allow { .. } | Rule::ForwardPass { .. }) {
        list.iter().position(is_net).unwrap_or(list.len())
    } else {
        list.len()
    };
    list.insert(at, r);
}

fn cidrs_of(w: &Where) -> Option<Vec<Cidr>> {
    match w {
        Where::Network(c) => Some(vec![*c]),
        Where::Hosts(h) => Some(h.clone()),
        _ => None,
    }
}

/// Does the end `a` take in everything the end `b` does? (`this network` is only known to cover itself.)
fn end_covers(a: &Where, b: &Where) -> bool {
    if a == &Where::Any || a == b {
        return true;
    }
    match (cidrs_of(a), cidrs_of(b)) {
        (Some(wide), Some(narrow)) => narrow.iter().all(|c| wide.iter().any(|w| w.prefix <= c.prefix && crate::packet::in_net(c.addr, w.addr, w.prefix))),
        _ => false,
    }
}

/// Does `a` (earlier) decide everything `b` would match?
fn covers(a: &Rule, b: &Rule) -> bool {
    let (Rule::Net { iface: earlier_card, family: earlier_fam, proto: earlier_pro, from: earlier_from, to: earlier_to, ports: earlier_ports, .. }, Rule::Net { iface: card, family, proto, from, to, ports, .. }) = (a, b) else { return false };
    let ports_cover = match (earlier_ports, ports) {
        (None, _) => true,
        (Some(e), Some(p)) => e.from <= p.from && p.to <= e.to,
        (Some(_), None) => false,
    };
    earlier_card == card && earlier_fam == family && (*earlier_pro == NetProto::Any || earlier_pro == proto) && end_covers(earlier_from, from) && end_covers(earlier_to, to) && ports_cover
}

fn desc_forward(r: &Rule) -> String {
    match r {
        Rule::Forward { ext, proto, port, .. } => format!("{} port {port} on {ext}", if *proto == crate::rules::Proto::Tcp { "tcp" } else { "udp" }),
        _ => String::new(),
    }
}

fn warnings_for(rules: &Rules, live: &Live, session: Option<&str>) -> Vec<Warning> {
    let mut out: Vec<Warning> = Vec::new();
    let mut add = |w: Warning| {
        if !out.contains(&w) {
            out.push(w);
        }
    };
    let allows = |iface: &str, preset: Preset| rules.filter.iter().any(|r| matches!(r, Rule::Allow { iface: i, preset: p, .. } if i == iface && *p == preset));
    for r in &rules.filter {
        if let Rule::Policy { iface, dir: Dir::In, action: Action::Block, family, .. } = r {
            if session == Some(iface.as_str()) && !allows(iface, Preset::Ssh) {
                add(Warning::LocksOutSession(iface.clone()));
            }
            if *family == Fam::V6 && !allows(iface, Preset::Icmp6) {
                add(Warning::Icmp6Dropped(iface.clone()));
            }
        }
    }
    for (i, r) in rules.filter.iter().enumerate() {
        let Rule::Net { iface, action, family, proto, from, to, ports, .. } = r else { continue };
        if rules.filter.iter().take(i).any(|earlier| covers(earlier, r)) {
            add(Warning::NetNeverReached(r.summary()));
        }
        if *action == Action::Block && session == Some(iface.as_str()) {
            let card_addrs: Vec<std::net::IpAddr> = live.ifaces.iter().find(|x| &x.name == iface).map(|x| x.addrs.clone()).unwrap_or_default();
            let holds = |c: &Cidr, ip: std::net::IpAddr| crate::packet::in_net(ip, c.addr, c.prefix);
            // Could the destination be the router itself, on this card?
            let to_router = match to {
                Where::Any | Where::Router | Where::ThisNetwork => true,
                Where::Network(c) => card_addrs.iter().any(|a| holds(c, *a)),
                Where::Hosts(h) => h.iter().any(|c| card_addrs.iter().any(|a| holds(c, *a))),
            };
            // Could the source be the session? (Known precisely when the session's address is.)
            let from_session = match (from, live.session_ip) {
                (Where::Any | Where::ThisNetwork, _) => true,
                (Where::Network(c), Some(ip)) => holds(c, ip),
                (Where::Network(c), None) => card_addrs.iter().any(|a| holds(c, *a)),
                (Where::Hosts(h), Some(ip)) => h.iter().any(|c| holds(c, ip)),
                // `(card)` as a source never is the session, and a list of hosts is unknown without its address.
                (Where::Router, _) | (Where::Hosts(_), None) => false,
            };
            let may_ssh = matches!(proto, NetProto::Any | NetProto::Tcp) && ports.is_none_or(|p| (p.from..=p.to).contains(&22));
            if may_ssh && to_router && from_session && !allows(iface, Preset::Ssh) {
                add(Warning::NetBlocksSession(iface.clone()));
            }
        }
        if *action == Action::Block && matches!(from, Where::Any | Where::ThisNetwork) && *to != Where::Router {
            let wide = if *family == Fam::V4 { Preset::Icmp } else { Preset::Icmp6 };
            if allows(iface, wide) {
                add(Warning::NetAllowTooWide(iface.clone(), if *family == Fam::V4 { "IPv4" } else { "IPv6" }.to_string()));
            }
        }
        if *action == Action::Block && matches!(from, Where::Any | Where::ThisNetwork) {
            let (dhcp, name) = if *family == Fam::V4 { (Preset::Dhcp4, "DHCP") } else { (Preset::Dhcp6, "DHCPv6") };
            let mut missing = Vec::new();
            if !allows(iface, dhcp) {
                missing.push(name);
            }
            if !allows(iface, Preset::Dns) {
                missing.push("DNS");
            }
            if !missing.is_empty() {
                add(Warning::NetNoServices(iface.clone(), missing.join(" and ")));
            }
        }
        let has = live.ifaces.iter().find(|x| &x.name == iface).is_some_and(|x| if *family == Fam::V4 { x.has_v4 } else { x.has_v6 });
        if !has {
            add(Warning::NetNoAddress(iface.clone(), if *family == Fam::V4 { "IPv4" } else { "IPv6" }.to_string()));
        }
    }
    for r in &rules.rdr {
        if let Some(pass) = pass_for(r) {
            if !rules.filter.contains(&pass) {
                add(Warning::ForwardWithoutPass(desc_forward(r)));
            }
        }
    }
    for r in &rules.nat {
        if let Rule::Nat { ext, source, .. } = r {
            let has = live.ifaces.iter().find(|i| &i.name == ext).is_some_and(|i| if source.addr.is_ipv4() { i.has_v4 } else { i.has_v6 });
            if !has {
                add(Warning::NatWithoutAddress(ext.clone()));
            }
        }
    }
    out
}

/// New bodies for some blocks.
pub type Changes = Vec<(BlockName, Vec<String>)>;

/// Turn one edit into new bodies for the blocks it changes (only those), plus the warnings the
/// edit causes.
///
/// # Errors
/// An [`EditError`] saying why the edit makes no sense or cannot be made.
pub fn apply_edit(file: &PfFile, live: &Live, session: Option<&str>, edit: &Edit) -> Result<(Changes, Vec<Warning>), EditError> {
    let before = read_all(file);
    let mut work = before.clone();
    let mut touched: Vec<BlockName> = Vec::new();
    let mut load = |work: &mut Rules, b: BlockName| -> Result<(), EditError> {
        *work.get_mut(b) = editable(file, b)?;
        if !touched.contains(&b) {
            touched.push(b);
        }
        Ok(())
    };
    let mut adds_rules = false;
    match edit {
        Edit::AddRule(r) => {
            r.to_line().map_err(|e| EditError(e.to_string()))?;
            load(&mut work, r.block())?;
            if r.block() == BlockName::Filter {
                if work.filter.contains(r) {
                    return err("that rule is already there");
                }
                insert_filter(&mut work.filter, r.clone());
            } else {
                push_new(work.get_mut(r.block()), r.clone())?;
            }
            adds_rules = true;
        }
        Edit::AddForward(r) => {
            let Some(pass) = pass_for(r) else { return err("that is not a port forward") };
            r.to_line().map_err(|e| EditError(e.to_string()))?;
            load(&mut work, BlockName::Rdr)?;
            load(&mut work, BlockName::Filter)?;
            push_new(&mut work.rdr, r.clone())?;
            if !work.filter.contains(&pass) {
                insert_filter(&mut work.filter, pass);
            }
            adds_rules = true;
        }
        Edit::RemoveRule { block, index } => {
            load(&mut work, *block)?;
            if *index >= work.get(*block).len() {
                return err(format!("there is no rule {} in the {block} block", index + 1));
            }
            let gone = work.get_mut(*block).remove(*index);
            if let Some(pass) = pass_for(&gone) {
                let still_needed = work.rdr.iter().filter_map(pass_for).any(|p| p == pass);
                if !still_needed && editable(file, BlockName::Filter).is_ok() {
                    load(&mut work, BlockName::Filter)?;
                    work.filter.retain(|r| *r != pass);
                }
            }
        }
        Edit::MoveRule { block, from, to } => {
            load(&mut work, *block)?;
            let len = work.get(*block).len();
            if *from >= len || *to >= len {
                return err(format!("the {block} block has {len} rules"));
            }
            let r = work.get_mut(*block).remove(*from);
            work.get_mut(*block).insert(*to, r);
        }
    }
    // The limit counts every block, not only the ones this edit loaded.
    if adds_rules {
        let total: usize = BlockName::ALL.iter().map(|b| if touched.contains(b) { work.get(*b).len() } else { before.get(*b).len() }).sum();
        if total > MAX_RULES {
            return err(format!("pf.conf would hold more than {MAX_RULES} rules written by this tool: remove some first"));
        }
    }
    let mut changes = Vec::new();
    for b in BlockName::ALL {
        if touched.contains(&b) && work.get(b) != before.get(b) {
            let lines: Result<Vec<String>, _> = work.get(b).iter().map(Rule::to_line).collect();
            changes.push((b, lines.map_err(|e| EditError(e.to_string()))?));
        }
    }
    let old = warnings_for(&before, live, session);
    let mut warnings: Vec<Warning> = warnings_for(&work, live, session).into_iter().filter(|w| !old.contains(w)).collect();
    if adds_rules && !live.pf_boot_enabled {
        warnings.push(Warning::PfNotEnabledAtBoot);
    }
    Ok((changes, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pffile::parse;
    use crate::rules::{canonical, parse_cidr, parse_ip, parse_port_range, Action, Dir, Fam, NetProto, Preset, Proto, Where};

    fn file(nat: &[&str], rdr: &[&str], filter: &[&str]) -> PfFile {
        let block = |name: &str, lines: &[&str]| format!("# vbsd-fw begin {name}\n{}# vbsd-fw end {name}\n", lines.iter().fold(String::new(), |a, l| a + l + "\n"));
        parse(&format!("set skip on lo0\n{}{}{}", block("nat", nat), block("rdr", rdr), block("filter", filter)), &canonical)
    }

    fn live(v4: &[&str], v6: &[&str], pf_boot: bool) -> Live {
        let mut ifaces: Vec<LiveIface> = Vec::new();
        for n in ["em0", "em1"] {
            ifaces.push(LiveIface { name: n.into(), has_v4: v4.contains(&n), has_v6: v6.contains(&n), ..LiveIface::default() });
        }
        Live { ifaces, pf_boot_enabled: pf_boot, ..Live::default() }
    }

    fn ok_live() -> Live {
        live(&["em0", "em1"], &["em0", "em1"], true)
    }

    fn nat(ext: &str, src: &str) -> Rule {
        Rule::Nat { ext: ext.into(), source: parse_cidr(src).unwrap(), note: None }
    }

    fn forward() -> Rule {
        Rule::Forward { ext: "em0".into(), proto: Proto::Tcp, port: parse_port_range("8080").unwrap(), to: parse_ip("192.0.2.10").unwrap(), to_port: Some(80), note: None }
    }

    fn block_in(iface: &str, family: Fam) -> Rule {
        Rule::Policy { iface: iface.into(), dir: Dir::In, action: Action::Block, family, note: None }
    }

    fn allow(iface: &str, preset: Preset, family: Fam) -> Rule {
        Rule::Allow { iface: iface.into(), preset, family, note: None }
    }

    fn run(f: &PfFile, session: Option<&str>, e: &Edit) -> Result<(Changes, Vec<Warning>), EditError> {
        apply_edit(f, &ok_live(), session, e)
    }

    fn lines(r: &[Rule]) -> Vec<String> {
        r.iter().map(|x| x.to_line().unwrap()).collect()
    }

    #[test]
    fn adding_a_rule_changes_only_its_block_and_a_duplicate_is_refused() {
        let f = file(&[], &[], &[]);
        let (changes, _) = run(&f, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap();
        assert_eq!(changes, vec![(BlockName::Nat, lines(&[nat("em0", "192.0.2.0/24")]))]);
        let f2 = file(&["match out on em0 inet from 192.0.2.0/24 to any nat-to (em0)"], &[], &[]);
        let e = run(&f2, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap_err();
        assert!(e.to_string().contains("already"), "{e}");
    }

    fn net_rule(iface: &str, action: Action, from: Where, to: Where) -> Rule {
        Rule::Net { iface: iface.into(), action, family: Fam::V4, proto: NetProto::Any, from, to, ports: None, note: None }
    }

    fn private() -> Where {
        Where::Hosts(vec![parse_cidr("10.0.0.0/8").unwrap(), parse_cidr("172.16.0.0/12").unwrap(), parse_cidr("192.168.0.0/16").unwrap()])
    }

    #[test]
    fn a_network_rule_goes_after_the_allow_rules_and_before_the_defaults_and_allows_added_later_go_before_it() {
        let f = file(&[], &[], &["block in on em1 inet all", "pass in quick on em1 inet proto tcp from any to (em1) port 22"]);
        let guests = net_rule("em1", Action::Block, Where::ThisNetwork, private());
        let (changes, _) = run(&f, None, &Edit::AddRule(guests.clone())).unwrap();
        let after_ssh = vec!["block in on em1 inet all".to_string(), "pass in quick on em1 inet proto tcp from any to (em1) port 22".to_string(), guests.to_line().unwrap()];
        assert_eq!(changes, vec![(BlockName::Filter, after_ssh.clone())], "after the last allow rule");
        // With a network rule there, a new allow rule is put above it, so it is not caught by the block.
        let f2 = file(&[], &[], &after_ssh.iter().map(String::as_str).collect::<Vec<_>>());
        let (changes, _) = run(&f2, None, &Edit::AddRule(allow("em1", Preset::Dns, Fam::V4))).unwrap();
        let lines = &changes[0].1;
        assert_eq!(lines.last().unwrap(), &guests.to_line().unwrap(), "{lines:?}");
        assert!(lines[2].contains("port 53"), "{lines:?}");
        // The same for a forward's pass rule.
        let (changes, _) = run(&f2, None, &Edit::AddForward(forward())).unwrap();
        assert_eq!(changes.iter().find(|(b, _)| *b == BlockName::Filter).unwrap().1.last().unwrap(), &guests.to_line().unwrap());
        // With no allow rule at all it goes before a default, and with nothing it goes at the end.
        let f3 = file(&[], &[], &["block in on em1 inet all"]);
        let (changes, _) = run(&f3, None, &Edit::AddRule(guests.clone())).unwrap();
        assert_eq!(changes[0].1[0], guests.to_line().unwrap());
        // Two network rules keep the order they were added in.
        let other = net_rule("em2", Action::Block, Where::Any, Where::Any);
        let (changes, _) = run(&f2, None, &Edit::AddRule(other.clone())).unwrap();
        assert_eq!(changes[0].1.last().unwrap(), &other.to_line().unwrap());
        assert!(run(&f2, None, &Edit::AddRule(guests)).unwrap_err().to_string().contains("already"));
    }

    #[test]
    fn network_rules_warn_about_services_addresses_a_session_and_unreachable_rules() {
        let f = file(&[], &[], &[]);
        let guests = net_rule("em1", Action::Block, Where::ThisNetwork, private());
        let (_, w) = run(&f, None, &Edit::AddRule(guests.clone())).unwrap();
        assert!(w.contains(&Warning::NetNoServices("em1".into(), "DHCP and DNS".into())), "{w:?}");
        // With the allow rules there is nothing to say about services.
        let f2 = file(&[], &[], &["pass in quick on em1 inet proto udp from any port 68 to any port 67", "pass in quick on em1 inet proto { tcp, udp } from any to (em1) port 53"]);
        let (_, w) = run(&f2, None, &Edit::AddRule(guests.clone())).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::NetNoServices(..))), "{w:?}");
        // The card carrying the session: a block that may catch ssh.
        let (_, w) = run(&f2, Some("em1"), &Edit::AddRule(net_rule("em1", Action::Block, Where::Any, Where::Any))).unwrap();
        assert!(w.contains(&Warning::NetBlocksSession("em1".into())), "{w:?}");
        let (_, w) = run(&f2, Some("em0"), &Edit::AddRule(net_rule("em1", Action::Block, Where::Any, Where::Any))).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::NetBlocksSession(_))), "another card: {w:?}");
        let web = Rule::Net { iface: "em1".into(), action: Action::Block, family: Fam::V4, proto: NetProto::Tcp, from: Where::Any, to: Where::Any, ports: Some(parse_port_range("80").unwrap()), note: None };
        let (_, w) = run(&f2, Some("em1"), &Edit::AddRule(web)).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::NetBlocksSession(_))), "port 80 cannot be ssh: {w:?}");
        // No address of the family on the card.
        let v6 = Rule::Net { iface: "em1".into(), action: Action::Block, family: Fam::V6, proto: NetProto::Any, from: Where::ThisNetwork, to: Where::Any, ports: None, note: None };
        let t = Live { ifaces: vec![LiveIface { name: "em1".into(), has_v4: true, has_v6: false, ..LiveIface::default() }], pf_boot_enabled: true, ..Live::default() };
        let (_, w) = apply_edit(&f2, &t, None, &Edit::AddRule(v6)).unwrap();
        assert!(w.contains(&Warning::NetNoAddress("em1".into(), "IPv6".into())), "{w:?}");
        // An earlier rule that decides everything the new one matches.
        let wide = net_rule("em1", Action::Pass, Where::Any, Where::Any);
        let f3 = file(&[], &[], &[wide.to_line().unwrap().as_str()]);
        let (_, w) = run(&f3, None, &Edit::AddRule(guests)).unwrap();
        assert!(w.iter().any(|x| matches!(x, Warning::NetNeverReached(_))), "{w:?}");
    }

    #[test]
    fn a_file_holds_at_most_two_hundred_tool_rules() {
        let lines: Vec<String> = (0..MAX_RULES).map(|i| format!("pass in quick on em1 inet proto tcp from any to 192.0.2.{} port {}", i % 250 + 1, 1000 + i)).collect();
        let f = file(&[], &[], &lines.iter().map(String::as_str).collect::<Vec<_>>());
        let e = run(&f, None, &Edit::AddRule(net_rule("em1", Action::Block, Where::ThisNetwork, private()))).unwrap_err();
        assert!(e.to_string().contains("more than 200"), "{e}");
    }

    fn live_with_addrs(session_ip: Option<&str>) -> Live {
        Live {
            ifaces: vec![LiveIface { name: "em1".into(), has_v4: true, has_v6: true, addrs: vec!["192.168.1.1".parse().unwrap(), "2001:db8:1::1".parse().unwrap()] }],
            pf_boot_enabled: true,
            session_ip: session_ip.map(|s| s.parse().unwrap()),
        }
    }

    #[test]
    fn a_block_that_reaches_the_router_through_a_network_or_this_network_is_a_session_warning() {
        let f = file(&[], &[], &["pass in quick on em1 inet proto udp from any port 68 to any port 67", "pass in quick on em1 inet proto { tcp, udp } from any to (em1) port 53"]);
        let live = live_with_addrs(Some("192.168.1.77"));
        let warns = |r: Rule| apply_edit(&f, &live, Some("em1"), &Edit::AddRule(r)).unwrap().1.contains(&Warning::NetBlocksSession("em1".into()));
        assert!(warns(net_rule("em1", Action::Block, Where::Any, Where::ThisNetwork)), "to this network includes the router");
        assert!(warns(net_rule("em1", Action::Block, Where::Any, Where::Network(parse_cidr("192.168.1.0/24").unwrap()))));
        assert!(warns(net_rule("em1", Action::Block, Where::ThisNetwork, private())), "the private ranges include the router's address");
        assert!(!warns(net_rule("em1", Action::Block, Where::Any, Where::Network(parse_cidr("198.51.100.0/24").unwrap()))), "a network without the router's address");
        // The source decides when the session's address is known.
        assert!(warns(net_rule("em1", Action::Block, Where::Hosts(vec![parse_cidr("192.168.1.77/32").unwrap()]), Where::Any)), "the session host itself");
        assert!(!warns(net_rule("em1", Action::Block, Where::Hosts(vec![parse_cidr("192.168.1.99/32").unwrap()]), Where::Any)), "another host");
        assert!(!warns(net_rule("em1", Action::Block, Where::Network(parse_cidr("198.51.100.0/24").unwrap()), Where::Any)), "another network");
        // ssh allowed above: nothing to say.
        let with_ssh = file(&[], &[], &["pass in quick on em1 inet proto tcp from any to (em1) port 22"]);
        let (_, w) = apply_edit(&with_ssh, &live, Some("em1"), &Edit::AddRule(net_rule("em1", Action::Block, Where::Any, Where::Any))).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::NetBlocksSession(_))), "{w:?}");
    }

    #[test]
    fn a_pass_exception_goes_above_the_blocks_of_its_card_and_a_wide_pass_shadows_a_block() {
        let guests = net_rule("em1", Action::Block, Where::ThisNetwork, private());
        let f = file(&[], &[], &[guests.to_line().unwrap().as_str()]);
        let hub = Rule::Net { iface: "em1".into(), action: Action::Pass, family: Fam::V4, proto: NetProto::Tcp, from: Where::Hosts(vec![parse_cidr("192.0.2.40/32").unwrap()]), to: Where::Hosts(vec![parse_cidr("192.0.2.30/32").unwrap()]), ports: Some(parse_port_range("445").unwrap()), note: None };
        let (changes, w) = run(&f, None, &Edit::AddRule(hub.clone())).unwrap();
        assert_eq!(changes[0].1, vec![hub.to_line().unwrap(), guests.to_line().unwrap()], "the exception is above the block");
        assert!(!w.iter().any(|x| matches!(x, Warning::NetNeverReached(_))), "a narrow pass does not shadow the block: {w:?}");
        // A pass for another card or family does not move above this block.
        let other = net_rule("em2", Action::Pass, Where::Any, Where::Any);
        let (changes, _) = run(&f, None, &Edit::AddRule(other.clone())).unwrap();
        assert_eq!(changes[0].1.last().unwrap(), &other.to_line().unwrap());
        // A pass that covers everything the block matches does shadow it, and the screen says so.
        let wide = net_rule("em1", Action::Pass, Where::ThisNetwork, private());
        let (_, w) = run(&f, None, &Edit::AddRule(wide)).unwrap();
        assert!(w.iter().any(|x| matches!(x, Warning::NetNeverReached(_))), "{w:?}");
        // Hosts inside a listed network are covered, hosts outside are not.
        let inside = Rule::Net { iface: "em1".into(), action: Action::Block, family: Fam::V4, proto: NetProto::Any, from: Where::Any, to: Where::Hosts(vec![parse_cidr("10.1.2.3/32").unwrap()]), ports: None, note: None };
        let all_private = net_rule("em1", Action::Block, Where::Any, private());
        let f2 = file(&[], &[], &[all_private.to_line().unwrap().as_str()]);
        let (_, w) = run(&f2, None, &Edit::AddRule(inside)).unwrap();
        assert!(w.iter().any(|x| matches!(x, Warning::NetNeverReached(_))), "{w:?}");
    }

    #[test]
    fn an_icmp_allow_that_is_not_limited_to_the_router_is_said_to_let_pings_past_a_block() {
        let f = file(&[], &[], &["pass in quick on em1 inet proto icmp all icmp-type { echoreq, unreach, timex, paramprob }"]);
        let (_, w) = run(&f, None, &Edit::AddRule(net_rule("em1", Action::Block, Where::ThisNetwork, private()))).unwrap();
        assert!(w.contains(&Warning::NetAllowTooWide("em1".into(), "IPv4".into())), "{w:?}");
        let (_, w) = run(&f, None, &Edit::AddRule(net_rule("em1", Action::Block, Where::ThisNetwork, Where::Router))).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::NetAllowTooWide(..))), "a block aimed at the router itself: {w:?}");
    }

    #[test]
    fn the_rule_limit_counts_every_block_and_forwards_too() {
        let nat_lines: Vec<String> = (0..MAX_RULES).map(|i| format!("match out on em0 inet from 10.{}.{}.0/24 to any nat-to (em0)", i / 250, i % 250 + 1)).collect();
        let f = file(&nat_lines.iter().map(String::as_str).collect::<Vec<_>>(), &[], &[]);
        let e = run(&f, None, &Edit::AddRule(net_rule("em1", Action::Block, Where::ThisNetwork, private()))).unwrap_err();
        assert!(e.to_string().contains("more than 200"), "a rule in the filter block counts the nat block too: {e}");
        let e = run(&f, None, &Edit::AddForward(forward())).unwrap_err();
        assert!(e.to_string().contains("more than 200"), "{e}");
    }

    #[test]
    fn a_network_rule_can_be_moved_and_removed_like_the_others() {
        let a = net_rule("em1", Action::Block, Where::ThisNetwork, private());
        let b = net_rule("em2", Action::Block, Where::Any, Where::Any);
        let f = file(&[], &[], &[a.to_line().unwrap().as_str(), b.to_line().unwrap().as_str()]);
        let (changes, _) = run(&f, None, &Edit::MoveRule { block: BlockName::Filter, from: 1, to: 0 }).unwrap();
        assert_eq!(changes[0].1, vec![b.to_line().unwrap(), a.to_line().unwrap()]);
        let (changes, _) = run(&f, None, &Edit::RemoveRule { block: BlockName::Filter, index: 0 }).unwrap();
        assert_eq!(changes[0].1, vec![b.to_line().unwrap()]);
    }

    #[test]
    fn a_missing_or_hand_edited_block_refuses_the_edit_in_words() {
        let missing = parse("pass all\n", &canonical);
        let e = run(&missing, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap_err();
        assert!(e.to_string().contains("place"), "{e}");
        let hand = parse("# vbsd-fw begin nat\nnat on em0 inet from any to any -> (em0)\n# vbsd-fw end nat\n", &canonical);
        let e = run(&hand, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap_err();
        assert!(e.to_string().contains("by hand"), "{e}");
    }

    #[test]
    fn a_forward_comes_with_its_pass_rule_and_goes_with_it() {
        let f = file(&[], &[], &[]);
        let (changes, w) = run(&f, None, &Edit::AddForward(forward())).unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].0, BlockName::Rdr);
        assert_eq!(changes[1], (BlockName::Filter, vec!["pass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80".to_string()]));
        assert!(!w.iter().any(|x| matches!(x, Warning::ForwardWithoutPass(_))), "{w:?}");
        let fwd_line = forward().to_line().unwrap();
        let both = file(&[], &[&fwd_line], &["pass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80"]);
        let (changes, _) = run(&both, None, &Edit::RemoveRule { block: BlockName::Rdr, index: 0 }).unwrap();
        assert_eq!(changes, vec![(BlockName::Rdr, vec![]), (BlockName::Filter, vec![])]);
    }

    #[test]
    fn remove_and_move_work_on_indexes_and_refuse_bad_ones() {
        let (a, b) = (nat("em0", "192.0.2.0/24"), nat("em0", "198.51.100.0/24"));
        let f = file(&[&a.to_line().unwrap(), &b.to_line().unwrap()], &[], &[]);
        let (c, _) = run(&f, None, &Edit::RemoveRule { block: BlockName::Nat, index: 0 }).unwrap();
        assert_eq!(c, vec![(BlockName::Nat, lines(std::slice::from_ref(&b)))]);
        let (c, _) = run(&f, None, &Edit::MoveRule { block: BlockName::Nat, from: 0, to: 1 }).unwrap();
        assert_eq!(c, vec![(BlockName::Nat, lines(&[b, a]))]);
        assert!(run(&f, None, &Edit::RemoveRule { block: BlockName::Nat, index: 2 }).is_err());
        assert!(run(&f, None, &Edit::MoveRule { block: BlockName::Nat, from: 0, to: 2 }).is_err());
    }

    #[test]
    fn blocking_input_on_the_session_interface_warns_unless_ssh_is_allowed_there() {
        let f = file(&[], &[], &[]);
        let e = Edit::AddRule(block_in("em1", Fam::V4));
        let (_, w) = run(&f, Some("em1"), &e).unwrap();
        assert!(w.contains(&Warning::LocksOutSession("em1".into())), "{w:?}");
        let (_, w) = run(&f, Some("em0"), &e).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::LocksOutSession(_))), "another interface: {w:?}");
        let with_ssh = file(&[], &[], &[&allow("em1", Preset::Ssh, Fam::V4).to_line().unwrap()]);
        let (_, w) = run(&with_ssh, Some("em1"), &e).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::LocksOutSession(_))), "ssh is allowed: {w:?}");
        let pass_in = Edit::AddRule(Rule::Policy { iface: "em1".into(), dir: Dir::In, action: Action::Pass, family: Fam::V4, note: None });
        let (_, w) = run(&f, Some("em1"), &pass_in).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::LocksOutSession(_))), "pass in is safe: {w:?}");
        let (_, w) = run(&f, None, &e).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::LocksOutSession(_))), "a console has no session: {w:?}");
    }

    #[test]
    fn blocking_ipv6_input_without_icmpv6_warns() {
        let f = file(&[], &[], &[]);
        let (_, w) = run(&f, None, &Edit::AddRule(block_in("em1", Fam::V6))).unwrap();
        assert!(w.contains(&Warning::Icmp6Dropped("em1".into())), "{w:?}");
        let (_, w) = run(&f, None, &Edit::AddRule(block_in("em1", Fam::V4))).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::Icmp6Dropped(_))), "IPv4 only: {w:?}");
        let with = file(&[], &[], &[&allow("em1", Preset::Icmp6, Fam::V6).to_line().unwrap()]);
        let (_, w) = run(&with, None, &Edit::AddRule(block_in("em1", Fam::V6))).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::Icmp6Dropped(_))), "{w:?}");
    }

    #[test]
    fn a_forward_without_its_pass_rule_warns() {
        let f = file(&[], &[], &[]);
        let (_, w) = run(&f, None, &Edit::AddRule(forward())).unwrap();
        assert!(w.iter().any(|x| matches!(x, Warning::ForwardWithoutPass(_))), "{w:?}");
    }

    #[test]
    fn nat_on_an_interface_without_an_address_of_that_family_warns() {
        let f = file(&[], &[], &[]);
        let no4 = live(&["em1"], &["em0", "em1"], true);
        let (_, w) = apply_edit(&f, &no4, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap();
        assert!(w.contains(&Warning::NatWithoutAddress("em0".into())), "{w:?}");
        let (_, w) = apply_edit(&f, &no4, None, &Edit::AddRule(nat("em0", "2001:db8::/32"))).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::NatWithoutAddress(_))), "it has IPv6: {w:?}");
        let (_, w) = run(&f, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::NatWithoutAddress(_))), "{w:?}");
        let (_, w) = run(&f, None, &Edit::AddRule(nat("em7", "192.0.2.0/24"))).unwrap();
        assert!(w.contains(&Warning::NatWithoutAddress("em7".into())), "an unknown interface has no address: {w:?}");
    }

    #[test]
    fn pf_not_enabled_at_boot_is_said_when_adding_rules_only() {
        let f = file(&[], &[], &[]);
        let off = live(&["em0", "em1"], &["em0", "em1"], false);
        let (_, w) = apply_edit(&f, &off, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap();
        assert!(w.contains(&Warning::PfNotEnabledAtBoot), "{w:?}");
        let (_, w) = run(&f, None, &Edit::AddRule(nat("em0", "192.0.2.0/24"))).unwrap();
        assert!(!w.contains(&Warning::PfNotEnabledAtBoot));
    }

    #[test]
    fn requests_travel_as_json() {
        let reqs = vec![Request::Place { block: BlockName::Nat, before_line: 3 }, Request::Edit(Edit::AddRule(nat("em0", "192.0.2.0/24"))), Request::Edit(Edit::AddForward(forward())), Request::Edit(Edit::RemoveRule { block: BlockName::Rdr, index: 1 }), Request::Edit(Edit::MoveRule { block: BlockName::Filter, from: 0, to: 2 })];
        let json = serde_json::to_string(&reqs).unwrap();
        assert!(json.starts_with(r#"[{"place":{"block":"nat","before_line":3}},{"edit":{"add_rule":{"nat":"#), "{json}");
        assert_eq!(serde_json::from_str::<Vec<Request>>(&json).unwrap(), reqs);
        assert!(serde_json::from_str::<Vec<Request>>(r#"[{"place":{"block":"bogus","before_line":1}}]"#).is_err());
        assert!(serde_json::from_str::<Vec<Request>>(r#"[{"place":{"block":"nat","before_line":-1}}]"#).is_err());
    }

    #[test]
    fn every_warning_has_a_plain_sentence() {
        for w in [Warning::LocksOutSession("em1".into()), Warning::Icmp6Dropped("em1".into()), Warning::ForwardWithoutPass("8080".into()), Warning::NatWithoutAddress("em0".into()), Warning::PfNotEnabledAtBoot] {
            let d = w.describe();
            assert!(d.len() > 20 && !d.contains("{}"), "{d}");
        }
    }
}
