//! The rules vbsd-fw writes, in one canonical line form each, and the checks on every value that
//! goes into them. A line the tool wrote reads back to exactly the rule it came from; anything
//! else is not the tool's.

use crate::pffile::BlockName;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fam {
    V4,
    V6,
}

impl Fam {
    fn word(self) -> &'static str {
        match self {
            Fam::V4 => "inet",
            Fam::V6 => "inet6",
        }
    }

    fn of(a: IpAddr) -> Self {
        if a.is_ipv4() {
            Fam::V4
        } else {
            Fam::V6
        }
    }

    /// The family of an address.
    #[must_use]
    pub fn of_addr(a: IpAddr) -> Self {
        Self::of(a)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn word(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Block,
    Pass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    In,
    Out,
}

/// Named allow rules for the router itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Ssh,
    Dns,
    Dhcp4,
    Dhcp6,
    Icmp,
    Icmp6,
}

impl Preset {
    pub const ALL: [Preset; 6] = [Preset::Ssh, Preset::Dns, Preset::Dhcp4, Preset::Dhcp6, Preset::Icmp, Preset::Icmp6];

    /// The family a preset exists for (`None`: both).
    #[must_use]
    pub fn only(self) -> Option<Fam> {
        match self {
            Preset::Dhcp4 | Preset::Icmp => Some(Fam::V4),
            Preset::Dhcp6 | Preset::Icmp6 => Some(Fam::V6),
            Preset::Ssh | Preset::Dns => None,
        }
    }
}

/// The protocol of a network rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetProto {
    Any,
    Tcp,
    Udp,
    Icmp,
}

/// One end of a network rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Where {
    Any,
    /// The network of the card the traffic arrives on, as pf reads it (`(em1:network)`): it follows the card's address.
    ThisNetwork,
    /// The router's own addresses on that card (`(em1)`).
    Router,
    Network(Cidr),
    /// One to eight hosts or networks; a full-length prefix is a single host.
    Hosts(Vec<Cidr>),
}

/// The most hosts one end of a network rule lists.
pub const MAX_HOSTS: usize = 8;

fn full_prefix(c: &Cidr) -> bool {
    c.prefix == if c.addr.is_ipv4() { 32 } else { 128 }
}

fn host_text(c: &Cidr) -> String {
    if full_prefix(c) {
        c.addr.to_string()
    } else {
        c.to_string()
    }
}

impl Where {
    /// The pf text of this end for a rule on `iface`.
    fn pf(&self, iface: &str) -> String {
        match self {
            Where::Any => "any".into(),
            Where::ThisNetwork => format!("({iface}:network)"),
            Where::Router => format!("({iface})"),
            Where::Network(c) => c.to_string(),
            Where::Hosts(h) if h.len() == 1 => h.first().map(host_text).unwrap_or_default(),
            Where::Hosts(h) => format!("{{ {} }}", h.iter().map(host_text).collect::<Vec<_>>().join(", ")),
        }
    }

    /// In plain words, for the list.
    fn words(&self) -> String {
        match self {
            Where::Any => "anywhere".into(),
            Where::ThisNetwork => "this network".into(),
            Where::Router => "the router".into(),
            Where::Network(c) => c.to_string(),
            Where::Hosts(h) => h.iter().map(host_text).collect::<Vec<_>>().join(", "),
        }
    }

    /// Read one end back; `None` when it is not a form the tool writes.
    fn read(text: &str, iface: &str) -> Option<Where> {
        let host = |w: &str| -> Option<Cidr> {
            if w.contains('/') {
                parse_cidr(w).ok()
            } else {
                let a: IpAddr = w.parse().ok()?;
                Some(Cidr { addr: a, prefix: if a.is_ipv4() { 32 } else { 128 } })
            }
        };
        if text == "any" {
            return Some(Where::Any);
        }
        if text == format!("({iface}:network)") {
            return Some(Where::ThisNetwork);
        }
        if text == format!("({iface})") {
            return Some(Where::Router);
        }
        if let Some(inner) = text.strip_prefix("{ ").and_then(|t| t.strip_suffix(" }")) {
            let items: Option<Vec<Cidr>> = inner.split(", ").map(host).collect();
            return items.map(Where::Hosts);
        }
        if text.contains('/') {
            return parse_cidr(text).ok().map(Where::Network);
        }
        host(text).map(|c| Where::Hosts(vec![c]))
    }

    /// The family of the addresses written in it, when it has any.
    fn addr_family(&self) -> Option<Fam> {
        match self {
            Where::Network(c) => Some(Fam::of(c.addr)),
            Where::Hosts(h) => h.first().map(|c| Fam::of(c.addr)),
            _ => None,
        }
    }

    fn check(&self, family: Fam) -> Result<(), RuleError> {
        match self {
            Where::Hosts(h) if h.is_empty() || h.len() > MAX_HOSTS => return err(format!("a list holds 1 to {MAX_HOSTS} addresses or networks")),
            Where::Hosts(h) if h.len() == 1 && h.first().is_some_and(|c| !full_prefix(c)) => return err("a single network is a network, not a list of hosts"),
            Where::Hosts(h) if h.iter().any(|c| c.addr.is_unspecified() || c.addr.is_multicast()) => return err("an unspecified or multicast address cannot be listed"),
            Where::Network(c) if c.addr.is_unspecified() => return err(format!("{c} is not a usable network")),
            _ => {}
        }
        let mixed = match self {
            Where::Network(c) => Fam::of(c.addr) != family,
            Where::Hosts(h) => h.iter().any(|c| Fam::of(c.addr) != family),
            _ => false,
        };
        if mixed {
            return err(format!("the addresses must be {} like the rule", if family == Fam::V4 { "IPv4" } else { "IPv6" }));
        }
        Ok(())
    }
}

/// An address with a prefix length (1 up to the family's width), as typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl TryFrom<String> for Cidr {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        parse_cidr(&s)
    }
}

impl From<Cidr> for String {
    fn from(c: Cidr) -> String {
        c.to_string()
    }
}

impl TryFrom<String> for PortRange {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        parse_port_range(&s)
    }
}

impl From<PortRange> for String {
    fn from(p: PortRange) -> String {
        p.to_string()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// A port or an inclusive range of ports, 1 to 65535.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.from == self.to {
            write!(f, "{}", self.from)
        } else {
            write!(f, "{}:{}", self.from, self.to)
        }
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

/// # Errors
/// A sentence saying what is wrong.
pub fn parse_port_range(s: &str) -> Result<PortRange, String> {
    let bad = || format!("{s:?} is not a port (1 to 65535) or a range like 8000:8010");
    let (a, b) = s.split_once(':').map_or((s, s), |(a, b)| (a, b));
    if !digits(a) || !digits(b) {
        return Err(bad());
    }
    let (from, to): (u16, u16) = (a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?);
    check_ports(PortRange { from, to })?;
    Ok(PortRange { from, to })
}

fn check_ports(p: PortRange) -> Result<(), String> {
    if p.from == 0 || p.to == 0 || p.from > p.to {
        return Err(format!("{}:{} is not a port range from 1 to 65535, low to high", p.from, p.to));
    }
    Ok(())
}

/// # Errors
/// A sentence saying what is wrong.
pub fn parse_cidr(s: &str) -> Result<Cidr, String> {
    let bad = || format!("{s:?} is not a network like 192.0.2.0/24 or 2001:db8:1::/64");
    let (a, p) = s.split_once('/').ok_or_else(bad)?;
    let addr: IpAddr = a.parse().map_err(|_| bad())?;
    if !digits(p) {
        return Err(bad());
    }
    let prefix: u8 = p.parse().map_err(|_| bad())?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if !(1..=max).contains(&prefix) {
        return Err(format!("the prefix length must be 1 to {max}, not {prefix}"));
    }
    Ok(Cidr { addr, prefix })
}

/// A host address a port can be forwarded to.
///
/// # Errors
/// A sentence saying what is wrong.
pub fn parse_ip(s: &str) -> Result<IpAddr, String> {
    let a: IpAddr = s.parse().map_err(|_| format!("{s:?} is not an IPv4 or IPv6 address like 192.0.2.10"))?;
    if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
        return Err(format!("{a} cannot be a forwarding target"));
    }
    Ok(a)
}

/// An interface name (`em0`, `igb1`) or a VLAN on one (`em1.10`).
#[must_use]
pub fn valid_iface(s: &str) -> bool {
    let (base, vid) = s.split_once('.').map_or((s, None), |(b, v)| (b, Some(v)));
    let letters = base.chars().take_while(char::is_ascii_lowercase).count();
    let rest = base.get(letters..).unwrap_or_default();
    letters > 0
        && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
        && rest.chars().all(|c| c.is_ascii_alphanumeric())
        && vid.is_none_or(|v| !v.is_empty() && v.len() <= 4 && v.chars().all(|c| c.is_ascii_digit()))
}

/// A note on a rule: plain words, 1 to 64 characters, no edge spaces.
#[must_use]
pub fn valid_note(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 64 && s == s.trim() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError(pub String);

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleError {}

fn err<T>(m: impl Into<String>) -> Result<T, RuleError> {
    Err(RuleError(m.into()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Rule {
    /// Translate the source network's traffic leaving through `ext`.
    Nat { ext: String, source: Cidr, note: Option<String> },
    /// Send connections arriving on `ext` at a port (or range) to an inside address.
    Forward { ext: String, proto: Proto, port: PortRange, to: IpAddr, to_port: Option<u16>, note: Option<String> },
    /// The pass rule that lets a forwarded connection through.
    ForwardPass { ext: String, proto: Proto, to: IpAddr, port: PortRange, note: Option<String> },
    /// A default for one direction on one interface and family.
    Policy { iface: String, dir: Dir, action: Action, family: Fam, note: Option<String> },
    /// An allow rule for the router itself.
    Allow { iface: String, preset: Preset, family: Fam, note: Option<String> },
    /// Traffic arriving on `iface`, pass or block, from one place to another: the first matching one wins.
    Net { iface: String, action: Action, family: Fam, proto: NetProto, from: Where, to: Where, ports: Option<PortRange>, note: Option<String> },
}

/// Is this a line the tool writes into this block? (What `pffile::parse` asks.)
#[must_use]
pub fn canonical(block: BlockName, line: &str) -> bool {
    Rule::from_line(line).is_some_and(|r| r.block() == block)
}

impl Rule {
    /// The block this kind of rule lives in.
    #[must_use]
    pub fn block(&self) -> BlockName {
        match self {
            Rule::Nat { .. } => BlockName::Nat,
            Rule::Forward { .. } => BlockName::Rdr,
            Rule::ForwardPass { .. } | Rule::Policy { .. } | Rule::Allow { .. } | Rule::Net { .. } => BlockName::Filter,
        }
    }

    /// The card the rule is about.
    #[must_use]
    pub fn iface(&self) -> &str {
        match self {
            Rule::Nat { ext, .. } | Rule::Forward { ext, .. } | Rule::ForwardPass { ext, .. } => ext,
            Rule::Policy { iface, .. } | Rule::Allow { iface, .. } | Rule::Net { iface, .. } => iface,
        }
    }

    /// The note on the rule, if it has one.
    #[must_use]
    pub fn note(&self) -> Option<&str> {
        match self {
            Rule::Nat { note, .. } | Rule::Forward { note, .. } | Rule::ForwardPass { note, .. } | Rule::Policy { note, .. } | Rule::Allow { note, .. } | Rule::Net { note, .. } => note.as_deref(),
        }
    }

    /// What the rule does, in plain words, for the list.
    #[must_use]
    pub fn summary(&self) -> String {
        let fam = |f: Fam| if f == Fam::V4 { "IPv4" } else { "IPv6" };
        let host = |a: IpAddr| if a.is_ipv6() { format!("[{a}]") } else { a.to_string() };
        match self {
            Rule::Nat { ext, source, .. } => format!("NAT {source} out through {ext}"),
            Rule::Forward { ext, proto, port, to, to_port, .. } => {
                let target = to_port.map_or_else(|| host(*to), |p| format!("{}:{p}", host(*to)));
                format!("forward {} {port} on {ext} to {target}", proto.word())
            }
            Rule::ForwardPass { ext, proto, to, port, .. } => format!("allow the forwarded {} {port} to {to} in on {ext}", proto.word()),
            Rule::Policy { iface, dir, action, family, .. } => {
                format!("{} {} on {iface} ({})", if *action == Action::Block { "block" } else { "pass" }, if *dir == Dir::In { "in" } else { "out" }, fam(*family))
            }
            Rule::Allow { iface, preset, family, .. } => {
                let (name, both_ways) = match preset {
                    Preset::Ssh => ("ssh", false),
                    Preset::Dns => ("DNS", false),
                    Preset::Dhcp4 | Preset::Dhcp6 => (if *preset == Preset::Dhcp4 { "DHCP" } else { "DHCPv6" }, false),
                    Preset::Icmp => ("ICMP", false),
                    Preset::Icmp6 => ("ICMPv6", true),
                };
                format!("allow {name}{} on {iface} ({})", if both_ways { "" } else { " in" }, fam(*family))
            }
            Rule::Net { iface, action, family, proto, from, to, ports, .. } => {
                let what = match proto {
                    NetProto::Any => "traffic".to_string(),
                    NetProto::Tcp => "tcp".to_string(),
                    NetProto::Udp => "udp".to_string(),
                    NetProto::Icmp => (if *family == Fam::V4 { "ICMP" } else { "ICMPv6" }).to_string(),
                };
                let port = ports.map_or(String::new(), |p| format!(" port {p}"));
                format!("in on {iface} ({}): {} {what} from {} to {}{port}", fam(*family), if *action == Action::Block { "block" } else { "pass" }, from.words(), to.words())
            }
        }
    }

    /// The one line this rule is written as.
    ///
    /// # Errors
    /// A [`RuleError`] when any value is not acceptable.
    pub fn to_line(&self) -> Result<String, RuleError> {
        let line = self.raw_line()?;
        // A network rule that would be written exactly like an allow rule or a forward's pass rule would
        // read back as that rule: say so instead of writing a line the tool reads as something else.
        if matches!(self, Rule::Net { .. }) {
            if let Some(other) = Rule::from_line(&line).filter(|r| !matches!(r, Rule::Net { .. })) {
                return err(format!("that is the same line as the rule \"{}\": add that one instead", other.summary()));
            }
        }
        Ok(line)
    }

    /// The line without the check against the other kinds (what `from_line` compares with).
    fn raw_line(&self) -> Result<String, RuleError> {
        let (iface, note) = match self {
            Rule::Nat { ext, note, .. } | Rule::Forward { ext, note, .. } | Rule::ForwardPass { ext, note, .. } => (ext, note),
            Rule::Policy { iface, note, .. } | Rule::Allow { iface, note, .. } | Rule::Net { iface, note, .. } => (iface, note),
        };
        if !valid_iface(iface) {
            return err(format!("{iface:?} is not an interface name like em0 or em1.10"));
        }
        let tail = match note {
            Some(n) if valid_note(n) => format!(" # {n}"),
            Some(n) => return err(format!("{n:?} is not an acceptable note: 1 to 64 letters, digits, spaces, dots, dashes, underscores")),
            None => String::new(),
        };
        let body = match self {
            Rule::Nat { ext, source, .. } => {
                if source.addr.is_unspecified() || !(1..=if source.addr.is_ipv4() { 32 } else { 128 }).contains(&source.prefix) {
                    return err(format!("{source} is not a usable source network"));
                }
                format!("match out on {ext} {} from {source} to any nat-to ({ext})", Fam::of(source.addr).word())
            }
            Rule::Forward { ext, proto, port, to, to_port, .. } => {
                check_ports(*port).map_err(RuleError)?;
                let mut line = format!("match in on {ext} {} proto {} from any to ({ext}) port {port} rdr-to {to}", Fam::of(*to).word(), proto.word());
                match to_port {
                    Some(0) => return err("the target port cannot be 0"),
                    Some(p) if port.from != port.to => return err(format!("a range of ports cannot be sent to the single port {p}: leave the target port out to keep each port")),
                    Some(p) => line.push_str(&format!(" port {p}")),
                    None => {}
                }
                line
            }
            Rule::ForwardPass { ext, proto, to, port, .. } => {
                check_ports(*port).map_err(RuleError)?;
                format!("pass in quick on {ext} {} proto {} from any to {to} port {port}", Fam::of(*to).word(), proto.word())
            }
            Rule::Policy { iface, dir, action, family, .. } => {
                let (a, d) = (if *action == Action::Block { "block" } else { "pass" }, if *dir == Dir::In { "in" } else { "out" });
                format!("{a} {d} on {iface} {} all", family.word())
            }
            Rule::Net { iface, action, family, proto, from, to, ports, .. } => {
                from.check(*family)?;
                to.check(*family)?;
                if from.addr_family().zip(to.addr_family()).is_some_and(|(a, b)| a != b) {
                    return err("both ends must be the same kind of address");
                }
                if ports.is_some() && !matches!(proto, NetProto::Tcp | NetProto::Udp) {
                    return err("ports go with tcp or udp only");
                }
                if let Some(p) = ports {
                    check_ports(*p).map_err(RuleError)?;
                }
                let p = match proto {
                    NetProto::Any => String::new(),
                    NetProto::Tcp => " proto tcp".into(),
                    NetProto::Udp => " proto udp".into(),
                    NetProto::Icmp => format!(" proto {}", if *family == Fam::V4 { "icmp" } else { "icmp6" }),
                };
                format!(
                    "{} in quick on {iface} {}{p} from {} to {}{}",
                    if *action == Action::Block { "block" } else { "pass" },
                    family.word(),
                    from.pf(iface),
                    to.pf(iface),
                    ports.map_or(String::new(), |x| format!(" port {x}")),
                )
            }
            Rule::Allow { iface, preset, family, .. } => {
                if preset.only().is_some_and(|f| f != *family) {
                    return err(format!("{preset:?} exists only for {}", preset.only().map_or("", Fam::word)));
                }
                let f = family.word();
                match preset {
                    Preset::Ssh => format!("pass in quick on {iface} {f} proto tcp from any to ({iface}) port 22"),
                    Preset::Dns => format!("pass in quick on {iface} {f} proto {{ tcp, udp }} from any to ({iface}) port 53"),
                    Preset::Dhcp4 => format!("pass in quick on {iface} inet proto udp from any port 68 to any port 67"),
                    Preset::Dhcp6 => format!("pass in quick on {iface} inet6 proto udp from fe80::/10 port 546 to fe80::/10 port 547"),
                    Preset::Icmp => format!("pass in quick on {iface} inet proto icmp all icmp-type {{ echoreq, unreach, timex, paramprob }}"),
                    Preset::Icmp6 => format!("pass quick on {iface} inet6 proto icmp6 all icmp6-type {{ echoreq, unreach, toobig, timex, paramprob, routersol, routeradv, neighbrsol, neighbradv }}"),
                }
            }
        };
        Ok(format!("{body}{tail}"))
    }

    /// Read a network rule line (without its note): `None` unless it is in the form `to_line` writes.
    fn read_net(t: &[&str], note: Option<String>) -> Option<Rule> {
        let action = match *t.first()? {
            "pass" => Action::Pass,
            "block" => Action::Block,
            _ => return None,
        };
        if t.get(1..4)? != ["in", "quick", "on"] {
            return None;
        }
        let iface = (*t.get(4)?).to_string();
        let family = match *t.get(5)? {
            "inet" => Fam::V4,
            "inet6" => Fam::V6,
            _ => return None,
        };
        let mut i = 6;
        let mut proto = NetProto::Any;
        if t.get(i) == Some(&"proto") {
            proto = match *t.get(i + 1)? {
                "tcp" => NetProto::Tcp,
                "udp" => NetProto::Udp,
                "icmp" | "icmp6" => NetProto::Icmp,
                _ => return None,
            };
            i += 2;
        }
        if t.get(i) != Some(&"from") {
            return None;
        }
        let to_at = t.iter().skip(i + 1).position(|w| *w == "to").map(|p| p + i + 1)?;
        let from = Where::read(&t.get(i + 1..to_at)?.join(" "), &iface)?;
        let rest = t.get(to_at + 1..)?;
        let (to_words, ports) = match rest.iter().position(|w| *w == "port") {
            Some(p) => (rest.get(..p)?, Some(parse_port_range(rest.get(p + 1..)?.first()?).ok()?)),
            None => (rest, None),
        };
        let to = Where::read(&to_words.join(" "), &iface)?;
        Some(Rule::Net { iface, action, family, proto, from, to, ports, note })
    }

    /// Read a line back: `Some` only when it is exactly what [`Rule::to_line`] writes.
    #[must_use]
    pub fn from_line(line: &str) -> Option<Rule> {
        let (base, note) = match line.split_once(" # ") {
            Some((b, n)) => (b, Some(n.to_string())),
            None => (line, None),
        };
        let t: Vec<&str> = base.split(' ').collect();
        let at = |i: usize| t.get(i).copied().unwrap_or_default();
        let fam = |w: &str| match w {
            "inet" => Some(Fam::V4),
            "inet6" => Some(Fam::V6),
            _ => None,
        };
        let proto = |w: &str| match w {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            _ => None,
        };
        let mut candidates: Vec<Rule> = Vec::new();
        match (at(0), at(1), at(2)) {
            ("match", "out", "on") => {
                if let Ok(source) = parse_cidr(at(6)) {
                    candidates.push(Rule::Nat { ext: at(3).to_string(), source, note: note.clone() });
                }
            }
            ("match", "in", "on") => {
                if let (Some(p), Ok(port), Ok(to)) = (proto(at(6)), parse_port_range(at(12)), parse_ip(at(14))) {
                    let to_port = t.get(16).and_then(|x| x.parse().ok());
                    candidates.push(Rule::Forward { ext: at(3).to_string(), proto: p, port, to, to_port, note: note.clone() });
                }
            }
            ("block" | "pass", "in" | "out", "on") if t.len() == 6 => {
                if let Some(family) = fam(at(4)) {
                    let (action, dir) = (if at(0) == "block" { Action::Block } else { Action::Pass }, if at(1) == "in" { Dir::In } else { Dir::Out });
                    candidates.push(Rule::Policy { iface: at(3).to_string(), dir, action, family, note: note.clone() });
                }
            }
            ("pass", "in", "quick") | ("pass", "quick", "on") => {
                let iface = if at(1) == "quick" { at(3) } else { at(4) };
                let family = t.iter().find_map(|w| fam(w));
                if let (Some(p), Ok(to), Ok(port)) = (proto(at(7)), parse_ip(at(11)), parse_port_range(at(13))) {
                    candidates.push(Rule::ForwardPass { ext: iface.to_string(), proto: p, to, port, note: note.clone() });
                }
                if let Some(family) = family {
                    for preset in Preset::ALL {
                        candidates.push(Rule::Allow { iface: iface.to_string(), preset, family, note: note.clone() });
                    }
                }
            }
            _ => {}
        }
        // Last: a network rule written like an allow rule or a forward's pass rule reads as that one.
        if at(1) == "in" && at(2) == "quick" {
            candidates.extend(Rule::read_net(&t, note.clone()));
        }
        candidates.into_iter().find(|r| r.raw_line().is_ok_and(|l| l == line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        parse_cidr(s).unwrap()
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    fn samples() -> Vec<(Rule, &'static str)> {
        vec![
            (Rule::Nat { ext: "em0".into(), source: cidr("192.0.2.0/24"), note: None }, "match out on em0 inet from 192.0.2.0/24 to any nat-to (em0)"),
            (Rule::Nat { ext: "em0".into(), source: cidr("2001:db8:1::/64"), note: Some("LAN v6".into()) }, "match out on em0 inet6 from 2001:db8:1::/64 to any nat-to (em0) # LAN v6"),
            (Rule::Forward { ext: "em0".into(), proto: Proto::Tcp, port: port("8080"), to: ip("192.0.2.10"), to_port: Some(80), note: None }, "match in on em0 inet proto tcp from any to (em0) port 8080 rdr-to 192.0.2.10 port 80"),
            (Rule::Forward { ext: "em0".into(), proto: Proto::Udp, port: port("8000:8010"), to: ip("2001:db8:1::10"), to_port: None, note: Some("games".into()) }, "match in on em0 inet6 proto udp from any to (em0) port 8000:8010 rdr-to 2001:db8:1::10 # games"),
            (Rule::ForwardPass { ext: "em0".into(), proto: Proto::Tcp, to: ip("192.0.2.10"), port: port("80"), note: None }, "pass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80"),
            (Rule::Policy { iface: "em1".into(), dir: Dir::In, action: Action::Block, family: Fam::V4, note: None }, "block in on em1 inet all"),
            (Rule::Policy { iface: "em1".into(), dir: Dir::Out, action: Action::Pass, family: Fam::V6, note: Some("LAN".into()) }, "pass out on em1 inet6 all # LAN"),
            (Rule::Allow { iface: "em1".into(), preset: Preset::Ssh, family: Fam::V4, note: None }, "pass in quick on em1 inet proto tcp from any to (em1) port 22"),
            (Rule::Allow { iface: "em1".into(), preset: Preset::Ssh, family: Fam::V6, note: None }, "pass in quick on em1 inet6 proto tcp from any to (em1) port 22"),
            (Rule::Allow { iface: "em1".into(), preset: Preset::Dns, family: Fam::V4, note: None }, "pass in quick on em1 inet proto { tcp, udp } from any to (em1) port 53"),
            (Rule::Allow { iface: "em1".into(), preset: Preset::Dhcp4, family: Fam::V4, note: None }, "pass in quick on em1 inet proto udp from any port 68 to any port 67"),
            (Rule::Allow { iface: "em1".into(), preset: Preset::Dhcp6, family: Fam::V6, note: None }, "pass in quick on em1 inet6 proto udp from fe80::/10 port 546 to fe80::/10 port 547"),
            (Rule::Allow { iface: "em1.10".into(), preset: Preset::Icmp, family: Fam::V4, note: None }, "pass in quick on em1.10 inet proto icmp all icmp-type { echoreq, unreach, timex, paramprob }"),
            (Rule::Allow { iface: "em1".into(), preset: Preset::Icmp6, family: Fam::V6, note: None }, "pass quick on em1 inet6 proto icmp6 all icmp6-type { echoreq, unreach, toobig, timex, paramprob, routersol, routeradv, neighbrsol, neighbradv }"),
            (net("em1.20", Action::Block, Fam::V4, NetProto::Any, Where::ThisNetwork, Where::Hosts(vec![cidr("10.0.0.0/8"), cidr("172.16.0.0/12"), cidr("192.168.0.0/16")]), None), "block in quick on em1.20 inet from (em1.20:network) to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"),
            (net("em1", Action::Pass, Fam::V4, NetProto::Tcp, Where::Hosts(vec![cidr("192.0.2.40/32")]), Where::Hosts(vec![cidr("192.0.2.30/32")]), Some(port("445"))), "pass in quick on em1 inet proto tcp from 192.0.2.40 to 192.0.2.30 port 445"),
            (net("em1", Action::Block, Fam::V4, NetProto::Udp, Where::Any, Where::Router, Some(port("5000:5010"))), "block in quick on em1 inet proto udp from any to (em1) port 5000:5010"),
            (net("em1", Action::Pass, Fam::V6, NetProto::Icmp, Where::Network(cidr("2001:db8:1::/64")), Where::Any, None), "pass in quick on em1 inet6 proto icmp6 from 2001:db8:1::/64 to any"),
            (net("em2", Action::Block, Fam::V4, NetProto::Any, Where::Network(cidr("198.51.100.0/24")), Where::Network(cidr("192.0.2.0/24")), None), "block in quick on em2 inet from 198.51.100.0/24 to 192.0.2.0/24"),
        ]
    }

    fn port(s: &str) -> PortRange {
        parse_port_range(s).unwrap()
    }

    fn net(iface: &str, action: Action, family: Fam, proto: NetProto, from: Where, to: Where, ports: Option<PortRange>) -> Rule {
        Rule::Net { iface: iface.into(), action, family, proto, from, to, ports, note: None }
    }

    #[test]
    fn a_network_rule_that_reads_like_another_kind_is_refused_not_misread() {
        // The same line as the ssh allow rule and as a forward's pass rule.
        let ssh = net("em1", Action::Pass, Fam::V4, NetProto::Tcp, Where::Any, Where::Router, Some(port("22")));
        assert!(ssh.to_line().unwrap_err().0.contains("allow ssh"), "{:?}", ssh.to_line());
        let fwd = net("em0", Action::Pass, Fam::V4, NetProto::Tcp, Where::Any, Where::Hosts(vec![cidr("192.0.2.10/32")]), Some(port("80")));
        assert!(fwd.to_line().unwrap_err().0.contains("same line"), "{:?}", fwd.to_line());
        // And those lines still read as what they are.
        assert!(matches!(Rule::from_line("pass in quick on em1 inet proto tcp from any to (em1) port 22"), Some(Rule::Allow { .. })));
        assert!(matches!(Rule::from_line("pass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80"), Some(Rule::ForwardPass { .. })));
    }

    #[test]
    fn a_network_rule_says_in_words_where_it_acts_first() {
        let guests = net("em1.20", Action::Block, Fam::V4, NetProto::Any, Where::ThisNetwork, Where::Hosts(vec![cidr("10.0.0.0/8"), cidr("172.16.0.0/12")]), None);
        assert_eq!(guests.summary(), "in on em1.20 (IPv4): block traffic from this network to 10.0.0.0/8, 172.16.0.0/12");
        let web = net("em1", Action::Pass, Fam::V4, NetProto::Tcp, Where::Hosts(vec![cidr("192.0.2.40/32")]), Where::Router, Some(port("443")));
        assert_eq!(web.summary(), "in on em1 (IPv4): pass tcp from 192.0.2.40 to the router port 443");
    }

    #[test]
    fn a_network_rule_checks_every_value() {
        let ok = || net("em1", Action::Block, Fam::V4, NetProto::Any, Where::ThisNetwork, Where::Any, None);
        assert!(ok().to_line().is_ok());
        let bad = |r: Rule, word: &str| {
            let e = r.to_line().unwrap_err().0;
            assert!(e.contains(word), "{e} (wanted {word})");
        };
        bad(net("em1", Action::Block, Fam::V4, NetProto::Icmp, Where::Any, Where::Any, Some(port("1"))), "tcp or udp");
        bad(net("em1", Action::Block, Fam::V4, NetProto::Any, Where::Any, Where::Any, Some(port("1"))), "tcp or udp");
        bad(net("em1", Action::Block, Fam::V4, NetProto::Tcp, Where::Network(cidr("2001:db8::/32")), Where::Any, None), "IPv4");
        bad(net("em1", Action::Block, Fam::V6, NetProto::Tcp, Where::Any, Where::Hosts(vec![cidr("10.0.0.5/32")]), None), "IPv6");
        bad(net("em1", Action::Block, Fam::V4, NetProto::Any, Where::Hosts(vec![]), Where::Any, None), "1 to 8");
        bad(net("em1", Action::Block, Fam::V4, NetProto::Any, Where::Hosts((1..=9).map(|i| cidr(&format!("10.0.0.{i}/32"))).collect()), Where::Any, None), "1 to 8");
        bad(net("em1", Action::Block, Fam::V4, NetProto::Any, Where::Hosts(vec![cidr("0.0.0.0/32")]), Where::Any, None), "unspecified");
        bad(net("em1", Action::Block, Fam::V4, NetProto::Any, Where::Hosts(vec![cidr("10.0.0.0/8")]), Where::Any, None), "single network");
        bad(net("em 1", Action::Block, Fam::V4, NetProto::Any, Where::Any, Where::Any, None), "interface name");
        let mut noted = ok();
        if let Rule::Net { note, .. } = &mut noted {
            *note = Some("guests apart".into());
        }
        assert_eq!(noted.to_line().unwrap(), "block in quick on em1 inet from (em1:network) to any # guests apart");
        assert_eq!(Rule::from_line("block in quick on em1 inet from (em1:network) to any # guests apart"), Some(noted));
    }

    #[test]
    fn a_network_rule_survives_json_and_unknown_fields_are_refused() {
        for (rule, _) in samples().into_iter().filter(|(r, _)| matches!(r, Rule::Net { .. })) {
            let j = serde_json::to_string(&rule).unwrap();
            assert_eq!(serde_json::from_str::<Rule>(&j).unwrap(), rule, "{j}");
        }
        let j = r#"{"net":{"iface":"em1","action":"block","family":"v4","proto":"any","from":"this_network","to":"any","ports":null,"note":null,"extra":1}}"#;
        assert!(serde_json::from_str::<Rule>(j).is_err());
        let j = r#"{"net":{"iface":"em1","action":"block","family":"inet","proto":"any","from":"this_network","to":"any","ports":null,"note":null}}"#;
        assert!(serde_json::from_str::<Rule>(j).is_err(), "family spelled wrong");
    }

    #[test]
    fn a_net_line_for_another_card_does_not_read_as_this_networks_form() {
        // `(em2:network)` on a rule for em1 is not something the tool writes.
        assert_eq!(Rule::from_line("block in quick on em1 inet from (em2:network) to any"), None);
        assert_eq!(Rule::from_line("block in quick on em1 inet from any to { 10.0.0.0/8 }"), None, "a list of one is written bare");
    }

    #[test]
    fn every_rule_writes_its_canonical_line_and_reads_back_to_itself() {
        for (rule, line) in samples() {
            assert_eq!(rule.to_line().unwrap(), line);
            assert_eq!(Rule::from_line(line), Some(rule), "{line}");
        }
    }

    #[test]
    fn a_line_the_tool_would_not_write_is_not_its_own() {
        for line in [
            "",
            "# just a comment",
            "nat on em0 inet from 192.0.2.0/24 to any -> (em0)",
            "match out on em0 inet from 192.0.2.0/24 to any nat-to (em0) round-robin",
            "match out on em0  inet from 192.0.2.0/24 to any nat-to (em0)",
            "match out on em0 inet from 192.0.2.5/24 to any nat-to (em1)",
            "pass in quick on em1 inet proto tcp from any to (em1) port 22 # a # b",
            "pass in quick on em1 inet proto tcp from any to (em1) port 22 flags S/SA",
            "block drop in on em1 inet all",
            "pass in quick on em1 inet6 proto udp from any port 68 to any port 67",
        ] {
            assert_eq!(Rule::from_line(line), None, "{line:?}");
        }
    }

    #[test]
    fn values_that_do_not_belong_are_refused_when_writing() {
        let nat = |ext: &str, source: &str, note: Option<&str>| Rule::Nat { ext: ext.into(), source: parse_cidr(source).unwrap_or(cidr("192.0.2.0/24")), note: note.map(str::to_string) };
        for bad in ["", "em", "0em0", "EM0", "em0 ", "em0;", "-em0", "em0\n", "em0\"", "em0$", "em0.", "em0.x", "em 0"] {
            assert!(nat(bad, "192.0.2.0/24", None).to_line().is_err(), "{bad:?}");
        }
        for bad in ["a\nb", "a\"b", "x$y", "a`b", "a;b", "a#b", "a\\b", "a\0b", "", &"x".repeat(65)] {
            assert!(nat("em0", "192.0.2.0/24", Some(bad)).to_line().is_err(), "{bad:?}");
        }
        assert!(nat("em0", "192.0.2.0/24", Some("ok note-1_2.")).to_line().is_ok());
        // a preset that does not exist for the family
        for (preset, family) in [(Preset::Dhcp4, Fam::V6), (Preset::Dhcp6, Fam::V4), (Preset::Icmp, Fam::V6), (Preset::Icmp6, Fam::V4)] {
            assert!(Rule::Allow { iface: "em1".into(), preset, family, note: None }.to_line().is_err(), "{preset:?} {family:?}");
        }
        // a port-forward target with a range on the other side, or a port range backwards
        let fwd = |to_port| Rule::Forward { ext: "em0".into(), proto: Proto::Tcp, port: PortRange { from: 8000, to: 8010 }, to: ip("192.0.2.10"), to_port, note: None };
        assert!(fwd(Some(80)).to_line().is_err(), "a range cannot map to one port");
        for (from, to) in [(9, 3), (0, 3), (3, 0)] {
            let r = Rule::Forward { ext: "em0".into(), proto: Proto::Tcp, port: PortRange { from, to }, to: ip("192.0.2.10"), to_port: None, note: None };
            assert!(r.to_line().is_err(), "{from}:{to}");
        }
    }

    #[test]
    fn addresses_ports_and_prefixes_are_checked() {
        for ok in ["192.0.2.0/24", "198.51.100.7/32", "2001:db8::/32", "2001:db8:1::5/128", "10.0.0.0/8"] {
            assert!(parse_cidr(ok).is_ok(), "{ok}");
        }
        for bad in ["192.0.2.0", "192.0.2.0/33", "192.0.2.0/0", "2001:db8::/129", "fe80::1%em0/64", "192.0.2.0/24 x", "any", "0.0.0.0/0", "::/0", "192.0.2.0/-1", "192.0.2/24", "256.0.0.1/24", "-1.0.0.0/8", "1;2/8"] {
            assert!(parse_cidr(bad).is_err(), "{bad}");
        }
        for ok in ["1", "80", "65535", "8000:8010"] {
            assert!(parse_port_range(ok).is_ok(), "{ok}");
        }
        for bad in ["0", "65536", "-1", "80:70", "a", "", "80:", ":80", "80-90", "1 2", "80 "] {
            assert!(parse_port_range(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_port_range("8000:8000").unwrap().to_string(), "8000");
        assert!(parse_ip("192.0.2.10").is_ok() && parse_ip("2001:db8::10").is_ok());
        for bad in ["fe80::1%em0", "192.0.2.10 ", "x", "", "0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1"] {
            assert!(parse_ip(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rules_travel_as_json_and_come_back_equal() {
        for (rule, line) in samples() {
            let json = serde_json::to_string(&rule).unwrap();
            let back: Rule = serde_json::from_str(&json).unwrap();
            assert_eq!(back, rule, "{line}: {json}");
        }
        let nat = Rule::Nat { ext: "em0".into(), source: cidr("192.0.2.0/24"), note: None };
        assert_eq!(serde_json::to_string(&nat).unwrap(), r#"{"nat":{"ext":"em0","source":"192.0.2.0/24","note":null}}"#);
    }

    #[test]
    fn json_with_bad_values_or_extra_fields_is_refused() {
        for bad in [
            r#"{"nat":{"ext":"em0","source":"192.0.2.0","note":null}}"#,
            r#"{"nat":{"ext":"em0","source":"192.0.2.0/24","note":null,"extra":1}}"#,
            r#"{"forward":{"ext":"em0","proto":"icmp","port":"80","to":"192.0.2.10","to_port":null,"note":null}}"#,
            r#"{"forward":{"ext":"em0","proto":"tcp","port":"0","to":"192.0.2.10","to_port":null,"note":null}}"#,
            r#"{"forward":{"ext":"em0","proto":"tcp","port":"80","to":"nope","to_port":null,"note":null}}"#,
            r#"{"other":{}}"#,
            "[]",
        ] {
            assert!(serde_json::from_str::<Rule>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn summaries_say_what_a_rule_does_in_plain_words() {
        let all: Vec<String> = samples().iter().map(|(r, _)| r.summary()).collect();
        assert_eq!(all[0], "NAT 192.0.2.0/24 out through em0");
        assert_eq!(all[2], "forward tcp 8080 on em0 to 192.0.2.10:80");
        assert_eq!(all[3], "forward udp 8000:8010 on em0 to [2001:db8:1::10]");
        assert_eq!(all[4], "allow the forwarded tcp 80 to 192.0.2.10 in on em0");
        assert_eq!(all[5], "block in on em1 (IPv4)");
        assert_eq!(all[6], "pass out on em1 (IPv6)");
        assert_eq!(all[7], "allow ssh in on em1 (IPv4)");
        assert_eq!(all[9], "allow DNS in on em1 (IPv4)");
        assert_eq!(all[10], "allow DHCP in on em1 (IPv4)");
        assert_eq!(all[11], "allow DHCPv6 in on em1 (IPv6)");
        assert_eq!(all[13], "allow ICMPv6 on em1 (IPv6)");
        assert_eq!(samples()[1].0.note(), Some("LAN v6"));
        assert_eq!(samples()[0].0.note(), None);
    }

    #[test]
    fn a_rule_is_canonical_only_in_its_own_block() {
        for (rule, line) in samples() {
            for b in BlockName::ALL {
                assert_eq!(canonical(b, line), b == rule.block(), "{line} in {b}");
            }
        }
        assert!(!canonical(BlockName::Nat, "# a comment"));
    }

    #[test]
    fn the_nat_source_family_decides_the_line() {
        assert!(Rule::Nat { ext: "em0".into(), source: cidr("192.0.2.0/24"), note: None }.to_line().unwrap().contains(" inet from "));
        assert!(Rule::Nat { ext: "em0".into(), source: cidr("2001:db8::/32"), note: None }.to_line().unwrap().contains(" inet6 from "));
    }
}
