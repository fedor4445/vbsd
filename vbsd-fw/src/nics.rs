//! Network card detection: what each interface is, and what role to propose for it.
//!
//! This file has no input or output and no dependency on the rest of the tool, so the same file is
//! used by vbsd-net, vbsd-fw and vbsd-ids (`router-tools-design/check-nics.sh` checks the copies are
//! identical). It works on the text of `ifconfig -a`, `netstat -rn` and the helper's `show-hw`
//! answer, and only ever proposes: nothing here changes anything.

use std::collections::BTreeMap;

/// What the interface is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A network card (its driver registers a device).
    Physical,
    /// A tunnel, loopback, bridge, VLAN, virtual pair and the like.
    Virtual,
}

/// One interface, with what could be found out about it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts about one card, not a state machine
pub struct Detected {
    pub name: String,
    pub kind: Kind,
    /// The hardware description the driver gives ("Intel(R) I350 Gigabit Network Connection").
    pub hardware: Option<String>,
    /// The bus or parent device it hangs off (`pci2`).
    pub bus: Option<String>,
    pub mac: Option<String>,
    pub up: bool,
    /// A cable or carrier is present.
    pub link: bool,
    /// Speed and duplex in words ("1 Gb/s full-duplex").
    pub speed: Option<String>,
    /// IPv4 and global IPv6 addresses.
    pub addrs: Vec<String>,
    /// The default route goes out through it.
    pub default_route: bool,
    /// `rc.conf` makes it a DHCP client.
    pub dhcp: bool,
}

const VIRTUAL_PREFIXES: [&str; 20] = [
    "lo", "wg", "tun", "tap", "epair", "bridge", "vlan", "lagg", "gif", "gre", "pflog", "pfsync", "enc", "ipfw", "tailscale", "vxlan", "ovpn", "disc", "edsc", "stf",
];

/// The driver name and the unit (`igb1` is `igb` and 1, `mlx4en0` is `mlx4en` and 0). A VLAN such as
/// `igb1.20` has no unit of its own.
fn split_name(name: &str) -> Option<(&str, &str)> {
    let at = name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    let (driver, unit) = name.split_at(at);
    let plain_driver = driver.chars().next().is_some_and(|c| c.is_ascii_lowercase()) && driver.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    (plain_driver && !unit.is_empty()).then_some((driver, unit))
}

/// A name the helper may pass to `sysctl`: letters, then digits, nothing else.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 16 && name.chars().next().is_some_and(|c| c.is_ascii_lowercase()) && split_name(name).is_some()
}

/// The name says it is not a card.
#[must_use]
pub fn virtual_by_name(name: &str) -> bool {
    if name.contains('.') {
        return true;
    }
    // The letters the name starts with: `epair0a` is an epair, `lo0` is the loopback.
    let base: String = name.chars().take_while(char::is_ascii_alphabetic).collect();
    VIRTUAL_PREFIXES.contains(&base.as_str())
}

/// What the helper's `show-hw` prints for one card: `hw NAME PARENT DESCRIPTION` (`-` for no parent).
#[must_use]
pub fn hw_line(name: &str, parent: &str, desc: &str) -> String {
    let clean = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string();
    let parent = clean(parent);
    let parent = if parent.is_empty() || parent.contains(char::is_whitespace) { "-".to_string() } else { parent };
    format!("hw {name} {parent} {}\n", clean(desc))
}

/// The cards the driver registered, from the text of `show-hw`: name to (parent, description).
#[must_use]
pub fn parse_hw(text: &str) -> BTreeMap<String, (Option<String>, String)> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let mut w = line.splitn(4, ' ');
        if w.next() != Some("hw") {
            continue;
        }
        let (Some(name), Some(parent), desc) = (w.next(), w.next(), w.next().unwrap_or("")) else { continue };
        if !valid_name(name) {
            continue;
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.');
        let parent = (parent != "-" && parent.chars().all(plain)).then(|| parent.to_string());
        let desc: String = desc.chars().filter(|c| !c.is_control()).collect();
        out.insert(name.to_string(), (parent, desc.trim().chars().take(120).collect()));
    }
    out
}

/// "1000baseT <full-duplex>" and friends, in words.
fn speed_words(media: &str) -> Option<String> {
    let inner = media.split_once('(')?.1.split_once(')')?.0;
    let (kind, rest) = inner.split_once(' ').map_or((inner, ""), |(k, r)| (k, r));
    let lower = kind.to_ascii_lowercase();
    let rate = [("10gbase", "10 Gb/s"), ("25gbase", "25 Gb/s"), ("2500base", "2.5 Gb/s"), ("5gbase", "5 Gb/s"), ("1000base", "1 Gb/s"), ("100base", "100 Mb/s"), ("10base", "10 Mb/s")]
        .iter()
        .find(|(p, _)| lower.starts_with(p))
        .map_or_else(|| kind.to_string(), |(_, r)| (*r).to_string());
    let duplex = rest.trim_matches(|c| c == '<' || c == '>').trim();
    Some(if duplex.is_empty() { rate } else { format!("{rate} {duplex}") })
}

struct Facts {
    name: String,
    up: bool,
    link: bool,
    mac: Option<String>,
    speed: Option<String>,
    addrs: Vec<String>,
}

fn facts(ifconfig: &str) -> Vec<Facts> {
    let mut out: Vec<Facts> = Vec::new();
    for line in ifconfig.lines() {
        if !line.starts_with(['\t', ' ']) && !line.is_empty() {
            let Some((name, rest)) = line.split_once(": flags=") else { continue };
            let flags = rest.split(['<', '>']).nth(1).unwrap_or_default();
            out.push(Facts { name: name.to_string(), up: flags.split(',').any(|f| f == "UP"), link: false, mac: None, speed: None, addrs: Vec::new() });
            continue;
        }
        let Some(f) = out.last_mut() else { continue };
        let t: Vec<&str> = line.split_whitespace().collect();
        match t.as_slice() {
            ["ether", mac, ..] => f.mac = Some((*mac).to_string()),
            ["media:", ..] => f.speed = speed_words(line),
            ["status:", rest @ ..] => f.link = rest.first().is_some_and(|w| *w == "active"),
            ["inet", addr, "netmask", mask, ..] => {
                let bits = u32::from_str_radix(mask.trim_start_matches("0x"), 16).map_or(0, u32::count_ones);
                f.addrs.push(format!("{addr}/{bits}"));
            }
            ["inet6", addr, "prefixlen", len, ..] => {
                let a = addr.split('%').next().unwrap_or_default();
                if !a.to_ascii_lowercase().starts_with("fe80") {
                    f.addrs.push(format!("{a}/{len}"));
                }
            }
            _ => {}
        }
    }
    out
}

/// The interfaces `netstat -rn` says the default routes leave through. The interface is the column
/// the table's own header calls `Netif` (the last column can be `Expire`, a number); without a
/// header the fourth word is taken.
#[must_use]
pub fn default_interfaces(netstat: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut col = 3;
    for line in netstat.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.first() == Some(&"Destination") {
            col = t.iter().position(|w| *w == "Netif").unwrap_or(3);
            continue;
        }
        if t.len() > col && t.first() == Some(&"default") {
            let Some(netif) = t.get(col) else { continue };
            if !out.iter().any(|o| o == netif) {
                out.push((*netif).to_string());
            }
        }
    }
    out
}

/// A default route out of `igb1.20` is also one out of the card `igb1` carries it.
fn leaves_through(defaults: &[String], name: &str) -> bool {
    defaults.iter().any(|d| d == name || d.strip_prefix(name).is_some_and(|rest| rest.starts_with('.')))
}

/// Put what the system says together. `hw` is the helper's answer (`None` when it could not be read:
/// the kind then comes from the name). `dhcp` lists the interfaces `rc.conf` makes DHCP clients.
#[must_use]
pub fn detect(ifconfig: &str, hw: Option<&str>, netstat: &str, dhcp: &[String]) -> Vec<Detected> {
    let hardware = hw.map(parse_hw);
    let defaults = default_interfaces(netstat);
    facts(ifconfig)
        .into_iter()
        .map(|f| {
            let known = hardware.as_ref().and_then(|h| h.get(&f.name));
            let kind = match (&hardware, known) {
                // Not in the driver's list: a failed `%desc` question must not hide a real card, so
                // the name decides (as when there is no answer at all).
                (_, None) if virtual_by_name(&f.name) => Kind::Virtual,
                _ => Kind::Physical,
            };
            Detected {
                kind,
                hardware: known.map(|(_, d)| d.clone()).filter(|d| !d.is_empty()),
                bus: known.and_then(|(p, _)| p.clone()),
                mac: f.mac,
                up: f.up,
                link: f.link,
                speed: f.speed,
                addrs: f.addrs,
                default_route: leaves_through(&defaults, &f.name),
                dhcp: dhcp.contains(&f.name),
                name: f.name,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Wan,
    Lan,
    /// Not proposed for anything yet (no cable).
    Unused,
}

impl Role {
    /// The word to put in a role field.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Role::Wan => "WAN",
            Role::Lan => "LAN",
            Role::Unused => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub name: String,
    pub role: Role,
    /// One plain sentence: why.
    pub why: String,
}

/// Propose a role for each physical card. Never for a virtual interface, and never a guess between
/// equals: when two cards could be the WAN, none is proposed and the person chooses.
#[must_use]
pub fn propose(all: &[Detected]) -> Vec<Proposal> {
    let cards: Vec<&Detected> = all.iter().filter(|d| d.kind == Kind::Physical).collect();
    let wan: Option<&str> = {
        let routed: Vec<&&Detected> = cards.iter().filter(|d| d.default_route).collect();
        if routed.len() == 1 {
            routed.first().map(|d| d.name.as_str())
        } else if routed.is_empty() {
            // No default route yet: a DHCP card with a link, or the only linked card with no address.
            let dhcp: Vec<&&Detected> = cards.iter().filter(|d| d.link && d.dhcp).collect();
            let bare: Vec<&&Detected> = cards.iter().filter(|d| d.link && d.addrs.is_empty()).collect();
            if dhcp.len() == 1 {
                dhcp.first().map(|d| d.name.as_str())
            } else if dhcp.is_empty() && bare.len() == 1 && cards.iter().filter(|d| d.link).count() >= 1 {
                bare.first().map(|d| d.name.as_str())
            } else {
                None
            }
        } else {
            None
        }
    };
    cards
        .iter()
        .map(|d| {
            let (role, why) = if !d.link {
                (Role::Unused, "no cable or no carrier on it".to_string())
            } else if Some(d.name.as_str()) == wan {
                let why = if d.default_route {
                    "the default route goes out through it"
                } else if d.dhcp {
                    "it asks for an address by DHCP and has a link"
                } else {
                    "it is the only linked card with no address yet"
                };
                (Role::Wan, why.to_string())
            } else if wan.is_some() {
                (Role::Lan, "a linked card that is not the WAN".to_string())
            } else {
                (Role::Unused, "it is not clear which card faces the internet: choose".to_string())
            };
            Proposal { name: d.name.clone(), role, why }
        })
        .collect()
}

/// A sentence about the whole machine when it is not set up to be a router yet.
#[must_use]
pub fn machine_note(all: &[Detected]) -> Option<String> {
    let cards = all.iter().filter(|d| d.kind == Kind::Physical).count();
    match cards {
        0 => Some("no network card was found".to_string()),
        1 => Some("only one network card was found: a router needs a second one (or a VLAN on this one)".to_string()),
        _ => None,
    }
}

/// What changed between two looks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub appeared: Vec<String>,
    pub gone: Vec<String>,
}

/// Cards (physical ones only) that appeared or went away since the last look.
#[must_use]
pub fn diff(old: &[Detected], new: &[Detected]) -> Changes {
    let names = |v: &[Detected]| v.iter().filter(|d| d.kind == Kind::Physical).map(|d| d.name.clone()).collect::<Vec<_>>();
    let (o, n) = (names(old), names(new));
    Changes { appeared: n.iter().filter(|x| !o.contains(x)).cloned().collect(), gone: o.iter().filter(|x| !n.contains(x)).cloned().collect() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IFCONFIG: &str = "\
igb0: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\toptions=4e527bb<RXCSUM,TXCSUM>
\tether 00:25:90:aa:bb:01
\tinet 198.51.100.7 netmask 0xffffff00 broadcast 198.51.100.255
\tinet6 fe80::225:90ff:feaa:bb01%igb0 prefixlen 64 scopeid 0x1
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
igb1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 00:25:90:aa:bb:02
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 2001:db8::1 prefixlen 64
\tmedia: Ethernet autoselect (100baseTX <full-duplex>)
\tstatus: active
igb2: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 00:25:90:aa:bb:03
\tmedia: Ethernet autoselect
\tstatus: no carrier
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
wg0: flags=10080c1<UP,RUNNING,NOARP,MULTICAST,LOWER_UP> metric 0 mtu 1420
\tinet 10.77.0.1 netmask 0xffffff00
igb1.20: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.0.2.129 netmask 0xffffff80
";
    const HW: &str = "hw igb0 pci2 Intel(R) I350 Gigabit Network Connection\nhw igb1 pci2 Intel(R) I350 Gigabit Network Connection\nhw igb2 pci2 Intel(R) I350 Gigabit Network Connection\n";
    const NETSTAT: &str = "Routing tables\n\nInternet:\nDestination        Gateway            Flags     Netif Expire\ndefault            198.51.100.1       UGS        igb0\n127.0.0.1          link#4             UH          lo0\n\nInternet6:\nDestination                       Gateway                       Flags     Netif Expire\ndefault                           fe80::1%igb0                  UG         igb0\n";

    fn all() -> Vec<Detected> {
        detect(IFCONFIG, Some(HW), NETSTAT, &[])
    }

    fn get<'a>(v: &'a [Detected], n: &str) -> &'a Detected {
        v.iter().find(|d| d.name == n).unwrap()
    }

    #[test]
    fn cards_are_told_from_virtual_interfaces_by_the_driver() {
        let d = all();
        assert_eq!(d.iter().map(|x| (x.name.as_str(), x.kind)).collect::<Vec<_>>(), [("igb0", Kind::Physical), ("igb1", Kind::Physical), ("igb2", Kind::Physical), ("lo0", Kind::Virtual), ("wg0", Kind::Virtual), ("igb1.20", Kind::Virtual)]);
        let c = get(&d, "igb0");
        assert_eq!(c.hardware.as_deref(), Some("Intel(R) I350 Gigabit Network Connection"));
        assert_eq!((c.bus.as_deref(), c.mac.as_deref(), c.speed.as_deref()), (Some("pci2"), Some("00:25:90:aa:bb:01"), Some("1 Gb/s full-duplex")));
        assert!(c.link && c.up && c.default_route && !c.dhcp);
        assert_eq!(c.addrs, ["198.51.100.7/24"], "the link-local address is left out");
        assert_eq!(get(&d, "igb1").addrs, ["192.0.2.1/24", "2001:db8::1/64"]);
        assert_eq!(get(&d, "igb1").speed.as_deref(), Some("100 Mb/s full-duplex"));
        let c = get(&d, "igb2");
        assert!(!c.link && !c.up && c.speed.is_none());
    }

    #[test]
    fn without_the_hardware_answer_the_name_decides() {
        let d = detect(IFCONFIG, None, NETSTAT, &[]);
        assert_eq!(get(&d, "igb0").kind, Kind::Physical);
        assert!(get(&d, "igb0").hardware.is_none());
        for v in ["lo0", "wg0", "igb1.20"] {
            assert_eq!(get(&d, v).kind, Kind::Virtual, "{v}");
        }
        for n in ["lo0", "wg0", "tun3", "tap0", "epair0a", "bridge0", "vlan4", "lagg0", "tailscale0", "gif0", "pflog0", "em0.100"] {
            assert!(virtual_by_name(n), "{n}");
        }
        for n in ["em0", "igb1", "re0", "ix3", "vtnet0", "bge0", "ixl2", "cxgbe0", "mlx4en0"] {
            assert!(!virtual_by_name(n), "{n}");
        }
    }

    #[test]
    fn the_hardware_text_is_read_strictly() {
        let h = parse_hw("hw em0 pci1 Intel PRO/1000\nhw bad;name pci1 x\nhw evil0\nnoise\nhw re0 - Realtek 8168\nhw wg0 pci9\u{1b}[31m x\nhw igb1 two words x\n");
        assert_eq!(h.keys().map(String::as_str).collect::<Vec<_>>(), ["em0", "igb1", "re0", "wg0"]);
        assert_eq!(h["em0"], (Some("pci1".to_string()), "Intel PRO/1000".to_string()));
        assert_eq!(h["re0"], (None, "Realtek 8168".to_string()));
        assert_eq!(h["wg0"], (None, "x".to_string()), "a parent with odd characters is dropped, the description is cleaned");
        for good in ["em0", "igb12", "vtnet0", "ixl2", "mlx4en0"] {
            assert!(valid_name(good), "{good}");
        }
        for bad in ["", "0em", "em", "em0.1", "em0;ls", "Em0", "em 0", "-em0", "em0\n", "abcdefghijklmnop0"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert_eq!(hw_line("em0", "pci1", "Intel \u{1b}[31m PRO"), "hw em0 pci1 Intel [31m PRO\n", "control characters are dropped");
        assert_eq!(hw_line("em0", "", "x"), "hw em0 - x\n");
        assert!(parse_hw(&hw_line("em0", "pci 1", "x\ny")).contains_key("em0"));
    }

    #[test]
    fn speeds_are_in_words() {
        for (media, want) in [
            ("\tmedia: Ethernet autoselect (1000baseT <full-duplex>)", "1 Gb/s full-duplex"),
            ("\tmedia: Ethernet autoselect (100baseTX <half-duplex>)", "100 Mb/s half-duplex"),
            ("\tmedia: Ethernet autoselect (10Gbase-T <full-duplex>)", "10 Gb/s full-duplex"),
            ("\tmedia: Ethernet autoselect (2500Base-T <full-duplex>)", "2.5 Gb/s full-duplex"),
            ("\tmedia: Ethernet autoselect (10Gbase-SR <full-duplex,rxpause,txpause>)", "10 Gb/s full-duplex,rxpause,txpause"),
            ("\tmedia: Ethernet autoselect (weird <full-duplex>)", "weird full-duplex"),
        ] {
            assert_eq!(speed_words(media).as_deref(), Some(want), "{media}");
        }
        assert_eq!(speed_words("\tmedia: Ethernet autoselect"), None);
        assert_eq!(speed_words("\tmedia: Ethernet autoselect ()").as_deref(), Some(""), "an empty bracket says nothing");
    }

    #[test]
    fn the_default_route_interface_comes_from_netstat() {
        assert_eq!(default_interfaces(NETSTAT), ["igb0"]);
        assert!(default_interfaces("").is_empty());
        assert_eq!(default_interfaces("default 1.2.3.4 UGS em0\ndefault fe80::1%em1 UG em1\ndefault 5.6.7.8 UGS em0\n"), ["em0", "em1"]);
    }

    #[test]
    fn an_expire_column_does_not_become_the_interface_and_a_vlan_route_credits_its_card() {
        let ns = "Internet6:\nDestination Gateway Flags Netif Expire\ndefault fe80::1%igb0 UG igb0\nfe80::/64 link#1 U igb0\n\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGS igb1.20 3600\n";
        assert_eq!(default_interfaces(ns), ["igb0", "igb1.20"]);
        assert!(leaves_through(&default_interfaces(ns), "igb1") && !leaves_through(&default_interfaces(ns), "igb"));
    }

    #[test]
    fn a_card_the_driver_list_missed_is_still_a_card() {
        let ifc = "igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tether 00:11:22:33:44:55\n\tstatus: active\n";
        let d = detect(ifc, Some("hw igb9 - Other card\n"), "", &[]);
        assert_eq!(d.iter().find(|x| x.name == "igb0").unwrap().kind, Kind::Physical);
    }

    fn roles(d: &[Detected]) -> Vec<(String, Role)> {
        propose(d).into_iter().map(|p| (p.name, p.role)).collect()
    }

    #[test]
    fn the_card_with_the_default_route_is_the_wan_and_linked_others_are_lan() {
        let d = all();
        assert_eq!(roles(&d), [("igb0".to_string(), Role::Wan), ("igb1".to_string(), Role::Lan), ("igb2".to_string(), Role::Unused)]);
        let p = propose(&d);
        assert!(p[0].why.contains("default route") && p[2].why.contains("no cable"), "{p:?}");
        assert_eq!(Role::Wan.word(), "WAN");
        assert_eq!(Role::Unused.word(), "");
    }

    #[test]
    fn with_no_default_route_a_dhcp_card_with_a_link_is_the_wan() {
        let d = detect(IFCONFIG, Some(HW), "", &["igb1".to_string()]);
        let p = propose(&d);
        assert_eq!((p[0].role, p[1].role), (Role::Lan, Role::Wan), "{p:?}");
        assert!(p[1].why.contains("DHCP"));
    }

    #[test]
    fn two_equal_candidates_get_no_guess() {
        let d = detect(IFCONFIG, Some(HW), "", &["igb0".to_string(), "igb1".to_string()]);
        let p = propose(&d);
        assert!(p.iter().all(|x| x.role != Role::Wan && x.role != Role::Lan), "{p:?}");
        assert!(p[0].why.contains("choose") && p[1].why.contains("choose") && p[2].why.contains("no cable"), "{p:?}");
        // two cards both carrying a default route: also no guess
        let d = detect(IFCONFIG, Some(HW), "default 1.1.1.1 UGS igb0\ndefault 2.2.2.2 UGS igb1\n", &[]);
        assert!(propose(&d).iter().all(|p| p.role != Role::Wan));
    }

    #[test]
    fn a_lone_linked_card_with_no_address_is_the_wan() {
        let text = "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tether 00:00:00:00:00:01\n\tstatus: active\nem1: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tstatus: no carrier\n";
        let d = detect(text, None, "", &[]);
        let p = propose(&d);
        assert_eq!((p[0].role, p[1].role), (Role::Wan, Role::Unused), "{p:?}");
    }

    #[test]
    fn virtual_interfaces_never_get_a_proposal_and_the_machine_note_counts_cards() {
        let d = all();
        assert!(propose(&d).iter().all(|p| p.name.starts_with("igb") && !p.name.contains('.')));
        assert_eq!(machine_note(&d), None);
        let one = detect("em0: flags=8843<UP> metric 0 mtu 1500\n\tstatus: active\nlo0: flags=8049<UP,LOOPBACK> metric 0 mtu 16384\n", None, "", &[]);
        assert!(machine_note(&one).unwrap().contains("only one network card"));
        assert!(machine_note(&detect("lo0: flags=8049<UP,LOOPBACK> metric 0 mtu 16384\n", None, "", &[])).unwrap().contains("no network card"));
        assert!(propose(&detect("", None, "", &[])).is_empty());
    }

    #[test]
    fn a_card_that_appears_or_goes_is_noticed_and_virtual_changes_are_not() {
        let before = all();
        let mut after: Vec<Detected> = before.iter().filter(|d| d.name != "igb2").cloned().collect();
        let mut extra = get(&before, "igb0").clone();
        extra.name = "igb3".to_string();
        after.push(extra);
        let mut tun = get(&before, "wg0").clone();
        tun.name = "wg1".to_string();
        after.push(tun);
        assert_eq!(diff(&before, &after), Changes { appeared: vec!["igb3".to_string()], gone: vec!["igb2".to_string()] });
        assert_eq!(diff(&before, &before), Changes::default());
    }
}
