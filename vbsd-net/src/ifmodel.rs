//! The interface model read from `rc.conf` (IPv4 and IPv6 alike).

use crate::net::{Ipv4Cidr, Ipv6Cidr};
use crate::rcconf::{is_owned, Effective};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Hardware offloads the person switched off on a card: each `true` is written as `-flag` after the
/// address in `ifconfig_<if>`. A flag that is not written is left to the driver.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Offload {
    pub rxcsum: bool,
    pub txcsum: bool,
    pub tso: bool,
    pub lro: bool,
}

impl Offload {
    /// The `ifconfig` words, in a fixed order.
    pub const FLAGS: [&'static str; 4] = ["rxcsum", "txcsum", "tso", "lro"];

    #[must_use]
    pub fn is_empty(self) -> bool {
        self == Offload::default()
    }

    #[must_use]
    pub fn get(self, flag: &str) -> bool {
        match flag {
            "rxcsum" => self.rxcsum,
            "txcsum" => self.txcsum,
            "tso" => self.tso,
            "lro" => self.lro,
            _ => false,
        }
    }

    #[must_use]
    pub fn with(mut self, flag: &str, off: bool) -> Self {
        match flag {
            "rxcsum" => self.rxcsum = off,
            "txcsum" => self.txcsum = off,
            "tso" => self.tso = off,
            "lro" => self.lro = off,
            _ => {}
        }
        self
    }

    /// The `ifconfig` words that switch one flag: the checksum offloads have an IPv6 twin
    /// (`rxcsum6`, `txcsum6`) that `-rxcsum` alone leaves on, so both are written.
    #[must_use]
    pub fn words_of(flag: &str) -> &'static [&'static str] {
        match flag {
            "rxcsum" => &["rxcsum", "rxcsum6"],
            "txcsum" => &["txcsum", "txcsum6"],
            "tso" => &["tso"],
            "lro" => &["lro"],
            _ => &[],
        }
    }

    /// The flag an `ifconfig` word belongs to.
    #[must_use]
    pub fn flag_of(word: &str) -> Option<&'static str> {
        Self::FLAGS.iter().copied().find(|f| Self::words_of(f).contains(&word))
    }

    /// `-rxcsum -rxcsum6 -tso` and so on, empty when nothing is off.
    #[must_use]
    pub fn words(self) -> Vec<String> {
        Self::FLAGS.iter().filter(|f| self.get(f)).flat_map(|f| Self::words_of(f).iter().map(|w| format!("-{w}"))).collect()
    }
}

/// How an interface gets its IPv4 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V4 {
    None,
    Dhcp,
    SyncDhcp,
    Static(Ipv4Cidr),
    /// A line the tool does not model; shown as it is, never rewritten.
    Custom(String),
}

/// How an interface gets its IPv6 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V6 {
    None,
    /// Router advertisements (`accept_rtadv`).
    Slaac,
    Static(Ipv6Cidr),
    Custom(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub v4: V4,
    pub v6: V6,
    /// The raw values of `ifconfig_<if>_aliasN` and `_ipv6_aliasN`.
    pub aliases: Vec<String>,
    /// The role label (`ifconfig_<if>_descr`).
    pub descr: Option<String>,
    /// For a VLAN: its parent and VLAN id.
    pub vlan_of: Option<(String, u16)>,
    /// A `vlans_<if>` entry that is not a plain number (old style); the parent is read-only.
    pub custom_vlans: bool,
    /// Offloads switched off in `ifconfig_<if>`.
    pub offload: Offload,
}

impl Iface {
    fn new(name: &str) -> Self {
        Iface { name: name.to_string(), v4: V4::None, v6: V6::None, aliases: Vec::new(), descr: None, vlan_of: None, custom_vlans: false, offload: Offload::default() }
    }

    /// True when something about this interface is not modelled, so the tool shows it read-only.
    #[must_use]
    pub fn is_custom(&self) -> bool {
        matches!(self.v4, V4::Custom(_)) || matches!(self.v6, V6::Custom(_)) || self.custom_vlans
    }
}

/// Which address family the router's own connections try first (`ip6addrctl_policy`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AddrPolicy {
    /// The system's own order (`AUTO`, also when the variable is not set).
    #[default]
    Auto,
    Ipv4First,
    Ipv6First,
    /// Any other value: shown as it is, never rewritten.
    Other(String),
}

impl AddrPolicy {
    #[must_use]
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            None | Some("" | "AUTO") => AddrPolicy::Auto,
            Some("ipv4_prefer") => AddrPolicy::Ipv4First,
            Some("ipv6_prefer") => AddrPolicy::Ipv6First,
            Some(other) => AddrPolicy::Other(other.to_string()),
        }
    }

    /// The `rc.conf` value; `None` for the default (the variable is removed).
    #[must_use]
    pub fn value(&self) -> Option<String> {
        match self {
            AddrPolicy::Auto => None,
            AddrPolicy::Ipv4First => Some("ipv4_prefer".into()),
            AddrPolicy::Ipv6First => Some("ipv6_prefer".into()),
            AddrPolicy::Other(o) => Some(o.clone()),
        }
    }

    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            AddrPolicy::Auto => "automatic (the system's own order)".into(),
            AddrPolicy::Ipv4First => "IPv4 first".into(),
            AddrPolicy::Ipv6First => "IPv6 first".into(),
            AddrPolicy::Other(o) => format!("a setting this tool does not edit ({o})"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Net {
    pub addr_policy: AddrPolicy,
    pub ifaces: Vec<Iface>,
    pub default4: Option<Ipv4Addr>,
    pub default6: Option<crate::net::Gw6>,
    pub forward4: bool,
    pub forward6: bool,
}

#[must_use]
pub fn parse_v4(value: &str) -> V4 {
    parse_v4_full(value).0
}

/// The address part and the offloads of an `ifconfig_<if>` value. The four offload words
/// (`-rxcsum -txcsum -tso -lro`, and the IPv6 checksum twins `-rxcsum6 -txcsum6`) are taken out wherever they stand; anything else that is not
/// the address keeps the whole line `Custom`.
#[must_use]
pub fn parse_v4_full(value: &str) -> (V4, Offload) {
    let v = value.trim();
    let mut off = Offload::default();
    let mut rest: Vec<&str> = Vec::new();
    for w in v.split_whitespace() {
        match w.strip_prefix('-').and_then(Offload::flag_of) {
            Some(f) => off = off.with(f, true),
            None => rest.push(w),
        }
    }
    if off.is_empty() {
        return (parse_addr4(v), off);
    }
    (parse_addr4_tokens(&rest, v), off)
}

fn parse_addr4(v: &str) -> V4 {
    if v.is_empty() {
        return V4::None;
    }
    let t: Vec<&str> = v.split_whitespace().collect();
    parse_addr4_tokens(&t, v)
}

fn parse_addr4_tokens(t: &[&str], v: &str) -> V4 {
    if t.is_empty() {
        return V4::None;
    }
    match t {
        [w] if w.eq_ignore_ascii_case("dhcp") => V4::Dhcp,
        [w] if w.eq_ignore_ascii_case("syncdhcp") => V4::SyncDhcp,
        ["inet", cidr] => Ipv4Cidr::parse(cidr).map_or_else(|_| V4::Custom(v.to_string()), V4::Static),
        ["inet", addr, "netmask", mask] => Ipv4Cidr::from_netmask(addr, mask).map_or_else(|_| V4::Custom(v.to_string()), V4::Static),
        _ => V4::Custom(v.to_string()),
    }
}

#[must_use]
pub fn parse_v6(value: &str) -> V6 {
    let v = value.trim();
    if v.is_empty() {
        return V6::None;
    }
    let t: Vec<&str> = v.split_whitespace().collect();
    match t.as_slice() {
        ["inet6", "accept_rtadv"] => V6::Slaac,
        ["inet6", cidr] => Ipv6Cidr::parse(cidr).map_or_else(|_| V6::Custom(v.to_string()), V6::Static),
        ["inet6", addr, "prefixlen", len] => Ipv6Cidr::parse_prefixlen(addr, len).map_or_else(|_| V6::Custom(v.to_string()), V6::Static),
        _ => V6::Custom(v.to_string()),
    }
}

enum Slot {
    V4,
    V6,
    Descr,
    Alias,
}

/// Split the part after `ifconfig_` into the interface name and what the variable sets.
fn split_var(rest: &str) -> Option<(String, Slot)> {
    let (base, slot) = if let Some(i) = rest.find("_ipv6_alias") {
        (rest.get(..i)?, Slot::Alias)
    } else if let Some(i) = rest.find("_alias") {
        (rest.get(..i)?, Slot::Alias)
    } else if let Some(b) = rest.strip_suffix("_ipv6") {
        (b, Slot::V6)
    } else if let Some(b) = rest.strip_suffix("_descr") {
        (b, Slot::Descr)
    } else {
        (rest, Slot::V4)
    };
    let name = match base.split_once('_') {
        Some((parent, vid)) if !vid.is_empty() && vid.chars().all(|c| c.is_ascii_digit()) => format!("{parent}.{vid}"),
        Some(_) => return None,
        None => base.to_string(),
    };
    Some((name, slot))
}

fn yes(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1")
}

fn vlan_parts(name: &str) -> Option<(String, u16)> {
    let (parent, vid) = name.split_once('.')?;
    Some((parent.to_string(), vid.parse().ok()?))
}

/// Build the model from the values in force.
#[must_use]
pub fn from_rcconf(eff: &BTreeMap<String, Effective>) -> Net {
    let mut map: BTreeMap<String, Iface> = BTreeMap::new();
    let get = |map: &mut BTreeMap<String, Iface>, name: &str| -> String {
        map.entry(name.to_string()).or_insert_with(|| Iface::new(name));
        if let Some((parent, vid)) = vlan_parts(name) {
            map.entry(parent.clone()).or_insert_with(|| Iface::new(&parent));
            if let Some(i) = map.get_mut(name) {
                i.vlan_of = Some((parent, vid));
            }
        }
        name.to_string()
    };
    for (key, e) in eff {
        if !is_owned(key) {
            continue;
        }
        if let Some(rest) = key.strip_prefix("ifconfig_") {
            let Some((name, slot)) = split_var(rest) else { continue };
            let name = get(&mut map, &name);
            let Some(i) = map.get_mut(&name) else { continue };
            match slot {
                Slot::V4 => {
                    let (v4, off) = parse_v4_full(&e.value);
                    i.v4 = v4;
                    i.offload = off;
                }
                Slot::V6 => i.v6 = parse_v6(&e.value),
                Slot::Descr => i.descr = Some(e.value.clone()),
                Slot::Alias => i.aliases.push(e.value.clone()),
            }
        } else if let Some(parent) = key.strip_prefix("vlans_") {
            let parent = get(&mut map, parent);
            for token in e.value.split_whitespace() {
                if token.chars().all(|c| c.is_ascii_digit()) {
                    get(&mut map, &format!("{parent}.{token}"));
                } else if let Some(p) = map.get_mut(&parent) {
                    p.custom_vlans = true;
                }
            }
        }
    }
    let mut ifaces: Vec<Iface> = map.into_values().collect();
    ifaces.sort_by_key(|i| match &i.vlan_of {
        Some((parent, vid)) => (parent.clone(), Some(*vid)),
        None => (i.name.clone(), None),
    });
    let addr = |name: &str| eff.get(name).map(|e| e.value.as_str());
    Net {
        addr_policy: AddrPolicy::parse(addr("ip6addrctl_policy")),
        ifaces,
        default4: addr("defaultrouter").and_then(|v| v.parse().ok()),
        default6: addr("ipv6_defaultrouter").and_then(|v| v.parse().ok()),
        forward4: addr("gateway_enable").is_some_and(yes),
        forward6: addr("ipv6_gateway_enable").is_some_and(yes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Ipv4Cidr, Ipv6Cidr};
    use crate::rcconf::{effective, parse};

    fn net(text: &str) -> Net {
        from_rcconf(&effective(&parse(text), &[]))
    }

    fn iface<'a>(n: &'a Net, name: &str) -> &'a Iface {
        n.ifaces.iter().find(|i| i.name == name).unwrap_or_else(|| panic!("no {name} in {:?}", n.ifaces.iter().map(|i| &i.name).collect::<Vec<_>>()))
    }

    fn v4(s: &str) -> V4 {
        V4::Static(Ipv4Cidr::parse(s).unwrap())
    }

    #[test]
    fn a_zoned_link_local_gateway_is_read() {
        let n = net("ipv6_defaultrouter=\"fe80::1%em0\"\n");
        assert_eq!(n.default6.map(|g| g.to_string()), Some("fe80::1%em0".to_string()));
    }

    #[test]
    fn dhcp_syncdhcp_static_netmask_and_cidr_forms_read_the_same_way() {
        let n = net("ifconfig_em0=\"DHCP\"\nifconfig_em1=\"SYNCDHCP\"\nifconfig_em2=\"inet 192.0.2.1 netmask 255.255.255.0\"\nifconfig_em3=\"inet 192.0.2.2/24\"\nifconfig_em4=\"dhcp\"\n");
        assert_eq!(iface(&n, "em0").v4, V4::Dhcp);
        assert_eq!(iface(&n, "em1").v4, V4::SyncDhcp);
        assert_eq!(iface(&n, "em2").v4, v4("192.0.2.1/24"));
        assert_eq!(iface(&n, "em3").v4, v4("192.0.2.2/24"));
        assert_eq!(iface(&n, "em4").v4, V4::Dhcp);
    }

    #[test]
    fn offload_words_are_taken_out_of_the_line_and_the_address_is_still_modelled() {
        let n = net("ifconfig_em0=\"inet 192.0.2.1/24 -tso -lro\"\nifconfig_em1=\"DHCP -rxcsum -txcsum\"\nifconfig_em2=\"-tso\"\nifconfig_em3=\"inet 192.0.2.9/24\"\n");
        assert_eq!(iface(&n, "em0").v4, V4::Static(Ipv4Cidr::parse("192.0.2.1/24").unwrap()));
        assert_eq!(iface(&n, "em0").offload, Offload { tso: true, lro: true, ..Offload::default() });
        assert_eq!(iface(&n, "em1").v4, V4::Dhcp);
        assert_eq!(iface(&n, "em1").offload, Offload { rxcsum: true, txcsum: true, ..Offload::default() });
        assert_eq!(iface(&n, "em2").v4, V4::None);
        assert!(iface(&n, "em2").offload.tso && !iface(&n, "em2").is_custom());
        assert!(iface(&n, "em3").offload.is_empty());
    }

    #[test]
    fn the_address_preference_is_read_and_defaults_to_automatic() {
        assert_eq!(net("").addr_policy, AddrPolicy::Auto);
        assert_eq!(
            net("ip6addrctl_policy=\"AUTO\"\n").addr_policy,
            AddrPolicy::Auto
        );
        assert_eq!(
            net("ip6addrctl_policy=\"ipv4_prefer\"\n").addr_policy,
            AddrPolicy::Ipv4First
        );
        assert_eq!(
            net("ip6addrctl_policy=\"ipv6_prefer\"\n").addr_policy,
            AddrPolicy::Ipv6First
        );
        assert_eq!(
            net("ip6addrctl_policy=\"custom\"\n").addr_policy,
            AddrPolicy::Other("custom".into())
        );
    }

    #[test]
    fn any_other_word_next_to_offload_words_keeps_the_line_custom() {
        let n = net("ifconfig_em0=\"inet 192.0.2.1/24 mtu 9000 -tso\"\nifconfig_em1=\"up -lro\"\nifconfig_em2=\"inet 192.0.2.2/24 tso\"\nifconfig_em3=\"DHCP -tso4\"\n");
        for i in ["em0", "em1", "em2", "em3"] {
            assert!(iface(&n, i).is_custom(), "{i}");
        }
    }

    #[test]
    fn an_unmodelled_line_is_custom_and_kept_verbatim() {
        let n = net("ifconfig_em0=\"up\"\nifconfig_em1=\"inet 192.0.2.1/24 mtu 9000\"\nifconfig_lagg0=\"laggproto lacp laggport em2 laggport em3 DHCP\"\nifconfig_bridge0=\"addm em4 up\"\n");
        assert_eq!(iface(&n, "em0").v4, V4::Custom("up".into()));
        assert_eq!(iface(&n, "em1").v4, V4::Custom("inet 192.0.2.1/24 mtu 9000".into()));
        assert!(iface(&n, "lagg0").is_custom() && iface(&n, "bridge0").is_custom());
    }

    #[test]
    fn ipv6_slaac_static_none_and_custom() {
        let n = net("ifconfig_em0_ipv6=\"inet6 accept_rtadv\"\nifconfig_em1_ipv6=\"inet6 2001:DB8:1::1 prefixlen 64\"\nifconfig_em2_ipv6=\"inet6 2001:db8:2::1/64\"\nifconfig_em3_ipv6=\"inet6 -ifdisabled accept_rtadv\"\nifconfig_em4=\"DHCP\"\n");
        assert_eq!(iface(&n, "em0").v6, V6::Slaac);
        assert_eq!(iface(&n, "em1").v6, V6::Static(Ipv6Cidr::parse("2001:db8:1::1/64").unwrap()));
        assert_eq!(iface(&n, "em2").v6, V6::Static(Ipv6Cidr::parse("2001:db8:2::1/64").unwrap()));
        assert_eq!(iface(&n, "em3").v6, V6::Custom("inet6 -ifdisabled accept_rtadv".into()));
        assert_eq!(iface(&n, "em4").v6, V6::None);
    }

    #[test]
    fn vlans_create_interfaces_named_if_dot_id_with_their_own_lines() {
        let n = net("ifconfig_em1=\"up\"\nvlans_em1=\"10 20\"\nifconfig_em1_10=\"inet 198.51.100.1/24\"\nifconfig_em1_10_ipv6=\"inet6 2001:db8:10::1/64\"\n");
        let v = iface(&n, "em1.10");
        assert_eq!(v.vlan_of, Some(("em1".to_string(), 10)));
        assert_eq!(v.v4, v4("198.51.100.1/24"));
        assert_eq!(v.v6, V6::Static(Ipv6Cidr::parse("2001:db8:10::1/64").unwrap()));
        let w = iface(&n, "em1.20");
        assert_eq!((w.v4.clone(), w.v6.clone()), (V4::None, V6::None), "a VLAN with no lines yet");
        let names: Vec<&str> = n.ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["em1", "em1.10", "em1.20"], "parents first, their VLANs after");
    }

    #[test]
    fn a_vlans_entry_that_is_not_a_number_makes_the_parent_custom() {
        let n = net("vlans_em1=\"vlan0\"\ncreate_args_vlan0=\"vlan 10 vlandev em1\"\n");
        assert!(iface(&n, "em1").is_custom());
    }

    #[test]
    fn descr_is_the_role_label_and_aliases_are_kept() {
        let n = net("ifconfig_em0=\"DHCP\"\nifconfig_em0_descr=\"WAN\"\nifconfig_em0_alias0=\"inet 192.0.2.50/32\"\n");
        let i = iface(&n, "em0");
        assert_eq!(i.descr.as_deref(), Some("WAN"));
        assert_eq!(i.aliases, vec!["inet 192.0.2.50/32".to_string()]);
    }

    #[test]
    fn forwarding_and_default_routes_read_for_both_families() {
        let n = net("gateway_enable=\"YES\"\nipv6_gateway_enable=\"yes\"\ndefaultrouter=\"192.0.2.254\"\nipv6_defaultrouter=\"2001:db8::fe\"\n");
        assert!(n.forward4 && n.forward6);
        assert_eq!(n.default4, Some("192.0.2.254".parse().unwrap()));
        assert_eq!(n.default6, Some("2001:db8::fe".parse().unwrap()));
        let off = net("gateway_enable=\"NO\"\ndefaultrouter=\"NO\"\n");
        assert!(!off.forward4 && !off.forward6);
        assert_eq!((off.default4, off.default6), (None, None));
    }

    #[test]
    fn ipv6_spellings_are_normalised_and_link_local_static_is_custom() {
        let n = net("ifconfig_em0_ipv6=\"inet6 fe80::1 prefixlen 64\"\n");
        assert_eq!(iface(&n, "em0").v6, V6::Custom("inet6 fe80::1 prefixlen 64".into()), "never rewritten, only shown");
    }
}
