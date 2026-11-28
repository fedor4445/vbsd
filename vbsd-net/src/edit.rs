//! Edit rules: what a change to the network means in `rc.conf` variables, and what to warn about.

use crate::ifmodel::{from_rcconf, AddrPolicy, Net, Offload, V4, V6};
use crate::live::Nic;
use crate::net::{Ipv4Cidr, Ipv6Cidr};
use crate::rcconf::{is_owned, Effective};
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;

/// One thing the person can ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    SetRole { iface: String, label: Option<String> },
    SetV4 { iface: String, v4: V4 },
    SetV6 { iface: String, v6: V6 },
    /// The person wants DHCPv6: router advertisements are set up and the rest is explained.
    SetV6Dhcp6 { iface: String },
    AddVlan { parent: String, id: u16, v4: V4, v6: V6, label: Option<String> },
    RemoveVlan { parent: String, id: u16 },
    SetDefault4(Option<Ipv4Addr>),
    SetDefault6(Option<crate::net::Gw6>),
    SetForward { v4: bool, v6: bool },
    AdvertiseLan { iface: String, on: bool },
    /// Switch hardware offloads off (`true`) or leave them to the driver (`false`) on one card.
    SetOffload {
        iface: String,
        off: Offload,
    },
    /// Which family the router's own connections try first.
    SetAddrPolicy(AddrPolicy),
}

/// One `rc.conf` variable to set (`Some`) or delete (`None`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarChange {
    pub name: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    LocksOutSession(String),
    DuplicateAddress(String),
    OverlappingSubnets(String, String),
    GatewayOutsideSubnet(String),
    /// More than one default route of this family (4 or 6) would be installed.
    TwoDefaults(u8),
    VlanParentMissing(String),
    DhcpAndStatic(String),
    Dhcpv6NeedsClient,
    Dhcpv6ClientFound,
    OverriddenElsewhere { name: String, file: String },
    /// Offloads that are being switched off, with what that costs.
    OffloadCosts(Vec<&'static str>),
    /// Offloads set back to "the driver decides": they keep their present state for now.
    OffloadStays(Vec<&'static str>),
    /// `ip6addrctl_enable` is off, so the preference has no effect.
    AddrPolicyDisabled,
}

impl Warning {
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Warning::LocksOutSession(i) => format!("{i} carries your connection: if this change goes wrong you lose the session (the automatic rollback covers it)"),
            Warning::DuplicateAddress(a) => format!("{a} is already used on another interface"),
            Warning::OverlappingSubnets(a, b) => format!("{a} overlaps the subnet {b} on another interface"),
            Warning::GatewayOutsideSubnet(g) => format!("the gateway {g} is not inside any subnet this box has an address in"),
            Warning::TwoDefaults(f) => format!("this would give the box more than one default route for IPv{f}"),
            Warning::VlanParentMissing(p) => format!("there is no interface {p} on this box (yet): the VLAN will not come up until it exists"),
            Warning::DhcpAndStatic(i) => format!("{i} gets an address by DHCP/automatic setup and also has a fixed one"),
            Warning::Dhcpv6NeedsClient => "DHCPv6 needs a client program that FreeBSD does not include: install a package (for example dhcpcd or dhcp6) and set it up yourself; this tool only enables router advertisements".to_string(),
            Warning::Dhcpv6ClientFound => "a DHCPv6 client is installed; this tool only enables router advertisements, set the client's service up yourself".to_string(),
            Warning::OffloadCosts(flags) => {
                let mut parts: Vec<&str> = Vec::new();
                if flags.iter().any(|f| matches!(*f, "tso" | "lro")) {
                    parts.push("switching tso or lro off can lower throughput on a slow processor at gigabit speed");
                }
                if flags.iter().any(|f| matches!(*f, "rxcsum" | "txcsum")) {
                    parts.push("switching checksum offload off is safe but costs processor time");
                }
                parts.join("; ")
            }
            Warning::OffloadStays(flags) => format!("{} go back to the driver's choice, but keep their present state until the card is next brought up by the system (a reboot does it)", flags.join(", ")),
            Warning::AddrPolicyDisabled => "ip6addrctl_enable is NO in rc.conf, so the system does not apply any address preference: this setting will have no effect until that line is changed".to_string(),
            Warning::OverriddenElsewhere { name, file } => format!("{name} is also set in {file}, which wins: this change will have no effect until that line is changed"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditError(pub String);

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(m: impl Into<String>) -> Result<T, EditError> {
    Err(EditError(m.into()))
}

fn ifvar(iface: &str) -> String {
    format!("ifconfig_{}", iface.replace('.', "_"))
}

pub(crate) fn valid_label(l: &str) -> bool {
    !l.is_empty() && l.chars().count() <= 64 && l.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-'))
}

fn v4_text(v: &V4) -> Result<Option<String>, EditError> {
    Ok(match v {
        V4::None => None,
        V4::Dhcp => Some("DHCP".into()),
        V4::SyncDhcp => Some("SYNCDHCP".into()),
        V4::Static(c) => Some(format!("inet {c}")),
        V4::Custom(_) => return err("a custom line cannot be written by this tool"),
    })
}

/// The whole `ifconfig_<if>` value: the address words, then the switched-off offloads.
fn v4_line(v: &V4, off: Offload) -> Result<Option<String>, EditError> {
    let mut words: Vec<String> = v4_text(v)?.into_iter().collect();
    words.extend(off.words());
    Ok(if words.is_empty() { None } else { Some(words.join(" ")) })
}

fn v6_text(v: &V6) -> Result<Option<String>, EditError> {
    Ok(match v {
        V6::None => None,
        V6::Slaac => Some("inet6 accept_rtadv".into()),
        V6::Static(c) => Some(format!("inet6 {} prefixlen {}", c.addr, c.prefix)),
        V6::Custom(_) => return err("a custom line cannot be written by this tool"),
    })
}

struct Ctx<'a> {
    net: &'a Net,
    nics: &'a [Nic],
    eff: &'a BTreeMap<String, Effective>,
    changes: Vec<VarChange>,
}

impl Ctx<'_> {
    /// Set a variable.
    fn set(&mut self, name: &str, value: String) {
        self.changes.push(VarChange { name: name.to_string(), value: Some(value) });
    }

    /// Set or delete; a delete of a variable that is not there is left out.
    fn put(&mut self, name: &str, value: Option<String>) {
        match value {
            Some(v) => self.set(name, v),
            None => self.delete(name),
        }
    }

    fn delete(&mut self, name: &str) {
        if self.eff.contains_key(name) {
            self.changes.push(VarChange { name: name.to_string(), value: None });
        }
    }

    fn known(&self, iface: &str) -> bool {
        self.net.ifaces.iter().any(|i| i.name == iface) || self.nics.iter().any(|n| n.name == iface)
    }

    fn require_known(&self, iface: &str) -> Result<(), EditError> {
        if self.known(iface) {
            Ok(())
        } else {
            err(format!("there is no interface {iface}"))
        }
    }

    fn check_family(&self, iface: &str, v6: bool) -> Result<(), EditError> {
        let Some(i) = self.net.ifaces.iter().find(|i| i.name == iface) else { return Ok(()) };
        let line = if v6 { matches!(i.v6, V6::Custom(_)).then(|| format!("{}_ipv6", ifvar(iface))) } else { matches!(i.v4, V4::Custom(_)).then(|| ifvar(iface)) };
        match line {
            Some(var) => err(format!("{iface} has a custom line ({var}) that this tool does not edit; change it by hand in rc.conf")),
            None => Ok(()),
        }
    }
}

fn contains_v4(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(b.addr) || b.contains(a.addr)
}

fn contains_v6(a: Ipv6Cidr, b: Ipv6Cidr) -> bool {
    a.contains(b.addr) || b.contains(a.addr)
}

fn address_warnings(net: &Net, nics: &[Nic], iface: &str, v4: Option<Ipv4Cidr>, v6: Option<Ipv6Cidr>, out: &mut Vec<Warning>) {
    let mut push = |w: Warning| {
        if !out.contains(&w) {
            out.push(w);
        }
    };
    if let Some(n) = v4 {
        let others = net.ifaces.iter().filter(|i| i.name != iface).filter_map(|i| if let V4::Static(c) = i.v4 { Some(c) } else { None });
        let live = nics.iter().filter(|x| x.name != iface).flat_map(|x| x.v4.iter().copied());
        for o in others.chain(live) {
            if o.addr == n.addr {
                push(Warning::DuplicateAddress(n.addr.to_string()));
            } else if contains_v4(n, o) {
                push(Warning::OverlappingSubnets(n.to_string(), o.to_string()));
            }
        }
    }
    if let Some(n) = v6 {
        let others = net.ifaces.iter().filter(|i| i.name != iface).filter_map(|i| if let V6::Static(c) = i.v6 { Some(c) } else { None });
        let live = nics.iter().filter(|x| x.name != iface).flat_map(|x| x.v6.iter().copied());
        for o in others.chain(live) {
            if o.addr == n.addr {
                push(Warning::DuplicateAddress(n.addr.to_string()));
            } else if contains_v6(n, o) {
                push(Warning::OverlappingSubnets(n.to_string(), o.to_string()));
            }
        }
    }
}

fn defaults_count(net: &Net, v6: bool) -> usize {
    if v6 {
        usize::from(net.default6.is_some()) + net.ifaces.iter().filter(|i| i.v6 == V6::Slaac).count()
    } else {
        usize::from(net.default4.is_some()) + net.ifaces.iter().filter(|i| matches!(i.v4, V4::Dhcp | V4::SyncDhcp)).count()
    }
}

type NewAddrs = (Option<(String, Ipv4Cidr)>, Option<(String, Ipv6Cidr)>);

fn add_vlan(cx: &mut Ctx, warnings: &mut Vec<Warning>, parent: &str, id: u16, v4: &V4, v6: &V6, label: Option<&str>) -> Result<Option<NewAddrs>, EditError> {
    if !(1..=4094).contains(&id) {
        return err(format!("a VLAN id must be 1 to 4094, not {id}"));
    }
    if parent.contains('.') {
        return err(format!("{parent} is itself a VLAN; a VLAN cannot sit on another VLAN"));
    }
    if cx.net.ifaces.iter().find(|i| i.name == parent).is_some_and(|i| i.custom_vlans) {
        return err(format!("{parent} has a VLAN setup in the old style that this tool does not edit"));
    }
    let var = format!("vlans_{parent}");
    let mut ids: Vec<String> = cx.eff.get(&var).map(|e| e.value.split_whitespace().map(str::to_string).collect()).unwrap_or_default();
    if ids.contains(&id.to_string()) {
        return err(format!("VLAN {id} already exists on {parent}"));
    }
    if label.is_some_and(|l| !valid_label(l)) {
        return err("a role label may use letters, digits, space, dot, dash and underscore, up to 64 characters");
    }
    if !cx.known(parent) {
        warnings.push(Warning::VlanParentMissing(parent.to_string()));
    }
    ids.push(id.to_string());
    cx.set(&var, ids.join(" "));
    let name = format!("{parent}.{id}");
    let base = ifvar(&name);
    if let Some(t) = v4_text(v4)? {
        cx.set(&base, t);
    }
    if let Some(t) = v6_text(v6)? {
        cx.set(&format!("{base}_ipv6"), t);
    }
    if let Some(l) = label {
        cx.set(&format!("{base}_descr"), l.to_string());
    }
    let n4 = if let V4::Static(c) = v4 { Some((name.clone(), *c)) } else { None };
    let n6 = if let V6::Static(c) = v6 { Some((name, *c)) } else { None };
    Ok(Some((n4, n6)))
}

fn remove_vlan(cx: &mut Ctx, parent: &str, id: u16) -> Result<String, EditError> {
    let name = format!("{parent}.{id}");
    if !cx.net.ifaces.iter().any(|i| i.name == name) {
        return err(format!("there is no VLAN {id} on {parent} in rc.conf"));
    }
    let var = format!("vlans_{parent}");
    let ids: Vec<String> = cx.eff.get(&var).map(|e| e.value.split_whitespace().filter(|t| *t != id.to_string()).map(str::to_string).collect()).unwrap_or_default();
    if ids.is_empty() {
        cx.delete(&var);
    } else {
        cx.set(&var, ids.join(" "));
    }
    let base = ifvar(&name);
    let own: Vec<String> = cx.eff.keys().filter(|k| (**k == base || k.starts_with(&format!("{base}_"))) && is_owned(k)).cloned().collect();
    for k in own {
        cx.delete(&k);
    }
    Ok(name)
}

/// Switch offloads of one card: written after the address in its line, with what that costs.
fn set_offload(
    cx: &mut Ctx,
    net: &Net,
    nics: &[Nic],
    iface: &str,
    off: Offload,
    warnings: &mut Vec<Warning>,
) -> Result<(), EditError> {
    cx.require_known(iface)?;
    cx.check_family(iface, false)?;
    if iface.contains('.') {
        return err("offloads are set on the card itself, not on a VLAN on it");
    }
    let cur = net.ifaces.iter().find(|i| i.name == iface);
    let (v4, was) = cur.map_or((V4::None, Offload::default()), |i| {
        (i.v4.clone(), i.offload)
    });
    if let Some(n) = nics
        .iter()
        .find(|n| n.name == iface)
        .filter(|n| !n.can.is_empty())
    {
        if let Some(f) = Offload::FLAGS
            .iter()
            .find(|f| off.get(f) && !was.get(f) && !n.can.get(f))
        {
            return err(format!(
                "{iface} does not offer {f}, so there is nothing to switch off"
            ));
        }
    }
    cx.put(&ifvar(iface), v4_line(&v4, off)?);
    let newly: Vec<&'static str> = Offload::FLAGS
        .iter()
        .copied()
        .filter(|f| off.get(f) && !was.get(f))
        .collect();
    if !newly.is_empty() {
        warnings.push(Warning::OffloadCosts(newly));
    }
    let freed: Vec<&'static str> = Offload::FLAGS
        .iter()
        .copied()
        .filter(|f| was.get(f) && !off.get(f))
        .collect();
    if !freed.is_empty() {
        warnings.push(Warning::OffloadStays(freed));
    }
    Ok(())
}

/// Turn one edit into variable changes plus warnings.
///
/// # Errors
/// An [`EditError`] when the edit makes no sense (unknown interface, bad VLAN id, a custom line in
/// the way, a bad label).
pub fn apply_edit(
    net: &Net,
    nics: &[Nic],
    session: Option<&str>,
    eff: &BTreeMap<String, Effective>,
    dhcp6_client: bool,
    edit: &Edit,
) -> Result<(Vec<VarChange>, Vec<Warning>), EditError> {
    let mut cx = Ctx {
        net,
        nics,
        eff,
        changes: Vec::new(),
    };
    let mut warnings: Vec<Warning> = Vec::new();
    let mut touched: Option<String> = None;
    let mut new_v4: Option<(String, Ipv4Cidr)> = None;
    let mut new_v6: Option<(String, Ipv6Cidr)> = None;

    match edit {
        Edit::SetRole { iface, label } => {
            cx.require_known(iface)?;
            let key = format!("{}_descr", ifvar(iface));
            let unchanged = label.as_ref().zip(eff.get(&key)).is_some_and(|(l, e)| *l == e.value);
            if let Some(l) = label {
                if !unchanged && !valid_label(l) {
                    return err("a role label may use letters, digits, space, dot, dash and underscore, up to 64 characters");
                }
            }
            cx.put(&format!("{}_descr", ifvar(iface)), label.clone());
        }
        Edit::SetV4 { iface, v4 } => {
            cx.require_known(iface)?;
            cx.check_family(iface, false)?;
            let off = net.ifaces.iter().find(|i| i.name == *iface).map(|i| i.offload).unwrap_or_default();
            cx.put(&ifvar(iface), v4_line(v4, off)?);
            if let V4::Static(c) = v4 {
                new_v4 = Some((iface.clone(), *c));
            }
            touched = Some(iface.clone());
        }
        Edit::SetV6 { iface, v6 } => {
            cx.require_known(iface)?;
            cx.check_family(iface, true)?;
            cx.put(&format!("{}_ipv6", ifvar(iface)), v6_text(v6)?);
            if let V6::Static(c) = v6 {
                new_v6 = Some((iface.clone(), *c));
            }
            touched = Some(iface.clone());
        }
        Edit::SetV6Dhcp6 { iface } => {
            cx.require_known(iface)?;
            cx.check_family(iface, true)?;
            cx.set(&format!("{}_ipv6", ifvar(iface)), "inet6 accept_rtadv".into());
            warnings.push(if dhcp6_client { Warning::Dhcpv6ClientFound } else { Warning::Dhcpv6NeedsClient });
            touched = Some(iface.clone());
        }
        Edit::AddVlan { parent, id, v4, v6, label } => {
            if let Some((v4n, v6n)) = add_vlan(&mut cx, &mut warnings, parent, *id, v4, v6, label.as_deref())? {
                new_v4 = v4n;
                new_v6 = v6n;
            }
        }
        Edit::RemoveVlan { parent, id } => touched = Some(remove_vlan(&mut cx, parent, *id)?),
        Edit::SetDefault4(gw) => cx.put("defaultrouter", gw.map(|g| g.to_string())),
        Edit::SetDefault6(gw) => cx.put("ipv6_defaultrouter", gw.as_ref().map(ToString::to_string)),
        Edit::SetForward { v4, v6 } => {
            cx.set("gateway_enable", if *v4 { "YES" } else { "NO" }.into());
            cx.set("ipv6_gateway_enable", if *v6 { "YES" } else { "NO" }.into());
        }
        Edit::SetOffload { iface, off } => {
            set_offload(&mut cx, net, nics, iface, *off, &mut warnings)?;
        }
        Edit::SetAddrPolicy(p) => {
            if let AddrPolicy::Other(_) = net.addr_policy {
                return err("ip6addrctl_policy has a value this tool does not edit; change it by hand in rc.conf");
            }
            if let AddrPolicy::Other(_) = p {
                return err("only automatic, IPv4 first and IPv6 first can be chosen");
            }
            cx.put("ip6addrctl_policy", p.value());
            if eff
                .get("ip6addrctl_enable")
                .is_some_and(|e| e.value.eq_ignore_ascii_case("no"))
            {
                warnings.push(Warning::AddrPolicyDisabled);
            }
        }
        Edit::AdvertiseLan { iface, on } => {
            cx.require_known(iface)?;
            let mut list: Vec<String> = eff.get("rtadvd_interfaces").map(|e| e.value.split_whitespace().map(str::to_string).collect()).unwrap_or_default();
            list.retain(|i| i != iface);
            if *on {
                list.push(iface.clone());
            }
            if list.is_empty() {
                cx.set("rtadvd_enable", "NO".into());
                cx.delete("rtadvd_interfaces");
            } else {
                cx.set("rtadvd_enable", "YES".into());
                cx.set("rtadvd_interfaces", list.join(" "));
            }
        }
    }

    let changes = cx.changes;
    warnings.extend(collect_warnings(net, nics, session, eff, edit, &changes, touched.as_deref(), new_v4.as_ref(), new_v6.as_ref()));
    Ok((changes, warnings))
}

#[allow(clippy::too_many_arguments)]
fn collect_warnings(net: &Net, nics: &[Nic], session: Option<&str>, eff: &BTreeMap<String, Effective>, edit: &Edit, changes: &[VarChange], touched: Option<&str>, new_v4: Option<&(String, Ipv4Cidr)>, new_v6: Option<&(String, Ipv6Cidr)>) -> Vec<Warning> {
    let mut warnings = Vec::new();
    let mut post_eff = eff.clone();
    for c in changes {
        match &c.value {
            Some(v) => {
                post_eff.insert(c.name.clone(), Effective { value: v.clone(), from: "rc.conf".into() });
            }
            None => {
                post_eff.remove(&c.name);
            }
        }
    }
    let post = from_rcconf(&post_eff);

    // What gets restarted: a VLAN's settings restart its parent, and restarting a parent takes its
    // VLANs down with it. Only removing a VLAN leaves the parent running.
    let restarted = match edit {
        Edit::AddVlan { parent, .. } => Some(parent.as_str()),
        _ => touched,
    };
    if let (Some(s), Some(t)) = (session, restarted) {
        let family = |n: &str| n.split('.').next().unwrap_or(n).to_string();
        let hit = if matches!(edit, Edit::RemoveVlan { .. }) { s == t } else { family(s) == family(t) };
        if hit {
            warnings.push(Warning::LocksOutSession(s.to_string()));
        }
    }
    if let Some((name, c)) = new_v4 {
        address_warnings(net, nics, name, Some(*c), None, &mut warnings);
    }
    if let Some((name, c)) = new_v6 {
        address_warnings(net, nics, name, None, Some(*c), &mut warnings);
    }
    gateway_warnings(&post, nics, edit, &mut warnings);
    for six in [false, true] {
        let (before, after) = (defaults_count(net, six), defaults_count(&post, six));
        if after > 1 && after > before {
            warnings.push(Warning::TwoDefaults(if six { 6 } else { 4 }));
        }
    }
    if let Some(name) = touched.filter(|_| !matches!(edit, Edit::RemoveVlan { .. })) {
        if let Some(i) = post.ifaces.iter().find(|i| i.name == name) {
            let static4 = i.aliases.iter().any(|a| a.starts_with("inet ") || a.starts_with("inet/"));
            let static6 = i.aliases.iter().any(|a| a.starts_with("inet6"));
            if (matches!(i.v4, V4::Dhcp | V4::SyncDhcp) && static4) || (i.v6 == V6::Slaac && static6) {
                warnings.push(Warning::DhcpAndStatic(name.to_string()));
            }
        }
    }
    for c in changes {
        if let Some(e) = eff.get(&c.name).filter(|e| e.from != "rc.conf") {
            warnings.push(Warning::OverriddenElsewhere { name: c.name.clone(), file: e.from.clone() });
        }
    }
    warnings
}

fn gateway_warnings(post: &Net, nics: &[Nic], edit: &Edit, out: &mut Vec<Warning>) {
    match edit {
        Edit::SetDefault4(Some(gw)) => {
            if post.ifaces.iter().any(|i| matches!(i.v4, V4::Dhcp | V4::SyncDhcp)) {
                return;
            }
            let stat = post.ifaces.iter().filter_map(|i| if let V4::Static(c) = i.v4 { Some(c) } else { None });
            let live = nics.iter().flat_map(|n| n.v4.iter().copied());
            if !stat.chain(live).any(|c| c.contains(*gw)) {
                out.push(Warning::GatewayOutsideSubnet(gw.to_string()));
            }
        }
        Edit::SetDefault6(Some(gw)) => {
            if post.ifaces.iter().any(|i| i.v6 == V6::Slaac) {
                return;
            }
            let stat = post.ifaces.iter().filter_map(|i| if let V6::Static(c) = i.v6 { Some(c) } else { None });
            let live = nics.iter().flat_map(|n| n.v6.iter().copied());
            if !stat.chain(live).any(|c| c.contains(gw.addr)) {
                out.push(Warning::GatewayOutsideSubnet(gw.to_string()));
            }
        }
        _ => {}
    }
}

/// `- old` / `+ new` lines for the variables that really change.
#[must_use]
pub fn preview_lines(eff: &BTreeMap<String, Effective>, changes: &[VarChange]) -> Vec<String> {
    let mut out = Vec::new();
    for c in changes {
        let old = eff.get(&c.name).map(|e| e.value.as_str());
        if old == c.value.as_deref() {
            continue;
        }
        if let Some(o) = old {
            out.push(format!("- {}=\"{o}\"", c.name));
        }
        if let Some(n) = &c.value {
            out.push(format!("+ {}=\"{n}\"", c.name));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ifmodel::{from_rcconf, V4, V6};
    use crate::live::Nic;
    use crate::net::{Ipv4Cidr, Ipv6Cidr};
    use crate::rcconf::{effective, parse, Effective};
    use std::collections::BTreeMap;

    fn world(rc: &str) -> (Net, BTreeMap<String, Effective>) {
        let eff = effective(&parse(rc), &[]);
        (from_rcconf(&eff), eff)
    }

    fn nic(name: &str, v4: &[&str], v6: &[&str]) -> Nic {
        Nic {
            name: name.into(),
            mac: None,
            up: true,
            link: true,
            v4: v4.iter().map(|s| Ipv4Cidr::parse(s).unwrap()).collect(),
            v6: v6.iter().map(|s| Ipv6Cidr::parse(s).unwrap()).collect(),
            descr: None,
            can: Offload::default(),
            on: Offload::default(),
        }
    }

    fn run_full(rc: &str, nics: &[Nic], session: Option<&str>, dhcp6: bool, edit: &Edit) -> Result<(Vec<VarChange>, Vec<Warning>), EditError> {
        let (net, eff) = world(rc);
        apply_edit(&net, nics, session, &eff, dhcp6, edit)
    }

    fn off(flags: &[&str]) -> Offload {
        flags.iter().fold(Offload::default(), |o, f| o.with(f, true))
    }

    #[test]
    fn offloads_are_written_after_the_address_and_an_empty_set_removes_them() {
        let rc = "ifconfig_em0=\"inet 192.0.2.1/24\"\n";
        let (c, w) = run(rc, &Edit::SetOffload { iface: "em0".into(), off: off(&["lro", "tso"]) }).unwrap();
        assert_eq!(c, [VarChange { name: "ifconfig_em0".into(), value: Some("inet 192.0.2.1/24 -tso -lro".into()) }]);
        assert_eq!(w, [Warning::OffloadCosts(vec!["tso", "lro"])], "no lock-out warning: no address changes");
        let rc2 = "ifconfig_em0=\"inet 192.0.2.1/24 -tso -lro\"\n";
        let (c, w) = run(rc2, &Edit::SetOffload { iface: "em0".into(), off: Offload::default() }).unwrap();
        assert_eq!(c, [VarChange { name: "ifconfig_em0".into(), value: Some("inet 192.0.2.1/24".into()) }]);
        assert_eq!(w, [Warning::OffloadStays(vec!["tso", "lro"])], "said plainly: nothing is switched on by guesswork");
    }

    #[test]
    fn checksum_offloads_are_written_with_their_ipv6_twins_and_read_back_as_one_setting() {
        let (c, _) = run_full("", &[nic("em0", &[], &[])], None, false, &Edit::SetOffload { iface: "em0".into(), off: off(&["rxcsum", "txcsum"]) }).unwrap();
        assert_eq!(c[0].value.as_deref(), Some("-rxcsum -rxcsum6 -txcsum -txcsum6"));
        let (n, _) = world("ifconfig_em0=\"inet 192.0.2.1/24 -rxcsum6\"\n");
        assert!(n.ifaces[0].offload.rxcsum, "a hand-written twin alone counts as the setting");
    }

    #[test]
    fn the_address_preference_is_written_and_automatic_removes_the_variable() {
        let (c, w) = run("", &Edit::SetAddrPolicy(AddrPolicy::Ipv4First)).unwrap();
        assert_eq!(
            c,
            [VarChange {
                name: "ip6addrctl_policy".into(),
                value: Some("ipv4_prefer".into())
            }]
        );
        assert!(w.is_empty());
        let (c, _) = run(
            "ip6addrctl_policy=\"ipv4_prefer\"\n",
            &Edit::SetAddrPolicy(AddrPolicy::Auto),
        )
        .unwrap();
        assert_eq!(
            c,
            [VarChange {
                name: "ip6addrctl_policy".into(),
                value: None
            }]
        );
        let (c, _) = run("", &Edit::SetAddrPolicy(AddrPolicy::Auto)).unwrap();
        assert!(c.is_empty(), "nothing to remove");
    }

    #[test]
    fn the_address_preference_warns_when_the_system_does_not_apply_it_and_refuses_unknown_values() {
        let (_, w) = run(
            "ip6addrctl_enable=\"NO\"\n",
            &Edit::SetAddrPolicy(AddrPolicy::Ipv6First),
        )
        .unwrap();
        assert_eq!(w, [Warning::AddrPolicyDisabled]);
        assert!(run(
            "ip6addrctl_policy=\"custom\"\n",
            &Edit::SetAddrPolicy(AddrPolicy::Ipv4First)
        )
        .unwrap_err()
        .0
        .contains("by hand"));
        assert!(run("", &Edit::SetAddrPolicy(AddrPolicy::Other("x".into()))).is_err());
    }

    #[test]
    fn a_card_without_an_address_gets_just_the_flags_and_loses_the_line_when_none_are_left() {
        let (c, _) = run_full("", &[nic("em0", &[], &[])], None, false, &Edit::SetOffload { iface: "em0".into(), off: off(&["tso"]) }).unwrap();
        assert_eq!(c, [VarChange { name: "ifconfig_em0".into(), value: Some("-tso".into()) }]);
        let (c, _) = run("ifconfig_em0=\"-tso\"\n", &Edit::SetOffload { iface: "em0".into(), off: Offload::default() }).unwrap();
        assert_eq!(c, [VarChange { name: "ifconfig_em0".into(), value: None }]);
    }

    #[test]
    fn changing_the_address_keeps_the_offloads() {
        let rc = "ifconfig_em0=\"inet 192.0.2.1/24 -tso\"\n";
        let (c, _) = run(rc, &Edit::SetV4 { iface: "em0".into(), v4: V4::Dhcp }).unwrap();
        assert_eq!(c[0].value.as_deref(), Some("DHCP -tso"));
        let (c, _) = run(rc, &Edit::SetV4 { iface: "em0".into(), v4: V4::None }).unwrap();
        assert_eq!(c[0].value.as_deref(), Some("-tso"));
    }

    #[test]
    fn offloads_refuse_a_vlan_a_custom_line_an_unknown_card_and_a_flag_the_card_lacks() {
        let e = |rc: &str, nics: &[Nic], i: &str| run_full(rc, nics, None, false, &Edit::SetOffload { iface: i.into(), off: off(&["lro"]) }).unwrap_err().0;
        assert!(e("vlans_em0=\"10\"\n", &[], "em0.10").contains("not on a VLAN"));
        assert!(e("ifconfig_em0=\"inet 192.0.2.1/24 mtu 9000\"\n", &[], "em0").contains("custom line"));
        assert!(e("", &[], "em9").contains("no interface"));
        let mut n = nic("em0", &[], &[]);
        n.can = off(&["tso"]);
        assert!(e("", &[n], "em0").contains("does not offer lro"));
    }

    fn run(rc: &str, edit: &Edit) -> Result<(Vec<VarChange>, Vec<Warning>), EditError> {
        run_full(rc, &[], None, false, edit)
    }

    fn vc(name: &str, value: Option<&str>) -> VarChange {
        VarChange { name: name.into(), value: value.map(str::to_string) }
    }

    fn s4(s: &str) -> V4 {
        V4::Static(Ipv4Cidr::parse(s).unwrap())
    }

    fn s6(s: &str) -> V6 {
        V6::Static(Ipv6Cidr::parse(s).unwrap())
    }

    const BASE: &str = "ifconfig_em0=\"DHCP\"\nifconfig_em1=\"DHCP\"\n";

    #[test]
    fn static_v4_and_v6_produce_the_exact_variables() {
        let (c, _) = run(BASE, &Edit::SetV4 { iface: "em1".into(), v4: s4("192.0.2.1/24") }).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em1", Some("inet 192.0.2.1/24"))]);
        let (c, _) = run(BASE, &Edit::SetV6 { iface: "em1".into(), v6: s6("2001:db8:1::1/64") }).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em1_ipv6", Some("inet6 2001:db8:1::1 prefixlen 64"))]);
    }

    #[test]
    fn dhcp_slaac_and_none_produce_theirs() {
        let (c, _) = run("ifconfig_em1=\"inet 192.0.2.1/24\"\n", &Edit::SetV4 { iface: "em1".into(), v4: V4::Dhcp }).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em1", Some("DHCP"))]);
        let (c, _) = run(BASE, &Edit::SetV6 { iface: "em1".into(), v6: V6::Slaac }).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em1_ipv6", Some("inet6 accept_rtadv"))]);
        let (c, _) = run(BASE, &Edit::SetV4 { iface: "em1".into(), v4: V4::None }).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em1", None)]);
    }

    #[test]
    fn add_vlan_sets_vlans_and_the_vlan_interface_lines() {
        let rc = "ifconfig_em1=\"DHCP\"\nvlans_em1=\"10\"\n";
        let e = Edit::AddVlan { parent: "em1".into(), id: 20, v4: s4("198.51.100.1/24"), v6: s6("2001:db8:20::1/64"), label: Some("IoT".into()) };
        let (c, _) = run(rc, &e).unwrap();
        assert_eq!(
            c,
            vec![
                vc("vlans_em1", Some("10 20")),
                vc("ifconfig_em1_20", Some("inet 198.51.100.1/24")),
                vc("ifconfig_em1_20_ipv6", Some("inet6 2001:db8:20::1 prefixlen 64")),
                vc("ifconfig_em1_20_descr", Some("IoT")),
            ]
        );
        let bare = Edit::AddVlan { parent: "em1".into(), id: 30, v4: V4::None, v6: V6::None, label: None };
        assert_eq!(run(rc, &bare).unwrap().0, vec![vc("vlans_em1", Some("10 30"))]);
        let again = Edit::AddVlan { parent: "em1".into(), id: 10, v4: V4::None, v6: V6::None, label: None };
        assert!(run(rc, &again).unwrap_err().0.contains("already"));
    }

    #[test]
    fn remove_vlan_deletes_all_of_its_lines_and_the_vlans_entry() {
        let rc = "vlans_em1=\"10 20\"\nifconfig_em1_10=\"inet 198.51.100.1/24\"\nifconfig_em1_10_ipv6=\"inet6 accept_rtadv\"\nifconfig_em1_10_descr=\"IoT\"\nifconfig_em1_10_alias0=\"inet 198.51.100.9/32\"\nifconfig_em1_20=\"DHCP\"\n";
        let (c, _) = run(rc, &Edit::RemoveVlan { parent: "em1".into(), id: 10 }).unwrap();
        assert_eq!(
            c,
            vec![
                vc("vlans_em1", Some("20")),
                vc("ifconfig_em1_10", None),
                vc("ifconfig_em1_10_alias0", None),
                vc("ifconfig_em1_10_descr", None),
                vc("ifconfig_em1_10_ipv6", None),
            ]
        );
        let last = "vlans_em1=\"10\"\nifconfig_em1_10=\"DHCP\"\n";
        let (c, _) = run(last, &Edit::RemoveVlan { parent: "em1".into(), id: 10 }).unwrap();
        assert_eq!(c, vec![vc("vlans_em1", None), vc("ifconfig_em1_10", None)]);
        assert!(run(last, &Edit::RemoveVlan { parent: "em1".into(), id: 99 }).is_err());
    }

    #[test]
    fn changing_the_session_interface_warns_about_a_lockout() {
        let e = Edit::SetV4 { iface: "em0".into(), v4: s4("192.0.2.1/24") };
        let (_, w) = run_full(BASE, &[], Some("em0"), false, &e).unwrap();
        assert!(w.contains(&Warning::LocksOutSession("em0".into())), "{w:?}");
        let (_, w) = run_full(BASE, &[], Some("em1"), false, &e).unwrap();
        assert!(!w.iter().any(|x| matches!(x, Warning::LocksOutSession(_))));
        let role = Edit::SetRole { iface: "em0".into(), label: Some("WAN".into()) };
        let (_, w) = run_full(BASE, &[], Some("em0"), false, &role).unwrap();
        assert!(w.is_empty(), "a label cannot cut the connection: {w:?}");
        let v6 = Edit::SetV6 { iface: "em0".into(), v6: V6::None };
        let (_, w) = run_full(BASE, &[], Some("em0"), false, &v6).unwrap();
        assert!(w.contains(&Warning::LocksOutSession("em0".into())), "IPv6 the same: {w:?}");
    }

    #[test]
    fn duplicate_and_overlapping_addresses_warn() {
        let rc = "ifconfig_em0=\"inet 192.0.2.1/24\"\nifconfig_em1=\"DHCP\"\n";
        let (_, w) = run(rc, &Edit::SetV4 { iface: "em1".into(), v4: s4("192.0.2.1/24") }).unwrap();
        assert_eq!(w, vec![Warning::DuplicateAddress("192.0.2.1".into())]);
        let (_, w) = run(rc, &Edit::SetV4 { iface: "em1".into(), v4: s4("192.0.2.77/25") }).unwrap();
        assert_eq!(w, vec![Warning::OverlappingSubnets("192.0.2.77/25".into(), "192.0.2.1/24".into())]);
        let (_, w) = run(rc, &Edit::SetV4 { iface: "em1".into(), v4: s4("198.51.100.1/24") }).unwrap();
        assert!(w.is_empty(), "{w:?}");
        // the live system counts too
        let live = [nic("em2", &["203.0.113.5/24"], &[])];
        let (_, w) = run_full(rc, &live, None, false, &Edit::SetV4 { iface: "em1".into(), v4: s4("203.0.113.5/24") }).unwrap();
        assert!(matches!(w.as_slice(), [Warning::DuplicateAddress(_)]), "{w:?}");
        // IPv6 twin
        let rc6 = "ifconfig_em0_ipv6=\"inet6 2001:db8:1::1 prefixlen 64\"\nifconfig_em1=\"DHCP\"\n";
        let (_, w) = run(rc6, &Edit::SetV6 { iface: "em1".into(), v6: s6("2001:db8:1::1/64") }).unwrap();
        assert_eq!(w, vec![Warning::DuplicateAddress("2001:db8:1::1".into())]);
        let (_, w) = run(rc6, &Edit::SetV6 { iface: "em1".into(), v6: s6("2001:db8:1::99/80") }).unwrap();
        assert!(matches!(w.as_slice(), [Warning::OverlappingSubnets(_, _)]), "{w:?}");
    }

    #[test]
    fn a_gateway_outside_every_static_subnet_warns() {
        let rc = "ifconfig_em0=\"inet 192.0.2.1/24\"\nifconfig_em0_ipv6=\"inet6 2001:db8:1::1 prefixlen 64\"\n";
        let (c, w) = run(rc, &Edit::SetDefault4(Some("192.0.2.254".parse().unwrap()))).unwrap();
        assert_eq!(c, vec![vc("defaultrouter", Some("192.0.2.254"))]);
        assert!(w.is_empty(), "{w:?}");
        let (_, w) = run(rc, &Edit::SetDefault4(Some("198.51.100.254".parse().unwrap()))).unwrap();
        assert_eq!(w, vec![Warning::GatewayOutsideSubnet("198.51.100.254".into())]);
        let (c, _) = run(rc, &Edit::SetDefault6(Some("2001:db8:1::fe".parse().unwrap()))).unwrap();
        assert_eq!(c, vec![vc("ipv6_defaultrouter", Some("2001:db8:1::fe"))]);
        let (_, w) = run(rc, &Edit::SetDefault6(Some("2001:db8:9::fe".parse().unwrap()))).unwrap();
        assert_eq!(w, vec![Warning::GatewayOutsideSubnet("2001:db8:9::fe".into())]);
        let (c, _) = run("defaultrouter=\"192.0.2.254\"\n", &Edit::SetDefault4(None)).unwrap();
        assert_eq!(c, vec![vc("defaultrouter", None)]);
        let (c, _) = run(rc, &Edit::SetDefault4(None)).unwrap();
        assert!(c.is_empty(), "nothing to delete, so no change that would make sysrc fail");
    }

    #[test]
    fn a_static_default_next_to_a_dhcp_one_warns_for_each_family() {
        let rc = "ifconfig_em0=\"DHCP\"\nifconfig_em0_ipv6=\"inet6 accept_rtadv\"\n";
        let (_, w) = run(rc, &Edit::SetDefault4(Some("192.0.2.254".parse().unwrap()))).unwrap();
        assert!(w.contains(&Warning::TwoDefaults(4)), "{w:?}");
        let (_, w) = run(rc, &Edit::SetDefault6(Some("2001:db8::fe".parse().unwrap()))).unwrap();
        assert!(w.contains(&Warning::TwoDefaults(6)), "{w:?}");
        let (_, w) = run(BASE, &Edit::SetV4 { iface: "em1".into(), v4: V4::Dhcp }).unwrap();
        assert!(!w.contains(&Warning::TwoDefaults(4)), "two DHCP interfaces were already there: {w:?}");
        let (_, w) = run("ifconfig_em0=\"DHCP\"\nifconfig_em1=\"inet 192.0.2.1/24\"\n", &Edit::SetV4 { iface: "em1".into(), v4: V4::Dhcp }).unwrap();
        assert!(w.contains(&Warning::TwoDefaults(4)), "a second DHCP interface adds a default: {w:?}");
    }

    #[test]
    fn vlan_ids_outside_1_to_4094_are_refused() {
        for id in [0u16, 4095, 5000] {
            let e = Edit::AddVlan { parent: "em1".into(), id, v4: V4::None, v6: V6::None, label: None };
            assert!(run(BASE, &e).is_err(), "{id}");
        }
        for id in [1u16, 4094] {
            let e = Edit::AddVlan { parent: "em1".into(), id, v4: V4::None, v6: V6::None, label: None };
            assert!(run(BASE, &e).is_ok(), "{id}");
        }
    }

    #[test]
    fn a_vlan_on_a_missing_parent_warns_and_on_a_vlan_is_refused() {
        let e = Edit::AddVlan { parent: "em9".into(), id: 10, v4: V4::None, v6: V6::None, label: None };
        let (_, w) = run(BASE, &e).unwrap();
        assert_eq!(w, vec![Warning::VlanParentMissing("em9".into())]);
        let nested = Edit::AddVlan { parent: "em1.10".into(), id: 20, v4: V4::None, v6: V6::None, label: None };
        assert!(run("vlans_em1=\"10\"\n", &nested).is_err());
    }

    #[test]
    fn dhcpv6_without_a_client_warns_in_words_and_sets_router_advertisements() {
        let e = Edit::SetV6Dhcp6 { iface: "em0".into() };
        let (c, w) = run_full(BASE, &[], None, false, &e).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em0_ipv6", Some("inet6 accept_rtadv"))]);
        assert_eq!(w, vec![Warning::Dhcpv6NeedsClient]);
        assert!(Warning::Dhcpv6NeedsClient.describe().contains("package"));
        let (_, w) = run_full(BASE, &[], None, true, &e).unwrap();
        assert_eq!(w, vec![Warning::Dhcpv6ClientFound]);
    }

    #[test]
    fn a_value_set_again_in_rc_conf_local_is_reported() {
        let base = parse("ifconfig_em0=\"DHCP\"\n");
        let local = parse("ifconfig_em0=\"inet 192.0.2.9/24\"\n");
        let eff = effective(&base, &[("rc.conf.local", local)]);
        let net = from_rcconf(&eff);
        let e = Edit::SetV4 { iface: "em0".into(), v4: s4("192.0.2.1/24") };
        let (_, w) = apply_edit(&net, &[], None, &eff, false, &e).unwrap();
        assert!(w.contains(&Warning::OverriddenElsewhere { name: "ifconfig_em0".into(), file: "rc.conf.local".into() }), "{w:?}");
    }

    #[test]
    fn roles_are_written_as_descr_and_bad_labels_are_refused() {
        let (c, _) = run(BASE, &Edit::SetRole { iface: "em0".into(), label: Some("WAN".into()) }).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em0_descr", Some("WAN"))]);
        let (c, _) = run("ifconfig_em0=\"DHCP\"\nifconfig_em0_descr=\"WAN\"\n", &Edit::SetRole { iface: "em0".into(), label: None }).unwrap();
        assert_eq!(c, vec![vc("ifconfig_em0_descr", None)]);
        for bad in ["a\"b", "x$y", "", "line\nbreak", &"x".repeat(65)] {
            assert!(run(BASE, &Edit::SetRole { iface: "em0".into(), label: Some(bad.to_string()) }).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_existing_label_with_other_characters_can_be_kept_but_not_newly_set() {
        let rc = "ifconfig_em0=\"DHCP\"\nifconfig_em0_descr=\"WAN: ISP (fibre)\"\n";
        let keep = Edit::SetRole { iface: "em0".into(), label: Some("WAN: ISP (fibre)".into()) };
        assert!(run(rc, &keep).is_ok(), "keeping it is not refused (the plan drops unchanged values)");
        let other = Edit::SetRole { iface: "em1".into(), label: Some("WAN: ISP (fibre)".into()) };
        assert!(run("ifconfig_em1=\"DHCP\"\n", &other).is_err(), "a new label still has to be plain");
    }

    #[test]
    fn vlan_edits_warn_when_the_restarted_parent_carries_the_session() {
        let rc = "ifconfig_em1=\"inet 192.0.2.1/24\"\nvlans_em1=\"10\"\nifconfig_em1_10=\"inet 198.51.100.1/24\"\n";
        let locks = |session: &str, e: &Edit| run_full(rc, &[], Some(session), false, e).unwrap().1.iter().any(|x| matches!(x, Warning::LocksOutSession(_)));
        let add = Edit::AddVlan { parent: "em1".into(), id: 20, v4: V4::None, v6: V6::None, label: None };
        assert!(locks("em1", &add), "adding a VLAN restarts its parent");
        assert!(!locks("em0", &add));
        let edit_vlan = Edit::SetV4 { iface: "em1.10".into(), v4: s4("198.51.100.5/24") };
        assert!(locks("em1", &edit_vlan), "a VLAN's settings restart the parent that carries the session");
        assert!(locks("em1.10", &Edit::SetV4 { iface: "em1".into(), v4: s4("192.0.2.5/24") }), "and the parent restart takes its VLANs down");
        let remove = Edit::RemoveVlan { parent: "em1".into(), id: 10 };
        assert!(!locks("em1", &remove), "removing a VLAN leaves the parent running");
        assert!(locks("em1.10", &remove), "but removing the VLAN that carries the session cuts it");
    }

    #[test]
    fn forwarding_sets_both_variables_independently() {
        let (c, _) = run("", &Edit::SetForward { v4: true, v6: false }).unwrap();
        assert_eq!(c, vec![vc("gateway_enable", Some("YES")), vc("ipv6_gateway_enable", Some("NO"))]);
    }

    #[test]
    fn advertising_a_lan_manages_the_rtadvd_list() {
        let live = [nic("em1", &[], &[]), nic("em2", &[], &[])];
        let go = |rc: &str, iface: &str, on: bool| run_full(rc, &live, None, false, &Edit::AdvertiseLan { iface: iface.into(), on }).unwrap().0;
        assert_eq!(go("", "em1", true), vec![vc("rtadvd_enable", Some("YES")), vc("rtadvd_interfaces", Some("em1"))]);
        let on = "rtadvd_enable=\"YES\"\nrtadvd_interfaces=\"em1\"\n";
        assert_eq!(go(on, "em2", true), vec![vc("rtadvd_enable", Some("YES")), vc("rtadvd_interfaces", Some("em1 em2"))]);
        assert_eq!(go(on, "em1", false), vec![vc("rtadvd_enable", Some("NO")), vc("rtadvd_interfaces", None)]);
    }

    #[test]
    fn an_interface_with_a_custom_line_is_refused_for_the_family_it_hides() {
        let e = run("ifconfig_em0=\"up\"\n", &Edit::SetV4 { iface: "em0".into(), v4: V4::Dhcp }).unwrap_err();
        assert!(e.0.contains("custom"), "{e}");
        assert!(run("ifconfig_em0=\"up\"\n", &Edit::SetV6 { iface: "em0".into(), v6: V6::Slaac }).is_ok(), "the other family is free");
        assert!(run(BASE, &Edit::SetV4 { iface: "nope9".into(), v4: V4::Dhcp }).is_err(), "no such interface");
        let live = [nic("em5", &[], &[])];
        assert!(run_full(BASE, &live, None, false, &Edit::SetV4 { iface: "em5".into(), v4: V4::Dhcp }).is_ok(), "a NIC that only exists live can be configured");
    }

    #[test]
    fn preview_shows_old_and_new_per_variable() {
        let (_, eff) = world("ifconfig_em1=\"DHCP\"\nvlans_em1=\"10\"\n");
        let changes = vec![vc("ifconfig_em1", Some("inet 192.0.2.1/24")), vc("vlans_em1", None), vc("gateway_enable", Some("YES"))];
        assert_eq!(
            preview_lines(&eff, &changes),
            vec![
                "- ifconfig_em1=\"DHCP\"".to_string(),
                "+ ifconfig_em1=\"inet 192.0.2.1/24\"".to_string(),
                "- vlans_em1=\"10\"".to_string(),
                "+ gateway_enable=\"YES\"".to_string(),
            ]
        );
    }
}
