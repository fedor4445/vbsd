//! What a person can change, as pure functions: an edit goes in, the files and rc.conf values that
//! should result come out, with plain-word warnings. Nothing here touches the system.

use crate::wgconf::{
    parse, parse_cidr, short, valid_iface, valid_name, valid_pubkey, Cidr, Endpoint, IfaceConf, Peer, Secret, WgFile, MAX_PEERS,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

/// A change a person asks for. This is also the request the helper accepts: structured, never text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Edit {
    AddInterface { iface: String, listen_port: u16, v4: Option<Cidr>, v6: Option<Cidr>, role: Option<String> },
    RemoveInterface { iface: String },
    SetAddress { iface: String, v4: Option<Cidr>, v6: Option<Cidr> },
    AddPeer { iface: String, public_key: String, label: Option<String>, allowed: Vec<Cidr>, endpoint: Option<Endpoint>, keepalive: Option<u16>, preshared: bool },
    /// Replaces the peer's label, allowed addresses, endpoint and keepalive.
    SetPeer { iface: String, public_key: String, label: Option<String>, allowed: Vec<Cidr>, endpoint: Option<Endpoint>, keepalive: Option<u16> },
    EnablePeer { iface: String, public_key: String },
    DisablePeer { iface: String, public_key: String },
    RemovePeer { iface: String, public_key: String },
}

impl Edit {
    #[must_use]
    pub fn iface(&self) -> &str {
        match self {
            Edit::AddInterface { iface, .. }
            | Edit::RemoveInterface { iface }
            | Edit::SetAddress { iface, .. }
            | Edit::AddPeer { iface, .. }
            | Edit::SetPeer { iface, .. }
            | Edit::EnablePeer { iface, .. }
            | Edit::DisablePeer { iface, .. }
            | Edit::RemovePeer { iface, .. } => iface,
        }
    }
}

/// The address rc.conf gives the interface, as far as the tool understands it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RcAddr {
    None,
    Set(Cidr),
    /// Some other text (extra options, an alias): the tool leaves the address alone.
    Foreign,
}

/// Who wrote `/etc/start_if.wgN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartIf {
    Absent,
    Ours,
    Foreign,
}

/// What is on the router for one interface name, before the edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgState {
    pub iface: String,
    /// Whether the config file exists.
    pub exists: bool,
    pub file: WgFile,
    pub cloned: bool,
    pub v4: RcAddr,
    pub v6: RcAddr,
    pub descr: Option<String>,
    pub start_if: StartIf,
}

impl WgState {
    /// A state with nothing configured.
    #[must_use]
    pub fn empty(iface: &str) -> WgState {
        WgState { iface: iface.to_string(), exists: false, file: WgFile::default(), cloned: false, v4: RcAddr::None, v6: RcAddr::None, descr: None, start_if: StartIf::Absent }
    }

    /// A state from the config text and the rc.conf values (`inet 10.77.0.1/24` and so on).
    #[must_use]
    pub fn read(iface: &str, config: Option<&str>, cloned: bool, v4: Option<&str>, v6: Option<&str>, descr: Option<&str>, start_if: StartIf) -> WgState {
        WgState {
            iface: iface.to_string(),
            exists: config.is_some(),
            file: parse(config.unwrap_or("")),
            cloned,
            v4: parse_rc_addr(false, v4),
            v6: parse_rc_addr(true, v6),
            descr: descr.map(str::to_string),
            start_if,
        }
    }
}

impl WgState {
    /// The state the router will be in after `ch`, so the next edit of one request can build on it.
    #[must_use]
    pub fn after(&self, ch: &Changes) -> WgState {
        let mut s = self.clone();
        match &ch.config {
            ConfigOp::Write(f) => {
                s.file = f.clone();
                s.exists = true;
            }
            ConfigOp::Remove => {
                s.file = WgFile::default();
                s.exists = false;
            }
            ConfigOp::Keep => {}
        }
        match ch.start_if {
            StartIfOp::Write => s.start_if = StartIf::Ours,
            StartIfOp::Remove => s.start_if = StartIf::Absent,
            StartIfOp::Keep => {}
        }
        let (v4, v6, d) = (rc_var(&s.iface, ""), rc_var(&s.iface, "_ipv6"), rc_var(&s.iface, "_descr"));
        for op in &ch.rc {
            match op {
                RcOp::ClonedAdd(w) if *w == s.iface => s.cloned = true,
                RcOp::ClonedRemove(w) if *w == s.iface => s.cloned = false,
                RcOp::Set(v, val) if *v == v4 => s.v4 = parse_rc_addr(false, Some(val)),
                RcOp::Set(v, val) if *v == v6 => s.v6 = parse_rc_addr(true, Some(val)),
                RcOp::Set(v, val) if *v == d => s.descr = Some(val.clone()),
                RcOp::Unset(v) if *v == v4 => s.v4 = RcAddr::None,
                RcOp::Unset(v) if *v == v6 => s.v6 = RcAddr::None,
                RcOp::Unset(v) if *v == d => s.descr = None,
                _ => {}
            }
        }
        s
    }
}

/// `inet 10.77.0.1/24` or `inet6 fd00:77::1/64`, nothing else.
#[must_use]
pub fn parse_rc_addr(v6: bool, value: Option<&str>) -> RcAddr {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else { return RcAddr::None };
    let word = if v6 { "inet6 " } else { "inet " };
    match v.strip_prefix(word).and_then(|c| parse_cidr(c.trim()).ok()) {
        Some(c) if c.is_v4() != v6 && c.prefix >= 1 && v == format!("{word}{c}") => RcAddr::Set(c),
        _ => RcAddr::Foreign,
    }
}

/// An interface that is up right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveIface {
    pub name: String,
    pub addrs: Vec<Cidr>,
    pub listen_port: Option<u16>,
}

/// What the router looks like right now, for warnings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Live {
    pub ifaces: Vec<LiveIface>,
    pub forwarding_v4: Option<bool>,
    pub forwarding_v6: Option<bool>,
    pub pf_enabled: bool,
    /// UDP ports a pass rule mentions.
    pub pf_udp_ports: Vec<u16>,
    /// The interface of the default route, if known.
    pub default_route: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    PeersOverlap { a: String, b: String },
    PeerUsesTunnelAddress { peer: String, addr: IpAddr },
    TunnelOverlapsSubnet { tunnel: Cidr, other: Cidr, on: String },
    ExitNode { peer: String },
    NoFirewallRule { port: u16 },
    ForwardingOff { v6: bool },
    SessionInterface { iface: String },
    DefaultRouteInTunnel { iface: String },
}

impl Warning {
    /// The change could cut the session that is making it.
    #[must_use]
    pub fn lockout(&self) -> bool {
        matches!(self, Warning::SessionInterface { .. } | Warning::DefaultRouteInTunnel { .. })
    }
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Warning::PeersOverlap { a, b } => write!(f, "{a} and {b} have allowed addresses that overlap; only one of them will receive that traffic"),
            Warning::PeerUsesTunnelAddress { peer, addr } => write!(f, "{peer} is given {addr}, which is this router's own tunnel address"),
            Warning::TunnelOverlapsSubnet { tunnel, other, on } => write!(f, "the tunnel network {tunnel} overlaps {other} on {on}; traffic for it could go the wrong way"),
            Warning::ExitNode { peer } => write!(f, "{peer} is allowed all addresses (0.0.0.0/0 or ::/0): it becomes the way out for everything routed into the tunnel"),
            Warning::NoFirewallRule { port } => write!(f, "the firewall is on: make sure it lets udp port {port} in, or peers cannot connect (vbsd-fw can add the rule)"),
            Warning::ForwardingOff { v6 } => write!(f, "{} forwarding is off, so peers can reach this router but not the networks behind it (vbsd-net can turn it on)", if *v6 { "IPv6" } else { "IPv4" }),
            Warning::SessionInterface { iface } => write!(f, "this session arrives through {iface}; a mistake here can cut you off"),
            Warning::DefaultRouteInTunnel { iface } => write!(f, "the default route goes through {iface}; a mistake here can cut the router off"),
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

impl std::error::Error for EditError {}

fn err<T>(s: impl Into<String>) -> Result<T, EditError> {
    Err(EditError(s.into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigOp {
    Keep,
    Write(WgFile),
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RcOp {
    ClonedAdd(String),
    ClonedRemove(String),
    Set(String, String),
    Unset(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartIfOp {
    Keep,
    Write,
    Remove,
}

/// The result of an edit: what the apply flow has to do.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Changes {
    pub iface: String,
    pub config: ConfigOp,
    pub rc: Vec<RcOp>,
    pub start_if: StartIfOp,
    /// `ifconfig IF create` and load the config.
    pub create: bool,
    /// `ifconfig IF destroy`.
    pub destroy: bool,
    /// `wg syncconf`.
    pub sync: bool,
    /// The interface address changes.
    pub readdress: bool,
    /// Arm the rollback guard first when running over ssh.
    pub needs_guard: bool,
}

impl Changes {
    /// Two changes in a row as one. A later setting of an rc.conf variable replaces an earlier one,
    /// and an interface cannot be both made and removed in one request.
    ///
    /// # Errors
    /// A sentence when the two cannot be one change.
    pub fn then(mut self, next: Changes) -> Result<Changes, EditError> {
        if self.iface != next.iface {
            return err("one request changes one interface");
        }
        if (self.create && next.destroy) || (self.destroy && next.create) {
            return err("an interface cannot be made and removed in one request");
        }
        if next.config != ConfigOp::Keep {
            self.config = next.config;
        }
        if next.start_if != StartIfOp::Keep {
            self.start_if = next.start_if;
        }
        for op in next.rc {
            if let RcOp::Set(v, _) | RcOp::Unset(v) = &op {
                self.rc.retain(|old| !matches!(old, RcOp::Set(o, _) | RcOp::Unset(o) if o == v));
            }
            self.rc.push(op);
        }
        self.create |= next.create;
        self.destroy |= next.destroy;
        self.sync |= next.sync;
        self.readdress |= next.readdress;
        self.needs_guard |= next.needs_guard;
        Ok(self)
    }
}

fn rc_var(iface: &str, suffix: &str) -> String {
    format!("ifconfig_{iface}{suffix}")
}

fn base(iface: &str) -> Changes {
    Changes { iface: iface.to_string(), config: ConfigOp::Keep, rc: Vec::new(), start_if: StartIfOp::Keep, create: false, destroy: false, sync: false, readdress: false, needs_guard: false }
}

/// Give every key that is only the on-screen stand-in a fresh key from `make`. The helper calls
/// this after an edit, with `wg genkey` and `wg genpsk`; the screen side never does.
///
/// # Errors
/// Whatever `make` returns.
pub fn fill_secrets<E>(file: &mut WgFile, mut make_private: impl FnMut() -> Result<Secret, E>, mut make_psk: impl FnMut() -> Result<Secret, E>) -> Result<(), E> {
    if let Some(i) = file.interface.as_mut() {
        if i.private_key.as_ref().is_some_and(Secret::is_hidden) {
            i.private_key = Some(make_private()?);
        }
    }
    for p in &mut file.peers {
        if p.preshared.as_ref().is_some_and(Secret::is_hidden) {
            p.preshared = Some(make_psk()?);
        }
    }
    Ok(())
}

fn label(p: &Peer) -> String {
    p.name.clone().unwrap_or_else(|| format!("peer {}", short(&p.public_key)))
}

fn check_allowed(allowed: &[Cidr]) -> Result<(), EditError> {
    if allowed.is_empty() || allowed.len() > 32 {
        return err("a peer needs 1 to 32 allowed addresses");
    }
    Ok(())
}

fn check_label(l: Option<&String>) -> Result<(), EditError> {
    match l {
        Some(n) if !valid_name(n) => err("a name is 1 to 64 letters, digits, spaces, '.', '-' or '_'"),
        _ => Ok(()),
    }
}

/// Peer-level warnings: overlaps, own address, exit node.
fn peer_warnings(file: &WgFile, own: &[Cidr], out: &mut Vec<Warning>) {
    let active: Vec<&Peer> = file.peers.iter().filter(|p| !p.disabled).collect();
    for (i, p) in active.iter().enumerate() {
        for q in active.iter().skip(i + 1) {
            if p.allowed.iter().any(|a| q.allowed.iter().any(|b| a.overlaps(b) && a.prefix != 0 && b.prefix != 0)) {
                out.push(Warning::PeersOverlap { a: label(p), b: label(q) });
            }
        }
        for a in &p.allowed {
            let width = if a.is_v4() { 32 } else { 128 };
            if own.iter().any(|o| o.addr == a.addr) && a.prefix == width {
                out.push(Warning::PeerUsesTunnelAddress { peer: label(p), addr: a.addr });
            }
            if a.prefix == 0 {
                out.push(Warning::ExitNode { peer: label(p) });
            }
        }
    }
}

fn own_addrs(state: &WgState) -> Vec<Cidr> {
    [state.v4, state.v6].into_iter().filter_map(|a| if let RcAddr::Set(c) = a { Some(c) } else { None }).collect()
}

fn forwarding_warnings(file: &WgFile, live: &Live, out: &mut Vec<Warning>) {
    let any = |v6: bool| file.peers.iter().any(|p| !p.disabled && p.allowed.iter().any(|a| a.is_v4() != v6));
    if live.forwarding_v4 == Some(false) && any(false) {
        out.push(Warning::ForwardingOff { v6: false });
    }
    if live.forwarding_v6 == Some(false) && any(true) {
        out.push(Warning::ForwardingOff { v6: true });
    }
}

fn tunnel_warnings(iface: &str, addrs: &[Cidr], live: &Live, out: &mut Vec<Warning>) {
    for t in addrs {
        for li in live.ifaces.iter().filter(|l| l.name != iface) {
            for o in &li.addrs {
                if t.overlaps(o) && t.prefix != 0 {
                    out.push(Warning::TunnelOverlapsSubnet { tunnel: *t, other: *o, on: li.name.clone() });
                }
            }
        }
    }
}

fn session_warnings(iface: &str, session: Option<&str>, live: &Live, out: &mut Vec<Warning>, ch: &mut Changes) {
    if session == Some(iface) {
        out.push(Warning::SessionInterface { iface: iface.to_string() });
    }
    if live.default_route.as_deref() == Some(iface) {
        out.push(Warning::DefaultRouteInTunnel { iface: iface.to_string() });
    }
    ch.needs_guard = out.iter().any(Warning::lockout);
}

fn need_writable(state: &WgState) -> Result<(), EditError> {
    if !state.exists {
        return err(format!("{} is not set up yet", state.iface));
    }
    if let Some(p) = &state.file.problem {
        return err(format!("{}'s config is read-only here because {p}; change it by hand", state.iface));
    }
    if !state.file.managed {
        return err(format!("{}'s config was not written by vbsd-vpn, so it is left alone; change it by hand", state.iface));
    }
    if state.file.interface.is_none() {
        return err(format!("{}'s config has no [Interface] section", state.iface));
    }
    Ok(())
}

fn rc_modelled(state: &WgState) -> Result<(), EditError> {
    if state.v4 == RcAddr::Foreign || state.v6 == RcAddr::Foreign {
        return err(format!("the address settings of {} in rc.conf are not in the form vbsd-vpn writes; change them by hand", state.iface));
    }
    Ok(())
}

/// Set the address variables; a variable that is not wanted is removed only if it is set now.
fn addr_rc(iface: &str, v4: Option<Cidr>, v6: Option<Cidr>, was: (RcAddr, RcAddr), ch: &mut Changes) {
    for (suffix, word, a, before) in [("", "inet", v4, was.0), ("_ipv6", "inet6", v6, was.1)] {
        match a {
            Some(c) => ch.rc.push(RcOp::Set(rc_var(iface, suffix), format!("{word} {c}"))),
            None if before != RcAddr::None => ch.rc.push(RcOp::Unset(rc_var(iface, suffix))),
            None => {}
        }
    }
}

fn check_addr(v4: Option<Cidr>, v6: Option<Cidr>) -> Result<(), EditError> {
    if v4.is_none() && v6.is_none() {
        return err("the tunnel needs an IPv4 or IPv6 address");
    }
    if let Some(c) = v4 {
        if !c.is_v4() || c.prefix == 0 {
            return err("the IPv4 tunnel address must be like 10.77.0.1/24");
        }
    }
    if let Some(c) = v6 {
        if c.is_v4() || c.prefix == 0 {
            return err("the IPv6 tunnel address must be like fd00:77::1/64");
        }
    }
    Ok(())
}

/// Apply one edit to a state.
///
/// # Errors
/// A sentence saying why the edit is refused: bad value, nothing to edit, or a file the tool did
/// not write.
#[allow(clippy::too_many_lines)]
pub fn apply_edit(state: &WgState, live: &Live, session: Option<&str>, edit: &Edit) -> Result<(Changes, Vec<Warning>), EditError> {
    if !valid_iface(edit.iface()) || edit.iface() != state.iface {
        return err(format!("{:?} is not a WireGuard interface name (wg0 to wg99)", edit.iface().chars().take(20).collect::<String>()));
    }
    let iface = state.iface.as_str();
    let mut ch = base(iface);
    let mut warns = Vec::new();
    match edit {
        Edit::AddInterface { listen_port, v4, v6, role, .. } => {
            if state.exists || state.cloned || state.v4 != RcAddr::None || state.v6 != RcAddr::None || state.descr.is_some() {
                return err(format!("{iface} already has settings; remove them or pick another name"));
            }
            if state.start_if != StartIf::Absent {
                return err(format!("/etc/start_if.{iface} exists and vbsd-vpn did not write it; it will not overwrite it"));
            }
            if live.ifaces.iter().any(|l| l.name == iface) {
                return err(format!("{iface} already exists on this router (not set up by vbsd-vpn); pick another name"));
            }
            if *listen_port == 0 {
                return err("the listen port must be 1 to 65535");
            }
            check_addr(*v4, *v6)?;
            check_label(role.as_ref())?;
            if let Some(o) = live.ifaces.iter().find(|l| l.name != iface && l.listen_port == Some(*listen_port)) {
                return err(format!("udp port {listen_port} is already used by {}", o.name));
            }
            let file = WgFile {
                interface: Some(IfaceConf { listen_port: Some(*listen_port), private_key: Some(Secret::hidden()) }),
                managed: true,
                ..WgFile::default()
            };
            ch.config = ConfigOp::Write(file);
            ch.start_if = StartIfOp::Write;
            ch.create = true;
            ch.rc.push(RcOp::ClonedAdd(iface.to_string()));
            addr_rc(iface, *v4, *v6, (RcAddr::None, RcAddr::None), &mut ch);
            if let Some(r) = role {
                ch.rc.push(RcOp::Set(rc_var(iface, "_descr"), r.clone()));
            }
            let addrs: Vec<Cidr> = [*v4, *v6].into_iter().flatten().collect();
            tunnel_warnings(iface, &addrs, live, &mut warns);
            if live.pf_enabled && !live.pf_udp_ports.contains(listen_port) {
                warns.push(Warning::NoFirewallRule { port: *listen_port });
            }
        }
        Edit::RemoveInterface { .. } => {
            need_writable(state)?;
            if state.start_if == StartIf::Foreign {
                return err(format!("/etc/start_if.{iface} was not written by vbsd-vpn; it is left alone, so remove {iface} by hand"));
            }
            ch.config = ConfigOp::Remove;
            ch.start_if = if state.start_if == StartIf::Ours { StartIfOp::Remove } else { StartIfOp::Keep };
            ch.destroy = true;
            ch.rc.push(RcOp::ClonedRemove(iface.to_string()));
            for s in ["", "_ipv6", "_descr"] {
                ch.rc.push(RcOp::Unset(rc_var(iface, s)));
            }
        }
        Edit::SetAddress { v4, v6, .. } => {
            need_writable(state)?;
            rc_modelled(state)?;
            check_addr(*v4, *v6)?;
            addr_rc(iface, *v4, *v6, (state.v4, state.v6), &mut ch);
            ch.readdress = true;
            let addrs: Vec<Cidr> = [*v4, *v6].into_iter().flatten().collect();
            tunnel_warnings(iface, &addrs, live, &mut warns);
        }
        Edit::AddPeer { public_key, label: lab, allowed, endpoint, keepalive, preshared, .. } => {
            need_writable(state)?;
            if !valid_pubkey(public_key) {
                return err("a public key is 44 characters of base64 (32 bytes)");
            }
            check_allowed(allowed)?;
            check_label(lab.as_ref())?;
            if *keepalive == Some(0) {
                return err("a keepalive is 1 to 65535 seconds, or none");
            }
            let mut file = state.file.clone();
            if file.peers.iter().any(|p| p.public_key == *public_key) {
                return err("that public key is already a peer of this interface");
            }
            if file.peers.len() >= MAX_PEERS {
                return err("this interface has the most peers vbsd-vpn manages");
            }
            file.peers.push(Peer { name: lab.clone(), public_key: public_key.clone(), preshared: preshared.then(Secret::hidden), allowed: allowed.clone(), endpoint: endpoint.clone(), keepalive: *keepalive, disabled: false });
            ch.config = ConfigOp::Write(file);
            ch.sync = true;
        }
        Edit::SetPeer { public_key, label: lab, allowed, endpoint, keepalive, .. } => {
            need_writable(state)?;
            check_allowed(allowed)?;
            check_label(lab.as_ref())?;
            if *keepalive == Some(0) {
                return err("a keepalive is 1 to 65535 seconds, or none");
            }
            let mut file = state.file.clone();
            let p = find(&mut file, public_key)?;
            p.name.clone_from(lab);
            p.allowed.clone_from(allowed);
            p.endpoint.clone_from(endpoint);
            p.keepalive = *keepalive;
            ch.config = ConfigOp::Write(file);
            ch.sync = true;
        }
        Edit::EnablePeer { public_key, .. } | Edit::DisablePeer { public_key, .. } => {
            need_writable(state)?;
            let enable = matches!(edit, Edit::EnablePeer { .. });
            let mut file = state.file.clone();
            let p = find(&mut file, public_key)?;
            if p.disabled != enable {
                return err(if enable { "that peer is already enabled" } else { "that peer is already disabled" });
            }
            p.disabled = !enable;
            ch.config = ConfigOp::Write(file);
            ch.sync = true;
        }
        Edit::RemovePeer { public_key, .. } => {
            need_writable(state)?;
            let mut file = state.file.clone();
            find(&mut file, public_key)?;
            file.peers.retain(|p| p.public_key != *public_key);
            ch.config = ConfigOp::Write(file);
            ch.sync = true;
        }
    }
    if let ConfigOp::Write(f) = &ch.config {
        let mut own = own_addrs(state);
        if let Edit::SetAddress { v4, v6, .. } = edit {
            own = [*v4, *v6].into_iter().flatten().collect();
        }
        peer_warnings(f, &own, &mut warns);
        forwarding_warnings(f, live, &mut warns);
        if let (Edit::AddPeer { .. } | Edit::SetPeer { .. } | Edit::EnablePeer { .. }, Some(i)) = (edit, &f.interface) {
            if live.pf_enabled && i.listen_port.is_some_and(|p| !live.pf_udp_ports.contains(&p)) {
                warns.push(Warning::NoFirewallRule { port: i.listen_port.unwrap_or(0) });
            }
        }
    }
    session_warnings(iface, session, live, &mut warns, &mut ch);
    warns.dedup();
    Ok((ch, warns))
}

fn find<'a>(file: &'a mut WgFile, key: &str) -> Result<&'a mut Peer, EditError> {
    file.peers.iter_mut().find(|p| p.public_key == key).ok_or_else(|| EditError("no peer with that public key".to_string()))
}

/// The next free host address for a new peer, one per family the interface has (a /32 or /128).
#[must_use]
pub fn suggest_allowed(state: &WgState) -> Vec<Cidr> {
    let mut out = Vec::new();
    for net in own_addrs(state) {
        let width = if net.is_v4() { 32 } else { 128 };
        for step in 1..1024u32 {
            let Some(addr) = net.nth_after(step) else { break };
            let cand = Cidr { addr, prefix: width };
            let same_net = Cidr { addr, prefix: net.prefix }.overlaps(&Cidr { addr: net.addr, prefix: net.prefix });
            if !same_net {
                break;
            }
            if !state.file.peers.iter().any(|p| p.allowed.iter().any(|a| a.overlaps(&cand) && a.prefix != 0)) {
                out.push(cand);
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wgconf::HEADER;

    const K1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const K2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";
    const K3: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";
    const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    fn c(s: &str) -> Cidr {
        parse_cidr(s).unwrap()
    }

    fn conf(peers: &str) -> String {
        format!("{HEADER}\n[Interface]\nPrivateKey = {PRIV}\nListenPort = 51820\n{peers}")
    }

    fn state(peers: &str) -> WgState {
        WgState::read("wg0", Some(&conf(peers)), true, Some("inet 10.77.0.1/24"), Some("inet6 fd00:77::1/64"), Some("Road"), StartIf::Ours)
    }

    fn written(ch: &Changes) -> String {
        match &ch.config {
            ConfigOp::Write(f) => f.render_redacted(),
            other => panic!("{other:?}"),
        }
    }

    fn peer_edit(f: impl Fn(&str) -> Edit, st: &WgState) -> (Changes, Vec<Warning>) {
        apply_edit(st, &Live::default(), None, &f("wg0")).unwrap()
    }

    fn add(key: &str, allowed: &[&str]) -> impl Fn(&str) -> Edit {
        let key = key.to_string();
        let allowed: Vec<Cidr> = allowed.iter().map(|a| c(a)).collect();
        move |i| Edit::AddPeer { iface: i.to_string(), public_key: key.clone(), label: Some("Phone".to_string()), allowed: allowed.clone(), endpoint: None, keepalive: Some(25), preshared: false }
    }

    #[test]
    fn add_interface_yields_the_config_rc_lines_and_live_steps() {
        let st = WgState::empty("wg0");
        let e = Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.77.0.1/24")), v6: Some(c("fd00:77::1/64")), role: Some("Road".into()) };
        let (ch, w) = apply_edit(&st, &Live::default(), None, &e).unwrap();
        assert_eq!(written(&ch), format!("{HEADER}\n[Interface]\nPrivateKey = (hidden)\nListenPort = 51820\n"));
        assert_eq!(
            ch.rc,
            vec![
                RcOp::ClonedAdd("wg0".into()),
                RcOp::Set("ifconfig_wg0".into(), "inet 10.77.0.1/24".into()),
                RcOp::Set("ifconfig_wg0_ipv6".into(), "inet6 fd00:77::1/64".into()),
                RcOp::Set("ifconfig_wg0_descr".into(), "Road".into()),
            ]
        );
        assert!(ch.create && ch.start_if == StartIfOp::Write && !ch.destroy && !ch.needs_guard);
        let (only4, _) = apply_edit(&st, &Live::default(), None, &Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.77.0.1/24")), v6: None, role: None }).unwrap();
        assert!(!only4.rc.iter().any(|o| matches!(o, RcOp::Unset(_))), "nothing to remove on a new interface: {:?}", only4.rc);
        assert!(w.is_empty(), "{w:?}");
        let ConfigOp::Write(f) = &ch.config else { panic!() };
        assert!(f.render().is_err(), "the key must be made on the router before it can be written");
    }

    #[test]
    fn add_interface_is_refused_over_something_that_exists() {
        let e = Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.77.0.1/24")), v6: None, role: None };
        let foreign = WgState { start_if: StartIf::Foreign, ..WgState::empty("wg0") };
        assert!(apply_edit(&foreign, &Live::default(), None, &e).unwrap_err().0.contains("did not write"));
        assert!(apply_edit(&state(""), &Live::default(), None, &e).unwrap_err().0.contains("already has settings"));
        let rc_only = WgState { cloned: true, ..WgState::empty("wg0") };
        assert!(apply_edit(&rc_only, &Live::default(), None, &e).is_err());
        let up = Live { ifaces: vec![LiveIface { name: "wg0".into(), addrs: vec![], listen_port: None }], ..Live::default() };
        assert!(apply_edit(&WgState::empty("wg0"), &up, None, &e).unwrap_err().0.contains("already exists"));
        let live = Live { ifaces: vec![LiveIface { name: "wg1".into(), addrs: vec![], listen_port: Some(51820) }], ..Live::default() };
        assert!(apply_edit(&WgState::empty("wg0"), &live, None, &e).unwrap_err().0.contains("wg1"));
    }

    #[test]
    fn add_interface_validates_values() {
        let st = WgState::empty("wg0");
        let mk = |port, v4: Option<&str>, v6: Option<&str>, role: Option<&str>| Edit::AddInterface { iface: "wg0".into(), listen_port: port, v4: v4.map(c), v6: v6.map(c), role: role.map(str::to_string) };
        for e in [
            mk(0, Some("10.77.0.1/24"), None, None),
            mk(51820, None, None, None),
            mk(51820, Some("fd00:77::1/64"), None, None),
            mk(51820, None, Some("10.77.0.1/24"), None),
            mk(51820, Some("10.77.0.1/0"), None, None),
            mk(51820, Some("10.77.0.1/24"), None, Some("bad\nrole")),
        ] {
            assert!(apply_edit(&st, &Live::default(), None, &e).is_err(), "{e:?}");
        }
        let wrong = Edit::AddInterface { iface: "wg1".into(), listen_port: 1, v4: Some(c("10.77.0.1/24")), v6: None, role: None };
        assert!(apply_edit(&st, &Live::default(), None, &wrong).is_err(), "an edit for another interface");
        let bad = Edit::RemoveInterface { iface: "eth0".into() };
        assert!(apply_edit(&WgState::empty("eth0"), &Live::default(), None, &bad).is_err());
    }

    #[test]
    fn add_peer_appends_exactly_one_block() {
        let (ch, w) = peer_edit(add(K1, &["10.77.0.2/32", "fd00:77::2/128"]), &state(""));
        assert_eq!(
            written(&ch),
            format!("{HEADER}\n[Interface]\nPrivateKey = (hidden)\nListenPort = 51820\n\n# name: Phone\n[Peer]\nPublicKey = {K1}\nAllowedIPs = 10.77.0.2/32, fd00:77::2/128\nPersistentKeepalive = 25\n")
        );
        assert!(ch.sync && ch.rc.is_empty() && !ch.create && !ch.needs_guard);
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn add_peer_with_preshared_key_uses_the_stand_in() {
        let e = Edit::AddPeer { iface: "wg0".into(), public_key: K1.into(), label: None, allowed: vec![c("10.77.0.2/32")], endpoint: Some(parse_endpoint_str("192.0.2.9:51820")), keepalive: None, preshared: true };
        let (ch, _) = apply_edit(&state(""), &Live::default(), None, &e).unwrap();
        let text = written(&ch);
        assert!(text.contains("PresharedKey = (hidden)") && text.contains("Endpoint = 192.0.2.9:51820"), "{text}");
        let ConfigOp::Write(mut f) = ch.config else { panic!() };
        fill_secrets::<()>(&mut f, || Ok(Secret::parse(PRIV).unwrap()), || Ok(Secret::parse(K3).unwrap())).unwrap();
        let out = f.render().unwrap();
        assert!(out.contains(&format!("PresharedKey = {K3}")) && out.contains(&format!("PrivateKey = {PRIV}")));
    }

    fn parse_endpoint_str(s: &str) -> Endpoint {
        crate::wgconf::parse_endpoint(s).unwrap()
    }

    #[test]
    fn peer_values_are_validated() {
        let st = state("");
        let cases: Vec<Edit> = vec![
            Edit::AddPeer { iface: "wg0".into(), public_key: "nope".into(), label: None, allowed: vec![c("10.77.0.2/32")], endpoint: None, keepalive: None, preshared: false },
            Edit::AddPeer { iface: "wg0".into(), public_key: K1.into(), label: None, allowed: vec![], endpoint: None, keepalive: None, preshared: false },
            Edit::AddPeer { iface: "wg0".into(), public_key: K1.into(), label: Some("a\n[Peer]".into()), allowed: vec![c("10.77.0.2/32")], endpoint: None, keepalive: None, preshared: false },
            Edit::AddPeer { iface: "wg0".into(), public_key: K1.into(), label: None, allowed: vec![c("10.77.0.2/32")], endpoint: None, keepalive: Some(0), preshared: false },
            Edit::AddPeer { iface: "wg0".into(), public_key: K1.into(), label: None, allowed: vec![c("10.77.0.2/32"); 33], endpoint: None, keepalive: None, preshared: false },
        ];
        for e in cases {
            assert!(apply_edit(&st, &Live::default(), None, &e).is_err(), "{e:?}");
        }
        let dup = state(&format!("\n[Peer]\nPublicKey = {K1}\nAllowedIPs = 10.77.0.2/32\n"));
        assert!(peer_edit_err(add(K1, &["10.77.0.3/32"]), &dup).contains("already"));
    }

    fn peer_edit_err(f: impl Fn(&str) -> Edit, st: &WgState) -> String {
        apply_edit(st, &Live::default(), None, &f("wg0")).unwrap_err().0
    }

    const TWO: &str = "\n# name: Phone\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAllowedIPs = 10.77.0.2/32\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\nAllowedIPs = 10.77.0.3/32\n";

    #[test]
    fn set_disable_enable_remove_peer() {
        let st = state(TWO);
        let (ch, _) = apply_edit(&st, &Live::default(), None, &Edit::SetPeer { iface: "wg0".into(), public_key: K1.into(), label: Some("Laptop".into()), allowed: vec![c("10.77.0.2/32"), c("192.0.2.0/24")], endpoint: Some(parse_endpoint_str("198.51.100.4:51820")), keepalive: Some(30) }).unwrap();
        let t = written(&ch);
        assert!(t.contains("# name: Laptop") && t.contains("AllowedIPs = 10.77.0.2/32, 192.0.2.0/24") && t.contains("Endpoint = 198.51.100.4:51820") && t.contains("PersistentKeepalive = 30"), "{t}");
        let (ch, _) = apply_edit(&st, &Live::default(), None, &Edit::DisablePeer { iface: "wg0".into(), public_key: K1.into() }).unwrap();
        let t = written(&ch);
        assert!(t.contains("# disabled\n#~ [Peer]\n#~ PublicKey = AAAA"), "{t}");
        let dis = WgState { file: parse(&ch.config_text()), ..st.clone() };
        assert!(apply_edit(&dis, &Live::default(), None, &Edit::DisablePeer { iface: "wg0".into(), public_key: K1.into() }).is_err());
        let (ch2, _) = apply_edit(&dis, &Live::default(), None, &Edit::EnablePeer { iface: "wg0".into(), public_key: K1.into() }).unwrap();
        assert_eq!(written(&ch2), st.file.render_redacted());
        let (ch3, _) = apply_edit(&st, &Live::default(), None, &Edit::RemovePeer { iface: "wg0".into(), public_key: K1.into() }).unwrap();
        assert!(!written(&ch3).contains(K1) && written(&ch3).contains(K2));
        let missing = Edit::RemovePeer { iface: "wg0".into(), public_key: K3.into() };
        assert!(apply_edit(&st, &Live::default(), None, &missing).is_err());
    }

    impl Changes {
        fn config_text(&self) -> String {
            match &self.config {
                ConfigOp::Write(f) => f.render_redacted(),
                _ => String::new(),
            }
        }
    }

    #[test]
    fn set_address_changes_rc_only() {
        let (ch, w) = apply_edit(&state(""), &Live::default(), None, &Edit::SetAddress { iface: "wg0".into(), v4: Some(c("10.78.0.1/24")), v6: None }).unwrap();
        assert_eq!(ch.config, ConfigOp::Keep);
        assert_eq!(ch.rc, vec![RcOp::Set("ifconfig_wg0".into(), "inet 10.78.0.1/24".into()), RcOp::Unset("ifconfig_wg0_ipv6".into())]);
        assert!(ch.readdress && !ch.sync && w.is_empty());
        let odd = WgState::read("wg0", Some(&conf("")), true, Some("inet 10.77.0.1/24 mtu 1380"), None, None, StartIf::Ours);
        assert_eq!(odd.v4, RcAddr::Foreign);
        assert!(apply_edit(&odd, &Live::default(), None, &Edit::SetAddress { iface: "wg0".into(), v4: Some(c("10.78.0.1/24")), v6: None }).is_err());
    }

    #[test]
    fn remove_interface_lists_everything_it_removes() {
        let (ch, _) = apply_edit(&state(TWO), &Live::default(), None, &Edit::RemoveInterface { iface: "wg0".into() }).unwrap();
        assert_eq!(ch.config, ConfigOp::Remove);
        assert!(ch.destroy && ch.start_if == StartIfOp::Remove);
        assert_eq!(ch.rc.first(), Some(&RcOp::ClonedRemove("wg0".into())));
        assert!(ch.rc.contains(&RcOp::Unset("ifconfig_wg0_descr".into())));
        let foreign = WgState { start_if: StartIf::Foreign, ..state("") };
        assert!(apply_edit(&foreign, &Live::default(), None, &Edit::RemoveInterface { iface: "wg0".into() }).is_err());
    }

    #[test]
    fn a_foreign_or_unmodelled_config_is_never_edited() {
        let hand = WgState::read("wg0", Some(&format!("{}PostUp = x\n", conf(""))), true, None, None, None, StartIf::Ours);
        let missing = WgState::empty("wg0");
        for st in [&hand, &missing] {
            for e in [
                Edit::AddPeer { iface: "wg0".into(), public_key: K1.into(), label: None, allowed: vec![c("10.77.0.2/32")], endpoint: None, keepalive: None, preshared: false },
                Edit::RemoveInterface { iface: "wg0".into() },
                Edit::SetAddress { iface: "wg0".into(), v4: Some(c("10.77.0.1/24")), v6: None },
                Edit::DisablePeer { iface: "wg0".into(), public_key: K1.into() },
            ] {
                let m = apply_edit(st, &Live::default(), None, &e).unwrap_err().0;
                assert!(!m.is_empty());
            }
        }
        assert!(apply_edit(&hand, &Live::default(), None, &Edit::RemoveInterface { iface: "wg0".into() }).unwrap_err().0.contains("read-only"));
    }

    #[test]
    fn two_edits_in_a_row_become_one_change() {
        let st = WgState::empty("wg0");
        let live = Live::default();
        let (c1, _) = apply_edit(&st, &live, None, &Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.77.0.1/24")), v6: None, role: None }).unwrap();
        let st2 = st.after(&c1);
        assert!(st2.exists && st2.cloned && st2.start_if == StartIf::Ours && st2.v4 == RcAddr::Set(c("10.77.0.1/24")));
        let (c2, _) = apply_edit(&st2, &live, None, &add(K1, &["10.77.0.2/32"])("wg0")).unwrap();
        let st3 = st2.after(&c2);
        let (c3, _) = apply_edit(&st3, &live, None, &Edit::SetAddress { iface: "wg0".into(), v4: Some(c("10.78.0.1/24")), v6: None }).unwrap();
        let all = c1.then(c2).unwrap().then(c3).unwrap();
        assert!(all.create && all.sync && all.readdress);
        let sets: Vec<_> = all.rc.iter().filter(|o| matches!(o, RcOp::Set(v, _) if v == "ifconfig_wg0")).collect();
        assert_eq!(sets, vec![&RcOp::Set("ifconfig_wg0".into(), "inet 10.78.0.1/24".into())], "the later address replaces the earlier");
        let text = written(&all);
        assert!(text.contains("PrivateKey = (hidden)") && text.contains(K1), "{text}");
        let (rm, _) = apply_edit(&st3, &live, None, &Edit::RemoveInterface { iface: "wg0".into() }).unwrap();
        let mk = apply_edit(&st, &live, None, &Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.77.0.1/24")), v6: None, role: None }).unwrap().0;
        assert!(mk.then(rm).is_err(), "made and removed in one request");
    }

    #[test]
    fn a_config_without_our_header_is_not_ours_to_rewrite() {
        let plain = conf("").replace(&format!("{HEADER}\n"), "");
        let st = WgState::read("wg0", Some(&plain), true, Some("inet 10.77.0.1/24"), None, None, StartIf::Ours);
        assert_eq!(st.file.problem, None);
        assert!(peer_edit_err(add(K1, &["10.77.0.2/32"]), &st).contains("not written by vbsd-vpn"));
    }

    #[test]
    fn next_free_addresses_are_suggested() {
        assert_eq!(suggest_allowed(&state("")), vec![c("10.77.0.2/32"), c("fd00:77::2/128")]);
        let taken = state(TWO);
        assert_eq!(suggest_allowed(&taken), vec![c("10.77.0.4/32"), c("fd00:77::2/128")]);
        let none = WgState::empty("wg0");
        assert!(suggest_allowed(&none).is_empty());
        let full = WgState::read("wg0", Some(&conf("")), true, Some("inet 10.77.0.1/31"), None, None, StartIf::Ours);
        assert_eq!(suggest_allowed(&full), vec![]);
    }

    #[test]
    fn overlapping_allowed_addresses_warn_and_near_misses_do_not() {
        let st = state(TWO);
        let (_, w) = peer_edit(add(K3, &["10.77.0.3/32"]), &st);
        assert!(w.iter().any(|x| matches!(x, Warning::PeersOverlap { .. })), "{w:?}");
        let (_, w) = peer_edit(add(K3, &["10.77.0.4/32"]), &st);
        assert!(w.is_empty(), "{w:?}");
        let (_, w) = peer_edit(add(K3, &["10.77.1.0/24"]), &st);
        assert!(w.is_empty(), "{w:?}");
        let (_, w) = peer_edit(add(K3, &["10.77.0.0/24"]), &st);
        assert!(w.iter().any(|x| matches!(x, Warning::PeersOverlap { .. })));
        let (_, w) = peer_edit(add(K3, &["10.77.0.1/32"]), &st);
        assert!(w.iter().any(|x| matches!(x, Warning::PeerUsesTunnelAddress { .. })), "{w:?}");
        let (_, w) = peer_edit(add(K3, &["fd00:77::1/128"]), &st);
        assert!(w.iter().any(|x| matches!(x, Warning::PeerUsesTunnelAddress { .. })));
    }

    #[test]
    fn a_disabled_peer_does_not_cause_overlap_warnings() {
        let st = state(&TWO.replace("# name: Phone\n[Peer]", "# name: Phone\n# disabled\n#~ [Peer]").replace("PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAllowedIPs = 10.77.0.2/32", "#~ PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n#~ AllowedIPs = 10.77.0.2/32"));
        assert_eq!(st.file.problem, None);
        let (_, w) = peer_edit(add(K3, &["10.77.0.2/32"]), &st);
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn a_default_route_peer_is_an_exit_node() {
        let (_, w) = peer_edit(add(K3, &["0.0.0.0/0", "::/0"]), &state(""));
        assert!(w.iter().any(|x| matches!(x, Warning::ExitNode { .. })), "{w:?}");
        let (_, w) = peer_edit(add(K3, &["0.0.0.0/1"]), &state(""));
        assert!(!w.iter().any(|x| matches!(x, Warning::ExitNode { .. })));
    }

    #[test]
    fn a_tunnel_overlapping_a_real_subnet_warns() {
        let live = Live { ifaces: vec![LiveIface { name: "em1".into(), addrs: vec![c("10.77.0.9/24")], listen_port: None }, LiveIface { name: "em2".into(), addrs: vec![c("10.78.0.9/24")], listen_port: None }], ..Live::default() };
        let e = Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.77.0.1/24")), v6: None, role: None };
        let (_, w) = apply_edit(&WgState::empty("wg0"), &live, None, &e).unwrap();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(matches!(&w[0], Warning::TunnelOverlapsSubnet { on, .. } if on == "em1"));
        let near = Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.79.0.1/24")), v6: None, role: None };
        assert!(apply_edit(&WgState::empty("wg0"), &live, None, &near).unwrap().1.is_empty());
    }

    #[test]
    fn firewall_and_forwarding_hints() {
        let live = Live { pf_enabled: true, pf_udp_ports: vec![51821], forwarding_v4: Some(false), forwarding_v6: Some(true), ..Live::default() };
        let e = Edit::AddInterface { iface: "wg0".into(), listen_port: 51820, v4: Some(c("10.77.0.1/24")), v6: None, role: None };
        let (_, w) = apply_edit(&WgState::empty("wg0"), &live, None, &e).unwrap();
        assert!(w.contains(&Warning::NoFirewallRule { port: 51820 }));
        let (_, w) = apply_edit(&state(""), &live, None, &add(K1, &["10.77.0.2/32", "fd00:77::2/128"])("wg0")).unwrap();
        assert!(w.contains(&Warning::ForwardingOff { v6: false }) && !w.contains(&Warning::ForwardingOff { v6: true }), "{w:?}");
        let open = Live { pf_enabled: true, pf_udp_ports: vec![51820], ..Live::default() };
        let (_, w) = apply_edit(&WgState::empty("wg0"), &open, None, &e).unwrap();
        assert!(w.is_empty());
        let off = Live { pf_enabled: false, ..Live::default() };
        assert!(apply_edit(&WgState::empty("wg0"), &off, None, &e).unwrap().1.is_empty());
    }

    #[test]
    fn editing_the_session_interface_or_the_default_route_interface_needs_the_guard() {
        let st = state(TWO);
        let e = Edit::RemovePeer { iface: "wg0".into(), public_key: K1.into() };
        let (ch, w) = apply_edit(&st, &Live::default(), Some("wg0"), &e).unwrap();
        assert!(ch.needs_guard && w.iter().any(Warning::lockout), "{w:?}");
        let (ch, w) = apply_edit(&st, &Live { default_route: Some("wg0".into()), ..Live::default() }, None, &e).unwrap();
        assert!(ch.needs_guard && w.iter().any(|x| matches!(x, Warning::DefaultRouteInTunnel { .. })));
        let (ch, w) = apply_edit(&st, &Live::default(), Some("em0"), &e).unwrap();
        assert!(!ch.needs_guard && w.is_empty());
    }

    #[test]
    fn edits_deserialize_strictly_from_json() {
        let ok = r#"{"op":"remove_peer","iface":"wg0","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;
        assert!(serde_json::from_str::<Edit>(ok).is_ok());
        for bad in [
            r#"{"op":"remove_peer","iface":"wg0","public_key":"x","extra":1}"#,
            r#"{"op":"raw","text":"[Peer]"}"#,
            r#"{"op":"set_address","iface":"wg0","v4":"10.0.0.1/99","v6":null}"#,
            r#"{"op":"add_peer","iface":"wg0","public_key":"x","label":null,"allowed":["x"],"endpoint":"a b:1","keepalive":null,"preshared":false}"#,
        ] {
            assert!(serde_json::from_str::<Edit>(bad).is_err(), "{bad}");
        }
    }
}
