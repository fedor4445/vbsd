//! The WireGuard config file the tool owns, in the plain wg(8) format.
//!
//! Only what the tool writes is modelled. Anything else (a `PostUp`, an `Address`, a comment
//! somebody added) makes the file read-only: it is reported, never rewritten. Keys are held in
//! [`Secret`], which cannot be printed, and lines that were not understood are described by their
//! line number and setting name, never by their value.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The text shown in place of a key.
pub const HIDDEN: &str = "(hidden)";

/// The first line of a file the tool wrote.
pub const HEADER: &str = "# vbsd-vpn: managed by vbsd-vpn; edit it with that tool, hand edits make it read-only there";

/// Longest config text read at all.
const MAX_TEXT: usize = 1 << 20;
/// Most peers on one interface.
pub const MAX_PEERS: usize = 512;

/// A private or preshared key. It has no `Display` and no `Serialize`, and its `Debug` is blank,
/// so it cannot reach a screen, a log or a request by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<hidden>)")
    }
}

impl Secret {
    /// A key as read from a file: 32 bytes of base64, or the `(hidden)` stand-in that the
    /// helper sends to the screen side.
    ///
    /// # Errors
    /// A sentence that does not repeat the value.
    pub fn parse(s: &str) -> Result<Secret, String> {
        if s == HIDDEN || valid_key(s) {
            Ok(Secret(s.to_string()))
        } else {
            Err("a key must be 44 characters of base64".to_string())
        }
    }

    /// The stand-in used on the screen side and in previews.
    #[must_use]
    pub fn hidden() -> Secret {
        Secret(HIDDEN.to_string())
    }

    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.0 == HIDDEN
    }

    /// The key text, for writing the root-only file and nothing else.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// 32 bytes as 44 characters of base64 (the last data character must have zero spare bits).
#[must_use]
pub fn valid_key(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 44
        && b.get(43) == Some(&b'=')
        && b.iter().take(43).all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
        && b.get(42).is_some_and(|c| b"AEIMQUYcgkosw048".contains(c))
}

/// A public key (the same format as any key).
#[must_use]
pub fn valid_pubkey(s: &str) -> bool {
    valid_key(s)
}

/// `wg0` to `wg99`.
#[must_use]
pub fn valid_iface(s: &str) -> bool {
    s.strip_prefix("wg").is_some_and(|d| (1..=2).contains(&d.len()) && d.chars().all(|c| c.is_ascii_digit()) && !(d.len() == 2 && d.starts_with('0')))
}

/// A friendly name: plain words, 1 to 64 characters, no edge spaces.
#[must_use]
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 64 && s == s.trim() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_'))
}

/// An address with a prefix length, 0 up to the family's width (`0.0.0.0/0` is allowed here).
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

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Cidr {
    #[must_use]
    pub fn is_v4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// The address as a number and the prefix mask applied, for overlap tests.
    fn network(&self) -> u128 {
        let (bits, width) = match self.addr {
            IpAddr::V4(a) => (u128::from(u32::from(a)), 32u32),
            IpAddr::V6(a) => (u128::from(a), 128u32),
        };
        let keep = u32::from(self.prefix);
        if keep == 0 {
            0
        } else {
            let shift = width - keep;
            (bits >> shift) << shift
        }
    }

    /// True when the two networks share an address (same family only).
    #[must_use]
    pub fn overlaps(&self, other: &Cidr) -> bool {
        if self.is_v4() != other.is_v4() {
            return false;
        }
        let p = self.prefix.min(other.prefix);
        let a = Cidr { addr: self.addr, prefix: p }.network();
        let b = Cidr { addr: other.addr, prefix: p }.network();
        a == b
    }

    /// The address `n` steps after this one (used to suggest the next free tunnel address).
    #[must_use]
    pub fn nth_after(&self, n: u32) -> Option<IpAddr> {
        match self.addr {
            IpAddr::V4(a) => u32::from(a).checked_add(n).map(|v| IpAddr::V4(Ipv4Addr::from(v))),
            IpAddr::V6(a) => u128::from(a).checked_add(u128::from(n)).map(|v| IpAddr::V6(Ipv6Addr::from(v))),
        }
    }
}

/// # Errors
/// A sentence saying what is wrong.
pub fn parse_cidr(s: &str) -> Result<Cidr, String> {
    let bad = || format!("{s:?} is not a network like 10.77.0.2/32 or fd00:77::2/128");
    let (a, p) = s.split_once('/').ok_or_else(bad)?;
    let addr: IpAddr = a.parse().map_err(|_| bad())?;
    if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let prefix: u8 = p.parse().map_err(|_| bad())?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!("the prefix length must be 0 to {max}, not {prefix}"));
    }
    Ok(Cidr { addr, prefix })
}

/// Where a peer is reached: an IP address and a port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl TryFrom<String> for Endpoint {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        parse_endpoint(&s)
    }
}

impl From<Endpoint> for String {
    fn from(e: Endpoint) -> String {
        e.to_string()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// `192.0.2.1:51820` or `[2001:db8::1]:51820`. A host name is refused on purpose: `wg setconf`
/// looks it up when it loads the config, and when the lookup fails (at boot, before DNS is up) the
/// whole tunnel, with all its peers, fails to load.
///
/// # Errors
/// A sentence saying what is wrong.
pub fn parse_endpoint(s: &str) -> Result<Endpoint, String> {
    let bad = || format!("{s:?} is not an endpoint like 192.0.2.1:51820 or [2001:db8::1]:51820");
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or_else(bad)?;
        h.parse::<Ipv6Addr>().map_err(|_| bad())?;
        (h, p)
    } else {
        let (h, p) = s.rsplit_once(':').ok_or_else(bad)?;
        if h.parse::<Ipv4Addr>().is_err() {
            if h.chars().any(|c| c.is_ascii_alphabetic()) && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')) {
                return Err(format!("{h:?} is a name: use the IP address instead, because a name that cannot be looked up when the tunnel loads at boot stops the whole tunnel from loading"));
            }
            return Err(bad());
        }
        (h, p)
    };
    if port.is_empty() || port.len() > 5 || !port.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let port: u16 = port.parse().map_err(|_| bad())?;
    if port == 0 {
        return Err(bad());
    }
    Ok(Endpoint { host: host.to_string(), port })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceConf {
    pub listen_port: Option<u16>,
    pub private_key: Option<Secret>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub name: Option<String>,
    pub public_key: String,
    pub preshared: Option<Secret>,
    pub allowed: Vec<Cidr>,
    pub endpoint: Option<Endpoint>,
    pub keepalive: Option<u16>,
    pub disabled: bool,
}

/// A parsed file. `problem` is set when the file must not be rewritten.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WgFile {
    pub interface: Option<IfaceConf>,
    pub peers: Vec<Peer>,
    /// One sentence per thing not understood: the line number and the setting name, no values.
    pub unmodelled: Vec<String>,
    pub problem: Option<String>,
    /// The first line is the header the tool writes.
    pub managed: bool,
}

struct Builder {
    p: Peer,
    has_key: bool,
    seen: Vec<&'static str>,
}

fn new_peer(name: Option<String>, disabled: bool) -> Builder {
    Builder {
        p: Peer { name, public_key: String::new(), preshared: None, allowed: Vec::new(), endpoint: None, keepalive: None, disabled },
        has_key: false,
        seen: Vec::new(),
    }
}

fn port_of(v: &str) -> Option<u16> {
    if v.is_empty() || v.len() > 5 || !v.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    v.parse::<u16>().ok().filter(|p| *p != 0)
}

enum Sect {
    None,
    Interface,
    Peer,
}

/// Remember the first problem only.
fn note(slot: &mut Option<String>, msg: String) {
    if slot.is_none() {
        *slot = Some(msg);
    }
}

fn flush(cur: &mut Option<Builder>, f: &mut WgFile, problem: &mut Option<String>) {
    if let Some(b) = cur.take() {
        if !b.has_key {
            note(problem, "a [Peer] has no PublicKey".to_string());
        }
        if b.p.allowed.is_empty() {
            note(problem, format!("peer {} has no AllowedIPs", short(&b.p.public_key)));
        }
        f.peers.push(b.p);
    }
}

/// Parse a config. Never fails: whatever is not understood is reported in `unmodelled` or `problem`.
#[must_use]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
pub fn parse(text: &str) -> WgFile {
    let mut f = WgFile::default();
    if text.len() > MAX_TEXT {
        f.problem = Some("the config file is too large to manage here".to_string());
        return f;
    }
    let mut sect = Sect::None;
    let mut cur: Option<Builder> = None;
    let mut iface = IfaceConf { listen_port: None, private_key: None };
    let mut seen_iface = false;
    let mut iface_seen: Vec<&'static str> = Vec::new();
    let mut pending_name: Option<String> = None;
    let mut pending_disabled = false;
    let mut problem: Option<String> = None;
    for (idx, raw) in text.replace("\r\n", "\n").lines().enumerate() {
        let n = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let (inner, dis) = match line.strip_prefix("#~") {
            Some(rest) => (rest.trim_start(), true),
            None => (line, false),
        };
        if !dis && line.starts_with('#') {
            if line.starts_with("# vbsd-vpn") && matches!(sect, Sect::None) && f.peers.is_empty() {
                f.managed = true;
                continue;
            }
            if let Some(name) = line.strip_prefix("# name: ") {
                if pending_name.is_some() || !valid_name(name) {
                    note(&mut problem, format!("line {n}: a peer name comment is not in the form the tool writes"));
                }
                pending_name = Some(name.to_string());
            } else if line == "# disabled" {
                pending_disabled = true;
            } else {
                f.unmodelled.push(format!("line {n}: a comment the tool did not write"));
            }
            continue;
        }
        if inner.starts_with('[') {
            flush(&mut cur, &mut f, &mut problem);
            match inner {
                "[Interface]" if !dis => {
                    if seen_iface {
                        note(&mut problem, "the file has two [Interface] sections".to_string());
                    }
                    if !f.peers.is_empty() || pending_name.is_some() || pending_disabled {
                        note(&mut problem, "[Interface] must come first".to_string());
                    }
                    seen_iface = true;
                    sect = Sect::Interface;
                }
                "[Peer]" => {
                    if pending_disabled != dis {
                        note(&mut problem, format!("line {n}: the # disabled marker does not match the peer lines"));
                    }
                    if f.peers.len() >= MAX_PEERS {
                        note(&mut problem, "too many peers to manage here".to_string());
                    }
                    cur = Some(new_peer(pending_name.take(), dis));
                    pending_disabled = false;
                    sect = Sect::Peer;
                }
                _ => {
                    f.unmodelled.push(format!("line {n}: a section the tool does not manage"));
                    sect = Sect::None;
                }
            }
            continue;
        }
        let Some((k, v)) = inner.split_once('=') else {
            f.unmodelled.push(format!("line {n}: not a setting"));
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match sect {
            Sect::Interface if !dis => match k {
                "PrivateKey" => match Secret::parse(v) {
                    Ok(s) if !iface_seen.contains(&"PrivateKey") => {
                        iface.private_key = Some(s);
                        iface_seen.push("PrivateKey");
                    }
                    _ => note(&mut problem, format!("line {n}: PrivateKey is repeated or is not a key")),
                },
                "ListenPort" => match port_of(v) {
                    Some(p) if !iface_seen.contains(&"ListenPort") => {
                        iface.listen_port = Some(p);
                        iface_seen.push("ListenPort");
                    }
                    _ => note(&mut problem, format!("line {n}: ListenPort is repeated or is not a port")),
                },
                other => f.unmodelled.push(format!("line {n}: {}", setting_name(other))),
            },
            Sect::Peer => {
                let Some(b) = cur.as_mut() else { continue };
                if dis != b.p.disabled {
                    note(&mut problem, format!("line {n}: a peer mixes disabled and active lines"));
                    continue;
                }
                let key: &'static str = match k {
                    "PublicKey" => "PublicKey",
                    "PresharedKey" => "PresharedKey",
                    "AllowedIPs" => "AllowedIPs",
                    "Endpoint" => "Endpoint",
                    "PersistentKeepalive" => "PersistentKeepalive",
                    other => {
                        f.unmodelled.push(format!("line {n}: {}", setting_name(other)));
                        continue;
                    }
                };
                if b.seen.contains(&key) {
                    note(&mut problem, format!("line {n}: {key} is repeated"));
                    continue;
                }
                b.seen.push(key);
                let ok = match key {
                    "PublicKey" if valid_pubkey(v) => {
                        b.p.public_key = v.to_string();
                        b.has_key = true;
                        true
                    }
                    "PresharedKey" => Secret::parse(v).map(|s| b.p.preshared = Some(s)).is_ok(),
                    "AllowedIPs" => {
                        let list: Result<Vec<Cidr>, String> = v.split(',').map(|c| parse_cidr(c.trim())).collect();
                        list.map(|l| b.p.allowed = l).is_ok()
                    }
                    "Endpoint" => parse_endpoint(v).map(|e| b.p.endpoint = Some(e)).is_ok(),
                    "PersistentKeepalive" => port_of(v).map(|p| b.p.keepalive = Some(p)).is_some(),
                    _ => false,
                };
                if !ok {
                    note(&mut problem, format!("line {n}: {key} is not a valid value"));
                }
            }
            _ => f.unmodelled.push(format!("line {n}: {}", setting_name(k))),
        }
    }
    flush(&mut cur, &mut f, &mut problem);
    if seen_iface {
        f.interface = Some(iface);
    } else if !f.peers.is_empty() {
        note(&mut problem, "peers without an [Interface]".to_string());
    }
    if pending_name.is_some() || pending_disabled {
        note(&mut problem, "a peer comment is not followed by a peer".to_string());
    }
    for (i, p) in f.peers.iter().enumerate() {
        if f.peers.iter().take(i).any(|q| q.public_key == p.public_key) {
            note(&mut problem, format!("peer {} is listed twice", short(&p.public_key)));
        }
    }
    if problem.is_none() && !f.unmodelled.is_empty() {
        problem = Some(format!("it contains settings vbsd-vpn does not manage ({})", f.unmodelled.join("; ")));
    }
    f.problem = problem;
    f
}

/// A setting name that is safe to show: letters and digits only, cut short.
fn setting_name(k: &str) -> String {
    let s: String = k.chars().filter(char::is_ascii_alphanumeric).take(24).collect();
    if s.is_empty() {
        "a setting".to_string()
    } else {
        s
    }
}

/// The first characters of a public key, for sentences.
#[must_use]
pub fn short(key: &str) -> String {
    key.chars().take(8).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderError(pub String);

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RenderError {}

impl WgFile {
    /// The file text, with the real keys: for the root-only file and nothing else.
    ///
    /// # Errors
    /// The file has a problem, or a key is only the on-screen stand-in.
    pub fn render(&self) -> Result<String, RenderError> {
        if let Some(p) = &self.problem {
            return Err(RenderError(format!("this file is read-only here: {p}")));
        }
        if let Some(bad) = self.peers.iter().filter_map(|p| p.name.as_deref()).find(|n| !valid_name(n)) {
            return Err(RenderError(format!("a peer name may only hold letters, digits, spaces and . - _ (not {bad:?})")));
        }
        let out = self.render_inner(false);
        if out.contains(HIDDEN) {
            return Err(RenderError("a key is missing; it can only be made on the router".to_string()));
        }
        Ok(out)
    }

    /// The same text with every key shown as `(hidden)`: for previews and the screen.
    #[must_use]
    pub fn render_redacted(&self) -> String {
        self.render_inner(true)
    }

    fn render_inner(&self, hide: bool) -> String {
        let key = |s: &Secret| if hide { HIDDEN.to_string() } else { s.expose().to_string() };
        let mut out = String::new();
        out.push_str(HEADER);
        out.push('\n');
        if let Some(i) = &self.interface {
            out.push_str("[Interface]\n");
            if let Some(k) = &i.private_key {
                out.push_str(&format!("PrivateKey = {}\n", key(k)));
            }
            if let Some(p) = i.listen_port {
                out.push_str(&format!("ListenPort = {p}\n"));
            }
        }
        for p in &self.peers {
            out.push('\n');
            let pre = if p.disabled { "#~ " } else { "" };
            if let Some(n) = &p.name {
                out.push_str(&format!("# name: {n}\n"));
            }
            if p.disabled {
                out.push_str("# disabled\n");
            }
            out.push_str(&format!("{pre}[Peer]\n{pre}PublicKey = {}\n", p.public_key));
            if let Some(k) = &p.preshared {
                out.push_str(&format!("{pre}PresharedKey = {}\n", key(k)));
            }
            let allowed: Vec<String> = p.allowed.iter().map(ToString::to_string).collect();
            out.push_str(&format!("{pre}AllowedIPs = {}\n", allowed.join(", ")));
            if let Some(e) = &p.endpoint {
                out.push_str(&format!("{pre}Endpoint = {e}\n"));
            }
            if let Some(k) = p.keepalive {
                out.push_str(&format!("{pre}PersistentKeepalive = {k}\n"));
            }
        }
        out
    }
}

/// The settings whose values are public and may be shown.
const SAFE_KEYS: [&str; 5] = ["PublicKey", "ListenPort", "AllowedIPs", "Endpoint", "PersistentKeepalive"];

/// Config text that is safe to send to the screen side: every value is hidden except the public
/// settings above, and comments other than the ones the tool writes are dropped.
#[must_use]
pub fn redact(text: &str) -> String {
    let mut out = String::new();
    for raw in text.replace("\r\n", "\n").lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let (pre, inner) = match line.strip_prefix("#~") {
            Some(rest) => ("#~ ", rest.trim_start()),
            None => ("", line),
        };
        if pre.is_empty() && line.starts_with('#') {
            if line == HEADER || line == "# disabled" || line.strip_prefix("# name: ").is_some_and(valid_name) {
                out.push_str(line);
            } else {
                out.push_str("# (comment hidden)");
            }
        } else if let Some((k, v)) = inner.split_once('=') {
            let k = k.trim();
            if SAFE_KEYS.contains(&k) {
                out.push_str(&format!("{pre}{k} = {}", v.trim()));
            } else {
                out.push_str(&format!("{pre}{} = {HIDDEN}", setting_name(k)));
            }
        } else if inner == "[Interface]" || inner == "[Peer]" {
            out.push_str(&format!("{pre}{inner}"));
        } else if inner.starts_with('[') {
            out.push_str(&format!("{pre}[section hidden]"));
        } else {
            out.push_str("(line hidden)");
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const K2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";
    const K3: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";
    const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PSK: &str = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";

    fn sample() -> String {
        format!(
            "{HEADER}\n[Interface]\nPrivateKey = {PRIV}\nListenPort = 51820\n\n# name: Phone\n[Peer]\nPublicKey = {K1}\nPresharedKey = {PSK}\nAllowedIPs = 10.77.0.2/32, fd00:77::2/128\nPersistentKeepalive = 25\n\n[Peer]\nPublicKey = {K2}\nAllowedIPs = 10.77.0.3/32\nEndpoint = 192.0.2.7:51820\n"
        )
    }

    #[test]
    fn key_shape_is_checked() {
        assert!(valid_key(K1));
        assert!(valid_key(PRIV));
        assert!(!valid_key("short"));
        assert!(!valid_key(&format!("{}=", "A".repeat(44))));
        assert!(!valid_key(&format!("{}$", "A".repeat(43))));
        assert!(!valid_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB="));
    }

    #[test]
    fn interface_names() {
        for ok in ["wg0", "wg9", "wg12"] {
            assert!(valid_iface(ok), "{ok}");
        }
        for bad in ["wg", "wg007", "wg100", "wg01", "eth0", "wg0;x", "WG0", "wg-1", "../wg0"] {
            assert!(!valid_iface(bad), "{bad}");
        }
    }

    #[test]
    fn names_are_plain_words() {
        assert!(valid_name("Anna phone"));
        assert!(!valid_name(""));
        assert!(!valid_name(" x"));
        assert!(!valid_name("a\nb"));
        assert!(!valid_name("a=b"));
        assert!(valid_name(&"x".repeat(64)));
        assert!(!valid_name(&"x".repeat(65)));
    }

    #[test]
    fn cidr_and_overlap() {
        assert_eq!(parse_cidr("10.77.0.2/32").unwrap().to_string(), "10.77.0.2/32");
        assert!(parse_cidr("0.0.0.0/0").is_ok());
        assert!(parse_cidr("::/0").is_ok());
        for bad in ["10.77.0.2", "10.77.0.2/33", "::/129", "10.77.0.2/-1", "x/24", "10.77.0.2/", "10.77.0.2/0x1"] {
            assert!(parse_cidr(bad).is_err(), "{bad}");
        }
        let a = parse_cidr("10.77.0.0/24").unwrap();
        assert!(a.overlaps(&parse_cidr("10.77.0.9/32").unwrap()));
        assert!(!a.overlaps(&parse_cidr("10.78.0.9/32").unwrap()));
        assert!(!a.overlaps(&parse_cidr("fd00:77::/64").unwrap()));
        assert!(parse_cidr("0.0.0.0/0").unwrap().overlaps(&a));
    }

    #[test]
    fn endpoints() {
        assert_eq!(parse_endpoint("192.0.2.1:51820").unwrap().to_string(), "192.0.2.1:51820");
        assert_eq!(parse_endpoint("[2001:db8::1]:51820").unwrap().to_string(), "[2001:db8::1]:51820");
        let name = parse_endpoint("vpn.example.com:443").unwrap_err();
        assert!(name.contains("use the IP address") && name.contains("boot"), "{name}");
        for bad in ["192.0.2.1", "192.0.2.1:0", "192.0.2.1:70000", "2001:db8::1:51820", "[2001:db8::1]", "a b:1", "-x.example:1", "x;rm:1", ":80", "a..b:1", "host:+1", "[vpn.example.com]:1", "999.1.1.1:5"] {
            assert!(parse_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_file_the_tool_wrote_round_trips() {
        let f = parse(&sample());
        assert_eq!(f.problem, None);
        assert_eq!(f.peers.len(), 2);
        assert_eq!(f.peers.first().unwrap().name.as_deref(), Some("Phone"));
        assert_eq!(f.interface.as_ref().unwrap().listen_port, Some(51820));
        assert_eq!(f.render().unwrap(), sample());
    }

    #[test]
    fn crlf_blank_runs_and_loose_spacing_are_tolerated() {
        let text = sample().replace('\n', "\r\n").replace("PrivateKey = ", "PrivateKey=").replace("\r\n\r\n", "\r\n\r\n\r\n\r\n");
        let f = parse(&text);
        assert_eq!(f.problem, None, "{:?}", f.unmodelled);
        assert_eq!(f.render().unwrap(), sample());
    }

    #[test]
    fn a_disabled_peer_is_kept_as_commented_lines_and_round_trips() {
        let mut f = parse(&sample());
        f.peers.first_mut().unwrap().disabled = true;
        let text = f.render().unwrap();
        assert!(text.contains("# disabled\n#~ [Peer]\n#~ PublicKey ="), "{text}");
        assert!(text.contains(&format!("#~ PresharedKey = {PSK}")));
        let g = parse(&text);
        assert_eq!(g.problem, None);
        assert!(g.peers.first().unwrap().disabled);
        assert_eq!(g.render().unwrap(), text);
    }

    #[test]
    fn foreign_settings_make_the_file_read_only() {
        for extra in ["PostUp = iptables -A x", "Table = off", "FwMark = 0x1", "Address = 10.0.0.1/24", "DNS = 192.0.2.53", "SaveConfig = true", "MTU = 1380"] {
            let text = sample().replace("ListenPort = 51820\n", &format!("ListenPort = 51820\n{extra}\n"));
            let f = parse(&text);
            assert!(f.problem.is_some(), "{extra}");
            assert!(!f.unmodelled.is_empty());
            assert!(f.render().is_err(), "{extra} must never be re-rendered");
            let key = extra.split(' ').next().unwrap();
            assert!(f.unmodelled.iter().any(|u| u.contains(key)), "{extra}: {:?}", f.unmodelled);
            assert!(f.unmodelled.iter().all(|u| !u.contains('=') && !u.contains("iptables")), "values must not appear: {:?}", f.unmodelled);
        }
    }

    #[test]
    fn unknown_sections_comments_and_garbage_are_reported_without_their_text() {
        for extra in ["[Mystery]\nFoo = bar", "# a hand written comment with secret-stuff", "just words", "Foo"] {
            let f = parse(&format!("{}{extra}\n", sample()));
            assert!(f.problem.is_some(), "{extra}");
            assert!(!f.problem.as_ref().unwrap().contains("secret-stuff"));
        }
    }

    #[test]
    fn structural_mistakes_are_problems() {
        let cases = [
            sample().replace("[Interface]", "[Interface]\n[Interface]"),
            format!("{}[Interface]\nPrivateKey = {PRIV}\n", sample()),
            sample().replace(&format!("PublicKey = {K2}"), &format!("PublicKey = {K1}")),
            sample().replace("ListenPort = 51820", "ListenPort = 0"),
            sample().replace("ListenPort = 51820", "ListenPort = 70000"),
            sample().replace("AllowedIPs = 10.77.0.3/32", "AllowedIPs = 10.77.0.3/33"),
            sample().replace("PersistentKeepalive = 25", "PersistentKeepalive = 0"),
            sample().replace("# name: Phone", "# name: Phone\n# name: Again"),
            sample().replace("# name: Phone", "# disabled"),
            sample().replace(&format!("PrivateKey = {PRIV}"), "PrivateKey = nope"),
            format!("[Peer]\nPublicKey = {K3}\nAllowedIPs = 10.0.0.1/32\n"),
            sample().replace(&format!("PublicKey = {K2}\n"), ""),
            sample().replace("Endpoint = 192.0.2.7:51820", "Endpoint = 192.0.2.7:51820\nEndpoint = 192.0.2.8:1"),
            format!("{}# disabled\n", sample()),
        ];
        for (i, c) in cases.iter().enumerate() {
            let f = parse(c);
            assert!(f.problem.is_some(), "case {i}: {c}");
            assert!(f.render().is_err(), "case {i}");
        }
    }

    #[test]
    fn a_peer_must_have_allowed_ips() {
        let text = sample().replace("AllowedIPs = 10.77.0.3/32\n", "");
        assert!(parse(&text).problem.is_some());
    }

    #[test]
    fn only_a_file_with_the_header_counts_as_ours() {
        assert!(parse(&sample()).managed);
        assert!(parse(&format!("{HEADER}\n")).managed);
        assert!(!parse(&sample().replace(HEADER, "")).managed);
        assert!(!parse("").managed);
    }

    #[test]
    fn empty_and_header_only_files_are_fine() {
        assert_eq!(parse("").problem, None);
        assert!(parse("").interface.is_none());
        assert_eq!(parse(&format!("{HEADER}\n")).problem, None);
    }

    #[test]
    fn very_long_input_is_refused_quickly() {
        let big = "x".repeat(MAX_TEXT + 1);
        let f = parse(&big);
        assert!(f.problem.is_some());
        let many = "# n\n".repeat(2000);
        assert!(parse(&many).problem.is_some());
        let mut peers = format!("[Interface]\nPrivateKey = {PRIV}\n");
        for _ in 0..(MAX_PEERS + 5) {
            peers.push_str(&format!("[Peer]\nPublicKey = {K1}\nAllowedIPs = 10.0.0.1/32\n"));
        }
        assert!(parse(&peers).problem.is_some());
    }

    #[test]
    fn secrets_never_print() {
        let f = parse(&sample());
        let dbg = format!("{f:?}");
        assert!(!dbg.contains(PRIV) && !dbg.contains(PSK), "{dbg}");
        let red = f.render_redacted();
        assert!(!red.contains(PRIV) && !red.contains(PSK));
        assert!(red.contains("PrivateKey = (hidden)") && red.contains("PresharedKey = (hidden)"));
        assert!(red.contains(K1), "public keys stay");
    }

    #[test]
    fn a_hidden_stand_in_cannot_be_written_out() {
        let red = parse(&sample()).render_redacted();
        let back = parse(&red);
        assert_eq!(back.problem, None);
        assert!(back.interface.as_ref().unwrap().private_key.as_ref().unwrap().is_hidden());
        assert!(back.render().is_err(), "a screen-side copy must not be written to disk");
        assert_eq!(back.render_redacted(), red);
    }

    #[test]
    fn redact_whitelists_public_settings_only() {
        let nasty = format!(
            "{HEADER}\n[Interface]\nPrivateKey = {PRIV}\nPostUp = echo {PRIV}\nListenPort = 51820\n# note {PSK}\n\n#~ [Peer]\n#~ PresharedKey = {PSK}\n#~ PublicKey = {K1}\nweird {PRIV}\nSomeKey={PRIV}\n[Odd {PRIV}]\n"
        );
        let r = redact(&nasty);
        assert!(!r.contains(PRIV) && !r.contains(PSK), "{r}");
        assert!(r.contains(K1) && r.contains("ListenPort = 51820"));
        assert!(r.contains("PrivateKey = (hidden)"));
        assert!(r.contains("#~ PresharedKey = (hidden)"));
    }

    #[test]
    fn the_redacted_text_of_a_good_file_parses_back_to_the_same_shape() {
        let r = redact(&sample());
        assert_eq!(parse(&r).render_redacted(), parse(&sample()).render_redacted());
    }

    #[test]
    fn a_peer_name_with_a_line_break_is_never_written() {
        let mut f = parse(&format!("{HEADER}\n[Interface]\nPrivateKey = {PRIV}\nListenPort = 51820\n\n[Peer]\nPublicKey = {K1}\nAllowedIPs = 10.77.0.2/32\n"));
        f.peers[0].name = Some("Phone\nPostUp = reboot".to_string());
        assert!(f.render().is_err());
        f.peers[0].name = Some("Phone".to_string());
        assert!(f.render().is_ok());
    }

    #[test]
    fn nth_after_steps_through_addresses() {
        let c = parse_cidr("10.77.0.2/32").unwrap();
        assert_eq!(c.nth_after(1).unwrap().to_string(), "10.77.0.3");
        let v6 = parse_cidr("fd00:77::2/128").unwrap();
        assert_eq!(v6.nth_after(1).unwrap().to_string(), "fd00:77::3");
        assert!(parse_cidr("255.255.255.255/32").unwrap().nth_after(1).is_none());
    }

    #[test]
    fn a_comment_that_only_starts_like_the_header_is_hidden() {
        let text = format!("{HEADER}\n# vbsd-vpn PrivateKey = {PRIV}\n[Interface]\nListenPort = 51820\n");
        let out = redact(&text);
        assert!(!out.contains(PRIV), "{out}");
        assert!(out.contains(HEADER) && out.contains("# (comment hidden)"));
    }
}
