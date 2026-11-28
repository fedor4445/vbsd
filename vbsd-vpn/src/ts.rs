//! The Tailscale side: what the helper may print, what a person may change, and the plain-words
//! warnings. Nothing here runs a program.
//!
//! The helper prints only a whitelist of fields from `tailscale status --json` and `tailscale get`;
//! anything else in those answers (node keys, tokens, unknown fields) is dropped on the floor.

use crate::edit::Live;
use crate::wgconf::{parse_cidr, Cidr};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::net::IpAddr;

/// Longest status answer read at all.
const MAX_JSON: usize = 4 * 1024 * 1024;
/// Most peers kept.
pub const MAX_PEERS: usize = 1000;
/// The udp port tailscaled listens on unless told otherwise.
pub const DEFAULT_PORT: u16 = 41641;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TsPeer {
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub online: bool,
    /// This node is the exit node in use.
    pub exit_node: bool,
    /// This node offers to be an exit node.
    pub exit_node_option: bool,
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TsStatus {
    /// `NeedsLogin`, `Running`, `Stopped`, ... or `Unknown`.
    pub state: String,
    /// The page to open to log in (only an https address of plain characters).
    pub auth_url: Option<String>,
    pub tailnet: Option<String>,
    pub self_name: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub peers: Vec<TsPeer>,
}

/// `NotInstalled` and `NotRunning` are not Tailscale's own: the helper says them when it cannot ask.
const STATES: [&str; 9] = ["NoState", "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting", "Running", "Unknown", "NotInstalled", "NotRunning"];

/// A label that is safe to print: letters, digits, `.`, `-`, `_`, `@`, at most `max` characters.
fn safe_label(s: &str, max: usize) -> Option<String> {
    (!s.is_empty() && s.chars().count() <= max && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))).then(|| s.to_string())
}

fn safe_url(s: &str) -> Option<String> {
    let ok = s.starts_with("https://") && s.len() <= 400 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(c));
    ok.then(|| s.to_string())
}

fn ips(v: Option<&Value>) -> Vec<IpAddr> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().and_then(|s| s.parse().ok())).take(8).collect()).unwrap_or_default()
}

/// The first dot-less part of a DNS name or the host name, for display.
fn node_name(v: &Value) -> Option<String> {
    let host = v.get("HostName").and_then(Value::as_str);
    let dns = v.get("DNSName").and_then(Value::as_str).and_then(|d| d.split('.').next());
    host.and_then(|h| safe_label(h, 63)).or_else(|| dns.and_then(|d| safe_label(d, 63)))
}

/// Read `tailscale status --json`, keeping only the whitelisted fields.
///
/// # Errors
/// A sentence when the text is not the JSON of a status.
pub fn parse_status(json: &str) -> Result<TsStatus, String> {
    if json.len() > MAX_JSON {
        return Err("the Tailscale status is too large to read".to_string());
    }
    let v: Value = serde_json::from_str(json).map_err(|_| "the Tailscale status is not understood".to_string())?;
    let state = v.get("BackendState").and_then(Value::as_str).filter(|s| STATES.contains(s)).unwrap_or("Unknown").to_string();
    let mut st = TsStatus {
        state,
        auth_url: v.get("AuthURL").and_then(Value::as_str).and_then(safe_url),
        tailnet: v.get("CurrentTailnet").and_then(|c| c.get("Name")).and_then(Value::as_str).and_then(|n| safe_label(n, 128)),
        ..TsStatus::default()
    };
    if let Some(me) = v.get("Self") {
        st.self_name = node_name(me);
        st.addresses = ips(me.get("TailscaleIPs"));
    }
    if let Some(peers) = v.get("Peer").and_then(Value::as_object) {
        for p in peers.values().take(MAX_PEERS) {
            let Some(name) = node_name(p) else { continue };
            st.peers.push(TsPeer {
                name,
                addresses: ips(p.get("TailscaleIPs")),
                online: p.get("Online").and_then(Value::as_bool).unwrap_or(false),
                exit_node: p.get("ExitNode").and_then(Value::as_bool).unwrap_or(false),
                exit_node_option: p.get("ExitNodeOption").and_then(Value::as_bool).unwrap_or(false),
                last_seen: p.get("LastSeen").and_then(Value::as_str).filter(|s| s.len() <= 40 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '+'))).map(str::to_string),
            });
        }
        st.peers.sort_by(|a, b| a.name.cmp(&b.name));
    }
    Ok(st)
}

fn join_ips(a: &[IpAddr]) -> String {
    if a.is_empty() {
        "-".to_string()
    } else {
        a.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
    }
}

/// The line-oriented text the helper prints for a status:
/// `ts STATE TAILNET SELF ADDRS`, an optional `auth-url URL`, then `peer NAME online|offline
/// exit|- offers|- LASTSEEN ADDRS`; `-` stands for nothing.
#[must_use]
pub fn render_status(s: &TsStatus) -> String {
    let dash = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".to_string());
    let mut out = format!("ts {} {} {} {}\n", s.state, dash(&s.tailnet), dash(&s.self_name), join_ips(&s.addresses));
    if let Some(u) = &s.auth_url {
        out.push_str(&format!("auth-url {u}\n"));
    }
    for p in &s.peers {
        out.push_str(&format!(
            "peer {} {} {} {} {} {}\n",
            p.name,
            if p.online { "online" } else { "offline" },
            if p.exit_node { "exit" } else { "-" },
            if p.exit_node_option { "offers" } else { "-" },
            dash(&p.last_seen),
            join_ips(&p.addresses)
        ));
    }
    out
}

fn parse_ips(w: &str) -> Vec<IpAddr> {
    if w == "-" {
        Vec::new()
    } else {
        w.split(',').filter_map(|x| x.parse().ok()).collect()
    }
}

/// Read the text of [`render_status`]. Lines that do not fit are skipped.
#[must_use]
pub fn parse_rendered(text: &str) -> TsStatus {
    let mut st = TsStatus::default();
    let opt = |w: &str| (w != "-").then(|| w.to_string());
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["ts", state, tailnet, me, addrs] if STATES.contains(state) => {
                st.state = (*state).to_string();
                st.tailnet = opt(tailnet);
                st.self_name = opt(me);
                st.addresses = parse_ips(addrs);
            }
            ["auth-url", url] => st.auth_url = safe_url(url),
            ["peer", name, online, exit, offers, seen, addrs] if safe_label(name, 63).is_some() => st.peers.push(TsPeer {
                name: (*name).to_string(),
                addresses: parse_ips(addrs),
                online: *online == "online",
                exit_node: *exit == "exit",
                exit_node_option: *offers == "offers",
                last_seen: opt(seen),
            }),
            _ => {}
        }
    }
    st
}

/// The preferences vbsd-vpn shows and changes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TsPrefs {
    pub advertise_routes: Vec<Cidr>,
    pub advertise_exit_node: bool,
    pub accept_routes: bool,
    pub hostname: String,
    pub shields_up: bool,
    /// The exit node in use (a name or address), empty for none.
    pub exit_node: String,
}

/// Valid host name for `--hostname`: letters, digits and `-`, at most 63, not starting or ending
/// with `-`.
#[must_use]
pub fn valid_hostname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && !s.starts_with('-') && !s.ends_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn yes(v: &str) -> bool {
    v == "true"
}

/// Read the table of `tailscale get all` (`NAME  VALUE` lines); unknown settings are ignored.
///
/// # Errors
/// A sentence when a known setting has a value that does not fit.
pub fn parse_prefs(text: &str) -> Result<TsPrefs, String> {
    let mut p = TsPrefs::default();
    for line in text.lines().skip_while(|l| l.starts_with("NAME")) {
        let (name, value) = match line.split_once(char::is_whitespace) {
            Some((n, v)) => (n, v.trim()),
            None => (line.trim(), ""),
        };
        match name {
            "advertise-routes" => {
                p.advertise_routes = value.split(',').map(str::trim).filter(|r| !r.is_empty()).map(parse_cidr).collect::<Result<_, _>>()?;
            }
            "advertise-exit-node" => p.advertise_exit_node = yes(value),
            "accept-routes" => p.accept_routes = yes(value),
            "shields-up" => p.shields_up = yes(value),
            "hostname" => {
                if !value.is_empty() && !valid_hostname(value) {
                    return Err("the host name in the Tailscale settings is not a plain name".to_string());
                }
                p.hostname = value.to_string();
            }
            "exit-node" => p.exit_node = safe_label(value, 128).unwrap_or_default(),
            _ => {}
        }
    }
    Ok(p)
}

/// The `NAME=VALUE` text the helper prints for the preferences (and the TUI reads back).
#[must_use]
pub fn render_prefs(p: &TsPrefs) -> String {
    let routes: Vec<String> = p.advertise_routes.iter().map(ToString::to_string).collect();
    format!(
        "advertise-routes={}\nadvertise-exit-node={}\naccept-routes={}\nhostname={}\nshields-up={}\nexit-node={}\n",
        routes.join(","),
        p.advertise_exit_node,
        p.accept_routes,
        p.hostname,
        p.shields_up,
        p.exit_node
    )
}

/// Read the text of [`render_prefs`].
#[must_use]
pub fn parse_rendered_prefs(text: &str) -> TsPrefs {
    let mut p = TsPrefs::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        match k {
            "advertise-routes" => p.advertise_routes = v.split(',').filter_map(|r| parse_cidr(r).ok()).collect(),
            "advertise-exit-node" => p.advertise_exit_node = yes(v),
            "accept-routes" => p.accept_routes = yes(v),
            "hostname" => p.hostname = if v.is_empty() || valid_hostname(v) { v.to_string() } else { String::new() },
            "shields-up" => p.shields_up = yes(v),
            "exit-node" => p.exit_node = safe_label(v, 128).unwrap_or_default(),
            _ => {}
        }
    }
    p
}

/// A change a person asks for; also the request the helper accepts: structured, never text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TsEdit {
    /// The subnet routes to offer (empty clears them).
    SetRoutes { routes: Vec<Cidr> },
    SetExitNode { on: bool },
    SetAcceptRoutes { on: bool },
    /// `None` goes back to the machine's own name.
    SetHostname { name: Option<String> },
    SetShieldsUp { on: bool },
    Up,
    Down,
}

/// What a change does: preferences to set (flag and value for `tailscale set`), or a connect or
/// disconnect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsOp {
    Set(Vec<(String, String)>),
    Up,
    Down,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsEditError(pub String);

impl fmt::Display for TsEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TsEditError {}

/// Check an edit against the current preferences and say what to run.
///
/// # Errors
/// A sentence when a value is not acceptable or the edit changes nothing.
pub fn plan(edit: &TsEdit, now: &TsPrefs) -> Result<TsOp, TsEditError> {
    let bad = |m: &str| Err(TsEditError(m.to_string()));
    let set = |flag: &str, value: String| Ok(TsOp::Set(vec![(flag.to_string(), value)]));
    match edit {
        TsEdit::SetRoutes { routes } => {
            if routes.len() > 32 {
                return bad("at most 32 routes can be offered");
            }
            if routes.iter().any(|r| r.prefix == 0) {
                return bad("0.0.0.0/0 and ::/0 are offered with the exit node switch, not as a subnet route");
            }
            let mut seen: Vec<&Cidr> = Vec::new();
            for r in routes {
                if seen.contains(&r) {
                    return bad("a route is listed twice");
                }
                seen.push(r);
            }
            if *routes == now.advertise_routes {
                return bad("those are already the routes on offer");
            }
            set("advertise-routes", routes.iter().map(ToString::to_string).collect::<Vec<_>>().join(","))
        }
        TsEdit::SetExitNode { on } if *on == now.advertise_exit_node => bad(if *on { "this router already offers to be an exit node" } else { "this router does not offer to be an exit node now" }),
        TsEdit::SetExitNode { on } => set("advertise-exit-node", on.to_string()),
        TsEdit::SetAcceptRoutes { on } if *on == now.accept_routes => bad("that setting is already in place"),
        TsEdit::SetAcceptRoutes { on } => set("accept-routes", on.to_string()),
        TsEdit::SetShieldsUp { on } if *on == now.shields_up => bad("that setting is already in place"),
        TsEdit::SetShieldsUp { on } => set("shields-up", on.to_string()),
        TsEdit::SetHostname { name } => {
            if let Some(n) = name {
                if !valid_hostname(n) {
                    return bad("a host name is 1 to 63 letters, digits or -, not starting or ending with -");
                }
            }
            let value = name.clone().unwrap_or_default();
            if value == now.hostname {
                return bad("that is already the host name");
            }
            set("hostname", value)
        }
        TsEdit::Up => Ok(TsOp::Up),
        TsEdit::Down => Ok(TsOp::Down),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsWarning {
    ForwardingOff { v6: bool },
    /// An exit node needs the traffic to be translated on its way out.
    ExitNodeNeedsNat,
    /// The firewall is on and may not let the tunnel's udp port in.
    FirewallPort { port: u16 },
    RoutesOverlap { route: Cidr, other: Cidr, on: String },
    AcceptRoutesMayShadow,
    NeedsApproval,
    SessionInterface { iface: String },
}

impl TsWarning {
    /// The change could cut the session that is making it.
    #[must_use]
    pub fn lockout(&self) -> bool {
        matches!(self, TsWarning::SessionInterface { .. })
    }
}

impl fmt::Display for TsWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TsWarning::ForwardingOff { v6 } => write!(f, "{} forwarding is off, so the networks behind this router cannot be reached through Tailscale (vbsd-net can turn it on)", if *v6 { "IPv6" } else { "IPv4" }),
            TsWarning::ExitNodeNeedsNat => f.write_str("an exit node needs its traffic translated on the way out; make sure the firewall does that (vbsd-fw can add it)"),
            TsWarning::FirewallPort { port } => write!(f, "the firewall is on: make sure it lets udp port {port} in, or devices can only connect through relays (vbsd-fw can add the rule)"),
            TsWarning::RoutesOverlap { route, other, on } => write!(f, "the route {route} overlaps {other} on {on}; traffic for it could go the wrong way"),
            TsWarning::AcceptRoutesMayShadow => f.write_str("accepting routes lets other devices send this router traffic for their networks; a network that overlaps one of this router's own can be shadowed"),
            TsWarning::NeedsApproval => f.write_str("routes and exit nodes are not active until they are approved in the Tailscale admin console"),
            TsWarning::SessionInterface { iface } => write!(f, "this session arrives through {iface}; a mistake here can cut you off"),
        }
    }
}

/// Plain-words warnings for an edit, from what the router looks like now. `session` is the interface
/// the person's ssh session arrives on.
#[must_use]
pub fn warnings(edit: &TsEdit, live: &Live, session: Option<&str>) -> Vec<TsWarning> {
    let mut w = Vec::new();
    let forwarding = |w: &mut Vec<TsWarning>| {
        if live.forwarding_v4 == Some(false) {
            w.push(TsWarning::ForwardingOff { v6: false });
        }
        if live.forwarding_v6 == Some(false) {
            w.push(TsWarning::ForwardingOff { v6: true });
        }
    };
    match edit {
        TsEdit::SetRoutes { routes } if !routes.is_empty() => {
            forwarding(&mut w);
            for r in routes {
                for li in live.ifaces.iter().filter(|i| i.name != "tailscale0") {
                    for a in &li.addrs {
                        // The route is the router's own network: a subnet router for it is the point.
                        let own = r.prefix == a.prefix && r.overlaps(a) && same_network(r, a);
                        if r.overlaps(a) && !own {
                            w.push(TsWarning::RoutesOverlap { route: *r, other: *a, on: li.name.clone() });
                        }
                    }
                }
            }
            w.push(TsWarning::NeedsApproval);
            if live.pf_enabled {
                w.push(TsWarning::FirewallPort { port: DEFAULT_PORT });
            }
        }
        TsEdit::SetExitNode { on: true } => {
            forwarding(&mut w);
            w.push(TsWarning::ExitNodeNeedsNat);
            w.push(TsWarning::NeedsApproval);
            if live.pf_enabled {
                w.push(TsWarning::FirewallPort { port: DEFAULT_PORT });
            }
        }
        TsEdit::SetAcceptRoutes { on: true } => w.push(TsWarning::AcceptRoutesMayShadow),
        TsEdit::Up | TsEdit::Down if live.pf_enabled && matches!(edit, TsEdit::Up) => w.push(TsWarning::FirewallPort { port: DEFAULT_PORT }),
        _ => {}
    }
    if session == Some("tailscale0") {
        w.push(TsWarning::SessionInterface { iface: "tailscale0".to_string() });
    }
    w.dedup();
    w
}

fn same_network(a: &Cidr, b: &Cidr) -> bool {
    a.overlaps(b) && a.prefix == b.prefix
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edit::LiveIface;

    fn c(s: &str) -> Cidr {
        parse_cidr(s).unwrap()
    }

    const SECRET_NODEKEY: &str = "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const STATUS: &str = r#"{
      "Version": "1.104.5", "TUN": true, "BackendState": "Running", "AuthURL": "",
      "TailscaleIPs": ["100.64.0.5", "fd7a:115c:a1e0::5"],
      "CurrentTailnet": {"Name": "example.org", "MagicDNSSuffix": "tail1234.ts.net"},
      "Self": {"HostName": "router", "DNSName": "router.tail1234.ts.net.", "PublicKey": "nodekey:SECRET", "PrivateKey": "privkey:VERYSECRET",
               "TailscaleIPs": ["100.64.0.5", "fd7a:115c:a1e0::5"], "Online": true},
      "Peer": {
        "nodekey:aaa": {"HostName": "phone", "TailscaleIPs": ["100.64.0.9"], "Online": true, "ExitNode": false, "ExitNodeOption": false, "LastSeen": "2026-11-15T10:00:00Z", "Key": "SECRET2"},
        "nodekey:bbb": {"HostName": "laptop", "TailscaleIPs": ["100.64.0.7"], "Online": false, "ExitNode": true, "ExitNodeOption": true, "LastSeen": "0001-01-01T00:00:00Z"}
      },
      "AuthKey": "tskey-auth-SECRET", "Health": ["x"]
    }"#;

    #[test]
    fn a_status_is_read_with_only_the_whitelisted_fields() {
        let s = parse_status(STATUS).unwrap();
        assert_eq!(s.state, "Running");
        assert_eq!((s.tailnet.as_deref(), s.self_name.as_deref()), (Some("example.org"), Some("router")));
        assert_eq!(s.addresses.len(), 2);
        assert_eq!(s.peers.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["laptop", "phone"], "sorted by name");
        let laptop = &s.peers[0];
        assert!(!laptop.online && laptop.exit_node && laptop.exit_node_option);
        let out = format!("{s:?}{}", render_status(&s));
        for secret in ["SECRET", "VERYSECRET", SECRET_NODEKEY, "tskey", "nodekey"] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
    }

    #[test]
    fn the_rendered_text_round_trips_and_odd_input_is_dropped() {
        let s = parse_status(STATUS).unwrap();
        let text = render_status(&s);
        assert_eq!(parse_rendered(&text), s);
        let odd = parse_rendered("garbage\nts Bogus x y z\nauth-url http://nope\npeer ba;d online - - - -\n");
        assert_eq!(odd, TsStatus::default());
    }

    #[test]
    fn a_login_page_is_kept_only_when_it_is_a_plain_https_address() {
        let ok = parse_status(r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.example.com/a/0123456789abcdef"}"#).unwrap();
        assert_eq!(ok.state, "NeedsLogin");
        assert_eq!(ok.auth_url.as_deref(), Some("https://login.example.com/a/0123456789abcdef"));
        assert!(parse_rendered(&render_status(&ok)).auth_url.is_some());
        for bad in ["http://x.example/a", "https://x.example/a b", "https://x.example/\u{1b}[31m", "javascript:alert(1)", "https://x.example/a\nb"] {
            let j = serde_json::json!({"BackendState": "NeedsLogin", "AuthURL": bad}).to_string();
            assert_eq!(parse_status(&j).unwrap().auth_url, None, "{bad:?}");
        }
    }

    #[test]
    fn hostile_names_states_and_sizes_are_handled() {
        let j = r#"{"BackendState":"Evil\u001b","Self":{"HostName":"a b","DNSName":"x;y.ts.net."},"CurrentTailnet":{"Name":"bad name"},"Peer":{"k":{"HostName":"ok-1","LastSeen":"x;y"},"j":{"HostName":""}}}"#;
        let s = parse_status(j).unwrap();
        assert_eq!(s.state, "Unknown");
        assert_eq!((s.self_name, s.tailnet), (None, None));
        assert_eq!(s.peers.len(), 1);
        assert_eq!(s.peers[0].last_seen, None);
        assert!(parse_status("not json").is_err() && parse_status("").is_err());
        assert!(parse_status(&"x".repeat(MAX_JSON + 1)).is_err());
        assert_eq!(parse_status("{}").unwrap().state, "Unknown");
    }

    const GET_ALL: &str = "NAME                           VALUE\naccept-dns                     true\naccept-routes                  true\nadvertise-exit-node            true\nadvertise-routes               10.99.0.0/24,fd00:99::/64\nhostname                       vmtest\nshields-up                     false\nexit-node                      \nssh                            true\n";

    #[test]
    fn preferences_are_read_from_the_get_table_and_round_trip() {
        let p = parse_prefs(GET_ALL).unwrap();
        assert_eq!(p.advertise_routes, vec![c("10.99.0.0/24"), c("fd00:99::/64")]);
        assert!(p.advertise_exit_node && p.accept_routes && !p.shields_up);
        assert_eq!((p.hostname.as_str(), p.exit_node.as_str()), ("vmtest", ""));
        assert_eq!(parse_rendered_prefs(&render_prefs(&p)), p);
        assert_eq!(parse_prefs("NAME VALUE\n").unwrap(), TsPrefs::default());
        assert!(parse_prefs("advertise-routes   10.0.0.0/33\n").is_err());
        assert!(parse_prefs("hostname   a b;c\n").is_err());
        assert_eq!(parse_rendered_prefs("hostname=a b\nadvertise-routes=zzz\n"), TsPrefs::default());
    }

    #[test]
    fn host_names_are_plain() {
        for ok in ["router", "r-1", "a", &"a".repeat(63)] {
            assert!(valid_hostname(ok), "{ok}");
        }
        for bad in ["", "-a", "a-", "a b", "a.b", "a_b", "a\nb", &"a".repeat(64), "--accept-risk=all"] {
            assert!(!valid_hostname(bad), "{bad:?}");
        }
    }

    #[test]
    fn edits_become_exact_preference_changes() {
        let now = TsPrefs::default();
        assert_eq!(plan(&TsEdit::SetRoutes { routes: vec![c("192.0.2.0/24"), c("2001:db8:1::/64")] }, &now).unwrap(), TsOp::Set(vec![("advertise-routes".into(), "192.0.2.0/24,2001:db8:1::/64".into())]));
        assert_eq!(plan(&TsEdit::SetExitNode { on: true }, &now).unwrap(), TsOp::Set(vec![("advertise-exit-node".into(), "true".into())]));
        assert_eq!(plan(&TsEdit::SetAcceptRoutes { on: true }, &now).unwrap(), TsOp::Set(vec![("accept-routes".into(), "true".into())]));
        assert_eq!(plan(&TsEdit::SetShieldsUp { on: true }, &now).unwrap(), TsOp::Set(vec![("shields-up".into(), "true".into())]));
        assert_eq!(plan(&TsEdit::SetHostname { name: Some("gw".into()) }, &now).unwrap(), TsOp::Set(vec![("hostname".into(), "gw".into())]));
        assert_eq!(plan(&TsEdit::Down, &now).unwrap(), TsOp::Down);
        assert_eq!(plan(&TsEdit::Up, &now).unwrap(), TsOp::Up);
        let cur = TsPrefs { hostname: "gw".into(), advertise_exit_node: true, accept_routes: true, shields_up: true, advertise_routes: vec![c("192.0.2.0/24")], ..TsPrefs::default() };
        assert_eq!(plan(&TsEdit::SetHostname { name: None }, &cur).unwrap(), TsOp::Set(vec![("hostname".into(), String::new())]));
        assert_eq!(plan(&TsEdit::SetRoutes { routes: vec![] }, &cur).unwrap(), TsOp::Set(vec![("advertise-routes".into(), String::new())]));
    }

    #[test]
    fn refusals_are_sentences() {
        let cur = TsPrefs { hostname: "gw".into(), advertise_exit_node: true, accept_routes: true, shields_up: true, advertise_routes: vec![c("192.0.2.0/24")], ..TsPrefs::default() };
        for e in [
            TsEdit::SetRoutes { routes: vec![c("192.0.2.0/24")] },
            TsEdit::SetRoutes { routes: vec![c("0.0.0.0/0")] },
            TsEdit::SetRoutes { routes: vec![c("::/0")] },
            TsEdit::SetRoutes { routes: vec![c("10.0.0.0/24"), c("10.0.0.0/24")] },
            TsEdit::SetRoutes { routes: vec![c("10.0.0.0/24"); 33] },
            TsEdit::SetExitNode { on: true },
            TsEdit::SetAcceptRoutes { on: true },
            TsEdit::SetShieldsUp { on: true },
            TsEdit::SetHostname { name: Some("gw".into()) },
            TsEdit::SetHostname { name: Some("--accept-risk=all".into()) },
            TsEdit::SetHostname { name: Some("a b".into()) },
        ] {
            assert!(plan(&e, &cur).is_err(), "{e:?}");
        }
    }

    #[test]
    fn edits_deserialize_strictly() {
        let ok = r#"{"op":"set_routes","routes":["192.0.2.0/24"]}"#;
        assert!(serde_json::from_str::<TsEdit>(ok).is_ok());
        assert!(serde_json::from_str::<TsEdit>(r#"{"op":"down"}"#).is_ok());
        for bad in [
            r#"{"op":"raw","args":"--accept-risk=all"}"#,
            r#"{"op":"set_routes","routes":["10.0.0.1/99"]}"#,
            r#"{"op":"set_hostname","name":"a","extra":1}"#,
            r#"{"op":"set_routes","routes":"10.0.0.0/24"}"#,
            r#"{"op":"set_exit_node"}"#,
        ] {
            assert!(serde_json::from_str::<TsEdit>(bad).is_err(), "{bad}");
        }
    }

    fn live(fwd4: bool, fwd6: bool, pf: bool) -> Live {
        Live {
            ifaces: vec![LiveIface { name: "em1".into(), addrs: vec![c("192.0.2.1/24")], listen_port: None }, LiveIface { name: "tailscale0".into(), addrs: vec![c("100.64.0.5/32")], listen_port: None }],
            forwarding_v4: Some(fwd4),
            forwarding_v6: Some(fwd6),
            pf_enabled: pf,
            ..Live::default()
        }
    }

    #[test]
    fn warnings_say_what_is_missing_and_near_misses_say_nothing() {
        let routes = |r: &[&str]| TsEdit::SetRoutes { routes: r.iter().map(|x| c(x)).collect() };
        let w = warnings(&routes(&["192.0.2.0/24"]), &live(false, true, true), None);
        assert!(w.contains(&TsWarning::ForwardingOff { v6: false }) && !w.contains(&TsWarning::ForwardingOff { v6: true }), "{w:?}");
        assert!(w.contains(&TsWarning::NeedsApproval) && w.contains(&TsWarning::FirewallPort { port: 41641 }), "{w:?}");
        assert!(!w.iter().any(|x| matches!(x, TsWarning::RoutesOverlap { .. })), "offering the router's own network is the point: {w:?}");
        let w = warnings(&routes(&["192.0.2.128/25"]), &live(true, true, false), None);
        assert!(w.iter().any(|x| matches!(x, TsWarning::RoutesOverlap { on, .. } if on == "em1")), "{w:?}");
        let w = warnings(&routes(&["198.51.100.0/24"]), &live(true, true, false), None);
        assert_eq!(w, vec![TsWarning::NeedsApproval], "{w:?}");
        assert!(warnings(&routes(&[]), &live(false, false, true), None).is_empty(), "clearing routes is quiet");
        let w = warnings(&TsEdit::SetExitNode { on: true }, &live(false, false, true), None);
        assert!(w.contains(&TsWarning::ExitNodeNeedsNat) && w.contains(&TsWarning::ForwardingOff { v6: true }), "{w:?}");
        assert!(warnings(&TsEdit::SetExitNode { on: false }, &live(false, false, true), None).is_empty());
        assert_eq!(warnings(&TsEdit::SetAcceptRoutes { on: true }, &live(true, true, false), None), vec![TsWarning::AcceptRoutesMayShadow]);
        assert!(warnings(&TsEdit::SetShieldsUp { on: true }, &live(false, false, true), None).is_empty());
    }

    #[test]
    fn a_session_through_the_tailscale_interface_is_a_lockout() {
        let w = warnings(&TsEdit::Down, &live(true, true, false), Some("tailscale0"));
        assert!(w.iter().any(TsWarning::lockout), "{w:?}");
        assert!(!warnings(&TsEdit::Down, &live(true, true, false), Some("em1")).iter().any(TsWarning::lockout));
        assert!(w[0].to_string().contains("cut you off"));
    }
}
