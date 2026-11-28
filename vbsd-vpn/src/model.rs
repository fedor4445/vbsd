//! Everything the screens show, read from the router in one go.

use crate::change::sha256_hex;
use crate::edit::{Live, StartIf, WgState};
use crate::keys::{parse_status, IfaceStatus, PeerStatus};
use crate::live::{parse_ifconfig, session_interface, to_live, Nic};
use crate::ts::{self, TsPrefs, TsStatus};
use crate::transport::{Read, Transport, TransportError};
use crate::wgconf::{valid_iface, Cidr, Peer};
use std::collections::BTreeMap;

/// One config file as `show-vpn-conf` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfBlock {
    pub name: String,
    pub sha: String,
    pub start_if: StartIf,
    /// The file with every key hidden.
    pub text: String,
    /// There is no config file, only a `start_if` file of that name.
    pub conf_absent: bool,
}

/// Split the `show-vpn-conf` answer. Blocks that do not look right are skipped.
#[must_use]
pub fn parse_conf_blocks(text: &str) -> Vec<ConfBlock> {
    let mut out: Vec<ConfBlock> = Vec::new();
    let mut skipping = false;
    for line in text.lines() {
        if let Some(head) = line.strip_prefix("@@ ") {
            skipping = true;
            let w: Vec<&str> = head.split_whitespace().collect();
            let (w, conf_absent) = match w.as_slice() {
                [a, b, c, "conf=absent"] => (vec![*a, *b, *c], true),
                _ => (w, false),
            };
            if let [name, sha, si] = w.as_slice() {
                let sha = sha.strip_prefix("sha256=");
                let start_if = match si.strip_prefix("start_if=") {
                    Some("ours") => Some(StartIf::Ours),
                    Some("foreign") => Some(StartIf::Foreign),
                    Some("absent") => Some(StartIf::Absent),
                    _ => None,
                };
                if let (true, Some(sha), Some(start_if)) = (valid_iface(name), sha.filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))), start_if) {
                    out.push(ConfBlock { name: (*name).to_string(), sha: sha.to_string(), start_if, text: String::new(), conf_absent });
                    skipping = false;
                }
            }
        } else if !skipping {
            if let Some(b) = out.last_mut() {
                b.text.push_str(line);
                b.text.push('\n');
            }
        }
    }
    out
}

/// `VAR=value` lines from `show-rcconf`.
#[must_use]
pub fn parse_rc(text: &str) -> BTreeMap<String, String> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect()
}

/// A peer as the screens show it: the config plus what the running interface says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRow {
    pub peer: Peer,
    pub live: Option<PeerStatus>,
}

/// One WireGuard interface, from its config, rc.conf settings and the running interface.
#[derive(Debug, Clone)]
pub struct Iface {
    pub name: String,
    pub state: WgState,
    /// The hash of the config file (of nothing, when there is none): what `apply` is told.
    pub sha: String,
    pub status: Option<IfaceStatus>,
    /// The config file as `show-vpn-conf` gave it: every key hidden.
    pub text: String,
}

impl Iface {
    #[must_use]
    pub fn role(&self) -> Option<&str> {
        self.state.descr.as_deref()
    }

    /// The tunnel addresses as set in rc.conf.
    #[must_use]
    pub fn addresses(&self) -> Vec<String> {
        use crate::edit::RcAddr;
        [self.state.v4, self.state.v6]
            .iter()
            .filter_map(|a| match a {
                RcAddr::Set(c) => Some(c.to_string()),
                RcAddr::Foreign => Some("(set by hand)".to_string()),
                RcAddr::None => None,
            })
            .collect()
    }

    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.state.file.interface.as_ref().and_then(|i| i.listen_port).or_else(|| self.status.as_ref().and_then(|s| s.listen_port))
    }

    /// Why the tool will not edit this interface, in words; `None` when it can.
    #[must_use]
    pub fn read_only_reason(&self) -> Option<String> {
        if !self.state.exists {
            return Some(if self.state.start_if == StartIf::Foreign {
                format!("/etc/start_if.{} exists but was not written by vbsd-vpn, and there is no vbsd-vpn config file", self.name)
            } else if self.up() {
                "it is up but has no vbsd-vpn config file, so it was not set up here".to_string()
            } else {
                "it is not running and has no vbsd-vpn config file (only a line in rc.conf names it), so it was not set up here".to_string()
            });
        }
        if let Some(p) = &self.state.file.problem {
            return Some(format!("its config is read-only here because {p}"));
        }
        if !self.state.file.managed {
            return Some("its config file was not written by vbsd-vpn".to_string());
        }
        if self.state.file.interface.is_none() {
            return Some("its config has no [Interface] section".to_string());
        }
        None
    }

    /// Something worth saying that does not stop editing.
    #[must_use]
    pub fn caution(&self) -> Option<String> {
        if self.state.exists && self.state.start_if == StartIf::Foreign {
            return Some(format!("/etc/start_if.{} was not written by vbsd-vpn, so the tunnel may not come up at boot from this config", self.name));
        }
        if self.state.exists && !self.state.cloned {
            return Some(format!("{} is not in cloned_interfaces, so it is not created at boot", self.name));
        }
        None
    }

    #[must_use]
    pub fn peers(&self) -> Vec<PeerRow> {
        self.state
            .file
            .peers
            .iter()
            .map(|p| PeerRow { peer: p.clone(), live: self.status.as_ref().and_then(|s| s.peers.iter().find(|x| x.public_key == p.public_key).cloned()) })
            .collect()
    }

    #[must_use]
    pub fn up(&self) -> bool {
        self.status.is_some()
    }

    /// The tunnel networks (the address with the host bits cleared), for the client config.
    #[must_use]
    pub fn networks(&self) -> Vec<Cidr> {
        use crate::edit::RcAddr;
        [self.state.v4, self.state.v6].iter().filter_map(|a| if let RcAddr::Set(c) = a { Some(network_of(*c)) } else { None }).collect()
    }
}

fn network_of(c: Cidr) -> Cidr {
    let width: u32 = if c.is_v4() { 32 } else { 128 };
    let keep = u32::from(c.prefix);
    let bits = match c.addr {
        std::net::IpAddr::V4(a) => u128::from(u32::from(a)),
        std::net::IpAddr::V6(a) => u128::from(a),
    };
    let masked = if keep == 0 { 0 } else { (bits >> (width - keep)) << (width - keep) };
    let addr = match c.addr {
        std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::try_from(masked).unwrap_or(0))),
        std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(masked)),
    };
    Cidr { addr, prefix: c.prefix }
}

/// What the router says about Tailscale.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TsView {
    pub status: TsStatus,
    /// The preferences, when they could be read (not when the service is stopped or logged out).
    pub prefs: Option<TsPrefs>,
    /// What `ts-apply` must be given to change them.
    pub prefs_sha: String,
}

impl TsView {
    /// Installed and answering.
    #[must_use]
    pub fn available(&self) -> bool {
        !matches!(self.status.state.as_str(), "NotInstalled" | "NotRunning")
    }
}

/// Read the text of `show-ts-prefs`: a `sha256=` line, then `NAME=VALUE` lines.
fn parse_prefs_answer(text: &str) -> Option<(TsPrefs, String)> {
    let (first, rest) = text.split_once('\n')?;
    let sha = first.strip_prefix("sha256=")?.trim();
    (sha.len() == 64 && sha.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))).then(|| (ts::parse_rendered_prefs(rest), sha.to_string()))
}

#[derive(Debug, Clone, Default)]
pub struct Model {
    /// Tailscale, when the helper knows how to ask (an older helper does not).
    pub ts: Option<TsView>,
    pub label: String,
    pub remote: bool,
    pub ifaces: Vec<Iface>,
    pub nics: Vec<Nic>,
    pub live: Live,
    pub session: Option<String>,
    pub rc: BTreeMap<String, String>,
    pub notes: Vec<String>,
    /// A rollback guard that is waiting (or never finished), when the helper says so.
    pub guard: Option<crate::guard::View>,
    /// Config files could be read (no file is also fine).
    pub conf_ok: bool,
}

impl Model {
    #[must_use]
    pub fn iface(&self, name: &str) -> Option<&Iface> {
        self.ifaces.iter().find(|i| i.name == name)
    }

    /// Every peer on every interface.
    #[must_use]
    pub fn peer_count(&self) -> (usize, usize) {
        let all: Vec<&Peer> = self.ifaces.iter().flat_map(|i| i.state.file.peers.iter()).collect();
        (all.iter().filter(|p| !p.disabled).count(), all.len())
    }

    /// The first unused name `wg0` to `wg99`.
    #[must_use]
    pub fn free_iface_name(&self) -> String {
        (0..100).map(|n| format!("wg{n}")).find(|n| self.iface(n).is_none() && !self.nics.iter().any(|x| &x.name == n)).unwrap_or_else(|| "wg0".to_string())
    }

    /// The first listen port from 51820 that no known interface uses.
    #[must_use]
    pub fn free_port(&self) -> u16 {
        let used: Vec<u16> = self.ifaces.iter().filter_map(Iface::port).collect();
        (51820..51920).find(|p| !used.contains(p)).unwrap_or(51820)
    }
}

fn note(m: &mut Model, what: &str, e: &TransportError) {
    m.notes.push(format!("cannot read {what}: {e}"));
}

/// Read everything. A source that cannot be read is reported in `notes`, never a failure.
#[must_use]
pub fn load(t: &dyn Transport, label: &str) -> Model {
    let mut m = Model { label: label.to_string(), remote: t.remote(), ..Model::default() };
    // Over ssh every read is a connection: ask for all of them at once, so a reload costs one wait.
    let (conf, wg, rc, ifconfig, session, tsr, tsp, guard) = std::thread::scope(|s| {
        let spawn = |what| s.spawn(move || t.read(what));
        let handles = [Read::VpnConf, Read::Wg, Read::RcConf, Read::Ifconfig, Read::Session, Read::Ts, Read::TsPrefs, Read::Guard].map(spawn);
        let [conf, wg, rc, ifconfig, session, tsr, tsp, guard] = handles.map(|h| h.join().unwrap_or_else(|_| Err(TransportError::Io("the read stopped unexpectedly".into()))));
        (conf, wg, rc, ifconfig, session, tsr, tsp, guard)
    });
    // Optional: an older helper, or the old sudoers file, does not know the verb.
    m.guard = guard.ok().and_then(|t| crate::guard::parse_view(&t));
    match tsr {
        Ok(text) if !text.trim().is_empty() => {
            let status = ts::parse_rendered(&text);
            let (prefs, prefs_sha) = match tsp.ok().as_deref().and_then(parse_prefs_answer) {
                Some((p, sha)) if !matches!(status.state.as_str(), "NotInstalled" | "NotRunning" | "NeedsLogin") => (Some(p), sha),
                _ => (None, String::new()),
            };
            m.ts = Some(TsView { status, prefs, prefs_sha });
        }
        Ok(_) => {}
        // An older helper has no Tailscale verbs: the tab says so, nothing else changes.
        Err(e) => note(&mut m, "Tailscale", &e),
    }
    let mut blocks = Vec::new();
    match conf {
        Ok(text) => {
            blocks = parse_conf_blocks(&text);
            m.conf_ok = true;
        }
        Err(e) => note(&mut m, "the tunnel configs", &e),
    }
    let status: Vec<IfaceStatus> = match wg {
        Ok(text) => parse_status(&text),
        Err(e) => {
            note(&mut m, "the tunnel status", &e);
            Vec::new()
        }
    };
    match rc {
        Ok(text) => m.rc = parse_rc(&text),
        Err(e) => note(&mut m, "rc.conf", &e),
    }
    match ifconfig {
        Ok(text) => m.nics = parse_ifconfig(&text),
        Err(e) => note(&mut m, "the interfaces", &e),
    }
    let yes = |k: &str| m.rc.get(k).is_some_and(|v| v.eq_ignore_ascii_case("yes"));
    m.live = to_live(&m.nics, &status, yes("gateway_enable"), yes("ipv6_gateway_enable"), yes("pf_enable"));

    let mut names: Vec<String> = blocks.iter().map(|b| b.name.clone()).collect();
    names.extend(status.iter().map(|s| s.name.clone()));
    names.extend(m.rc.get("cloned_interfaces").iter().flat_map(|c| c.split_whitespace()).filter(|w| valid_iface(w)).map(str::to_string));
    names.sort_by_key(|n| n.strip_prefix("wg").and_then(|d| d.parse::<u8>().ok()).unwrap_or(u8::MAX));
    names.dedup();
    for name in names {
        let block = blocks.iter().find(|b| b.name == name);
        let cloned = m.rc.get("cloned_interfaces").is_some_and(|c| c.split_whitespace().any(|w| w == name));
        let rcv = |suffix: &str| m.rc.get(&format!("ifconfig_{name}{suffix}")).map(String::as_str);
        let state = if let Some(b) = block {
            WgState::read(&name, (!b.conf_absent).then_some(b.text.as_str()), cloned, rcv(""), rcv("_ipv6"), rcv("_descr"), b.start_if)
        } else {
            WgState::read(&name, None, cloned, rcv(""), rcv("_ipv6"), rcv("_descr"), StartIf::Absent)
        };
        let sha = block.map_or_else(|| sha256_hex(b""), |b| b.sha.clone());
        let st = status.iter().find(|s| s.name == name).cloned();
        let text = block.map(|b| b.text.clone()).unwrap_or_default();
        m.ifaces.push(Iface { name, state, sha, status: st, text });
    }
    let session = session.unwrap_or_default();
    m.session = session_interface(Some(session.trim()).filter(|s| !s.is_empty()), &m.nics);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{sample_transport, FakeTransport, K1, K2, SAMPLE_CONF};

    #[test]
    fn config_blocks_are_split_and_odd_ones_skipped() {
        let b = parse_conf_blocks(SAMPLE_CONF);
        assert_eq!(b.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["wg1", "wg9"]);
        assert_eq!(b[1].start_if, StartIf::Ours);
        assert_eq!(b[0].start_if, StartIf::Foreign);
        assert!(b[1].text.contains("ListenPort = 51820") && !b[1].text.contains("@@"));
        let hostile = format!("@@ wg0;x sha256={} start_if=ours\nA = 1\n@@ wg2 sha256=zz start_if=ours\nB = 1\n@@ wg3 sha256={} start_if=bogus\nC = 1\n", "a".repeat(64), "a".repeat(64));
        assert!(parse_conf_blocks(&hostile).is_empty());
        assert!(parse_conf_blocks("stray text\n").is_empty());
    }

    #[test]
    fn a_start_if_without_a_config_becomes_a_read_only_interface_that_blocks_its_name() {
        let t = sample_transport(false);
        t.set(Read::VpnConf, &format!("{SAMPLE_CONF}@@ wg5 sha256={} start_if=foreign conf=absent\n", "0".repeat(64)));
        let m = load(&t, "local");
        let wg5 = m.iface("wg5").unwrap();
        assert!(!wg5.state.exists && wg5.state.start_if == StartIf::Foreign);
        assert!(wg5.read_only_reason().unwrap().contains("start_if.wg5 exists but was not written"));
        assert_eq!(m.iface("wg9").unwrap().text.matches("@@").count(), 0);
    }

    #[test]
    fn rc_lines_are_read() {
        let r = parse_rc("cloned_interfaces=wg9 wg1\nifconfig_wg9=inet 10.77.0.1/24\nnoise\n");
        assert_eq!(r.get("ifconfig_wg9").map(String::as_str), Some("inet 10.77.0.1/24"));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn interfaces_come_from_configs_live_status_and_rc() {
        let m = load(&sample_transport(false), "local");
        let names: Vec<&str> = m.ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["wg1", "wg7", "wg9"], "a config, a live-only interface and a managed one");
        let wg9 = m.iface("wg9").unwrap();
        assert_eq!((wg9.role(), wg9.port()), (Some("Road"), Some(51820)));
        assert_eq!(wg9.addresses(), ["10.77.0.1/24", "fd00:77::1/64"]);
        assert!(wg9.read_only_reason().is_none() && wg9.up());
        assert_eq!(wg9.networks().iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.77.0.0/24", "fd00:77::/64"]);
        assert_eq!(m.peer_count(), (1, 2));
    }

    #[test]
    fn peers_carry_their_live_numbers() {
        let m = load(&sample_transport(false), "local");
        let rows = m.iface("wg9").unwrap().peers();
        assert_eq!(rows.len(), 2);
        let phone = rows.iter().find(|r| r.peer.name.as_deref() == Some("Phone")).unwrap();
        assert_eq!(phone.peer.public_key, K1);
        let live = phone.live.as_ref().unwrap();
        assert_eq!((live.handshake, live.rx, live.tx), (Some(995), 124, 392));
        let laptop = rows.iter().find(|r| r.peer.public_key == K2).unwrap();
        assert!(laptop.peer.disabled && laptop.live.is_none());
    }

    #[test]
    fn foreign_and_live_only_interfaces_are_read_only_with_a_reason() {
        let m = load(&sample_transport(false), "local");
        let wg1 = m.iface("wg1").unwrap();
        assert!(wg1.read_only_reason().unwrap().contains("read-only"), "{:?}", wg1.read_only_reason());
        assert!(wg1.state.file.problem.is_some());
        let wg7 = m.iface("wg7").unwrap();
        assert!(wg7.read_only_reason().unwrap().contains("not set up here"));
        assert_eq!(wg7.sha, sha256_hex(b""));
        let t = sample_transport(false);
        t.set(Read::VpnConf, &SAMPLE_CONF.replace("[Interface]\nPrivateKey = (hidden)\nListenPort = 51820", "[Interface]\nPrivateKey = (hidden)\nListenPort = 51820\nFwMark = (hidden)"));
        let m = load(&t, "local");
        assert!(m.iface("wg9").unwrap().read_only_reason().unwrap().contains("FwMark"));
    }

    #[test]
    fn a_config_without_our_header_is_not_ours_and_a_foreign_start_if_is_a_caution() {
        let t = sample_transport(false);
        t.set(Read::VpnConf, &SAMPLE_CONF.replace("# vbsd-vpn: managed by vbsd-vpn; edit it with that tool, hand edits make it read-only there\n[Interface]\nPrivateKey = (hidden)\nListenPort = 51820", "[Interface]\nPrivateKey = (hidden)\nListenPort = 51820"));
        let m = load(&t, "local");
        assert!(m.iface("wg9").unwrap().read_only_reason().unwrap().contains("not written by vbsd-vpn"));
        let t = sample_transport(false);
        t.set(Read::VpnConf, &SAMPLE_CONF.replace("start_if=ours", "start_if=foreign"));
        let m = load(&t, "local");
        assert!(m.iface("wg9").unwrap().caution().unwrap().contains("start_if.wg9"));
    }

    #[test]
    fn free_names_and_ports_skip_what_exists() {
        let m = load(&sample_transport(false), "local");
        assert_eq!(m.free_iface_name(), "wg0");
        assert_eq!(m.free_port(), 51822, "51820 is used by wg9 and 51821 by wg1");
        let empty = load(&FakeTransport::new(false), "local");
        assert_eq!((empty.free_iface_name().as_str(), empty.free_port()), ("wg0", 51820));
    }

    #[test]
    fn warnings_get_the_routers_settings_and_the_session_interface() {
        let m = load(&sample_transport(false), "local");
        assert_eq!(m.live.forwarding_v4, Some(false));
        assert!(m.live.pf_enabled);
        assert_eq!(m.session.as_deref(), Some("vtnet1"));
        assert!(m.live.ifaces.iter().any(|i| i.name == "wg9" && i.listen_port == Some(51820)));
    }

    #[test]
    fn a_source_that_cannot_be_read_is_a_note_and_the_rest_still_loads() {
        let t = sample_transport(false);
        t.fail(Read::Wg, "wg failed: boom");
        let m = load(&t, "local");
        assert!(m.notes.iter().any(|n| n.contains("boom")), "{:?}", m.notes);
        assert!(m.iface("wg9").is_some() && !m.iface("wg9").unwrap().up());
        let t = sample_transport(false);
        t.fail(Read::VpnConf, "no sudo");
        let m = load(&t, "local");
        assert!(!m.conf_ok && m.notes.iter().any(|n| n.contains("no sudo")));
    }

    const TS_PREFS: &str = "sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nadvertise-routes=192.0.2.0/24\nadvertise-exit-node=false\naccept-routes=true\nhostname=gw\nshields-up=false\nexit-node=\n";

    #[test]
    fn tailscale_is_read_with_its_preferences_and_the_hash_to_change_them() {
        let t = sample_transport(false);
        t.set(Read::Ts, "ts Running example.org router 100.64.0.5\npeer phone online - - - 100.64.0.9\n");
        t.set(Read::TsPrefs, TS_PREFS);
        let m = load(&t, "local");
        let v = m.ts.as_ref().unwrap();
        assert!(v.available() && v.status.state == "Running" && v.status.peers.len() == 1);
        assert_eq!(v.prefs_sha, "0123456789abcdef".repeat(4));
        let p = v.prefs.as_ref().unwrap();
        assert!(p.accept_routes && p.hostname == "gw" && p.advertise_routes.len() == 1);
    }

    #[test]
    fn tailscale_that_is_missing_or_stopped_has_no_preferences_and_no_note() {
        let t = sample_transport(false);
        t.set(Read::Ts, "ts NotInstalled - - -\n");
        t.set(Read::TsPrefs, TS_PREFS);
        let m = load(&t, "local");
        let v = m.ts.as_ref().unwrap();
        assert!(!v.available() && v.prefs.is_none() && v.prefs_sha.is_empty() && m.notes.is_empty(), "{:?}", m.notes);
        let t = sample_transport(false);
        t.set(Read::Ts, "ts NotRunning - - -\n");
        assert!(!load(&t, "local").ts.unwrap().available());
        let t = sample_transport(false);
        t.set(Read::Ts, "ts NeedsLogin - router -\n");
        t.set(Read::TsPrefs, TS_PREFS);
        let v = load(&t, "local").ts.unwrap();
        assert!(v.available() && v.prefs.is_none(), "a login resets the settings, so none are offered before it");
        let t = sample_transport(false);
        t.set(Read::Ts, "ts Running - - -\n");
        t.set(Read::TsPrefs, "sha256=zz\nshields-up=true\n");
        assert!(load(&t, "local").ts.unwrap().prefs.is_none(), "a bad hash line means no preferences to change");
    }

    #[test]
    fn a_helper_without_the_tailscale_verbs_costs_one_note_and_nothing_else() {
        let t = sample_transport(false);
        t.fail(Read::Ts, "usage: vbsd-vpn-admin");
        let m = load(&t, "local");
        assert!(m.ts.is_none() && m.notes.iter().any(|n| n.contains("Tailscale")), "{:?}", m.notes);
        assert_eq!(m.ifaces.len(), 3);
        assert!(load(&sample_transport(false), "local").ts.is_none(), "an empty answer is no answer");
    }

    #[test]
    fn reads_run_side_by_side() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        struct Slow(AtomicUsize, AtomicUsize);
        impl Transport for Slow {
            fn read(&self, _w: Read) -> Result<String, TransportError> {
                let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                self.1.fetch_max(n, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(60));
                self.0.fetch_sub(1, Ordering::SeqCst);
                Ok(String::new())
            }
            fn apply(&self, _: &str, _: &str, _: Option<u64>) -> Result<crate::transport::ApplyAnswer, TransportError> {
                unreachable!()
            }
            fn confirm(&self, _: &str) -> Result<(), TransportError> {
                unreachable!()
            }
            fn restore(&self) -> Result<(), TransportError> {
                unreachable!()
            }
            fn remote(&self) -> bool {
                true
            }
            fn ts_call(&self, _: &[&str], _: Option<&str>) -> Result<String, TransportError> {
                unreachable!()
            }
        }
        let s = Arc::new(Slow(AtomicUsize::new(0), AtomicUsize::new(0)));
        let _ = load(s.as_ref(), "x");
        assert!(s.1.load(Ordering::SeqCst) >= 6, "reads overlapped: {}", s.1.load(Ordering::SeqCst));
    }
}
