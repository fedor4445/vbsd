//! Everything the screens show, read through a [`Transport`].

use crate::ifmodel::{from_rcconf, Iface, Net, V4, V6};
use crate::live::{parse_ifconfig, parse_routes, session_interface, Nic, Routes};
use crate::rcconf::{effective, parse, Effective};
use crate::transport::{Read, Transport};
use std::collections::BTreeMap;

/// One line of the interface list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub role: String,
    pub v4: String,
    pub v6: String,
    pub link: String,
    /// Something about it is not modelled, so it is shown read-only.
    pub custom: bool,
    /// The interface exists on the box but has no line in rc.conf.
    pub live_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Model {
    pub net: Net,
    pub nics: Vec<Nic>,
    /// What each interface is and the role proposed for each card (read-only facts).
    pub detected: Vec<crate::nics::Detected>,
    pub eff: BTreeMap<String, Effective>,
    /// The hash of the `rc.conf` text that was read (the helper checks it before changing anything).
    pub rc_sha: String,
    /// The interface carrying the current session, when known.
    pub session: Option<String>,
    /// The tool runs inside an ssh session at all (even one whose address is on no listed card, such
    /// as a link-local or tunnel address): then a change always gets the rollback guard.
    pub in_ssh: bool,
    /// `local` or the host name.
    pub label: String,
    pub remote: bool,
    /// Things that could not be read, in words. What could be read is still shown.
    pub notes: Vec<String>,
    pub routes: Routes,
    pub rc_ok: bool,
    /// Whether the kernel logs ARP oddities (`None` when it could not be read).
    pub arp_log: Option<bool>,
    /// A rollback guard that is waiting (or never finished), when the helper says so.
    pub guard: Option<crate::guard::View>,
}

/// Read everything. A source that cannot be read is reported in `notes`, never a failure.
#[must_use]
pub fn load(t: &dyn Transport, label: &str) -> Model {
    let mut m = Model { label: label.to_string(), remote: t.remote(), ..Model::default() };
    // Over ssh every read is a connection: ask for all of them at once, so a reload costs one wait.
    let (rc, rc_local, ifconfig, routes, session, hardware, arp, guard) = std::thread::scope(|s| {
        let spawn = |what| s.spawn(move || t.read(what));
        let handles = [
            Read::RcConf,
            Read::RcConfLocal,
            Read::Ifconfig,
            Read::Routes,
            Read::Session,
            Read::Hardware,
            Read::ArpLog,
            Read::Guard,
        ]
        .map(spawn);
        let [rc, rc_local, ifconfig, routes, session, hardware, arp, guard] = handles.map(|h| {
            h.join().unwrap_or_else(|_| {
                Err(crate::transport::TransportError::Io(
                    "the read stopped unexpectedly".into(),
                ))
            })
        });
        (rc, rc_local, ifconfig, routes, session, hardware, arp, guard)
    });
    // Optional like the hardware text: an older helper does not know the verb.
    // Also optional (an older helper does not know the verb, or the sudoers file is the old one).
    m.guard = guard.ok().and_then(|t| crate::guard::parse_view(&t));
    m.arp_log = arp.ok().and_then(|t| crate::arplog::parse_state(&t));
    let base = match rc {
        Ok(text) => {
            // Over ssh the helper hides secrets and sends the real file's hash on a last line.
            let (body, sent) = crate::admin::split_sha(&text);
            m.rc_sha = sent.filter(|h| h.len() == 64).map_or_else(|| crate::change::rc_guard_sha(text.as_bytes()), str::to_string);
            m.rc_ok = true;
            parse(body)
        }
        Err(e) => {
            m.notes.push(format!("cannot read rc.conf: {e}"));
            parse("")
        }
    };
    let local = match rc_local {
        Ok(text) => parse(&text),
        Err(e) => {
            m.notes.push(format!("cannot read rc.conf.local: {e}"));
            parse("")
        }
    };
    m.eff = effective(&base, &[("rc.conf.local", local)]);
    m.net = from_rcconf(&m.eff);
    let mut ifconfig_text = String::new();
    match ifconfig {
        Ok(text) => {
            m.nics = parse_ifconfig(&text);
            ifconfig_text = text;
        }
        Err(e) => m.notes.push(format!("cannot read the live interfaces: {e}")),
    }
    let mut routes_text = String::new();
    match routes {
        Ok(text) => {
            m.routes = parse_routes(&text);
            routes_text = text;
        }
        Err(e) => m.notes.push(format!("cannot read the live routes: {e}")),
    }
    // The hardware text is optional: an older helper does not know it, and then the names decide.
    let hardware = hardware.ok().filter(|h| !h.trim().is_empty());
    let dhcp: Vec<String> = m.net.ifaces.iter().filter(|i| matches!(i.v4, V4::Dhcp | V4::SyncDhcp)).map(|i| i.name.clone()).collect();
    m.detected = crate::nics::detect(&ifconfig_text, hardware.as_deref(), &routes_text, &dhcp);
    let session = session.unwrap_or_default();
    m.in_ssh = !session.trim().is_empty();
    m.session = session_interface(Some(session.trim()).filter(|s| !s.is_empty()), &m.nics);
    m
}

fn v4_text(i: &Iface, nic: Option<&Nic>) -> String {
    let live = nic.and_then(|n| n.v4.first()).map(ToString::to_string);
    match &i.v4 {
        V4::None => "-".into(),
        V4::Dhcp | V4::SyncDhcp => live.map_or_else(|| "dhcp".into(), |l| format!("dhcp ({l})")),
        V4::Static(c) => c.to_string(),
        V4::Custom(_) => "custom".into(),
    }
}

fn v6_text(i: &Iface, nic: Option<&Nic>) -> String {
    let live = nic.and_then(|n| n.v6.first()).map(ToString::to_string);
    match &i.v6 {
        V6::None => "-".into(),
        V6::Slaac => live.map_or_else(|| "slaac".into(), |l| format!("slaac ({l})")),
        V6::Static(c) => c.to_string(),
        V6::Custom(_) => "custom".into(),
    }
}

fn link_text(nic: Option<&Nic>) -> String {
    match nic {
        None => "-".into(),
        Some(n) if !n.link => "no carrier".into(),
        Some(n) if n.up => "up".into(),
        Some(_) => "down".into(),
    }
}

impl Model {
    /// The interface list: what rc.conf configures (VLANs after their parent), then the cards that
    /// exist on the box but are not in rc.conf.
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        let nic = |name: &str| self.nics.iter().find(|n| n.name == name);
        let mut rows: Vec<Row> = self
            .net
            .ifaces
            .iter()
            .map(|i| {
                let n = nic(&i.name);
                Row { name: i.name.clone(), role: i.descr.clone().unwrap_or_default(), v4: v4_text(i, n), v6: v6_text(i, n), link: link_text(n), custom: i.is_custom(), live_only: false }
            })
            .collect();
        for n in self.nics.iter().filter(|n| !self.net.ifaces.iter().any(|i| i.name == n.name)) {
            rows.push(Row {
                name: n.name.clone(),
                role: n.descr.clone().unwrap_or_default(),
                v4: n.v4.first().map_or_else(|| "-".into(), ToString::to_string),
                v6: n.v6.first().map_or_else(|| "-".into(), ToString::to_string),
                link: link_text(Some(n)),
                custom: false,
                live_only: true,
            });
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::sha256_hex;
    use crate::testutil::{sample_transport, SAMPLE_RC};
    use crate::transport::Read;

    /// A router whose reads are slow, counting how many are in flight at once.
    struct Slow {
        now: std::sync::atomic::AtomicUsize,
        most: std::sync::atomic::AtomicUsize,
    }

    impl crate::transport::Transport for Slow {
        fn read(&self, _: Read) -> Result<String, crate::transport::TransportError> {
            use std::sync::atomic::Ordering::SeqCst;
            let n = self.now.fetch_add(1, SeqCst) + 1;
            self.most.fetch_max(n, SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(60));
            self.now.fetch_sub(1, SeqCst);
            Ok(String::new())
        }
        fn apply(&self, _: &str, _: &str, _: Option<u64>) -> Result<crate::transport::ApplyAnswer, crate::transport::TransportError> {
            unreachable!()
        }
        fn confirm(&self, _: &str) -> Result<(), crate::transport::TransportError> {
            unreachable!()
        }
        fn restore(&self) -> Result<(), crate::transport::TransportError> {
            unreachable!()
        }
        fn arp_log(&self, _: bool) -> Result<(), crate::transport::TransportError> {
            unreachable!()
        }
        fn remote(&self) -> bool {
            true
        }
    }

    #[test]
    fn the_reads_run_side_by_side_not_one_after_another() {
        let t = Slow { now: 0.into(), most: 0.into() };
        let start = std::time::Instant::now();
        let _ = load(&t, "router");
        assert!(t.most.load(std::sync::atomic::Ordering::SeqCst) >= 4, "reads overlapped: {}", t.most.load(std::sync::atomic::Ordering::SeqCst));
        assert!(start.elapsed() < std::time::Duration::from_millis(200), "{:?}", start.elapsed());
    }

    fn row<'a>(rows: &'a [Row], name: &str) -> &'a Row {
        rows.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("no {name}: {:?}", rows.iter().map(|r| &r.name).collect::<Vec<_>>()))
    }

    #[test]
    fn load_reads_rc_conf_the_live_system_and_the_session() {
        let t = sample_transport(true);
        let m = load(&t, "router.example");
        assert_eq!(m.rc_sha, sha256_hex(SAMPLE_RC.as_bytes()), "the hash the helper will check");
        assert_eq!(m.session.as_deref(), Some("em1"), "the session comes in on em1's address");
        assert_eq!(m.label, "router.example");
        assert!(m.remote && m.notes.is_empty(), "{:?}", m.notes);
        assert_eq!(m.routes.default4, Some("203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn rows_show_role_v4_v6_and_link_for_every_nic() {
        let m = load(&sample_transport(false), "local");
        let rows = m.rows();
        let wan = row(&rows, "em0");
        assert_eq!((wan.role.as_str(), wan.v4.as_str(), wan.v6.as_str(), wan.link.as_str()), ("WAN", "dhcp (203.0.113.10/24)", "slaac (2001:db8:ff::10/64)", "up"));
        let lan = row(&rows, "em1");
        assert_eq!((lan.role.as_str(), lan.v4.as_str(), lan.v6.as_str()), ("LAN", "192.0.2.1/24", "2001:db8:1::1/64"));
        let down = row(&rows, "em2");
        assert!(down.live_only && down.link == "no carrier" && down.v4 == "-", "{down:?}");
    }

    #[test]
    fn a_custom_line_makes_the_row_custom_and_vlans_follow_their_parent() {
        let m = load(&sample_transport(false), "local");
        let rows = m.rows();
        assert!(row(&rows, "em3").custom);
        assert!(!row(&rows, "em1").custom);
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        let p = names.iter().position(|n| *n == "em1").unwrap();
        assert_eq!(names[p + 1], "em1.10", "{names:?}");
        assert_eq!(row(&rows, "em1.10").role, "IoT");
    }

    #[test]
    fn rc_conf_local_overrides_are_seen() {
        let t = sample_transport(false);
        t.set(Read::RcConfLocal, "ifconfig_em1=\"inet 192.0.2.9/24\"\n");
        let m = load(&t, "local");
        assert_eq!(m.eff.get("ifconfig_em1").unwrap().from, "rc.conf.local");
    }

    #[test]
    fn a_failing_live_read_is_stated_and_what_could_be_read_is_still_there() {
        let t = sample_transport(false);
        t.fail(Read::Ifconfig, "ifconfig failed: boom");
        let m = load(&t, "local");
        assert!(m.notes.iter().any(|n| n.contains("boom")), "{:?}", m.notes);
        assert!(m.rows().iter().any(|r| r.name == "em0"), "rc.conf is still shown");
        assert_eq!(row(&m.rows(), "em0").link, "-", "no live data, no link claim");
    }

    #[test]
    fn the_arp_log_state_is_read_and_a_helper_that_does_not_know_it_costs_nothing() {
        let t = sample_transport(false);
        t.set(Read::ArpLog, "net.link.ether.inet.log_arp_movements: 0\nnet.link.ether.inet.log_arp_permanent_modify: 0\nnet.link.ether.inet.log_arp_wrong_iface: 0\n");
        assert_eq!(load(&t, "local").arp_log, Some(false));
        t.fail(Read::ArpLog, "usage: vbsd-net-admin");
        let m = load(&t, "local");
        assert_eq!(m.arp_log, None);
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn an_unreadable_rc_conf_is_stated_and_nothing_is_shown_as_configured() {
        let t = sample_transport(false);
        t.fail(Read::RcConf, "cannot read /etc/rc.conf: denied");
        let m = load(&t, "local");
        assert!(!m.rc_ok && m.notes.iter().any(|n| n.contains("denied")), "{:?}", m.notes);
    }
    #[test]
    fn cards_are_detected_with_their_hardware_and_a_proposal_is_made() {
        let t = sample_transport(false);
        t.set(Read::Hardware, "hw em0 pci1 Intel(R) PRO/1000\nhw em1 pci1 Intel(R) PRO/1000\n");
        let m = load(&t, "local");
        let em0 = m.detected.iter().find(|d| d.name == "em0").unwrap();
        assert!(em0.default_route && em0.hardware.as_deref() == Some("Intel(R) PRO/1000"), "{em0:?}");
        let p = crate::nics::propose(&m.detected);
        assert_eq!(p[0].role, crate::nics::Role::Wan);
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn a_helper_that_cannot_tell_the_hardware_costs_no_note_and_names_decide() {
        let t = sample_transport(false);
        t.fail(Read::Hardware, "usage: vbsd-net-admin");
        let m = load(&t, "local");
        assert!(m.notes.is_empty(), "{:?}", m.notes);
        assert!(m.detected.iter().filter(|d| !d.name.contains('.')).all(|d| d.kind == crate::nics::Kind::Physical), "{:?}", m.detected);
        assert!(m.detected.iter().filter(|d| d.name.contains('.')).all(|d| d.kind == crate::nics::Kind::Virtual), "a VLAN is never a card");
        let t = sample_transport(false);
        let m = load(&t, "local");
        assert!(!m.detected.is_empty(), "an empty answer means the same");
    }

    #[test]
    fn dhcp_cards_are_known_from_rc_conf() {
        let t = sample_transport(false);
        let m = load(&t, "local");
        let dhcp = |n: &str| m.detected.iter().find(|d| d.name == n).is_some_and(|d| d.dhcp);
        assert!(dhcp("em0") && !dhcp("em1"), "em0 is DHCP in the sample rc.conf, em1 is static");
    }

}
