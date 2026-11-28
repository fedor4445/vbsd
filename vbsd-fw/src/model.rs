//! Everything the screens show, read from the router in one go.

use crate::change::sha256_hex;
use crate::edit::Live;
use crate::live::{parse_ifconfig, session_interface, to_live, Nic};
use crate::pffile::{parse, BlockName, PfFile};
use crate::rules::{canonical, Rule};
use crate::transport::{Read, Transport, TransportError};

/// One rule in the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub block: BlockName,
    /// Position in its block (0-based).
    pub index: usize,
    pub rule: Rule,
}

#[derive(Debug, Clone)]
pub struct Model {
    pub label: String,
    pub remote: bool,
    pub pf_text: String,
    /// pf.conf could be read (a missing file reads as empty).
    pub pf_ok: bool,
    pub sha: String,
    pub file: PfFile,
    pub nics: Vec<Nic>,
    /// What each interface is, with the card hardware and the default route (read-only facts).
    pub detected: Vec<crate::nics::Detected>,
    pub live: Live,
    pub session: Option<String>,
    /// The tool runs inside an ssh session at all (even one whose address is on no listed card, such
    /// as a link-local or tunnel address): then a change always gets the rollback guard.
    pub in_ssh: bool,
    /// `pfctl -sr`, as loaded now.
    pub rules_text: String,
    /// `pfctl -si`.
    pub info_text: String,
    pub notes: Vec<String>,
    /// A rollback guard that is waiting (or never finished), when the helper says so.
    pub guard: Option<crate::guard::View>,
}

impl Default for Model {
    fn default() -> Self {
        Model {
            label: String::new(),
            remote: false,
            pf_text: String::new(),
            pf_ok: false,
            sha: sha256_hex(b""),
            file: parse("", &canonical),
            nics: Vec::new(),
            detected: Vec::new(),
            live: Live::default(),
            session: None,
            in_ssh: false,
            rules_text: String::new(),
            info_text: String::new(),
            notes: Vec::new(),
            guard: None,
        }
    }
}

impl Model {
    /// Every rule in the blocks that can be read, in file order of the blocks.
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for block in BlockName::ALL {
            if let crate::pffile::BlockState::Present(lines) = self.file.block(block) {
                for (index, line) in lines.iter().enumerate() {
                    if let Some(rule) = Rule::from_line(line) {
                        out.push(Row { block, index, rule });
                    }
                }
            }
        }
        out
    }

    /// pf is enabled at boot.
    #[must_use]
    pub fn pf_boot(&self) -> bool {
        self.live.pf_boot_enabled
    }

    /// The loaded rules say pf is running (`pfctl -si` says "Enabled").
    #[must_use]
    pub fn pf_running(&self) -> bool {
        self.info_text.contains("Status: Enabled")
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
    let (pf, rules, info, enable, ifconfig, session, routes, hardware, guard) = std::thread::scope(|s| {
        let spawn = |what| s.spawn(move || t.read(what));
        let handles = [Read::PfConf, Read::PfRules, Read::PfInfo, Read::PfEnable, Read::Ifconfig, Read::Session, Read::Routes, Read::Hardware, Read::Guard].map(spawn);
        let [pf, rules, info, enable, ifconfig, session, routes, hardware, guard] = handles.map(|h| h.join().unwrap_or_else(|_| Err(TransportError::Io("the read stopped unexpectedly".into()))));
        (pf, rules, info, enable, ifconfig, session, routes, hardware, guard)
    });
    // Optional: an older helper, or the old sudoers file, does not know the verb.
    m.guard = guard.ok().and_then(|t| crate::guard::parse_view(&t));
    match pf {
        Ok(text) => {
            m.sha = sha256_hex(text.as_bytes());
            m.file = parse(&text, &canonical);
            m.pf_text = text;
            m.pf_ok = true;
        }
        Err(e) => note(&mut m, "pf.conf", &e),
    }
    if let Some(p) = m.file.problem() {
        m.notes.push(format!("pf.conf: {p}; nothing can be edited until it is fixed by hand"));
    }
    match rules {
        Ok(text) => m.rules_text = text,
        Err(e) => m.notes.push(format!("cannot read the loaded rules (is pf loaded?): {e}")),
    }
    match info {
        Ok(text) => m.info_text = text,
        Err(e) => note(&mut m, "pf's status", &e),
    }
    let mut ifconfig_text = String::new();
    match ifconfig {
        Ok(text) => {
            m.nics = parse_ifconfig(&text);
            ifconfig_text = text;
        }
        Err(e) => note(&mut m, "the interfaces", &e),
    }
    // The routes and the hardware text are optional: an older helper does not know them (no note),
    // and then the default route is unknown and the names decide what is a card.
    let hardware = hardware.ok().filter(|h| !h.trim().is_empty());
    m.detected = crate::nics::detect(&ifconfig_text, hardware.as_deref(), &routes.unwrap_or_default(), &[]);
    let boot = enable.is_ok_and(|t| t.trim().eq_ignore_ascii_case("yes"));
    m.live = to_live(&m.nics, boot);
    let session = session.unwrap_or_default();
    m.in_ssh = !session.trim().is_empty();
    m.live.session_ip = session.split_whitespace().next().and_then(|a| a.parse().ok());
    m.session = session_interface(Some(session.trim()).filter(|s| !s.is_empty()), &m.nics);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pffile::BlockState;
    use crate::testutil::{sample_transport, SAMPLE_PF};

    /// A router whose reads are slow, counting how many are in flight at once.
    struct Slow {
        now: std::sync::atomic::AtomicUsize,
        most: std::sync::atomic::AtomicUsize,
    }

    impl Transport for Slow {
        fn read(&self, _: Read) -> Result<String, TransportError> {
            use std::sync::atomic::Ordering::SeqCst;
            let n = self.now.fetch_add(1, SeqCst) + 1;
            self.most.fetch_max(n, SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(60));
            self.now.fetch_sub(1, SeqCst);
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
        fn reset_states(&self) -> Result<(), TransportError> {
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
        assert!(t.most.load(std::sync::atomic::Ordering::SeqCst) >= 5, "reads overlapped: {}", t.most.load(std::sync::atomic::Ordering::SeqCst));
        assert!(start.elapsed() < std::time::Duration::from_millis(200), "{:?}", start.elapsed());
    }

    #[test]
    fn the_sample_router_loads_into_rows_session_and_status() {
        let m = load(&sample_transport(false), "local");
        assert!(m.pf_ok && m.notes.is_empty(), "{:?}", m.notes);
        assert_eq!(m.sha, sha256_hex(SAMPLE_PF.as_bytes()));
        let rows = m.rows();
        assert_eq!(rows.len(), 5);
        assert_eq!((rows[0].block, rows[0].index), (BlockName::Nat, 0));
        assert_eq!((rows[1].block, rows[1].index), (BlockName::Rdr, 0));
        assert_eq!((rows[4].block, rows[4].index), (BlockName::Filter, 2));
        assert_eq!(m.session.as_deref(), Some("em1"));
        assert!(m.pf_boot() && m.pf_running());
        assert!(m.live.ifaces.iter().any(|i| i.name == "em0" && i.has_v4 && i.has_v6));
        assert!(!m.remote && load(&sample_transport(true), "r").remote);
    }

    #[test]
    fn a_missing_pf_conf_reads_as_empty_with_blocks_not_placed() {
        let t = sample_transport(false);
        t.set(Read::PfConf, "");
        let m = load(&t, "local");
        assert!(m.pf_ok);
        assert!(m.rows().is_empty());
        for b in BlockName::ALL {
            assert_eq!(m.file.block(b), &BlockState::Missing);
        }
        assert_eq!(m.sha, sha256_hex(b""));
    }

    #[test]
    fn a_source_that_fails_is_stated_and_the_rest_is_still_read() {
        let t = sample_transport(false);
        t.fail(Read::PfRules, "pfctl: /dev/pf: No such file");
        t.fail(Read::Ifconfig, "boom");
        let m = load(&t, "local");
        assert!(m.pf_ok && m.rows().len() == 5);
        assert!(m.notes.iter().any(|n| n.contains("loaded rules") && n.contains("No such file")), "{:?}", m.notes);
        assert!(m.notes.iter().any(|n| n.contains("interfaces") && n.contains("boom")), "{:?}", m.notes);
        let t = sample_transport(false);
        t.fail(Read::PfConf, "permission denied");
        let m = load(&t, "local");
        assert!(!m.pf_ok && m.notes.iter().any(|n| n.contains("pf.conf") && n.contains("permission denied")));
    }

    #[test]
    fn broken_markers_are_a_note_and_pf_not_at_boot_is_read() {
        let t = sample_transport(false);
        t.set(Read::PfConf, "# vbsd-fw begin nat\n");
        t.set(Read::PfEnable, "NO\n");
        let m = load(&t, "local");
        assert!(m.notes.iter().any(|n| n.contains("never closed")), "{:?}", m.notes);
        assert!(!m.pf_boot());
    }

    #[test]
    fn cards_are_detected_from_the_interfaces_the_routes_and_the_hardware() {
        let t = sample_transport(false);
        t.set(Read::Ifconfig, "em0: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tinet 203.0.113.10 netmask 0xffffff00\n\tstatus: active\nem1: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00\n\tstatus: active\n");
        t.set(Read::Routes, "Internet:\nDestination Gateway Flags Netif Expire\ndefault 203.0.113.1 UGS em0\n");
        t.set(Read::Hardware, "hw em0 pci1 Intel(R) PRO/1000\nhw em1 pci1 Intel(R) PRO/1000\n");
        let m = load(&t, "local");
        let p = crate::nics::propose(&m.detected);
        assert_eq!((p[0].name.as_str(), p[0].role, p[1].role), ("em0", crate::nics::Role::Wan, crate::nics::Role::Lan), "{p:?}");
        assert!(m.notes.is_empty(), "{:?}", m.notes);
        t.fail(Read::Hardware, "usage");
        t.fail(Read::Routes, "usage");
        let m = load(&t, "local");
        assert!(m.notes.is_empty(), "older helpers cost no note: {:?}", m.notes);
        assert!(!m.detected.is_empty());
    }
}
