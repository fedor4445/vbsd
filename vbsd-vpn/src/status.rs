//! `vbsd-vpn --status`: one line (or JSON) for scripts and other tools.

use crate::model::Model;

/// A handshake counts as recent when it is newer than this (WireGuard re-keys every two minutes
/// while traffic flows).
pub const RECENT: u64 = 180;

/// What `--status` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The configs could be read.
    pub readable: bool,
    pub interfaces: usize,
    pub up: usize,
    pub peers: usize,
    pub enabled: usize,
    /// Peers with a handshake in the last three minutes.
    pub recent: usize,
    pub notes: Vec<String>,
    /// A rollback guard that is waiting for a confirmation, or never finished.
    pub guard: Option<crate::guard::View>,
}

#[must_use]
pub fn summarize(m: &Model, now: u64) -> Summary {
    let (enabled, peers) = m.peer_count();
    let recent = m.ifaces.iter().flat_map(crate::model::Iface::peers).filter(|p| p.live.as_ref().and_then(|l| l.handshake).is_some_and(|h| now.saturating_sub(h) <= RECENT)).count();
    Summary { readable: m.conf_ok, interfaces: m.ifaces.len(), up: m.ifaces.iter().filter(|i| i.up()).count(), peers, enabled, recent, notes: m.notes.clone(), guard: m.guard }
}

/// The one line.
#[must_use]
pub fn line(s: &Summary) -> String {
    let plural = |n: usize, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    let guard = match s.guard {
        Some(crate::guard::View::Waiting { left }) => format!(", rollback guard waiting ({left} s left)"),
        Some(crate::guard::View::Overdue) => ", a rollback guard did not finish".to_string(),
        None => String::new(),
    };
    format!(
        "vbsd-vpn: {} ({} up), {} ({} enabled), {} with a handshake in the last 3 min{guard}",
        plural(s.interfaces, "interface"),
        s.up,
        plural(s.peers, "peer"),
        s.enabled,
        s.recent
    )
}

/// The same numbers as JSON.
#[must_use]
pub fn json(s: &Summary) -> String {
    serde_json::json!({
        "interfaces": s.interfaces,
        "interfaces_up": s.up,
        "peers": s.peers,
        "peers_enabled": s.enabled,
        "peers_recent_handshake": s.recent,
        "notes": s.notes,
        "guard": match s.guard {
            Some(crate::guard::View::Waiting { left }) => serde_json::json!({"state": "waiting", "left": left}),
            Some(crate::guard::View::Overdue) => serde_json::json!({"state": "overdue"}),
            None => serde_json::Value::Null,
        },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::load;
    use crate::testutil::{sample_transport, FakeTransport};
    use crate::transport::Read;

    #[test]
    fn the_line_counts_interfaces_peers_and_recent_handshakes() {
        let m = load(&sample_transport(false), "local");
        let s = summarize(&m, 1000);
        assert_eq!((s.interfaces, s.up, s.peers, s.enabled, s.recent), (3, 2, 2, 1, 1));
        assert_eq!(line(&s), "vbsd-vpn: 3 interfaces (2 up), 2 peers (1 enabled), 1 with a handshake in the last 3 min");
        let old = summarize(&m, 5000);
        assert_eq!(old.recent, 0, "a handshake from long ago is not recent");
    }

    #[test]
    fn one_of_each_is_singular() {
        let t = FakeTransport::new(false);
        t.set(Read::VpnConf, "@@ wg0 sha256=0000000000000000000000000000000000000000000000000000000000000000 start_if=ours\n# vbsd-vpn: managed by vbsd-vpn; edit it with that tool, hand edits make it read-only there\n[Interface]\nPrivateKey = (hidden)\nListenPort = 51820\n");
        let s = summarize(&load(&t, "local"), 1);
        assert_eq!(line(&s), "vbsd-vpn: 1 interface (0 up), 0 peers (0 enabled), 0 with a handshake in the last 3 min");
    }

    #[test]
    fn the_json_carries_the_same_numbers_and_the_notes() {
        let t = sample_transport(false);
        t.fail(Read::Wg, "boom");
        let s = summarize(&load(&t, "local"), 1000);
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["interfaces"].as_u64(), v["peers"].as_u64(), v["interfaces_up"].as_u64()), (Some(2), Some(2), Some(0)));
        assert!(v["notes"][0].as_str().unwrap().contains("boom"));
    }

    #[test]
    fn nothing_readable_is_flagged() {
        let t = FakeTransport::new(false);
        t.fail(Read::VpnConf, "no sudo");
        assert!(!summarize(&load(&t, "local"), 1).readable);
    }

    #[test]
    fn a_waiting_or_unfinished_guard_is_in_the_line_and_the_json() {
        let t = sample_transport(false);
        t.set(Read::Guard, "waiting 1794749707 42\n");
        let s = summarize(&load(&t, "local"), 1000);
        assert!(line(&s).ends_with(", rollback guard waiting (42 s left)"), "{}", line(&s));
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["guard"]["state"].as_str(), v["guard"]["left"].as_u64()), (Some("waiting"), Some(42)));
        t.set(Read::Guard, "overdue 1794749707\n");
        assert!(line(&summarize(&load(&t, "local"), 1000)).ends_with(", a rollback guard did not finish"));
        t.set(Read::Guard, "none\n");
        let s = summarize(&load(&t, "local"), 1000);
        assert!(!line(&s).contains("guard") && json(&s).contains("\"guard\":null"));
        t.fail(Read::Guard, "sudo: a password is required");
        assert!(!line(&summarize(&load(&t, "local"), 1000)).contains("guard"), "an old sudoers file is not an error");
    }
}
