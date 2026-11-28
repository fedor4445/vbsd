//! `vbsd-fw --status`: one line (or JSON) for scripts and other tools.

use crate::model::Model;
use crate::pffile::{BlockName, BlockState};

/// What `--status` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// pf.conf could be read.
    pub readable: bool,
    pub pf_running: bool,
    pub pf_boot: bool,
    /// Rules per block; `None` when the block is not placed or cannot be read.
    pub nat: Option<usize>,
    pub forwards: Option<usize>,
    pub filter: Option<usize>,
    pub notes: Vec<String>,
    /// A rollback guard that is waiting for a confirmation, or never finished.
    pub guard: Option<crate::guard::View>,
}

#[must_use]
pub fn summarize(m: &Model) -> Summary {
    let count = |b: BlockName| match m.file.block(b) {
        BlockState::Present(l) => Some(l.len()),
        _ => None,
    };
    Summary { readable: m.pf_ok, pf_running: m.pf_running(), pf_boot: m.pf_boot(), nat: count(BlockName::Nat), forwards: count(BlockName::Rdr), filter: count(BlockName::Filter), notes: m.notes.clone(), guard: m.guard }
}

/// The one line.
#[must_use]
pub fn line(s: &Summary) -> String {
    let pf = match (s.pf_running, s.pf_boot) {
        (true, true) => "pf running, enabled at boot",
        (true, false) => "pf running, not enabled at boot",
        (false, true) => "pf not running, enabled at boot",
        (false, false) => "pf not running, not enabled at boot",
    };
    let n = |label: &str, v: Option<usize>| v.map_or_else(|| format!("{label} not editable"), |c| format!("{label} {c}"));
    let guard = match s.guard {
        Some(crate::guard::View::Waiting { left }) => format!(", rollback guard waiting ({left} s left)"),
        Some(crate::guard::View::Overdue) => ", a rollback guard did not finish".to_string(),
        None => String::new(),
    };
    format!("vbsd-fw: {pf}, {}, {}, {}{guard}", n("nat", s.nat), n("forwards", s.forwards), n("filter rules", s.filter))
}

/// The same numbers as JSON.
#[must_use]
pub fn json(s: &Summary) -> String {
    serde_json::json!({
        "pf_running": s.pf_running,
        "pf_enabled_at_boot": s.pf_boot,
        "nat": s.nat,
        "forwards": s.forwards,
        "filter": s.filter,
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
    use crate::testutil::sample_transport;
    use crate::transport::Read;

    #[test]
    fn the_summary_counts_rules_and_reads_pf_state() {
        let s = summarize(&load(&sample_transport(false), "local"));
        assert!(s.readable && s.pf_running && s.pf_boot);
        assert_eq!((s.nat, s.forwards, s.filter), (Some(1), Some(1), Some(3)));
    }

    #[test]
    fn the_line_is_one_line_of_words() {
        assert_eq!(line(&summarize(&load(&sample_transport(false), "local"))), "vbsd-fw: pf running, enabled at boot, nat 1, forwards 1, filter rules 3");
        let t = sample_transport(false);
        t.set(Read::PfConf, "pass all\n");
        t.set(Read::PfEnable, "NO\n");
        t.set(Read::PfInfo, "Status: Disabled\n");
        assert_eq!(line(&summarize(&load(&t, "local"))), "vbsd-fw: pf not running, not enabled at boot, nat not editable, forwards not editable, filter rules not editable");
    }

    #[test]
    fn json_has_the_same_numbers() {
        let s = summarize(&load(&sample_transport(false), "local"));
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["nat"].as_u64(), v["forwards"].as_u64(), v["filter"].as_u64()), (Some(1), Some(1), Some(3)));
        assert_eq!(v["pf_running"], true);
        assert!(v["notes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn an_unreadable_pf_conf_is_reported_as_such() {
        let t = sample_transport(false);
        t.fail(Read::PfConf, "permission denied");
        let s = summarize(&load(&t, "local"));
        assert!(!s.readable);
        assert!(s.notes.iter().any(|n| n.contains("denied")));
    }

    #[test]
    fn a_waiting_or_unfinished_guard_is_in_the_line_and_the_json() {
        let t = sample_transport(false);
        t.set(Read::Guard, "waiting 1794749707 42\n");
        let s = summarize(&load(&t, "local"));
        assert!(line(&s).ends_with(", rollback guard waiting (42 s left)"), "{}", line(&s));
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["guard"]["state"].as_str(), v["guard"]["left"].as_u64()), (Some("waiting"), Some(42)));
        t.set(Read::Guard, "overdue 1794749707\n");
        assert!(line(&summarize(&load(&t, "local"))).ends_with(", a rollback guard did not finish"));
        t.set(Read::Guard, "none\n");
        let s = summarize(&load(&t, "local"));
        assert!(!line(&s).contains("guard") && json(&s).contains("\"guard\":null"));
        t.fail(Read::Guard, "sudo: a password is required");
        assert!(!line(&summarize(&load(&t, "local"))).contains("guard"), "an old sudoers file is not an error");
    }
}
