//! `vbsd-devices --status`: the same numbers as the screen, in one line or as JSON, so tmux or a shell
//! prompt can show them without opening the TUI.

use crate::model::Model;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub seen: usize,
    pub reserved: usize,
    pub problems: usize,
    /// False when neither Kea's config nor the network gave anything.
    pub readable: bool,
    pub names: String,
}

#[must_use]
pub fn summarize(m: &Model) -> Summary {
    Summary {
        seen: m.devices.len(),
        reserved: m.devices.iter().filter(|d| d.in_reservations).count(),
        problems: m.problems.len(),
        readable: m.conf.is_some() || !m.devices.is_empty(),
        names: m.names_kind.clone(),
    }
}

/// `vbsd-devices: 14 seen, 6 reserved, 2 problems`
#[must_use]
pub fn line(s: &Summary) -> String {
    format!("{}: {} seen, {} reserved, {} problem{}", crate::TOOL, s.seen, s.reserved, s.problems, if s.problems == 1 { "" } else { "s" })
}

#[must_use]
pub fn json(s: &Summary) -> String {
    serde_json::json!({"seen": s.seen, "reserved": s.reserved, "problems": s.problems, "names": s.names, "readable": s.readable}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::sample_parts;

    #[test]
    fn the_summary_counts_devices_reserved_and_problems() {
        let (_, model) = sample_parts("status-count");
        let s = summarize(&model);
        assert_eq!((s.seen, s.reserved, s.problems), (3, 1, 0));
        assert!(s.readable);
    }

    #[test]
    fn the_line_has_the_agreed_shape() {
        let s = Summary { seen: 14, reserved: 6, problems: 2, readable: true, names: "adguard".into() };
        assert_eq!(line(&s), "vbsd-devices: 14 seen, 6 reserved, 2 problems");
        let one = Summary { seen: 1, reserved: 1, problems: 1, readable: true, names: "none".into() };
        assert_eq!(line(&one), "vbsd-devices: 1 seen, 1 reserved, 1 problem");
    }

    #[test]
    fn the_json_has_the_same_numbers() {
        let s = Summary { seen: 14, reserved: 6, problems: 2, readable: true, names: "adguard".into() };
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["seen"].as_u64(), v["reserved"].as_u64(), v["problems"].as_u64()), (Some(14), Some(6), Some(2)));
        assert_eq!((v["names"].as_str(), v["readable"].as_bool()), (Some("adguard"), Some(true)));
    }

    #[test]
    fn nothing_readable_is_flagged() {
        let (_, mut model) = sample_parts("status-none");
        model.conf = None;
        model.devices.clear();
        assert!(!summarize(&model).readable);
    }
}
