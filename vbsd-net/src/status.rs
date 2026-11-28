//! `vbsd-net --status`: one line (or JSON) for scripts and other tools.

use crate::model::Model;

/// What `--status` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Something could be read (rc.conf or the live interfaces).
    pub readable: bool,
    pub interfaces: usize,
    pub up: usize,
    /// The interface whose role is WAN, and its link.
    pub wan: Option<(String, String)>,
    pub forward4: bool,
    pub forward6: bool,
    pub notes: Vec<String>,
    /// A rollback guard that is waiting for a confirmation, or never finished.
    pub guard: Option<crate::guard::View>,
}

#[must_use]
pub fn summarize(m: &Model) -> Summary {
    let rows = m.rows();
    Summary {
        readable: m.rc_ok || !m.nics.is_empty(),
        interfaces: rows.len(),
        up: rows.iter().filter(|r| r.link == "up").count(),
        wan: rows.iter().find(|r| r.role.eq_ignore_ascii_case("wan")).map(|r| (r.name.clone(), r.link.clone())),
        forward4: m.net.forward4,
        forward6: m.net.forward6,
        notes: m.notes.clone(),
        guard: m.guard,
    }
}

/// The one line.
#[must_use]
pub fn line(s: &Summary) -> String {
    let wan = s.wan.as_ref().map_or_else(|| "no wan role".to_string(), |(name, link)| format!("wan {name} {link}"));
    let forwarding = match (s.forward4, s.forward6) {
        (true, true) => "forwarding ipv4+ipv6",
        (true, false) => "forwarding ipv4",
        (false, true) => "forwarding ipv6",
        (false, false) => "forwarding off",
    };
    let guard = match s.guard {
        Some(crate::guard::View::Waiting { left }) => format!(", rollback guard waiting ({left} s left)"),
        Some(crate::guard::View::Overdue) => ", a rollback guard did not finish".to_string(),
        None => String::new(),
    };
    format!("vbsd-net: {} interfaces, {} up, {wan}, {forwarding}{guard}", s.interfaces, s.up)
}

/// The same numbers as JSON.
#[must_use]
pub fn json(s: &Summary) -> String {
    serde_json::json!({
        "interfaces": s.interfaces,
        "up": s.up,
        "wan": s.wan.as_ref().map(|(name, link)| serde_json::json!({"interface": name, "link": link})),
        "forward4": s.forward4,
        "forward6": s.forward6,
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
    fn the_summary_counts_interfaces_links_wan_and_forwarding() {
        let t = sample_transport(false);
        let s = summarize(&load(&t, "local"));
        assert!(s.readable);
        assert_eq!((s.interfaces, s.up), (5, 4), "em0, em1, em1.10 and em3 are up; em2 has no carrier");
        assert_eq!(s.wan, Some(("em0".to_string(), "up".to_string())));
        assert!(!s.forward4 && !s.forward6);
    }

    #[test]
    fn the_line_is_one_line_of_words() {
        let s = summarize(&load(&sample_transport(false), "local"));
        assert_eq!(line(&s), "vbsd-net: 5 interfaces, 4 up, wan em0 up, forwarding off");
        let t = sample_transport(false);
        t.set(Read::RcConf, "ifconfig_em0=\"DHCP\"\nifconfig_em0_descr=\"wan\"\ngateway_enable=\"YES\"\nipv6_gateway_enable=\"NO\"\n");
        t.set(Read::Ifconfig, "");
        let s = summarize(&load(&t, "local"));
        assert_eq!(line(&s), "vbsd-net: 1 interfaces, 0 up, wan em0 -, forwarding ipv4");
        let t = sample_transport(false);
        t.set(Read::RcConf, "ifconfig_em0=\"DHCP\"\ngateway_enable=\"YES\"\nipv6_gateway_enable=\"YES\"\n");
        assert_eq!(line(&summarize(&load(&t, "local"))), "vbsd-net: 5 interfaces, 4 up, no wan role, forwarding ipv4+ipv6");
    }

    #[test]
    fn json_has_the_same_numbers() {
        let s = summarize(&load(&sample_transport(false), "local"));
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!(v["interfaces"], 5);
        assert_eq!(v["up"], 4);
        assert_eq!(v["wan"]["interface"], "em0");
        assert_eq!(v["wan"]["link"], "up");
        assert_eq!(v["forward4"], false);
        assert!(v["notes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn nothing_readable_is_reported_as_such() {
        let t = sample_transport(false);
        t.fail(Read::RcConf, "cannot read rc.conf: denied");
        t.fail(Read::Ifconfig, "ifconfig failed: x");
        let s = summarize(&load(&t, "local"));
        assert!(!s.readable);
        assert!(s.notes.iter().any(|n| n.contains("denied")));
        let t = sample_transport(false);
        t.fail(Read::RcConf, "denied");
        assert!(summarize(&load(&t, "local")).readable, "the live interfaces alone are something");
    }

    #[test]
    fn a_waiting_or_unfinished_guard_is_in_the_line_and_the_json() {
        let t = sample_transport(false);
        t.set(Read::Guard, "waiting 1794749707 42\n");
        let s = summarize(&load(&t, "local"));
        assert_eq!(line(&s), "vbsd-net: 5 interfaces, 4 up, wan em0 up, forwarding off, rollback guard waiting (42 s left)");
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
