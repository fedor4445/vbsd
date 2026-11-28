//! `vbsd-ids --status`: one line (or JSON) for scripts and for the installer's health view.

use crate::source::{AlertSource, Range};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Is a Suricata process running? `None` when this machine cannot say (reading over ssh).
    pub running: Option<bool>,
    /// Alerts logged today, or why they could not be read.
    pub alerts: Result<usize, String>,
}

#[must_use]
pub fn summarize(source: &dyn AlertSource, running: Option<bool>) -> Summary {
    Summary { running, alerts: source.load(Range::Today).map(|l| l.alerts.len()).map_err(|e| e.to_string()) }
}

#[must_use]
pub fn line(s: &Summary) -> String {
    let run = match s.running {
        Some(true) => "suricata running",
        Some(false) => "suricata NOT running",
        None => "suricata state unknown (read over ssh)",
    };
    match &s.alerts {
        Ok(n) => format!("vbsd-ids: {run}, {n} alerts today"),
        Err(e) => format!("vbsd-ids: {run}, alerts not readable ({})", e.lines().next().unwrap_or("")),
    }
}

#[must_use]
pub fn json(s: &Summary) -> String {
    serde_json::json!({
        "running": s.running,
        "alerts_today": s.alerts.as_ref().ok(),
        "error": s.alerts.as_ref().err(),
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{Loaded, SourceError};

    const BARE: &str = r#"{"timestamp":"2026-01-02T03:04:05.000000-0500","event_type":"alert","src_ip":"192.0.2.1","dest_ip":"203.0.113.2","alert":{"signature":"SURICATA Ethertype unknown"}}"#;

    struct Fake(Result<usize, String>);

    impl AlertSource for Fake {
        fn load(&self, r: Range) -> Result<Loaded, SourceError> {
            assert_eq!(r, Range::Today, "only today's alerts are counted");
            match &self.0 {
                Ok(n) => Ok(Loaded { alerts: (0..*n).map(|_| crate::alert::parse_line(BARE).unwrap()).collect(), ..Loaded::default() }),
                Err(e) => Err(SourceError::Ssh(e.clone())),
            }
        }
    }

    #[test]
    fn the_line_and_the_json_carry_the_same_facts() {
        let s = summarize(&Fake(Ok(3)), Some(true));
        assert_eq!(line(&s), "vbsd-ids: suricata running, 3 alerts today");
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["running"].as_bool(), v["alerts_today"].as_u64(), v["error"].is_null()), (Some(true), Some(3), true));
    }

    #[test]
    fn a_stopped_suricata_and_unreadable_alerts_are_said_plainly() {
        let s = summarize(&Fake(Err("sudo: a password is required\nmore".into())), Some(false));
        assert_eq!(line(&s), "vbsd-ids: suricata NOT running, alerts not readable (sudo: a password is required)");
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["running"].as_bool(), v["alerts_today"].is_null(), v["error"].as_str().is_some()), (Some(false), true, true));
    }

    #[test]
    fn reading_over_ssh_does_not_pretend_to_know_whether_suricata_runs() {
        let s = summarize(&Fake(Ok(0)), None);
        assert!(line(&s).contains("state unknown") && json(&s).contains("\"running\":null"));
    }
}
