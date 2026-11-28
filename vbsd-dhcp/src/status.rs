//! `vbsd-dhcp --status`: one line for scripts and prompts.

use crate::model::{usage, Model};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub readable: bool,
    pub subnets: usize,
    pub leases: usize,
    pub full_pools: usize,
    pub problems: usize,
}

#[must_use]
pub fn summarize(m: &Model, problems: usize) -> Summary {
    let list = m.subnets.as_deref().unwrap_or(&[]);
    Summary {
        readable: m.fatal.is_none() && m.subnets.is_ok(),
        subnets: list.len(),
        leases: m.leases.len(),
        full_pools: list.iter().filter(|s| usage(s, &m.leases).percent() >= 90).count(),
        problems,
    }
}

#[must_use]
pub fn line(s: &Summary) -> String {
    format!("vbsd-dhcp: {} subnets, {} leases, {} pools nearly full, {} problems", s.subnets, s.leases, s.full_pools, s.problems)
}

#[must_use]
pub fn json(s: &Summary) -> String {
    format!("{{\"subnets\":{},\"leases\":{},\"full_pools\":{},\"problems\":{}}}", s.subnets, s.leases, s.full_pools, s.problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{app_with, MAIN_DONE};

    #[test]
    fn the_line_and_the_json_carry_the_same_numbers() {
        let a = app_with(MAIN_DONE, Some(&crate::subnets::render(&[crate::subnets::Subnet4::new(1, "192.0.2.0/24")])));
        let s = summarize(&a.model, 2);
        assert_eq!(line(&s), "vbsd-dhcp: 1 subnets, 0 leases, 0 pools nearly full, 2 problems");
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["subnets"].as_u64(), v["problems"].as_u64()), (Some(1), Some(2)));
        assert!(s.readable);
    }

    #[test]
    fn unreadable_means_not_readable() {
        let a = app_with("{ \"Dhcp4\": { \"shared-networks\": [ { \"name\": \"x\" } ], \"subnet4\": [ ] } }", None);
        assert!(!summarize(&a.model, 0).readable);
    }
}
