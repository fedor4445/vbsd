//! `vbsd-dns --status`: one line for scripts and prompts.

use crate::model::Model;

#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub readable: bool,
    pub running: bool,
    pub names: usize,
    pub blocked: usize,
    pub upstreams: usize,
    pub problems: usize,
}

#[must_use]
pub fn summarize(m: &Model, problems: usize) -> Summary {
    let c = m.conf.as_ref().ok();
    Summary {
        readable: m.fatal.is_none() && c.is_some(),
        running: m.status.is_ok(),
        names: c.map_or(0, |c| c.records.len()),
        blocked: c.map_or(0, |c| c.blocked.len()),
        upstreams: c.map_or(0, |c| c.forwards.len()),
        problems,
    }
}

#[must_use]
pub fn line(s: &Summary) -> String {
    format!("vbsd-dns: {}, {} names, {} blocked, {} upstreams, {} problems", if s.running { "running" } else { "NOT answering" }, s.names, s.blocked, s.upstreams, s.problems)
}

#[must_use]
pub fn json(s: &Summary) -> String {
    format!("{{\"running\":{},\"names\":{},\"blocked\":{},\"upstreams\":{},\"problems\":{}}}", s.running, s.names, s.blocked, s.upstreams, s.problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconf::{render, DnsConf, Record};
    use crate::model;
    use crate::testutil::FakeExec;
    use crate::transport::HelperClient;

    #[test]
    fn the_line_and_the_json_carry_the_same_numbers() {
        let h = HelperClient::new(FakeExec::default(), "r", "dnsadmin").unwrap();
        let c = DnsConf { records: vec![Record::Host { name: "a.example".into(), addr: "192.0.2.1".into(), ptr: false }], blocked: vec!["b.example".into()], ..DnsConf::default() };
        h.exec.answer("show-conf", 0, &render(&c).unwrap(), "");
        h.exec.answer("status", 0, "== status\nversion: 1\n== stats\n", "");
        let s = summarize(&model::load(&h), 2);
        assert_eq!(line(&s), "vbsd-dns: running, 1 names, 1 blocked, 0 upstreams, 2 problems");
        let v: serde_json::Value = serde_json::from_str(&json(&s)).unwrap();
        assert_eq!((v["running"].as_bool(), v["names"].as_u64(), v["problems"].as_u64()), (Some(true), Some(1), Some(2)));
    }

    #[test]
    fn a_resolver_that_does_not_answer_is_said_plainly_and_unreadable_settings_are_flagged() {
        let h = HelperClient::new(FakeExec::default(), "r", "dnsadmin").unwrap();
        h.exec.answer("status", 1, "", "vbsd-dns-admin: no");
        let s = summarize(&model::load(&h), 0);
        assert!(!s.running && s.readable);
        assert!(line(&s).contains("NOT answering"));
        let h = HelperClient::new(FakeExec::default(), "r", "dnsadmin").unwrap();
        h.exec.answer("show-conf", 255, "", "ssh: Connection refused");
        assert!(!summarize(&model::load(&h), 0).readable);
    }
}
