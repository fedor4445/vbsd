//! AdGuard Home as a names backend, through its HTTP API (HTTP Basic login).

use crate::names::{NameEntry, Names, NamesError};
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Standard base64 with padding (for the Basic login header).
pub(crate) fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [chunk.first().copied().unwrap_or(0), chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let at = |shift: u32| char::from(T.get(((n >> shift) & 63) as usize).copied().unwrap_or(b'='));
        out.push(at(18));
        out.push(at(12));
        out.push(if chunk.len() > 1 { at(6) } else { '=' });
        out.push(if chunk.len() > 2 { at(0) } else { '=' });
    }
    out
}

#[derive(Deserialize)]
struct Rewrite {
    domain: String,
    answer: String,
}

/// AdGuard Home's DNS rewrites. Only rewrites whose answer is an IPv4 address are listed or
/// changed; others (CNAMEs and the like) are left alone.
pub struct AdGuard {
    base: String,
    auth: String,
    agent: ureq::Agent,
}

impl AdGuard {
    /// `base` is `http://host:port`.
    #[must_use]
    pub fn new(base: &str, user: &str, pass: &str) -> Self {
        let config = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(5))).http_status_as_error(false).build();
        AdGuard { base: base.trim_end_matches('/').to_string(), auth: format!("Basic {}", base64(format!("{user}:{pass}").as_bytes())), agent: config.into() }
    }

    fn call(&self, method: &str, path: &str, body: Option<String>) -> Result<String, NamesError> {
        let agent = &self.agent;
        let url = format!("{}{path}", self.base);
        let unreachable = |e: ureq::Error| NamesError::Unreachable(e.to_string());
        let mut resp = match (method, body) {
            ("GET", _) => agent.get(&url).header("Authorization", &self.auth).call(),
            ("POST", Some(b)) => agent.post(&url).header("Authorization", &self.auth).header("Content-Type", "application/json").send(b),
            ("PUT", Some(b)) => agent.put(&url).header("Authorization", &self.auth).header("Content-Type", "application/json").send(b),
            _ => return Err(NamesError::Other(format!("internal error: no way to send {method} {path}"))),
        }
        .map_err(unreachable)?;
        let code = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        match code {
            200..=299 => Ok(text),
            401 => Err(NamesError::AuthRefused),
            _ => Err(NamesError::Other(format!("AdGuard answered {code}: {}", text.trim()))),
        }
    }
}

fn payload(e: &NameEntry) -> serde_json::Value {
    serde_json::json!({"domain": e.name, "answer": e.ip.to_string()})
}

impl Names for AdGuard {
    fn kind(&self) -> &'static str {
        "adguard"
    }

    fn list(&self) -> Result<Vec<NameEntry>, NamesError> {
        let text = self.call("GET", "/control/rewrite/list", None)?;
        let all: Vec<Rewrite> = serde_json::from_str(&text).map_err(|e| NamesError::Other(format!("AdGuard's answer could not be understood: {e}")))?;
        Ok(all.into_iter().filter_map(|r| Some(NameEntry { name: r.domain, ip: r.answer.parse::<Ipv4Addr>().ok()? })).collect())
    }

    fn add(&self, e: &NameEntry) -> Result<(), NamesError> {
        // AdGuard itself stores an exact duplicate twice, so look first.
        if self.list()?.contains(e) {
            return Ok(());
        }
        self.call("POST", "/control/rewrite/add", Some(payload(e).to_string())).map(|_| ())
    }

    fn delete(&self, e: &NameEntry) -> Result<(), NamesError> {
        self.call("POST", "/control/rewrite/delete", Some(payload(e).to_string())).map(|_| ())
    }

    fn replace(&self, old: &NameEntry, new: &NameEntry) -> Result<(), NamesError> {
        let body = serde_json::json!({"target": payload(old), "update": payload(new)});
        self.call("PUT", "/control/rewrite/update", Some(body.to_string())).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeAdGuard;

    fn entry(name: &str, ip: &str) -> NameEntry {
        NameEntry { name: name.into(), ip: ip.parse().unwrap() }
    }

    fn client(s: &FakeAdGuard) -> AdGuard {
        AdGuard::new(&s.url, "tester", "scratch-pass-1")
    }

    #[test]
    fn list_add_replace_delete_round_trip() {
        let s = FakeAdGuard::start("tester", "scratch-pass-1");
        let a = client(&s);
        assert_eq!(a.kind(), "adguard");
        assert!(a.list().unwrap().is_empty());
        a.add(&entry("printer.lan", "192.0.2.20")).unwrap();
        assert_eq!(a.list().unwrap(), vec![entry("printer.lan", "192.0.2.20")]);
        a.replace(&entry("printer.lan", "192.0.2.20"), &entry("printer.lan", "192.0.2.30")).unwrap();
        assert_eq!(a.list().unwrap(), vec![entry("printer.lan", "192.0.2.30")]);
        a.delete(&entry("printer.lan", "192.0.2.30")).unwrap();
        assert!(a.list().unwrap().is_empty());
    }

    #[test]
    fn non_ip_rewrites_are_not_listed_and_not_touched() {
        let s = FakeAdGuard::start("tester", "scratch-pass-1");
        s.preload("alias.lan", "printer.lan");
        let a = client(&s);
        a.add(&entry("printer.lan", "192.0.2.20")).unwrap();
        assert_eq!(a.list().unwrap(), vec![entry("printer.lan", "192.0.2.20")]);
        a.delete(&entry("printer.lan", "192.0.2.20")).unwrap();
        assert_eq!(s.state(), vec![("alias.lan".to_string(), "printer.lan".to_string())], "the CNAME must survive");
    }

    #[test]
    fn add_skips_an_identical_existing_entry() {
        let s = FakeAdGuard::start("tester", "scratch-pass-1");
        let a = client(&s);
        a.add(&entry("printer.lan", "192.0.2.20")).unwrap();
        a.add(&entry("printer.lan", "192.0.2.20")).unwrap();
        assert_eq!(s.state().len(), 1, "AdGuard itself would store a duplicate");
    }

    #[test]
    fn delete_of_a_missing_entry_is_a_no_op() {
        let s = FakeAdGuard::start("tester", "scratch-pass-1");
        client(&s).delete(&entry("nope.lan", "192.0.2.99")).unwrap();
    }

    #[test]
    fn replace_uses_put_and_a_missing_target_is_an_error() {
        let s = FakeAdGuard::start("tester", "scratch-pass-1");
        let a = client(&s);
        a.add(&entry("printer.lan", "192.0.2.20")).unwrap();
        a.replace(&entry("printer.lan", "192.0.2.20"), &entry("printer.lan", "192.0.2.21")).unwrap();
        assert!(s.requests().iter().any(|r| r == "PUT /control/rewrite/update"), "{:?}", s.requests());
        let e = a.replace(&entry("nope.lan", "192.0.2.99"), &entry("nope.lan", "192.0.2.98")).unwrap_err().to_string();
        assert!(e.contains("not found"), "{e}");
    }

    #[test]
    fn wrong_password_is_auth_refused_and_not_echoed() {
        let s = FakeAdGuard::start("tester", "scratch-pass-1");
        let a = AdGuard::new(&s.url, "tester", "hunter2-secret");
        let e = a.list().unwrap_err();
        assert!(matches!(e, NamesError::AuthRefused), "{e:?}");
        assert!(!e.to_string().contains("hunter2-secret"));
    }

    #[test]
    fn closed_port_is_unreachable() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let a = AdGuard::new(&format!("http://127.0.0.1:{port}"), "tester", "pw");
        let e = a.list().unwrap_err();
        assert!(matches!(e, NamesError::Unreachable(_)), "{e:?}");
        assert!(!e.to_string().contains("pw)"));
    }

    #[test]
    fn server_error_text_is_passed_on_in_words() {
        let s = FakeAdGuard::start("tester", "scratch-pass-1");
        s.fail_with(500, "database is on fire");
        let e = client(&s).list().unwrap_err().to_string();
        assert!(e.contains("500") && e.contains("database is on fire"), "{e}");
    }
}
