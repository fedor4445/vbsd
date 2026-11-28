//! Local DNS names behind one small interface, so any DNS server can be a backend.

use std::fmt;
use std::net::Ipv4Addr;

/// One local name: `printer.lan -> 192.0.2.20`. Only IPv4 (A records) are handled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameEntry {
    /// The full name, for example `printer.lan`.
    pub name: String,
    pub ip: Ipv4Addr,
}

/// Keep the names under `domain` (`printer.lan` for `lan`). Rewrites for other names, such as an
/// ad-blocking `ads.example.com`, belong to the DNS server, not to the devices list.
#[must_use]
pub fn local(list: Vec<NameEntry>, domain: &str) -> Vec<NameEntry> {
    let suffix = format!(".{}", domain.trim_matches('.'));
    list.into_iter().filter(|n| n.name.ends_with(&suffix)).collect()
}

/// Why a names backend could not do what was asked. The text never holds a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamesError {
    Unreachable(String),
    AuthRefused,
    Other(String),
}

impl fmt::Display for NamesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NamesError::Unreachable(why) => write!(f, "cannot reach the names server: {why}"),
            NamesError::AuthRefused => f.write_str("the names server did not accept the login (check the user and the password file)"),
            NamesError::Other(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for NamesError {}

/// Where local names live. `none` and `adguard` exist today; another DNS server is another
/// implementation of this trait and changes nothing else.
pub trait Names {
    fn kind(&self) -> &'static str;

    /// # Errors
    /// [`NamesError`] if the backend cannot be asked.
    fn list(&self) -> Result<Vec<NameEntry>, NamesError>;

    /// Add an entry (a no-op if the identical entry exists).
    ///
    /// # Errors
    /// [`NamesError`] if the backend refuses or cannot be reached.
    fn add(&self, entry: &NameEntry) -> Result<(), NamesError>;

    /// Delete an entry (a no-op if it does not exist).
    ///
    /// # Errors
    /// [`NamesError`] if the backend refuses or cannot be reached.
    fn delete(&self, entry: &NameEntry) -> Result<(), NamesError>;

    /// Replace `old` by `new`; an error if `old` does not exist.
    ///
    /// # Errors
    /// [`NamesError`] if `old` is missing, or the backend refuses or cannot be reached.
    fn replace(&self, old: &NameEntry, new: &NameEntry) -> Result<(), NamesError>;
}

impl<T: Names + ?Sized> Names for std::sync::Arc<T> {
    fn kind(&self) -> &'static str {
        (**self).kind()
    }

    fn list(&self) -> Result<Vec<NameEntry>, NamesError> {
        (**self).list()
    }

    fn add(&self, entry: &NameEntry) -> Result<(), NamesError> {
        (**self).add(entry)
    }

    fn delete(&self, entry: &NameEntry) -> Result<(), NamesError> {
        (**self).delete(entry)
    }

    fn replace(&self, old: &NameEntry, new: &NameEntry) -> Result<(), NamesError> {
        (**self).replace(old, new)
    }
}

/// Stands in for a backend that could not be set up (a missing setting, say): it keeps the kind the
/// config asked for and fails every call with the reason, so a job stops at the names step with a
/// clear message instead of quietly skipping the DNS records.
pub struct BrokenNames {
    pub kind: &'static str,
    pub why: String,
}

impl Names for BrokenNames {
    fn kind(&self) -> &'static str {
        self.kind
    }

    fn list(&self) -> Result<Vec<NameEntry>, NamesError> {
        Err(NamesError::Other(self.why.clone()))
    }

    fn add(&self, _: &NameEntry) -> Result<(), NamesError> {
        Err(NamesError::Other(self.why.clone()))
    }

    fn delete(&self, _: &NameEntry) -> Result<(), NamesError> {
        Err(NamesError::Other(self.why.clone()))
    }

    fn replace(&self, _: &NameEntry, _: &NameEntry) -> Result<(), NamesError> {
        Err(NamesError::Other(self.why.clone()))
    }
}

/// No DNS records at all: the wizards simply skip their DNS line.
pub struct NoNames;

impl Names for NoNames {
    fn kind(&self) -> &'static str {
        "none"
    }

    fn list(&self) -> Result<Vec<NameEntry>, NamesError> {
        Ok(Vec::new())
    }

    fn add(&self, _: &NameEntry) -> Result<(), NamesError> {
        Ok(())
    }

    fn delete(&self, _: &NameEntry) -> Result<(), NamesError> {
        Ok(())
    }

    fn replace(&self, _: &NameEntry, _: &NameEntry) -> Result<(), NamesError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_lists_nothing_and_changes_nothing() {
        let n = NoNames;
        let e = NameEntry { name: "printer.lan".into(), ip: "192.0.2.20".parse().unwrap() };
        assert_eq!(n.kind(), "none");
        assert!(n.list().unwrap().is_empty());
        n.add(&e).unwrap();
        n.replace(&e, &e).unwrap();
        n.delete(&e).unwrap();
        assert!(n.list().unwrap().is_empty());
    }

    #[test]
    fn a_broken_backend_fails_every_call_with_its_reason_and_keeps_its_kind() {
        let b = BrokenNames { kind: "adguard", why: "names = \"adguard\" needs adguard_url in the config".into() };
        let e = NameEntry { name: "printer.lan".into(), ip: "192.0.2.20".parse().unwrap() };
        assert_eq!(b.kind(), "adguard", "the wizards must not silently skip the DNS step");
        for result in [b.list().map(|_| ()), b.add(&e), b.delete(&e), b.replace(&e, &e)] {
            assert_eq!(result, Err(NamesError::Other("names = \"adguard\" needs adguard_url in the config".into())));
        }
    }

    #[test]
    fn errors_are_sentences_and_never_hold_a_password() {
        let e = NamesError::AuthRefused;
        assert!(e.to_string().contains("login"), "{e}");
        assert!(NamesError::Unreachable("connection refused".into()).to_string().contains("connection refused"));
    }
}
