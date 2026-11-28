//! Address types: MAC addresses, IPv4 networks, and DNS-label names.

use serde::{Serialize, Serializer};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// A MAC address. Displays as lower-case `aa:bb:cc:00:00:01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl FromStr for Mac {
    type Err = String;

    /// Accepts `:` or `-` between groups and one or two hex digits per group.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || format!("{text:?} is not a MAC address (six pairs of hex digits like aa:bb:cc:00:00:01)");
        let groups: Vec<&str> = text.split([':', '-']).collect();
        if groups.len() != 6 {
            return Err(bad());
        }
        let mut out = [0u8; 6];
        for (slot, g) in out.iter_mut().zip(&groups) {
            if g.is_empty() || g.len() > 2 || !g.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(bad());
            }
            *slot = u8::from_str_radix(g, 16).map_err(|_| bad())?;
        }
        Ok(Mac(out))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.0.iter().map(|byte| format!("{byte:02x}")).collect();
        write!(f, "{}", parts.join(":"))
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

/// An IPv4 network such as `192.0.2.0/24` (the address may be any host in it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Cidr {
    fn mask(self) -> u32 {
        if self.len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.len))
        }
    }

    #[must_use]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.addr) & self.mask()
    }

    #[must_use]
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & self.mask())
    }

    #[must_use]
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !self.mask())
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || format!("{text:?} is not a network like 192.0.2.0/24");
        let (addr, len) = text.split_once('/').ok_or_else(bad)?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| bad())?;
        let len: u8 = len.parse().map_err(|_| bad())?;
        if len > 32 {
            return Err(bad());
        }
        Ok(Cidr { addr, len })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// A DNS label: 1 to 63 characters, lower-case letters, digits and `-`, not starting or ending with `-`.
#[must_use]
pub fn valid_label(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 63
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// A device name typed by a person: trimmed and lower-cased, or a plain-words reason it is refused.
///
/// # Errors
/// A sentence telling the person what to change.
pub fn name_from_input(text: &str) -> Result<String, String> {
    let name = text.trim().to_ascii_lowercase();
    if name.is_empty() {
        return Err("type a name".into());
    }
    if name.chars().any(char::is_whitespace) {
        return Err("a name is one word: no spaces".into());
    }
    if name.contains('.') {
        return Err("a name has no dots: the domain is added for you".into());
    }
    if name.len() > 63 {
        return Err("a name can be at most 63 characters".into());
    }
    if !valid_label(&name) {
        return Err("use only letters, digits and - (not at the start or the end)".into());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn mac_parses_colon_dash_and_short_forms() {
        for text in ["aa:bb:cc:00:00:01", "AA-BB-CC-00-00-01", "aa:bb:cc:0:0:1", "Aa:bB:cC:00:0:01"] {
            let mac: Mac = text.parse().unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(mac.to_string(), "aa:bb:cc:00:00:01", "{text}");
        }
    }

    #[test]
    fn mac_refuses_five_groups_and_non_hex() {
        for text in ["aa:bb:cc:00:00", "aa:bb:cc:00:00:01:02", "aa:bb:cc:00:00:zz", "", "aabbcc000001", "aaa:bb:cc:00:00:01"] {
            assert!(text.parse::<Mac>().is_err(), "{text} should be refused");
        }
    }

    #[test]
    fn mac_orders_and_serializes_as_text() {
        let a: Mac = "aa:bb:cc:00:00:01".parse().unwrap();
        let b: Mac = "aa:bb:cc:00:00:02".parse().unwrap();
        assert!(a < b);
        assert_eq!(serde_json::to_string(&a).unwrap(), "\"aa:bb:cc:00:00:01\"");
    }

    #[test]
    fn cidr_contains_network_and_broadcast_edges() {
        let c: Cidr = "192.0.2.0/24".parse().unwrap();
        assert!(c.contains(Ipv4Addr::new(192, 0, 2, 0)));
        assert!(c.contains(Ipv4Addr::new(192, 0, 2, 255)));
        assert!(!c.contains(Ipv4Addr::new(198, 51, 100, 1)));
        assert_eq!(c.network(), Ipv4Addr::new(192, 0, 2, 0));
        assert_eq!(c.broadcast(), Ipv4Addr::new(192, 0, 2, 255));
        let odd: Cidr = "192.0.2.77/26".parse().unwrap();
        assert_eq!(odd.network(), Ipv4Addr::new(192, 0, 2, 64));
        assert_eq!(odd.broadcast(), Ipv4Addr::new(192, 0, 2, 127));
    }

    #[test]
    fn cidr_refuses_bad_text() {
        for text in ["192.0.2.0", "192.0.2.0/33", "192.0.2/24", "x/24", "192.0.2.0/"] {
            assert!(text.parse::<Cidr>().is_err(), "{text}");
        }
    }

    #[test]
    fn names_are_lowercased_and_bad_ones_refused() {
        assert_eq!(name_from_input("  Printer ").unwrap(), "printer");
        for bad in ["my printer", "a_b", "-x", "x-", "", "   ", "a.b", &"a".repeat(64)] {
            let e = name_from_input(bad).expect_err(bad);
            assert!(!e.is_empty(), "{bad} needs a sentence");
        }
        assert!(name_from_input(&"a".repeat(63)).is_ok());
        assert!(valid_label("lab-1") && !valid_label("Lab") && !valid_label(""));
    }
}
