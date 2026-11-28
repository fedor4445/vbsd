//! Address types: IPv4 and IPv6 with a prefix length.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// A MAC address, shown as `aa:bb:cc:00:00:01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl FromStr for Mac {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.trim().split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(format!("{s:?} is not a MAC address like aa:bb:cc:00:00:01"));
        }
        let mut out = [0u8; 6];
        for (slot, part) in out.iter_mut().zip(&parts) {
            *slot = u8::from_str_radix(part, 16).map_err(|_| format!("{s:?} is not a MAC address like aa:bb:cc:00:00:01"))?;
        }
        Ok(Mac(out))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3], b[4], b[5])
    }
}

/// An IPv4 address with its prefix length (1 to 32), written `192.0.2.1/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Cidr {
    /// # Errors
    /// A sentence saying what is wrong with the text.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (a, p) = s.trim().split_once('/').ok_or_else(|| format!("{s:?} needs a prefix length, like 192.0.2.1/24"))?;
        let addr: Ipv4Addr = a.parse().map_err(|_| format!("{a:?} is not an IPv4 address like 192.0.2.1"))?;
        let prefix: u8 = p.parse().map_err(|_| format!("{p:?} is not a prefix length"))?;
        if !(1..=32).contains(&prefix) {
            return Err(format!("the prefix length must be 1 to 32, not {prefix}"));
        }
        Ok(Ipv4Cidr { addr, prefix })
    }

    /// # Errors
    /// A sentence when the address is bad or the mask has a hole in it.
    pub fn from_netmask(addr: &str, mask: &str) -> Result<Self, String> {
        let addr: Ipv4Addr = addr.parse().map_err(|_| format!("{addr:?} is not an IPv4 address"))?;
        let m: Ipv4Addr = mask.parse().map_err(|_| format!("{mask:?} is not a netmask like 255.255.255.0"))?;
        let bits = u32::from(m);
        if bits.leading_ones() + bits.trailing_zeros() != 32 || bits == 0 {
            return Err(format!("{mask} is not a valid netmask"));
        }
        let prefix = u8::try_from(bits.leading_ones()).map_err(|_| "bad netmask".to_string())?;
        Ok(Ipv4Cidr { addr, prefix })
    }

    fn mask(self) -> u32 {
        u32::MAX << (32 - u32::from(self.prefix))
    }

    #[must_use]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.addr) & self.mask()
    }

    #[must_use]
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & self.mask())
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// An IPv6 default gateway: an address, with the interface it is reached through when it is
/// link-local (`fe80::1%em0`, the usual way to write one in rc.conf).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gw6 {
    pub addr: Ipv6Addr,
    pub zone: Option<String>,
}

impl Gw6 {
    fn link_local(&self) -> bool {
        self.addr.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80)
    }

    /// A gateway the person typed or the tool is about to write: a link-local one must name its
    /// interface, and a global one must not.
    ///
    /// # Errors
    /// A sentence saying what is wrong.
    pub fn parse_new(s: &str) -> Result<Self, String> {
        let g: Gw6 = s.trim().parse()?;
        match (&g.zone, g.link_local()) {
            (None, true) => Err(format!("{s:?} is a link-local address: write the interface after it, like {}%em0", g.addr)),
            (Some(_), false) => Err(format!("{s:?}: only a link-local gateway (fe80::...) carries an interface after the %")),
            _ => Ok(g),
        }
    }
}

impl FromStr for Gw6 {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} is not an IPv6 address like 2001:db8::fe");
        let (a, zone) = match s.split_once('%') {
            Some((a, z)) => (a, Some(z)),
            None => (s, None),
        };
        let addr: Ipv6Addr = a.parse().map_err(|_| bad())?;
        let zone = match zone {
            Some(z) if !z.is_empty() && z.len() <= 16 && z.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') => Some(z.to_string()),
            Some(_) => return Err(bad()),
            None => None,
        };
        Ok(Gw6 { addr, zone })
    }
}

impl fmt::Display for Gw6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.zone {
            Some(z) => write!(f, "{}%{z}", self.addr),
            None => write!(f, "{}", self.addr),
        }
    }
}

/// An IPv6 address with its prefix length (1 to 128). Always shown lower case and compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    pub addr: Ipv6Addr,
    pub prefix: u8,
}

impl Ipv6Cidr {
    /// # Errors
    /// A sentence saying what is wrong (a zone id, a link-local or loopback address, a bad prefix).
    pub fn parse(s: &str) -> Result<Self, String> {
        let (a, p) = s.trim().split_once('/').ok_or_else(|| format!("{s:?} needs a prefix length, like 2001:db8::1/64"))?;
        Self::parse_prefixlen(a, p)
    }

    /// # Errors
    /// As [`Ipv6Cidr::parse`].
    pub fn parse_prefixlen(addr: &str, prefix: &str) -> Result<Self, String> {
        if addr.contains('%') {
            return Err(format!("{addr:?} carries a zone id (%...); a static address has none"));
        }
        let a: Ipv6Addr = addr.parse().map_err(|_| format!("{addr:?} is not an IPv6 address like 2001:db8::1"))?;
        let prefix: u8 = prefix.parse().map_err(|_| format!("{prefix:?} is not a prefix length"))?;
        if !(1..=128).contains(&prefix) {
            return Err(format!("the prefix length must be 1 to 128, not {prefix}"));
        }
        if a.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80) {
            return Err(format!("{a} is a link-local address; every interface has one already, a static address must be a global one"));
        }
        if a.is_loopback() || a.is_unspecified() {
            return Err(format!("{a} cannot be set on an interface"));
        }
        Ok(Ipv6Cidr { addr: a, prefix })
    }

    fn mask(self) -> u128 {
        u128::MAX << (128 - u32::from(self.prefix))
    }

    #[must_use]
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        u128::from(ip) & self.mask() == u128::from(self.addr) & self.mask()
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gateway_keeps_its_zone_and_a_link_local_one_needs_it() {
        let g: Gw6 = "fe80::1%em0".parse().unwrap();
        assert_eq!(g.to_string(), "fe80::1%em0");
        assert!(Gw6::parse_new("fe80::1%em0").is_ok());
        assert!(Gw6::parse_new("2001:db8::fe").is_ok());
        let e = Gw6::parse_new("fe80::1").unwrap_err();
        assert!(e.contains('%'), "a link-local gateway must name its interface: {e}");
        assert!(Gw6::parse_new("2001:db8::1%em0").is_err(), "a global gateway has no zone");
        assert!(Gw6::parse_new("fe80::1%not a name").is_err());
        assert!(Gw6::parse_new("fe80::1%").is_err());
        assert!("fe80::1".parse::<Gw6>().is_ok(), "an old zoneless value still reads");
    }

    #[test]
    fn v4_cidr_and_netmask_forms_are_the_same_value() {
        let a = Ipv4Cidr::parse("192.0.2.1/24").unwrap();
        let b = Ipv4Cidr::from_netmask("192.0.2.1", "255.255.255.0").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "192.0.2.1/24");
        assert!(a.contains("192.0.2.77".parse().unwrap()));
        assert!(!a.contains("192.0.3.1".parse().unwrap()));
        assert_eq!(a.network().to_string(), "192.0.2.0");
    }

    #[test]
    fn v4_bad_forms_are_refused_with_a_sentence() {
        for bad in ["192.0.2.1", "192.0.2.1/0", "192.0.2.1/33", "192.0.2.256/24", "x/24", ""] {
            assert!(Ipv4Cidr::parse(bad).is_err(), "{bad}");
        }
        assert!(Ipv4Cidr::from_netmask("192.0.2.1", "255.0.255.0").is_err(), "a mask with a hole");
    }

    #[test]
    fn v6_is_normalised_to_lower_case_and_compressed() {
        let a = Ipv6Cidr::parse("2001:DB8:0:0:0:0:0:1/64").unwrap();
        assert_eq!(a.to_string(), "2001:db8::1/64");
        assert_eq!(Ipv6Cidr::parse_prefixlen("2001:db8::1", "64").unwrap(), Ipv6Cidr::parse("2001:db8::1/64").unwrap());
        assert!(a.contains("2001:db8::77".parse().unwrap()));
        assert!(!a.contains("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn v6_128_is_allowed_and_zero_is_not() {
        assert!(Ipv6Cidr::parse("2001:db8::1/128").is_ok());
        assert!(Ipv6Cidr::parse("2001:db8::1/0").is_err());
        assert!(Ipv6Cidr::parse("2001:db8::1/129").is_err());
    }

    #[test]
    fn v6_link_local_and_zone_ids_are_refused_as_static_addresses() {
        let e = Ipv6Cidr::parse("fe80::1/64").unwrap_err();
        assert!(e.contains("link-local"), "{e}");
        let e = Ipv6Cidr::parse("2001:db8::1%em0/64").unwrap_err();
        assert!(e.contains("zone"), "{e}");
        assert!(Ipv6Cidr::parse("::1/128").is_err(), "loopback is not an interface address to set");
    }
}
