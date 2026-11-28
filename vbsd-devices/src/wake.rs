//! Wake-on-LAN: the magic packet, and the rules for where it may go. The packet is six bytes of 0xFF and
//! then the device's MAC address sixteen times, sent in a UDP datagram to the broadcast address of the
//! device's own network (port 9). Where it goes is decided here from Kea's subnet and the router's own
//! addresses, never from what the caller typed: the caller names a subnet and a device.

use crate::kea_conf::KeaConf;
use crate::net::{Cidr, Mac};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

/// The port a magic packet is sent to (by convention; the card looks at the content).
pub const WAKE_PORT: u16 = 9;

/// The 102 bytes of a magic packet for `mac`.
#[must_use]
pub fn magic_packet(mac: Mac) -> [u8; 102] {
    let mut p = [0xFFu8; 102];
    for (i, b) in p.iter_mut().enumerate().skip(6) {
        *b = mac.0.get((i - 6) % 6).copied().unwrap_or(0);
    }
    p
}

/// The MAC argument of the helper: exactly six lower-case hex pairs with colons, and a single device (not
/// the broadcast address, not a group address, not all zeros).
///
/// # Errors
/// A sentence saying what is wrong.
pub fn parse_target(text: &str) -> Result<Mac, String> {
    let shape = text.len() == 17
        && text.bytes().enumerate().all(|(i, b)| if i % 3 == 2 { b == b':' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) });
    if !shape {
        return Err(format!("{text:?} is not a MAC address written as six lower-case pairs like aa:bb:cc:00:00:01"));
    }
    let mac: Mac = text.parse()?;
    if mac.0.first().is_some_and(|b| b & 1 == 1) {
        return Err(format!("{text} is a group or broadcast address, not a device"));
    }
    if mac.0 == [0; 6] {
        return Err("00:00:00:00:00:00 is not a device".into());
    }
    Ok(mac)
}

/// The IPv4 addresses this machine has, with the interface each is on (from `ifconfig -a`).
#[must_use]
pub fn router_addresses(ifconfig: &str) -> Vec<(Ipv4Addr, String)> {
    let mut out = Vec::new();
    let mut iface = String::new();
    for line in ifconfig.lines() {
        if !line.starts_with(['\t', ' ']) {
            iface = line.split(':').next().unwrap_or_default().to_string();
            continue;
        }
        let mut words = line.split_whitespace();
        if words.next() == Some("inet") {
            if let Some(ip) = words.next().and_then(|a| a.parse().ok()) {
                out.push((ip, iface.clone()));
            }
        }
    }
    out
}

/// Where one wake-up goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub subnet: Cidr,
    /// The router's own address in that subnet: the packet leaves from it, so it leaves on its interface.
    pub source: Ipv4Addr,
    pub iface: String,
    /// The broadcast address of the subnet.
    pub dest: Ipv4Addr,
}

/// Decide where the packet for a device of Kea subnet `subnet_id` goes.
///
/// # Errors
/// A sentence: the subnet is not in Kea's config, has no broadcast address, or this router has no address
/// in it (then there is no interface to send on, and nothing is sent).
pub fn plan(conf: &KeaConf, subnet_id: u32, ifconfig: &str) -> Result<Plan, String> {
    let subnet = conf.subnets.iter().find(|s| s.id == subnet_id).ok_or_else(|| format!("Kea has no subnet {subnet_id}"))?;
    let cidr = subnet.cidr;
    if cidr.len >= 31 {
        return Err(format!("{cidr} has no broadcast address, so a wake-up cannot be sent on it"));
    }
    let (source, iface) = router_addresses(ifconfig)
        .into_iter()
        .find(|(ip, _)| cidr.contains(*ip) && *ip != cidr.network() && *ip != cidr.broadcast())
        .ok_or_else(|| format!("this router has no address in {cidr}, so there is no interface to send on"))?;
    Ok(Plan { subnet: cidr, source, iface, dest: cidr.broadcast() })
}

/// Puts the bytes on the wire (a fake in tests).
pub trait Sender {
    /// # Errors
    /// The error of the socket.
    fn send(&self, from: Ipv4Addr, to: SocketAddrV4, data: &[u8]) -> io::Result<()>;
}

/// A UDP socket bound to the router's own address, with broadcast switched on.
pub struct UdpSender;

impl Sender for UdpSender {
    fn send(&self, from: Ipv4Addr, to: SocketAddrV4, data: &[u8]) -> io::Result<()> {
        let socket = UdpSocket::bind(SocketAddrV4::new(from, 0))?;
        socket.set_broadcast(true)?;
        socket.send_to(data, to)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kea_conf::parse;
    use std::path::Path;

    fn conf(subnets: &str) -> KeaConf {
        let text = format!(r#"{{ "Dhcp4": {{ "subnet4": [ {subnets} ] }} }}"#);
        parse(&text, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap()
    }

    const IFCONFIG: &str = "\
vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 52:54:00:00:00:01
\tinet 192.0.2.50 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 fe80::5054:ff:fe00:1%vtnet0 prefixlen 64 scopeid 0x1
vtnet1.20: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
";

    #[test]
    fn the_packet_is_six_ff_then_the_mac_sixteen_times() {
        let p = magic_packet("aa:bb:cc:01:02:03".parse().unwrap());
        assert_eq!(p.len(), 102);
        assert_eq!(&p[..6], &[0xFF; 6]);
        for n in 0..16 {
            assert_eq!(&p[6 + 6 * n..12 + 6 * n], &[0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03], "copy {n}");
        }
    }

    #[test]
    fn only_a_plain_lower_case_unicast_mac_is_a_target() {
        assert!(parse_target("aa:bb:cc:01:02:03").is_ok());
        assert!(parse_target("00:25:90:aa:bb:01").is_ok());
        for bad in ["AA:BB:CC:01:02:03", "aa-bb-cc-01-02-03", "aa:bb:cc:01:02", "aa:bb:cc:01:02:03:04", "a:b:c:1:2:3", "aa:bb:cc:01:02:0g", "", " aa:bb:cc:01:02:03", "aa:bb:cc:01:02:03\n"] {
            assert!(parse_target(bad).is_err(), "{bad:?}");
        }
        assert!(parse_target("ff:ff:ff:ff:ff:ff").unwrap_err().contains("not a device"));
        assert!(parse_target("01:00:5e:00:00:01").is_err(), "a multicast address");
        assert!(parse_target("00:00:00:00:00:00").is_err());
    }

    #[test]
    fn the_routers_addresses_are_read_with_their_interfaces() {
        let a = router_addresses(IFCONFIG);
        assert_eq!(a, vec![("192.0.2.50".parse().unwrap(), "vtnet0".to_string()), ("198.51.100.1".parse().unwrap(), "vtnet1.20".to_string()), ("127.0.0.1".parse().unwrap(), "lo0".to_string())]);
    }

    #[test]
    fn the_packet_goes_to_the_subnets_broadcast_from_the_routers_own_address_in_it() {
        let c = conf(r#"{ "id": 1, "subnet": "192.0.2.0/24" }, { "id": 20, "subnet": "198.51.100.0/25" }, { "id": 5, "subnet": "203.0.113.0/24" }"#);
        let p = plan(&c, 1, IFCONFIG).unwrap();
        assert_eq!((p.source.to_string(), p.iface.as_str(), p.dest.to_string()), ("192.0.2.50".into(), "vtnet0", "192.0.2.255".into()));
        let p = plan(&c, 20, IFCONFIG).unwrap();
        assert_eq!((p.iface.as_str(), p.dest.to_string()), ("vtnet1.20", "198.51.100.127".into()), "a /25 has its own broadcast address");
    }

    #[test]
    fn nothing_is_sent_when_the_subnet_is_unknown_has_no_broadcast_or_is_not_attached() {
        let c = conf(r#"{ "id": 1, "subnet": "192.0.2.0/24" }, { "id": 2, "subnet": "10.0.0.0/31" }, { "id": 3, "subnet": "10.0.0.5/32" }, { "id": 5, "subnet": "203.0.113.0/24" }"#);
        assert!(plan(&c, 9, IFCONFIG).unwrap_err().contains("no subnet 9"));
        assert!(plan(&c, 2, IFCONFIG).unwrap_err().contains("no broadcast"));
        assert!(plan(&c, 3, IFCONFIG).unwrap_err().contains("no broadcast"));
        assert!(plan(&c, 5, IFCONFIG).unwrap_err().contains("no address in 203.0.113.0/24"), "never out of the default route");
        assert!(plan(&c, 1, "lo0: flags=8049<UP>\n\tinet 127.0.0.1 netmask 0xff000000\n").is_err());
    }

    #[test]
    fn an_address_that_is_the_network_or_broadcast_address_is_not_used_as_the_source() {
        let c = conf(r#"{ "id": 1, "subnet": "192.0.2.0/24" }"#);
        let text = "em0: flags=1<UP>\n\tinet 192.0.2.255 netmask 0xffffff00\nem1: flags=1<UP>\n\tinet 192.0.2.7 netmask 0xffffff00\n";
        assert_eq!(plan(&c, 1, text).unwrap().iface, "em1");
    }
}
