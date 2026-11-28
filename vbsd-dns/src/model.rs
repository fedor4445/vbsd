//! What the screens show: the settings file, the system's own forwarders, the resolver's state and
//! the machine's addresses, all read through the helper. Parsing only; nothing here changes anything.

use crate::change::sha256_hex;
use crate::dnsconf::{self, DnsConf};
use crate::transport::{Helper, Read};

/// One address on one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    pub iface: String,
    pub addr: String,
    pub prefix: u8,
}

impl Addr {
    #[must_use]
    pub fn is_v6(&self) -> bool {
        self.addr.contains(':')
    }

    /// An IPv6 address other than loopback and link-local: one clients elsewhere can use.
    #[must_use]
    pub fn is_global_v6(&self) -> bool {
        self.is_v6() && self.addr != "::1" && !self.addr.to_ascii_lowercase().starts_with("fe80:")
    }

    /// The network this address sits in, as `NETWORK/BITS` (host bits cleared).
    #[must_use]
    pub fn network(&self) -> Option<String> {
        use std::net::IpAddr;
        match self.addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => {
                let bits = u32::from(self.prefix.min(32));
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                Some(format!("{}/{}", std::net::Ipv4Addr::from(u32::from(a) & mask), bits))
            }
            IpAddr::V6(a) => {
                let bits = u32::from(self.prefix.min(128));
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                Some(format!("{}/{}", std::net::Ipv6Addr::from(u128::from(a) & mask), bits))
            }
        }
    }
}

/// The addresses in `ifconfig -a` output. Link-local and zone-qualified ones are left out: nobody
/// listens on those on purpose. Loopback is kept.
#[must_use]
pub fn parse_ifconfig(text: &str) -> Vec<Addr> {
    let mut out = Vec::new();
    let mut iface = String::new();
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            if let Some((name, _)) = line.split_once(':') {
                iface = name.to_string();
            }
            continue;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["inet", addr, "netmask", mask, ..] => {
                if let Some(bits) = mask.strip_prefix("0x").and_then(|m| u32::from_str_radix(m, 16).ok()) {
                    out.push(Addr { iface: iface.clone(), addr: (*addr).to_string(), prefix: u8::try_from(bits.count_ones()).unwrap_or(32) });
                }
            }
            ["inet6", addr, "prefixlen", p, ..] if !addr.starts_with("fe80") && !addr.contains('%') => {
                if let Ok(prefix) = p.parse() {
                    out.push(Addr { iface: iface.clone(), addr: (*addr).to_string(), prefix });
                }
            }
            _ => {}
        }
    }
    out
}

/// The resolver's state as `status` printed it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Status {
    pub version: Option<String>,
    pub queries: Option<u64>,
    pub cache_hits: Option<u64>,
    pub cache_misses: Option<u64>,
    pub uptime_secs: Option<f64>,
}

impl Status {
    /// Share of queries answered from the cache, in percent.
    #[must_use]
    pub fn hit_rate(&self) -> Option<f64> {
        let (h, m) = (self.cache_hits?, self.cache_misses?);
        let total = h + m;
        #[allow(clippy::cast_precision_loss)]
        (total > 0).then(|| h as f64 * 100.0 / total as f64)
    }
}

#[must_use]
pub fn parse_status(text: &str) -> Status {
    let mut s = Status::default();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("version: ") {
            s.version = Some(v.trim().to_string());
        } else if let Some((k, v)) = line.split_once('=') {
            match k {
                "total.num.queries" => s.queries = v.parse().ok(),
                "total.num.cachehits" => s.cache_hits = v.parse().ok(),
                "total.num.cachemiss" => s.cache_misses = v.parse().ok(),
                "time.up" => s.uptime_secs = v.parse().ok(),
                _ => {}
            }
        }
    }
    s
}

/// What the system itself configures that vbsd-dns does not own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct System {
    /// Addresses the system's forwarder file sends everything to.
    pub forwarders: Vec<String>,
    /// Whether that file forwards "." (everything).
    pub claims_everything: bool,
    /// Other `*.conf` files in the drop-in folder, including ours.
    pub other_files: Vec<String>,
}

#[must_use]
pub fn parse_system(text: &str) -> System {
    let mut sys = System::default();
    let mut part = "";
    let mut zone_all = false;
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("== ") {
            part = if h == "forward.conf" { "forward" } else { "files" };
            continue;
        }
        let t = line.trim();
        match part {
            "forward" => {
                if let Some(v) = t.strip_prefix("name:") {
                    zone_all = v.trim().trim_matches('"') == ".";
                    sys.claims_everything |= zone_all;
                } else if let Some(v) = t.strip_prefix("forward-addr:") {
                    if zone_all {
                        sys.forwarders.push(v.trim().to_string());
                    }
                }
            }
            "files" if !t.is_empty() => sys.other_files.push(t.to_string()),
            _ => {}
        }
    }
    sys
}

/// Everything read for the screens. A failed read is kept as its sentence, so the screen can say
/// what is missing instead of showing nothing.
#[derive(Debug, Clone)]
pub struct Model {
    /// The settings file, read; an error when the file was edited by hand.
    pub conf: Result<DnsConf, String>,
    /// The file's text as read (empty when there is none) and its SHA-256.
    pub raw: String,
    pub sha: String,
    pub system: Result<System, String>,
    pub status: Result<Status, String>,
    pub addrs: Vec<Addr>,
    /// Set when the settings file itself could not be read at all (no settings can be changed).
    pub fatal: Option<String>,
}

#[must_use]
pub fn load(h: &dyn Helper) -> Model {
    let (conf, raw, fatal) = match h.read(Read::Conf) {
        Ok(text) if text.is_empty() => (Ok(DnsConf::default()), text, None),
        Ok(text) => (dnsconf::parse(&text), text, None),
        Err(e) => (Err(e.clone()), String::new(), Some(e)),
    };
    Model {
        conf,
        sha: sha256_hex(raw.as_bytes()),
        raw,
        system: h.read(Read::System).map(|t| parse_system(&t)),
        status: h.read(Read::Status).map(|t| parse_status(&t)),
        addrs: h.read(Read::Ifconfig).map(|t| parse_ifconfig(&t)).unwrap_or_default(),
        fatal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconf::render;
    use crate::testutil::FakeExec;
    use crate::transport::HelperClient;

    const IFCONFIG: &str = "\
em0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\toptions=4e507bb<RXCSUM,TXCSUM>
\tether 52:54:00:aa:bb:cc
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 fe80::5054:ff:feaa:bbcc%em0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8:1::1 prefixlen 64
\tstatus: active
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
";

    #[test]
    fn ifconfig_addresses_skip_link_local_and_keep_the_interface() {
        let a = parse_ifconfig(IFCONFIG);
        let list: Vec<String> = a.iter().map(|x| format!("{} {}/{}", x.iface, x.addr, x.prefix)).collect();
        assert_eq!(list, ["em0 192.0.2.1/24", "em0 2001:db8:1::1/64", "lo0 127.0.0.1/8", "lo0 ::1/128"]);
    }

    #[test]
    fn networks_are_the_address_with_the_host_bits_cleared() {
        let a = |addr: &str, prefix| Addr { iface: "x".into(), addr: addr.into(), prefix };
        assert_eq!(a("192.0.2.77", 24).network().unwrap(), "192.0.2.0/24");
        assert_eq!(a("198.51.100.130", 25).network().unwrap(), "198.51.100.128/25");
        assert_eq!(a("2001:db8:1::5", 64).network().unwrap(), "2001:db8:1::/64");
        assert_eq!(a("192.0.2.1", 0).network().unwrap(), "0.0.0.0/0");
        assert_eq!(a("::1", 128).network().unwrap(), "::1/128");
    }

    #[test]
    fn status_keeps_only_the_known_numbers() {
        let s = parse_status("== status\nversion: 1.25.1\nverbosity: 1\n== stats\ntotal.num.queries=10\ntotal.num.cachehits=6\ntotal.num.cachemiss=4\ntime.up=61.5\n");
        assert_eq!((s.version.as_deref(), s.queries, s.cache_hits, s.cache_misses, s.uptime_secs), (Some("1.25.1"), Some(10), Some(6), Some(4), Some(61.5)));
        assert!((s.hit_rate().unwrap() - 60.0).abs() < 1e-9);
        assert_eq!(Status::default().hit_rate(), None);
        assert_eq!(parse_status("== status\nversion: 1\n== stats\ntotal.num.cachehits=0\ntotal.num.cachemiss=0\n").hit_rate(), None);
    }

    #[test]
    fn the_system_part_tells_whether_everything_is_already_forwarded() {
        let s = parse_system("== forward.conf\nforward-zone:\n\tname: \".\"\n\tforward-addr: 192.0.2.53\n== other files\nvbsd-dns.conf\nmine.conf\n");
        assert!(s.claims_everything);
        assert_eq!(s.forwarders, ["192.0.2.53"]);
        assert_eq!(s.other_files, ["vbsd-dns.conf", "mine.conf"]);
        let s = parse_system("== forward.conf\nforward-zone:\n\tname: \"corp.example.\"\n\tforward-addr: 192.0.2.53\n== other files\n");
        assert!(!s.claims_everything && s.forwarders.is_empty());
        assert_eq!(parse_system("== forward.conf\n\n== other files\n\n"), System::default());
    }

    fn client() -> HelperClient<FakeExec> {
        HelperClient::new(FakeExec::default(), "router.example", "dnsadmin").unwrap()
    }

    #[test]
    fn load_reads_everything_and_hashes_the_file_as_read() {
        let h = client();
        let text = render(&DnsConf { blocked: vec!["ads.example".into()], ..DnsConf::default() }).unwrap();
        h.exec.answer("show-conf", 0, &text, "");
        h.exec.answer("show-system", 0, "== forward.conf\n== other files\n", "");
        h.exec.answer("status", 0, "== status\nversion: 1.25.1\n== stats\n", "");
        h.exec.answer("show-ifconfig", 0, IFCONFIG, "");
        let m = load(&h);
        assert_eq!(m.conf.unwrap().blocked, ["ads.example"]);
        assert_eq!(m.sha, sha256_hex(text.as_bytes()));
        assert!(m.fatal.is_none() && m.status.is_ok() && !m.addrs.is_empty());
    }

    #[test]
    fn no_file_means_empty_settings_with_the_hash_of_nothing() {
        let h = client();
        let m = load(&h);
        assert_eq!(m.conf.unwrap(), DnsConf::default());
        assert_eq!(m.sha, sha256_hex(b""));
    }

    #[test]
    fn a_hand_edited_file_is_an_error_not_empty_settings() {
        let h = client();
        h.exec.answer("show-conf", 0, "server:\n\tprefetch: yes\n", "");
        let m = load(&h);
        assert!(m.conf.unwrap_err().contains("did not write"));
        assert!(m.fatal.is_none());
    }

    #[test]
    fn a_failed_read_is_kept_as_a_sentence() {
        let h = client();
        h.exec.answer("show-conf", 255, "", "ssh: connect to host x port 22: Connection refused");
        h.exec.answer("status", 1, "", "vbsd-dns-admin: the resolver's control channel said: no");
        let m = load(&h);
        assert!(m.fatal.as_deref().unwrap().contains("cannot reach"));
        assert!(m.status.unwrap_err().contains("control channel"));
    }
}
