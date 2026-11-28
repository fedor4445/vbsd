//! What the screens show: the Kea config and the files it includes, the subnets, the interfaces Kea
//! listens on, the machine's addresses and the active leases, all read through the helper. Parsing
//! only; nothing here changes anything.

use crate::change::sha256_hex;
use crate::kea_blocks::{self, KeaFile};
use crate::kea_conf;
use crate::leases::{parse_leases, Lease};
use crate::setup::{self, SetupState};
use crate::span;
use crate::subnets::{self, Subnet4};
use crate::transport::{Helper, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// One address on one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    pub iface: String,
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Addr {
    #[must_use]
    pub fn network(&self) -> Option<crate::net::Cidr> {
        (self.prefix <= 32).then(|| {
            let c = crate::net::Cidr { addr: self.addr, len: self.prefix };
            crate::net::Cidr { addr: c.network(), len: c.len }
        })
    }
}

/// The IPv4 addresses in `ifconfig -a` output (loopback left out: nobody serves DHCP there).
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
        if let ["inet", addr, "netmask", mask, ..] = w.as_slice() {
            if let (Ok(addr), Some(bits)) = (addr.parse::<Ipv4Addr>(), mask.strip_prefix("0x").and_then(|m| u32::from_str_radix(m, 16).ok())) {
                if !addr.is_loopback() {
                    out.push(Addr { iface: iface.clone(), addr, prefix: u8::try_from(bits.count_ones()).unwrap_or(32) });
                }
            }
        }
    }
    out
}

/// How full a subnet's pools are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub used: u64,
    pub size: u64,
}

impl Usage {
    /// Percent of the pools that is in use (0 when there are no pools).
    #[must_use]
    pub fn percent(self) -> u64 {
        self.used.saturating_mul(100).checked_div(self.size).unwrap_or(0)
    }
}

/// Addresses in a subnet's pools, and how many of them have an active lease.
#[must_use]
pub fn usage(s: &Subnet4, leases: &[Lease]) -> Usage {
    let size: u64 = s.pools.iter().map(|p| u64::from(u32::from(p.end)).saturating_sub(u64::from(u32::from(p.start))) + 1).sum();
    let used = leases.iter().filter(|l| s.pools.iter().any(|p| u32::from(l.ip) >= u32::from(p.start) && u32::from(l.ip) <= u32::from(p.end))).count() as u64;
    Usage { used, size }
}

/// Everything read for the screens. A failed read is kept as its sentence.
#[derive(Debug, Clone)]
pub struct Model {
    /// The main Kea config as read, and its SHA-256.
    pub main: String,
    pub main_sha: String,
    /// Where the Kea config folder is.
    pub dir: PathBuf,
    pub setup: SetupState,
    /// The subnets: from the tool's file when set up, else read from the main config (read-only).
    pub subnets: Result<Vec<Subnet4>, String>,
    /// The SHA-256 of the tool's subnet file ("" before the setup).
    pub subnets_sha: String,
    /// The text of the tool's subnet file as read.
    pub subnets_text: String,
    pub interfaces: Vec<String>,
    /// Names of the options the config sets for every subnet (`option-data` of the Dhcp4 section).
    pub global_options: Vec<String>,
    /// The IPv4 addresses reserved in each subnet (by id), whatever the reservation is keyed by.
    pub reservations: std::collections::BTreeMap<u32, Vec<Ipv4Addr>>,
    pub addrs: Vec<Addr>,
    pub leases: Vec<Lease>,
    /// Set when the Kea config itself could not be read at all.
    pub fatal: Option<String>,
}

fn dir_of(main_path: &str) -> PathBuf {
    Path::new(main_path).parent().map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

/// The interface names Kea listens on, read from the `interfaces` array alone; `None` when the file
/// has none or it is not a list of names.
#[must_use]
pub fn read_interfaces(main: &str) -> Option<Vec<String>> {
    let (a, b) = span::find(main, &["Dhcp4", "interfaces-config", "interfaces"]).ok()?;
    let v: serde_json::Value = serde_json::from_str(&crate::kea_conf::strip_comments(main.get(a..b)?)).ok()?;
    v.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect()
}

fn empty(fatal: String) -> Model {
    Model {
        main: String::new(),
        main_sha: sha256_hex(b""),
        dir: PathBuf::from("/usr/local/etc/kea"),
        setup: SetupState::Unsupported(fatal.clone()),
        subnets: Err(fatal.clone()),
        subnets_sha: String::new(),
        subnets_text: String::new(),
        interfaces: Vec::new(),
        global_options: Vec::new(),
        reservations: std::collections::BTreeMap::new(),
        addrs: Vec::new(),
        leases: Vec::new(),
        fatal: Some(fatal),
    }
}

/// The names of the options set for every subnet in the main config.
fn global_options(main: &str) -> Vec<String> {
    let Ok((a, b)) = span::find(main, &["Dhcp4", "option-data"]) else { return Vec::new() };
    let text = kea_conf::strip_comments(main.get(a..b).unwrap_or(""));
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.as_array().map(|l| l.iter().filter_map(|o| o.get("name").and_then(serde_json::Value::as_str).map(str::to_string)).collect()))
        .unwrap_or_default()
}

#[must_use]
pub fn load(h: &dyn Helper, now: u64) -> Model {
    let blocks = match h.read(Read::KeaConf) {
        Ok(t) => t,
        Err(e) => return empty(e),
    };
    let files: Vec<KeaFile> = match kea_blocks::parse(&blocks) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => return empty("the helper sent no config".to_string()),
        Err(e) => return empty(format!("the helper's answer was not understood: {e}")),
    };
    let Some(first) = files.first() else { return empty("the helper sent no config".to_string()) };
    let main = first.text.clone();
    let dir = dir_of(&first.path);
    let setup = setup::state(&main, &dir);
    let sub_path = setup::file_path(&dir).display().to_string();
    let subnets_text = files.iter().find(|f| f.path == sub_path).map(|f| f.text.clone()).unwrap_or_default();
    let subnets = match &setup {
        SetupState::Done => subnets::parse(&subnets_text),
        SetupState::Needed => span::find(&main, &["Dhcp4", "subnet4"]).and_then(|(a, b)| subnets::parse_numbering(main.get(a..b).unwrap_or(""))),
        SetupState::Unsupported(why) => Err(why.clone()),
    };
    let read = |p: &Path| -> std::io::Result<String> {
        files.iter().find(|f| Path::new(&f.path) == p).map(|f| f.text.clone()).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "not read"))
    };
    let globals = global_options(&main);
    let parsed = kea_conf::parse(&main, &read).ok();
    // The list is read from its own place in the file, so a problem elsewhere in the config (a missing
    // include, a bad subnet) does not make it look empty: editing an empty-looking list would write
    // over the real one.
    let interfaces = parsed.as_ref().map(|c| c.interfaces.clone()).or_else(|| read_interfaces(&main)).unwrap_or_default();
    let reservations = parsed.map(|c| c.subnets.iter().map(|s| (s.id, s.reservations.iter().map(|r| r.ip).chain(s.unmanaged_ips.iter().copied()).collect())).collect()).unwrap_or_default();
    Model {
        main_sha: sha256_hex(main.as_bytes()),
        main,
        dir,
        setup,
        subnets,
        subnets_sha: if subnets_text.is_empty() { String::new() } else { sha256_hex(subnets_text.as_bytes()) },
        subnets_text,
        interfaces,
        global_options: globals,
        reservations,
        addrs: h.read(Read::Ifconfig).map(|t| parse_ifconfig(&t)).unwrap_or_default(),
        leases: h.read(Read::Leases).map(|t| parse_leases(&t, now)).unwrap_or_default(),
        fatal: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kea_blocks::render;
    use crate::testutil::FakeExec;
    use crate::transport::HelperClient;

    const IFCONFIG: &str = "em0: flags=8863<UP> metric 0 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255\nem1: flags=8863<UP>\n\tinet 198.51.100.1 netmask 0xffffff80\nlo0: flags=8049<UP,LOOPBACK>\n\tinet 127.0.0.1 netmask 0xff000000\n";

    fn client() -> HelperClient<FakeExec> {
        HelperClient::new(FakeExec::default(), "router.example", "dhcpadmin").unwrap()
    }

    fn files(main: &str, subnets: Option<&str>) -> String {
        let mut v = vec![KeaFile { path: "/usr/local/etc/kea/kea-dhcp4.conf".into(), text: main.into() }];
        if let Some(s) = subnets {
            v.push(KeaFile { path: "/usr/local/etc/kea/subnets.json".into(), text: s.into() });
        }
        render(&v)
    }

    const INLINE: &str = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ \"em0\" ] }, \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"pools\": [ { \"pool\": \"192.0.2.100 - 192.0.2.109\" } ] } ] } }";

    #[test]
    fn the_interface_list_survives_a_problem_elsewhere_in_the_config() {
        let main = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ \"em0\", \"em1/192.0.2.1\" ] }, \"subnet4\": <?include \"/nonexistent/subnets.json\"?> } }";
        assert_eq!(read_interfaces(main), Some(vec!["em0".to_string(), "em1/192.0.2.1".to_string()]));
        assert_eq!(read_interfaces("{ \"Dhcp4\": {} }"), None);
        assert!(crate::admin::valid_interface("em1/192.0.2.1") && !crate::admin::valid_interface("em1/zz") && !crate::admin::valid_interface("/192.0.2.1"));
    }

    #[test]
    fn ifconfig_addresses_skip_loopback_and_keep_the_interface_and_prefix() {
        let a = parse_ifconfig(IFCONFIG);
        let list: Vec<String> = a.iter().map(|x| format!("{} {}/{}", x.iface, x.addr, x.prefix)).collect();
        assert_eq!(list, ["em0 192.0.2.1/24", "em1 198.51.100.1/25"]);
        assert_eq!(a[1].network().unwrap().to_string(), "198.51.100.0/25");
    }

    #[test]
    fn before_the_setup_the_subnets_are_read_from_the_main_config() {
        let h = client();
        h.exec.answer("show-kea-conf", 0, &files(INLINE, None), "");
        let m = load(&h, 0);
        assert_eq!(m.setup, SetupState::Needed);
        assert_eq!(m.subnets.as_ref().unwrap().len(), 1);
        assert_eq!(m.interfaces, ["em0"]);
        assert_eq!(m.subnets_sha, "");
        assert_eq!(m.main_sha, sha256_hex(INLINE.as_bytes()));
        assert_eq!(m.dir, PathBuf::from("/usr/local/etc/kea"));
    }

    #[test]
    fn after_the_setup_the_subnets_come_from_the_tools_file_and_are_hashed_as_read() {
        let h = client();
        let main = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ ] }, \"subnet4\": <?include \"/usr/local/etc/kea/subnets.json\"?> } }";
        let text = subnets::render(&[Subnet4::new(3, "10.0.0.0/24")]);
        h.exec.answer("show-kea-conf", 0, &files(main, Some(&text)), "");
        let m = load(&h, 0);
        assert_eq!(m.setup, SetupState::Done);
        assert_eq!(m.subnets.as_ref().unwrap()[0].id, 3);
        assert_eq!(m.subnets_sha, sha256_hex(text.as_bytes()));
        assert!(m.interfaces.is_empty());
    }

    #[test]
    fn options_set_for_every_subnet_are_read_by_name() {
        let h = client();
        let main = "{ \"Dhcp4\": { \"option-data\": [ { \"name\": \"domain-name-servers\", \"data\": \"192.0.2.1\" }, // c\n { \"code\": 15, \"data\": \"x\" } ], \"subnet4\": [ ] } }";
        h.exec.answer("show-kea-conf", 0, &files(main, None), "");
        assert_eq!(load(&h, 0).global_options, ["domain-name-servers"]);
        let h = client();
        h.exec.answer("show-kea-conf", 0, &files(INLINE, None), "");
        assert!(load(&h, 0).global_options.is_empty());
    }

    #[test]
    fn the_reservation_addresses_of_each_subnet_are_read_also_through_includes() {
        let h = client();
        let main = "{ \"Dhcp4\": { \"subnet4\": <?include \"/usr/local/etc/kea/subnets.json\"?> } }";
        let sub = "[ { \"id\": 4, \"subnet\": \"192.0.2.0/24\", \"reservations\": [ { \"hw-address\": \"aa:bb:cc:00:00:01\", \"ip-address\": \"192.0.2.20\" } ] } ]";
        h.exec.answer("show-kea-conf", 0, &files(main, Some(sub)), "");
        let m = load(&h, 0);
        assert_eq!(m.reservations.get(&4).unwrap(), &vec!["192.0.2.20".parse::<Ipv4Addr>().unwrap()]);
        let h = client();
        let sub = "[ { \"id\": 4, \"subnet\": \"192.0.2.0/24\", \"reservations\": [ { \"hw-address\": \"aa:bb:cc:00:00:01\", \"ip-address\": \"192.0.2.20\" }, { \"client-id\": \"01:02\", \"ip-address\": \"192.0.2.21\" }, { \"duid\": \"01:02:03\", \"ip-address\": \"192.0.2.22\" } ] } ]";
        h.exec.answer("show-kea-conf", 0, &files(main, Some(sub)), "");
        assert_eq!(load(&h, 0).reservations.get(&4).unwrap().len(), 3, "client-id and duid reservations count too");
    }

    #[test]
    fn a_failed_read_makes_the_whole_model_read_only_with_the_sentence() {
        let h = client();
        h.exec.answer("show-kea-conf", 255, "", "ssh: connect to host x port 22: Connection refused");
        let m = load(&h, 0);
        assert!(m.fatal.as_deref().unwrap().contains("cannot reach"));
        assert!(m.subnets.is_err() && matches!(m.setup, SetupState::Unsupported(_)));
        let h = client();
        h.exec.answer("show-kea-conf", 0, "garbage", "");
        assert!(load(&h, 0).fatal.unwrap().contains("not understood"));
    }

    #[test]
    fn pool_use_counts_active_leases_inside_the_pools_only() {
        let h = client();
        h.exec.answer("show-kea-conf", 0, &files(INLINE, None), "");
        let csv = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n\
                   192.0.2.101,aa:bb:cc:00:00:01,,600,9999999999,1,0,0,a,0,,0\n\
                   192.0.2.102,aa:bb:cc:00:00:02,,600,10,1,0,0,b,0,,0\n\
                   192.0.2.50,aa:bb:cc:00:00:03,,600,9999999999,1,0,0,c,0,,0\n";
        h.exec.answer("leases", 0, csv, "");
        let m = load(&h, 100);
        let u = usage(&m.subnets.as_ref().unwrap()[0], &m.leases);
        assert_eq!((u.used, u.size, u.percent()), (1, 10, 10), "one active lease in the pool; the expired and the out-of-pool ones do not count");
        assert_eq!(Usage { used: 0, size: 0 }.percent(), 0);
    }
}
