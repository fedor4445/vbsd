//! Everything the screen shows, loaded from Kea, the helper, the neighbour table and the names backend.

use crate::adguard::AdGuard;
use crate::change::Runner;
use crate::config::{read_password, Config};
use crate::devices::{join, Device};
use crate::kea_blocks::KeaFile;
use crate::kea_conf::{self, KeaConf};
use crate::leases::{parse_leases, Lease};
use crate::names::{NameEntry, Names, NoNames};
use crate::neigh::parse_arp;
use crate::seen::Seen;
use crate::transport::{Exec, Read, SshHelper};
use crate::tidy::{check, Problem};
use std::path::Path;

/// Whether a source could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    Ok,
    /// Not set up (no helper, or the names backend is `none`): nothing is wrong.
    NotConfigured,
    /// Set up but could not be read right now; the sentence says why.
    Unavailable(String),
}

#[derive(Debug)]
pub struct Model {
    pub conf: Option<KeaConf>,
    /// The Kea config text and every file it includes, as read (the main file first). Changes are
    /// planned from these, so they work the same on the router and over ssh.
    pub files: Vec<KeaFile>,
    pub conf_error: Option<String>,
    pub devices: Vec<Device>,
    pub problems: Vec<Problem>,
    pub leases: Vec<Lease>,
    pub leases_state: Availability,
    pub names: Vec<NameEntry>,
    pub names_kind: String,
    pub names_state: Availability,
    pub subnet_filter: Option<u32>,
    pub text_filter: String,
    /// Seconds since the epoch when this was loaded.
    pub now: u64,
}

impl Model {
    /// The text of a file of the Kea config, as the config writes its path.
    #[must_use]
    pub fn file_text(&self, path: &Path) -> Option<&str> {
        let want = path.to_string_lossy();
        self.files.iter().find(|f| f.path == want).map(|f| f.text.as_str())
    }

    /// The main Kea config: its path and text.
    #[must_use]
    pub fn main_file(&self) -> Option<&KeaFile> {
        self.files.first()
    }

    /// The devices that pass the subnet and text filters (text matches name, MAC or any address).
    #[must_use]
    pub fn visible(&self) -> Vec<&Device> {
        let needle = self.text_filter.to_lowercase();
        self.devices
            .iter()
            .filter(|d| self.subnet_filter.is_none_or(|id| d.subnet_id == Some(id)))
            .filter(|d| {
                needle.is_empty()
                    || d.name.as_deref().is_some_and(|n| n.to_lowercase().contains(&needle))
                    || d.fqdn.as_deref().is_some_and(|n| n.to_lowercase().contains(&needle))
                    || d.description.as_deref().is_some_and(|n| n.to_lowercase().contains(&needle))
                    || d.mac.to_string().contains(&needle)
                    || d.ips.iter().any(|ip| ip.to_string().contains(&needle))
            })
            .collect()
    }
}

/// The names backend the config asks for.
///
/// # Errors
/// A sentence if the kind is unknown or `adguard` is missing a setting or its password file.
pub fn names_backend(cfg: &Config) -> Result<Box<dyn Names>, String> {
    match cfg.names.as_str() {
        "none" => Ok(Box::new(NoNames)),
        "adguard" => {
            let url = cfg.adguard_url.as_deref().ok_or("names = \"adguard\" needs adguard_url in the config")?;
            let user = cfg.adguard_user.as_deref().ok_or("names = \"adguard\" needs adguard_user in the config")?;
            let pass = read_password(cfg)?.ok_or("names = \"adguard\" needs adguard_password_file in the config")?;
            Ok(Box::new(AdGuard::new(url, user, &pass)))
        }
        other => Err(format!("names = {other:?} is not known: use \"none\" or \"adguard\"")),
    }
}

fn first_line(text: &str) -> String {
    text.lines().find(|l| !l.trim().is_empty()).unwrap_or("it printed nothing").trim().to_string()
}

/// What the three reads from the router gave.
pub struct Reads {
    pub conf: Option<KeaConf>,
    pub files: Vec<KeaFile>,
    pub conf_error: Option<String>,
    pub leases: Vec<Lease>,
    pub leases_state: Availability,
    /// The neighbour table as `arp -an` prints it (empty when it could not be read).
    pub arp: String,
}

/// Where the Kea config, the leases and the neighbour table come from: this machine, or the router
/// over ssh.
pub trait Source {
    fn read_all(&self, now: u64) -> Reads;
}

/// On the router itself: the config file is read directly, the leases through the helper when it
/// is installed, the neighbour table with `arp`.
pub struct LocalSource<'a> {
    pub cfg: &'a Config,
    pub runner: &'a dyn Runner,
}

impl Source for LocalSource<'_> {
    fn read_all(&self, now: u64) -> Reads {
        let (cfg, runner) = (self.cfg, self.runner);
        let mut files: Vec<KeaFile> = Vec::new();
        let (conf, conf_error) = match std::fs::read_to_string(&cfg.kea_conf) {
            Err(e) => (None, Some(format!("cannot read the Kea config {}: {e}", cfg.kea_conf.display()))),
            Ok(text) => {
                let seen: std::cell::RefCell<Vec<KeaFile>> = std::cell::RefCell::new(Vec::new());
                let read = |p: &Path| -> std::io::Result<String> {
                    let t = std::fs::read_to_string(p)?;
                    seen.borrow_mut().push(KeaFile { path: p.to_string_lossy().to_string(), text: t.clone() });
                    Ok(t)
                };
                let parsed = kea_conf::parse(&text, &read);
                files.push(KeaFile { path: cfg.kea_conf.display().to_string(), text });
                files.extend(seen.into_inner());
                match parsed {
                    Ok(c) => (Some(c), None),
                    Err(e) => (None, Some(e.to_string())),
                }
            }
        };
        let (leases, leases_state) = if cfg.helper.is_file() {
            let helper = cfg.helper.display().to_string();
            match runner.run("sudo", &["-n", &helper, "leases"], &[]) {
                Ok(out) if out.code == 0 => (parse_leases(&out.text, now), Availability::Ok),
                Ok(out) => (Vec::new(), Availability::Unavailable(format!("the helper did not answer: {}", first_line(&out.text)))),
                Err(e) => (Vec::new(), Availability::Unavailable(format!("cannot run sudo: {e}"))),
            }
        } else {
            (Vec::new(), Availability::NotConfigured)
        };
        let arp = runner.run("arp", &["-an"], &[]).map(|o| o.text).unwrap_or_default();
        Reads { conf, files, conf_error, leases, leases_state, arp }
    }
}

/// On another machine: the three reads are three calls to the root helper over ssh, made side by
/// side so a reload costs one wait.
pub struct RemoteSource<'a, E: Exec> {
    pub ssh: &'a SshHelper<E>,
}

impl<E: Exec> Source for RemoteSource<'_, E> {
    fn read_all(&self, now: u64) -> Reads {
        let ssh = self.ssh;
        let (conf_text, leases_text, arp_text) = std::thread::scope(|s| {
            let spawn = |what| s.spawn(move || ssh.read(what));
            let (c, l, a) = (spawn(Read::KeaConf), spawn(Read::Leases), spawn(Read::Arp));
            let stopped = || Err("the read stopped unexpectedly".to_string());
            (c.join().unwrap_or_else(|_| stopped()), l.join().unwrap_or_else(|_| stopped()), a.join().unwrap_or_else(|_| stopped()))
        });
        let mut kept: Vec<KeaFile> = Vec::new();
        let (conf, conf_error) = match conf_text.and_then(|t| crate::kea_blocks::parse(&t)) {
            Err(e) => (None, Some(format!("cannot read the Kea config on the router: {e}"))),
            Ok(files) => {
                kept.clone_from(&files);
                let read = |p: &Path| -> std::io::Result<String> {
                    let want = p.to_string_lossy();
                    files.iter().skip(1).find(|f| f.path == want).map(|f| f.text.clone()).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "the router did not send it"))
                };
                match files.first().map(|f| kea_conf::parse(&f.text, &read)) {
                    Some(Ok(c)) => (Some(c), None),
                    Some(Err(e)) => (None, Some(e.to_string())),
                    None => (None, Some("the router sent no Kea config".to_string())),
                }
            }
        };
        let (leases, leases_state) = match leases_text {
            Ok(text) => (parse_leases(&text, now), Availability::Ok),
            Err(e) => (Vec::new(), Availability::Unavailable(format!("the helper did not answer: {e}"))),
        };
        Reads { conf, files: kept, conf_error, leases, leases_state, arp: arp_text.unwrap_or_default() }
    }
}

/// Read every source on this machine (the router itself). See [`load_with`].
#[must_use]
pub fn load(cfg: &Config, runner: &dyn Runner, now: u64) -> Model {
    load_with(cfg, &LocalSource { cfg, runner }, now)
}

/// Read every source. A source that cannot be read is reported in the model, never a failure:
/// what could be read is still shown. The last-seen file always stays on this machine.
#[must_use]
pub fn load_with(cfg: &Config, source: &dyn Source, now: u64) -> Model {
    let Reads { conf, files, conf_error, leases, leases_state, arp } = source.read_all(now);
    let neighbours = parse_arp(&arp);

    let (names, names_kind, names_state) = match names_backend(cfg) {
        Err(e) => (Vec::new(), cfg.names.clone(), Availability::Unavailable(e)),
        Ok(backend) => {
            let kind = backend.kind().to_string();
            if kind == "none" {
                (Vec::new(), kind, Availability::NotConfigured)
            } else {
                match backend.list() {
                    // Only names under the local domain are this tool's business.
                    Ok(list) => (crate::names::local(list, &cfg.domain), kind, Availability::Ok),
                    Err(e) => (Vec::new(), kind, Availability::Unavailable(e.to_string())),
                }
            }
        }
    };

    let seen_file = cfg.state_dir.join("seen.json");
    let mut seen = Seen::load(&seen_file);
    let macs: Vec<_> = neighbours.iter().map(|n| n.mac).collect();
    seen.record(&macs, now);
    let _ = seen.save(&seen_file);

    let empty = KeaConf { interfaces: Vec::new(), subnets: Vec::new(), lease_file: None };
    let conf_ref = conf.as_ref().unwrap_or(&empty);
    let devices = join(conf_ref, &leases, &neighbours, &names, &seen, &cfg.domain);
    let problems = if conf.is_some() { check(conf_ref, &devices, &names, cfg.not_seen_days, now) } else { Vec::new() };
    Model {
        conf,
        files,
        conf_error,
        devices,
        problems,
        leases,
        leases_state,
        names,
        names_kind,
        names_state,
        subnet_filter: None,
        text_filter: String::new(),
        now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::How;
    use crate::testutil::FakeRunner;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const NOW: u64 = 1_000_000;

    const ARP: &str = "? (192.0.2.7) at aa:bb:cc:00:00:07 on vtnet0 expires in 100 seconds [ethernet]\n\
                       ? (192.0.2.20) at aa:bb:cc:00:00:01 on vtnet0 expires in 100 seconds [ethernet]\n";

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vbsd-devices-model-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn cfg_in(dir: &std::path::Path) -> Config {
        let kea = dir.join("kea-dhcp4.conf");
        std::fs::write(
            &kea,
            r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
              "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ] } ] } }"#,
        )
        .unwrap();
        let mut c = crate::config::parse("", dir).unwrap();
        c.kea_conf = kea;
        c.helper = dir.join("no-such-helper");
        c.state_dir = dir.join("state");
        c
    }

    #[test]
    fn load_joins_the_sources_into_one_list() {
        let dir = tmp("join");
        let r = FakeRunner::new();
        r.answer("arp", ARP);
        let m = load(&cfg_in(&dir), &r, NOW);
        assert!(m.conf_error.is_none(), "{:?}", m.conf_error);
        assert_eq!(m.devices.len(), 2);
        let printer = m.devices.iter().find(|d| d.name.as_deref() == Some("printer")).unwrap();
        assert_eq!((printer.how, printer.in_arp_now), (How::Reserved, true));
        let other = m.devices.iter().find(|d| d.how == How::Static).unwrap();
        assert_eq!(other.ips[0].to_string(), "192.0.2.7");
        assert_eq!(m.leases_state, Availability::NotConfigured, "no helper installed: read-only mode");
        assert_eq!((m.names_kind.as_str(), &m.names_state), ("none", &Availability::NotConfigured));
    }

    // ---- the same screens when the router is reached over ssh ----

    use crate::kea_blocks::{render, KeaFile};
    use crate::testutil::FakeExec;
    use crate::transport::SshHelper;

    const MAIN: &str = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
              "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ] } ] } }"#;
    const LEASES: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n";

    fn router(files: &[(&str, &str)]) -> SshHelper<FakeExec> {
        let h = SshHelper::new(FakeExec::default(), "router.example", "devadmin").unwrap();
        let list: Vec<KeaFile> = files.iter().map(|(p, t)| KeaFile { path: (*p).to_string(), text: (*t).to_string() }).collect();
        h.exec.answer("show-kea-conf", 0, &render(&list), "");
        h.exec.answer("leases", 0, LEASES, "");
        h.exec.answer("show-arp", 0, ARP, "");
        h
    }

    fn remote_model(h: &SshHelper<FakeExec>, dir: &std::path::Path) -> Model {
        let mut c = crate::config::parse("", dir).unwrap();
        c.state_dir = dir.join("state");
        load_with(&c, &RemoteSource { ssh: h }, NOW)
    }

    #[test]
    fn the_router_over_ssh_gives_the_same_devices_as_the_router_itself() {
        let dir = tmp("remote-same");
        let local = {
            let r = FakeRunner::new();
            r.answer("arp", ARP);
            load(&cfg_in(&dir), &r, NOW)
        };
        let h = router(&[("/usr/local/etc/kea/kea-dhcp4.conf", MAIN)]);
        let remote = remote_model(&h, &tmp("remote-same-b"));
        assert!(remote.conf_error.is_none(), "{:?}", remote.conf_error);
        assert_eq!(remote.devices, local.devices);
        assert_eq!(remote.leases_state, Availability::Ok);
        assert_eq!(h.exec.calls().len(), 3, "one call per read");
    }

    #[test]
    fn an_included_reservations_file_arrives_in_the_same_answer() {
        let main = MAIN.replace(r#""reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ]"#, r#""reservations": <?include "/usr/local/etc/kea/reservations-1.json"?>"#);
        let managed = r#"[ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ]"#;
        let h = router(&[("/usr/local/etc/kea/kea-dhcp4.conf", &main), ("/usr/local/etc/kea/reservations-1.json", managed)]);
        let m = remote_model(&h, &tmp("remote-include"));
        assert!(m.conf_error.is_none(), "{:?}", m.conf_error);
        assert!(m.devices.iter().any(|d| d.name.as_deref() == Some("printer")));
        assert_eq!(m.conf.as_ref().unwrap().subnets[0].reservations_include.as_deref(), Some(std::path::Path::new("/usr/local/etc/kea/reservations-1.json")));
    }

    #[test]
    fn a_missing_include_a_refusing_helper_and_a_broken_answer_are_said_in_words() {
        let main = MAIN.replace(r#""reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ]"#, r#""reservations": <?include "/x/r.json"?>"#);
        let m = remote_model(&router(&[("/k.conf", &main)]), &tmp("remote-noinc"));
        assert!(m.conf_error.as_deref().unwrap().contains("cannot read the included file /x/r.json"), "{:?}", m.conf_error);

        let h = router(&[("/k.conf", MAIN)]);
        h.exec.answer("show-kea-conf", 1, "", "vbsd-devices-admin: cannot read /k.conf: Permission denied");
        h.exec.answer("leases", 1, "", "sudo: a password is required");
        let m = remote_model(&h, &tmp("remote-refused"));
        assert!(m.conf.is_none() && m.conf_error.as_deref().unwrap().contains("cannot read the Kea config on the router") && m.conf_error.as_deref().unwrap().contains("Permission denied"), "{:?}", m.conf_error);
        assert!(matches!(&m.leases_state, Availability::Unavailable(w) if w.contains("password is required")), "{:?}", m.leases_state);

        for bad in ["garbage", "@@ file 999 /k.conf\nshort\n", ""] {
            let h = router(&[("/k.conf", MAIN)]);
            h.exec.answer("show-kea-conf", 0, bad, "");
            let m = remote_model(&h, &tmp("remote-bad"));
            assert!(m.conf.is_none() && m.conf_error.is_some(), "{bad:?}");
        }
    }

    #[test]
    fn an_unreachable_router_is_a_note_not_a_crash_and_the_last_seen_file_stays_local() {
        let h = SshHelper::new(FakeExec::default(), "router.example", "devadmin").unwrap();
        h.exec.answer("vbsd-devices-admin", 255, "", "ssh: connect to host router port 22: Connection timed out");
        let dir = tmp("remote-down");
        let m = remote_model(&h, &dir);
        assert!(m.conf_error.as_deref().unwrap().contains("cannot reach the router") && m.devices.is_empty());
        let router_ok = router(&[("/k.conf", MAIN)]);
        let _ = remote_model(&router_ok, &dir);
        assert!(dir.join("state/seen.json").exists(), "seen.json is written on the machine the TUI runs on");
    }

    #[test]
    fn the_three_reads_run_side_by_side() {
        use crate::transport::{Exec, ExecOut};
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Slow(AtomicUsize, AtomicUsize);
        impl Exec for Slow {
            fn exec(&self, _: &str, _: &[String], _: Option<&str>) -> std::io::Result<ExecOut> {
                let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                self.1.fetch_max(n, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(60));
                self.0.fetch_sub(1, Ordering::SeqCst);
                Ok(ExecOut { code: 0, stdout: String::new(), stderr: String::new() })
            }
        }
        let h = SshHelper::new(Slow(AtomicUsize::new(0), AtomicUsize::new(0)), "r.example", "devadmin").unwrap();
        let _ = remote_model_slow(&h);
        assert!(h.exec.1.load(Ordering::SeqCst) >= 3, "reads overlapped: {}", h.exec.1.load(Ordering::SeqCst));
    }

    fn remote_model_slow<E: crate::transport::Exec>(h: &SshHelper<E>) -> Model {
        let dir = tmp("remote-slow");
        let mut c = crate::config::parse("", &dir).unwrap();
        c.state_dir = dir.join("state");
        load_with(&c, &RemoteSource { ssh: h }, NOW)
    }

    #[test]
    fn names_outside_the_local_domain_are_not_local_names() {
        let dir = tmp("foreign");
        let mut c = cfg_in(&dir);
        let ag = crate::testutil::FakeAdGuard::start("admin", "pw");
        ag.preload("printer.lan", "192.0.2.20");
        ag.preload("ads.example.com", "0.0.0.0");
        ag.preload("nas.example.org", "192.0.2.20");
        let pass = dir.join("pass");
        std::fs::write(&pass, "pw\n").unwrap();
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
        c.names = "adguard".into();
        c.adguard_url = Some(ag.url.clone());
        c.adguard_user = Some("admin".into());
        c.adguard_password_file = Some(pass);
        let m = load(&c, &FakeRunner::new(), NOW);
        assert_eq!(m.names_state, Availability::Ok);
        assert_eq!(m.names.len(), 1, "{:?}", m.names);
        assert!(m.problems.is_empty(), "{:?}", m.problems);
        assert_eq!(m.devices[0].name.as_deref(), Some("printer"));
    }

    #[test]
    fn an_unreadable_kea_config_is_stated_and_the_wire_is_still_listed() {
        let dir = tmp("noconf");
        let mut c = cfg_in(&dir);
        c.kea_conf = dir.join("missing.conf");
        let r = FakeRunner::new();
        r.answer("arp", ARP);
        let m = load(&c, &r, NOW);
        assert!(m.conf_error.as_deref().is_some_and(|e| e.contains("missing.conf")), "{:?}", m.conf_error);
        assert_eq!(m.devices.len(), 2);
    }

    #[test]
    fn a_broken_kea_config_is_stated_in_words() {
        let dir = tmp("brokenconf");
        let c = cfg_in(&dir);
        std::fs::write(&c.kea_conf, "{ \"Dhcp4\": {\n \"subnet4\": [ { \"subnet\": } ] } }").unwrap();
        let m = load(&c, &FakeRunner::new(), NOW);
        assert!(m.conf_error.as_deref().is_some_and(|e| e.contains("line 2")), "{:?}", m.conf_error);
    }

    #[test]
    fn leases_come_through_the_helper_when_it_is_installed() {
        let dir = tmp("leases");
        let mut c = cfg_in(&dir);
        std::fs::write(dir.join("helper"), "x").unwrap();
        c.helper = dir.join("helper");
        let r = FakeRunner::new();
        r.answer(
            "sudo",
            "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n192.0.2.150,aa:bb:cc:00:00:09,,600,9999999,1,0,0,laptop,0,,0\n",
        );
        let m = load(&c, &r, NOW);
        assert_eq!(m.leases_state, Availability::Ok);
        let laptop = m.devices.iter().find(|d| d.name.as_deref() == Some("laptop")).unwrap();
        assert_eq!(laptop.how, How::Lease);
        assert!(r.calls().iter().any(|c| c.starts_with("sudo -n ") && c.ends_with(" leases")), "{:?}", r.calls());
    }

    #[test]
    fn a_failing_helper_is_unavailable_not_fatal() {
        let dir = tmp("helperfail");
        let mut c = cfg_in(&dir);
        std::fs::write(dir.join("helper"), "x").unwrap();
        c.helper = dir.join("helper");
        let r = FakeRunner::new();
        r.script("sudo", &[1]);
        let m = load(&c, &r, NOW);
        assert!(matches!(m.leases_state, Availability::Unavailable(_)), "{:?}", m.leases_state);
        assert_eq!(m.devices.len(), 1, "the reserved device is still there");
    }

    fn backend_error(c: &Config) -> String {
        match names_backend(c) {
            Err(e) => e,
            Ok(b) => panic!("expected an error, got the {} backend", b.kind()),
        }
    }

    #[test]
    fn names_backend_choices_and_their_errors_are_sentences() {
        let dir = tmp("names");
        let mut c = cfg_in(&dir);
        assert_eq!(names_backend(&c).unwrap().kind(), "none");
        c.names = "adguard".into();
        assert!(backend_error(&c).contains("adguard_url"));
        c.adguard_url = Some("http://127.0.0.1:1".into());
        assert!(backend_error(&c).contains("adguard_user"));
        c.adguard_user = Some("admin".into());
        assert!(backend_error(&c).contains("adguard_password_file"));
        let pass = dir.join("pass");
        std::fs::write(&pass, "pw\n").unwrap();
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
        c.adguard_password_file = Some(pass);
        assert_eq!(names_backend(&c).unwrap().kind(), "adguard");
        c.names = "bind".into();
        assert!(backend_error(&c).contains("bind"));
    }

    #[test]
    fn an_unavailable_names_backend_is_stated_and_names_are_blank() {
        let dir = tmp("agdown");
        let mut c = cfg_in(&dir);
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let pass = dir.join("pass");
        std::fs::write(&pass, "pw\n").unwrap();
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
        c.names = "adguard".into();
        c.adguard_url = Some(format!("http://127.0.0.1:{port}"));
        c.adguard_user = Some("admin".into());
        c.adguard_password_file = Some(pass);
        let m = load(&c, &FakeRunner::new(), NOW);
        assert!(matches!(m.names_state, Availability::Unavailable(ref e) if e.contains("cannot reach")), "{:?}", m.names_state);
        assert!(m.names.is_empty());
        assert_eq!(m.devices.len(), 1, "Kea still lists the reserved device (its hostname names it)");
    }

    #[test]
    fn sightings_are_recorded_and_saved_privately() {
        let dir = tmp("seen");
        let c = cfg_in(&dir);
        let r = FakeRunner::new();
        r.answer("arp", ARP);
        let m = load(&c, &r, NOW);
        let file = c.state_dir.join("seen.json");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let saved = Seen::load(&file);
        assert_eq!(saved.last(&"aa:bb:cc:00:00:07".parse().unwrap()), Some(NOW));
        assert_eq!(m.devices.iter().find(|d| d.how == How::Static).unwrap().last_seen, Some(NOW));
    }

    #[test]
    fn visible_applies_the_subnet_and_text_filters() {
        let dir = tmp("filter");
        let r = FakeRunner::new();
        r.answer("arp", ARP);
        let mut m = load(&cfg_in(&dir), &r, NOW);
        assert_eq!(m.visible().len(), 2);
        m.text_filter = "PRINT".into();
        assert_eq!(m.visible().len(), 1);
        m.text_filter = "192.0.2.7".into();
        assert_eq!(m.visible()[0].how, How::Static);
        m.text_filter = "aa:bb:cc:00:00:01".into();
        assert_eq!(m.visible().len(), 1);
        m.text_filter.clear();
        m.subnet_filter = Some(2);
        assert!(m.visible().is_empty());
        m.subnet_filter = Some(1);
        assert_eq!(m.visible().len(), 2);
    }

    #[test]
    fn problems_are_found_from_the_loaded_data() {
        let dir = tmp("problems");
        let c = cfg_in(&dir);
        std::fs::write(
            &c.kea_conf,
            r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
              "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.150" } ] } ] } }"#,
        )
        .unwrap();
        let m = load(&c, &FakeRunner::new(), NOW);
        assert!(m.problems.iter().any(|p| matches!(p, crate::tidy::Problem::InPool { .. })), "{:?}", m.problems);
    }
}
