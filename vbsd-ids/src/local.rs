//! Local mode: vbsd-ids runs on the router itself. Everything that needs root
//! goes through `sudo -n` with fixed arguments; nothing is built from free text.

use crate::alert::category;
use crate::rules::RuleIndex;
use crate::source::{map_output, validate, AlertSource, Loaded, Range, SourceError};
use std::collections::HashSet;
use std::process::Command;

pub const DISABLE_CONF: &str = "/usr/local/etc/suricata/disable.conf";
pub const ENABLE_CONF: &str = "/usr/local/etc/suricata/enable.conf";
pub const THRESHOLD_CONF: &str = "/usr/local/etc/suricata/threshold.config";
pub const SURICATA_YAML: &str = "/usr/local/etc/suricata/suricata.yaml";

/// The privileged helper; local mode never runs anything else through sudo.
pub const HELPER: &str = "/usr/local/sbin/vbsd-ids-admin";

/// The instance the screens work on: `None` is the stock one, `Some(name)` a profile with its own rules.
static INSTANCE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn set_instance(name: Option<String>) {
    if let Ok(mut g) = INSTANCE.lock() {
        *g = name;
    }
}

#[must_use]
pub fn instance() -> Option<String> {
    INSTANCE.lock().ok().and_then(|g| g.clone())
}

/// The helper verbs that can run against one profile's own files (`instance NAME VERB ...`).
const INSTANCE_VERBS: [&str; 10] = ["rules", "disable", "enable", "update", "suppress", "unsuppress", "alerts", "log", "sources", "source"];

/// The helper arguments for `args`, run for `instance` when the verb is one a profile has its own copy of.
#[must_use]
pub fn args_for(instance: Option<&str>, args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let (Some(n), Some(first)) = (instance, args.first()) {
        if INSTANCE_VERBS.contains(first) {
            v.push("instance".into());
            v.push(n.into());
        }
    }
    v.extend(args.iter().map(|a| (*a).to_string()));
    v
}

/// `args_for` for the instance the screens are on now.
#[must_use]
pub fn helper_args(args: &[&str]) -> Vec<String> {
    args_for(instance().as_deref(), args)
}

/// Where the lists of the current instance are: the stock path, or the profile's own file.
fn own_conf(stock: &str, file: &str) -> String {
    match instance() {
        Some(n) => format!("{}/{n}/{file}", crate::profile::PROFILES_DIR),
        None => stock.to_string(),
    }
}

pub struct LocalSource;

impl AlertSource for LocalSource {
    fn load(&self, r: Range) -> Result<Loaded, SourceError> {
        let r = validate(r)?;
        let mut args = vec!["-n".to_string(), HELPER.to_string()];
        let tail = r.remote_args();
        let mut verb: Vec<&str> = vec!["alerts"];
        verb.extend(tail.iter().map(String::as_str));
        args.extend(helper_args(&verb));
        let out = Command::new("sudo")
            .args(&args)
            .output()
            .map_err(|e| SourceError::Ssh(format!("cannot run sudo: {e}")))?;
        map_output(out.status.code(), &out.stdout, &out.stderr)
    }
}

/// Run `sudo -n <args>` and return stdout, or one line of error text.
fn sudo_output(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("sudo")
        .arg("-n")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run sudo: {e}"))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(crate::source::last_error_line(&err)
        .unwrap_or_else(|| format!("{} failed", args.first().copied().unwrap_or("command"))))
}

/// The rules Suricata actually loads, as merged by suricata-update.
pub fn load_rule_index() -> Result<RuleIndex, String> {
    let mut argv = vec![HELPER.to_string()];
    argv.extend(helper_args(&["rules"]));
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let bytes = sudo_output(&refs)?;
    Ok(RuleIndex::from_text(&String::from_utf8_lossy(&bytes)))
}

/// What `disable.conf` says; used only to explain why a rule is disabled.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DisableConf {
    pub sids: HashSet<u64>,
    /// Sids listed in enable.conf (they override a group or the rule source).
    pub enabled_sids: HashSet<u64>,
    pub groups: usize,
    pub patterns: usize,
    /// disable.conf exists but cannot be read, so the lists above are unknown.
    pub unreadable: bool,
}

pub fn parse_disable_conf(text: &str) -> DisableConf {
    let mut d = DisableConf::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("group:") {
            d.groups += 1;
        } else if line.starts_with("re:") {
            d.patterns += 1;
        } else if let Some(n) = crate::admin::line_sid(line) {
            // The same reading of a sid line as the helper's, so the screen and the helper agree.
            d.sids.insert(n);
        }
    }
    d
}

/// Plain sid lines of an enable.conf.
pub fn parse_enable_conf(text: &str) -> HashSet<u64> {
    parse_disable_conf(text).sids
}

/// A missing file is an empty list; a file that cannot be read is not.
fn read_conf(path: &str) -> Result<String, std::io::Error> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}

pub fn load_disable_conf() -> DisableConf {
    let mut d = DisableConf::default();
    match read_conf(&own_conf(DISABLE_CONF, "disable.conf")) {
        Ok(t) => d = parse_disable_conf(&t),
        Err(_) => d.unreadable = true,
    }
    match read_conf(&own_conf(ENABLE_CONF, "enable.conf")) {
        Ok(t) => d.enabled_sids = parse_enable_conf(&t),
        Err(_) => d.unreadable = true,
    }
    d
}

/// The entries of threshold.config; Err when it exists but cannot be read.
pub fn load_thresholds() -> Result<Vec<crate::threshold::ThresholdEntry>, String> {
    let path = own_conf(THRESHOLD_CONF, "threshold.config");
    read_conf(&path)
        .map(|t| crate::threshold::parse_entries(&t))
        .map_err(|e| format!("Cannot read {path}: {e}"))
}

/// Why a rule is in the state it is in.
pub fn origin(enabled: bool, sid: u64, d: &DisableConf) -> &'static str {
    if enabled {
        if d.enabled_sids.contains(&sid) {
            "enabled by sid in enable.conf"
        } else {
            "enabled"
        }
    } else if d.sids.contains(&sid) {
        "disabled by sid in disable.conf"
    } else if d.unreadable {
        "disabled (disable.conf or enable.conf cannot be read, so the reason is unknown)"
    } else if d.groups > 0 || d.patterns > 0 {
        "disabled by a group or pattern in disable.conf, or off in the source"
    } else {
        "disabled in the rule source"
    }
}

/// One row of the rules browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub sid: u64,
    pub enabled: bool,
    pub category: String,
    pub msg: String,
}

/// `msg:"...";` value of a rule line.
pub fn rule_msg(text: &str) -> Option<String> {
    let start = text.find("msg:")? + 4;
    let rest = text[start..].trim_start().strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            '"' => return Some(out),
            c => out.push(c),
        }
    }
    None
}

/// All rules sorted by sid, for the browser.
pub fn catalog(idx: &RuleIndex) -> Vec<CatalogEntry> {
    let mut v: Vec<CatalogEntry> = idx
        .iter()
        .map(|r| {
            let msg = rule_msg(&r.text).unwrap_or_default();
            CatalogEntry {
                sid: r.sid,
                enabled: r.enabled,
                category: category(&msg).label(),
                msg,
            }
        })
        .collect();
    v.sort_by_key(|e| e.sid);
    v
}

/// Read what the machine says about its network cards with commands that need no privilege: the
/// interfaces, the routes, and for every name that has the shape of a card's the driver's own
/// description. `run` runs one program and returns what it printed when it succeeded.
#[must_use]
pub fn read_cards(run: &dyn Fn(&str, &[&str]) -> Option<String>) -> Vec<crate::nics::Detected> {
    let Some(ifconfig) = run("/sbin/ifconfig", &["-a"]) else { return Vec::new() };
    let routes = run("/usr/bin/netstat", &["-rn"]).unwrap_or_default();
    let mut hw = String::new();
    for name in run("/sbin/ifconfig", &["-l"]).unwrap_or_default().split_whitespace().filter(|n| crate::nics::valid_name(n)).take(64) {
        let at = name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let (driver, unit) = name.split_at(at);
        let Some(desc) = run("/sbin/sysctl", &["-n", &format!("dev.{driver}.{unit}.%desc")]).filter(|d| !d.trim().is_empty()) else { continue };
        let parent = run("/sbin/sysctl", &["-n", &format!("dev.{driver}.{unit}.%parent")]).unwrap_or_default();
        hw.push_str(&crate::nics::hw_line(name, &parent, &desc));
    }
    crate::nics::detect(&ifconfig, Some(hw.as_str()).filter(|h| !h.is_empty()), &routes, &[])
}

/// The real thing: run the program (given at most 5 seconds, by timeout(1), so a stuck sysctl or
/// netstat cannot freeze the screen) and keep what it printed.
#[must_use]
pub fn run_program(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd;
    if std::path::Path::new("/usr/bin/timeout").exists() {
        cmd = std::process::Command::new("/usr/bin/timeout");
        cmd.arg("5").arg(program);
    } else {
        cmd = std::process::Command::new(program);
    }
    let out = cmd.args(args).stdin(std::process::Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_disable_conf_forms() {
        let d = parse_disable_conf(
            "# c\n\ngroup:emerging-info.rules\nre:badword\n2012345\n1:2099999\nnot-a-sid\n",
        );
        assert_eq!(d.groups, 1);
        assert_eq!(d.patterns, 1);
        assert!(d.sids.contains(&2012345) && d.sids.contains(&2099999));
        assert_eq!(d.sids.len(), 2);
    }

    #[test]
    fn disable_conf_lines_with_trailing_comments_count() {
        // the exact form vbsd-ids-admin writes
        let d = parse_disable_conf("2002979  # vbsd-ids 2026-11-12\n1:2000001   # old\n");
        assert!(d.sids.contains(&2002979) && d.sids.contains(&2000001));
        assert_eq!(d.sids.len(), 2);
    }

    #[test]
    fn origin_wording() {
        let mut d = DisableConf::default();
        assert_eq!(origin(true, 1, &d), "enabled");
        d.enabled_sids.insert(1);
        assert_eq!(origin(true, 1, &d), "enabled by sid in enable.conf");
        d.enabled_sids.clear();
        assert_eq!(origin(false, 1, &d), "disabled in the rule source");
        d.sids.insert(1);
        assert_eq!(origin(false, 1, &d), "disabled by sid in disable.conf");
        d.groups = 1;
        assert!(origin(false, 2, &d).contains("group or pattern"));
    }

    #[test]
    fn msg_is_extracted_with_escapes() {
        let t = r#"alert tcp any any -> any any (msg:"ET SCAN a \"b\" c"; sid:1; rev:1;)"#;
        assert_eq!(rule_msg(t).as_deref(), Some("ET SCAN a \"b\" c"));
        assert_eq!(rule_msg("alert tcp any any -> any any (sid:1;)"), None);
    }

    #[test]
    fn catalog_sorted_with_state_and_category() {
        let text = "\
alert tcp any any -> any any (msg:\"ET SCAN b\"; sid:20; rev:1;)
# alert tcp any any -> any any (msg:\"ET MALWARE a\"; sid:10; rev:2;)
alert tcp any any -> any any (msg:\"SURICATA STREAM x\"; sid:30; rev:1;)
";
        let c = catalog(&RuleIndex::from_text(text));
        let sids: Vec<_> = c.iter().map(|e| e.sid).collect();
        assert_eq!(sids, [10, 20, 30]);
        assert!(!c[0].enabled && c[1].enabled);
        assert_eq!(c[0].category, "MALWARE");
        assert_eq!(c[2].category, "SURICATA (decoder)");
    }

    #[test]
    fn disable_conf_reads_sid_lines_like_the_helper() {
        let d = parse_disable_conf("2012345\n1:2012346 # x\n+2012347\n0\n00000000002012348\ngroup:x\nre:y\n# 5\n");
        let mut sids: Vec<u64> = d.sids.iter().copied().collect();
        sids.sort();
        assert_eq!(sids, vec![2012345, 2012346]);
        assert_eq!((d.groups, d.patterns), (1, 1));
    }

    #[test]
    fn an_unreadable_conf_is_not_reported_as_a_rule_source_choice() {
        let d = DisableConf { unreadable: true, ..Default::default() };
        assert!(origin(false, 1, &d).contains("cannot be read"));
        assert_eq!(origin(false, 1, &DisableConf::default()), "disabled in the rule source");
    }

    #[test]
    fn the_cards_are_read_with_unprivileged_commands_and_only_card_names_reach_sysctl() {
        let asked = std::cell::RefCell::new(Vec::<String>::new());
        let run = |program: &str, args: &[&str]| -> Option<String> {
            asked.borrow_mut().push(format!("{program} {}", args.join(" ")));
            match (program, args) {
                ("/sbin/ifconfig", ["-a"]) => Some("igb0: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tstatus: active\nlo0: flags=8049<UP,LOOPBACK> metric 0 mtu 16384\n".to_string()),
                ("/sbin/ifconfig", ["-l"]) => Some("igb0 lo0 evil;rm\n".to_string()),
                ("/usr/bin/netstat", ["-rn"]) => Some("default 198.51.100.1 UGS igb0\n".to_string()),
                ("/sbin/sysctl", ["-n", "dev.igb.0.%desc"]) => Some("Intel I350\n".to_string()),
                ("/sbin/sysctl", ["-n", "dev.igb.0.%parent"]) => Some("pci2\n".to_string()),
                _ => None,
            }
        };
        let cards = read_cards(&run);
        let igb0 = cards.iter().find(|c| c.name == "igb0").unwrap();
        assert_eq!((igb0.kind, igb0.hardware.as_deref(), igb0.default_route), (crate::nics::Kind::Physical, Some("Intel I350"), true));
        assert_eq!(cards.iter().find(|c| c.name == "lo0").unwrap().kind, crate::nics::Kind::Virtual);
        let all = asked.borrow().join("\n");
        assert!(!all.contains("evil") && !all.contains("rm"), "a name that is not the shape of a card never reaches sysctl: {all}");
        assert!(read_cards(&|_: &str, _: &[&str]| None).is_empty(), "nothing readable, nothing shown");
    }
}

/// The numbers of a `ps -axww -o rss= -o command=` listing (one `-o` each: FreeBSD reads `rss=,command=` as a header) for Suricata processes: (rss KiB, command).
fn suricata_processes(ps: &str) -> Vec<(u64, String)> {
    ps.lines()
        .filter_map(|l| {
            let l = l.trim_start();
            let (rss, cmd) = l.split_once(char::is_whitespace)?;
            let cmd = cmd.trim_start();
            let exe = cmd.split_whitespace().next()?;
            if exe.rsplit('/').next() != Some("suricata") {
                return None;
            }
            Some((rss.parse().ok()?, cmd.to_string()))
        })
        .collect()
}

/// A `sysctl -n` number.
fn num(run: &dyn Fn(&str, &[&str]) -> Option<String>, key: &str) -> u64 {
    run("/sbin/sysctl", &["-n", key]).and_then(|t| t.trim().parse().ok()).unwrap_or(0)
}

/// Bytes of swap in use, from `swapinfo -k`.
fn swap_used(text: &str) -> u64 {
    text.lines().skip(1).filter_map(|l| l.split_whitespace().nth(2)?.parse::<u64>().ok()).sum::<u64>() * 1024
}

/// What the Profiles screen needs, read without privileges.
pub fn read_profiles(run: &dyn Fn(&str, &[&str]) -> Option<String>, profiles_dir: &std::path::Path, rc_conf: &str, stock_yaml: &str) -> crate::profiles::Input {
    let ps = run("/bin/ps", &["-axww", "-o", "rss=", "-o", "command="]).unwrap_or_default();
    let procs = suricata_processes(&ps);
    let mut profiles = Vec::new();
    if let Ok(rd) = std::fs::read_dir(profiles_dir) {
        for e in rd.flatten() {
            let Ok(name) = e.file_name().into_string() else { continue };
            let Ok(yaml) = std::fs::read_to_string(e.path().join("profile.yaml")) else { continue };
            if !crate::profile::valid_name(&name) {
                continue;
            }
            let marker = format!("profiles/{name}/profile.yaml");
            let rss = procs.iter().filter(|(_, c)| c.contains(&marker)).map(|(k, _)| *k).max();
            profiles.push(crate::profile::Profile {
                cards: crate::profile::cards_from_rc(rc_conf, &name),
                home: crate::home::read(&yaml).unwrap_or_default(),
                running: rss.is_some(),
                rss_kib: rss,
                name,
            });
        }
    }
    let stock_proc = procs.iter().filter(|(_, c)| !c.contains("/profiles/")).map(|(k, _)| *k).max();
    let stock_cards = match crate::capture::detect(rc_conf, stock_yaml) {
        Ok((_, cards)) => cards,
        Err(_) => Vec::new(),
    };
    let page = num(run, "hw.pagesize").max(4096);
    let mem = crate::profile::MemFacts {
        ram: num(run, "hw.physmem"),
        page,
        free_pages: num(run, "vm.stats.vm.v_free_count"),
        inactive_pages: num(run, "vm.stats.vm.v_inactive_count"),
        cache_pages: num(run, "vm.stats.vm.v_cache_count"),
        arc: num(run, "kstat.zfs.misc.arcstats.size"),
        arc_min: num(run, "kstat.zfs.misc.arcstats.c_min"),
        swap_used: swap_used(&run("/usr/sbin/swapinfo", &["-k"]).unwrap_or_default()),
    };
    crate::profiles::Input {
        profiles,
        stock: crate::profiles::Stock { running: stock_proc.is_some(), cards: stock_cards, rss_kib: stock_proc },
        rss_all: procs.iter().map(|(k, _)| *k).collect(),
        mem,
        detected: read_cards(run),
    }
}

#[cfg(test)]
mod profile_read_tests {
    use super::*;

    #[test]
    fn processes_are_picked_out_of_ps_by_program_name_only() {
        let ps = " 612000 /usr/local/bin/suricata -D -c /usr/local/etc/suricata/suricata.yaml --pcap=igb0\n 590000 /usr/local/bin/suricata -D -c /usr/local/etc/suricata/profiles/iot/profile.yaml --pcap=igb2.30\n   1200 vim /usr/local/bin/suricata.txt\n    900 grep suricata\n";
        let p = suricata_processes(ps);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].0, 612_000);
    }

    #[test]
    fn swap_in_use_is_summed() {
        assert_eq!(swap_used("Device 1K-blocks Used Avail Capacity\n/dev/ada0p3 2097152 1024 2096128 0%\n"), 1024 * 1024);
        assert_eq!(swap_used(""), 0);
    }

    #[test]
    fn profiles_are_read_from_their_files_and_the_process_list() {
        let d = std::env::temp_dir().join(format!("vbsd-ids-readprof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("iot")).unwrap();
        std::fs::write(d.join("iot/profile.yaml"), crate::profile::profile_yaml("iot", &crate::profile::vars_block(crate::profile::TEST_STOCK, &["198.51.100.0/24".to_string()]).unwrap())).unwrap();
        std::fs::create_dir_all(d.join("Bad-Name")).unwrap();
        std::fs::write(d.join("Bad-Name/profile.yaml"), "x").unwrap();
        let run = |prog: &str, args: &[&str]| -> Option<String> {
            match (prog, args.first().copied()) {
                ("/bin/ps", _) => Some(" 612000 /usr/local/bin/suricata -D -c /usr/local/etc/suricata/suricata.yaml\n 590000 /usr/local/bin/suricata -D -c /usr/local/etc/suricata/profiles/iot/profile.yaml\n".into()),
                ("/sbin/sysctl", Some("-n")) => Some(match args[1] { "hw.pagesize" => "4096", "hw.physmem" => "4294967296", "vm.stats.vm.v_free_count" => "1000", _ => "0" }.into()),
                _ => None,
            }
        };
        let rc = "suricata_iot_interface=\"igb2.30\"\nsuricata_interface=\"igb0\"\n";
        let i = read_profiles(&run, &d, rc, "");
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(i.profiles.len(), 1);
        let p = &i.profiles[0];
        assert_eq!((p.name.as_str(), p.running, p.rss_kib), ("iot", true, Some(590_000)));
        assert_eq!(p.cards, ["igb2.30"]);
        assert_eq!(p.home, ["198.51.100.0/24"]);
        assert_eq!((i.stock.running, i.stock.rss_kib), (true, Some(612_000)));
        assert_eq!(i.stock.cards, ["igb0"]);
        assert_eq!(i.mem.ram, 4_294_967_296);
        assert_eq!(i.rss_all.len(), 2);
    }
}

#[cfg(test)]
mod instance_tests {
    use super::*;

    #[test]
    fn only_the_verbs_a_profile_has_its_own_copy_of_are_sent_to_it() {
        assert_eq!(args_for(None, &["rules"]), ["rules"]);
        assert_eq!(args_for(Some("iot"), &["rules"]), ["instance", "iot", "rules"]);
        assert_eq!(args_for(Some("iot"), &["sources", "refresh"]), ["instance", "iot", "sources", "refresh"]);
        assert_eq!(args_for(Some("iot"), &["source", "enable", "et/open"]), ["instance", "iot", "source", "enable", "et/open"]);
        assert_eq!(args_for(Some("iot"), &["disable", "100"]), ["instance", "iot", "disable", "100"]);
        assert_eq!(args_for(Some("iot"), &["alerts", "day", "2"]), ["instance", "iot", "alerts", "day", "2"]);
        assert_eq!(args_for(Some("iot"), &["suppress", "100", "by_src", "10.0.0.9"])[..3], ["instance", "iot", "suppress"]);
        // Shared things and the profile verbs themselves stay as they are.
        for v in [&["info"][..], &["profile", "start", "iot"], &["capture", "undo"], &["home", "set"], &["suricata", "restart"]] {
            assert_eq!(args_for(Some("iot"), v), v.iter().map(|s| s.to_string()).collect::<Vec<_>>(), "{v:?}");
        }
    }
}
