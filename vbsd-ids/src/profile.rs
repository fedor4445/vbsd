//! Profiles: one extra Suricata instance per group of cards, each with its own `HOME_NET`, log directory,
//! pid file, control socket and start script. Pure: no I/O (the file writing is in `profile_admin`).
//!
//! A profile is plain files: `/usr/local/etc/suricata/profiles/NAME/profile.yaml` (an `include:` of the
//! stock `suricata.yaml` plus only what differs), `/usr/local/etc/rc.d/suricata_NAME` (a standard rc.subr
//! script) and two `rc.conf` variables. Deleting those removes the profile; nothing depends on this tool.

use crate::capture::valid_iface;
use crate::home;

pub const PROFILES_DIR: &str = "/usr/local/etc/suricata/profiles";
pub const RC_DIR: &str = "/usr/local/etc/rc.d";
pub const STOCK_YAML: &str = "/usr/local/etc/suricata/suricata.yaml";
/// First line of every script this tool writes: it only ever replaces or removes a script that has it.
pub const SCRIPT_MARK: &str = "# vbsd-ids profile script";
pub const MAX_PROFILES: usize = 8;
/// The most bytes and lines `profile write` reads on stdin: up to 16 cards (`card ` and a name) and up to 64 home
/// networks (`home ` and an entry of at most 43 characters).
pub const WRITE_BYTES: u64 = 16 * 40 + crate::home::MAX_ENTRIES as u64 * 54 + 64;
pub const WRITE_LINES: usize = 16 + crate::home::MAX_ENTRIES;

/// A profile name: a letter, then letters and digits, at most 16. No hyphen (it becomes part of a shell
/// variable name in the rc script), and never `default` or a word that means the stock instance.
#[must_use]
pub fn valid_name(n: &str) -> bool {
    let mut c = n.chars();
    c.next().is_some_and(|f| f.is_ascii_lowercase())
        && n.len() <= 16
        && c.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit())
        && !matches!(n, "default" | "stock" | "suricata")
}

pub fn dir(name: &str) -> String {
    format!("{PROFILES_DIR}/{name}")
}
pub fn yaml_path(name: &str) -> String {
    format!("{PROFILES_DIR}/{name}/profile.yaml")
}
pub fn script_path(name: &str) -> String {
    format!("{RC_DIR}/suricata_{name}")
}
/// The profile's own rule files: the rules and the three lists that shape them.
/// Under /var/db (root's): nothing here belongs to the account Suricata runs as.
pub const DATA_ROOT: &str = "/var/db/vbsd-ids/profiles";
pub fn rules_dir(name: &str) -> String {
    format!("{DATA_ROOT}/{name}/rules")
}
pub fn threshold_path(name: &str) -> String {
    format!("{PROFILES_DIR}/{name}/threshold.config")
}
pub const LOG_ROOT: &str = "/var/log/suricata/profiles";
pub fn log_dir(name: &str) -> String {
    format!("/var/log/suricata/profiles/{name}")
}
pub fn pid_path(name: &str) -> String {
    format!("/var/run/suricata-{name}.pid")
}
pub fn socket_path(name: &str) -> String {
    format!("/var/run/suricata-{name}.socket")
}
pub fn service_name(name: &str) -> String {
    format!("suricata_{name}")
}

/// The stock file's `vars:` section with `HOME_NET` set to `home`. Suricata replaces a whole section of an
/// included file when the including file has a key of the same name, so a profile must carry the entire
/// section (found out on a real machine: with only `HOME_NET` the port variables were undefined).
///
/// # Errors
/// A sentence when the stock file has no `vars:` section or no active `HOME_NET`, or `home` is not valid.
pub fn vars_block(stock_yaml: &str, home: &[String]) -> Result<String, String> {
    let mut block = String::new();
    let mut inside = false;
    for line in stock_yaml.lines() {
        if line.trim_end() == "vars:" {
            inside = true;
        } else if inside && !line.is_empty() && !line.starts_with(char::is_whitespace) {
            break;
        }
        if inside {
            block.push_str(line);
            block.push('\n');
        }
    }
    if block.is_empty() {
        return Err("the stock suricata.yaml has no vars: section".into());
    }
    home::set(&block, home)
}

/// A small stock file for tests: only the `vars:` section matters here.
#[cfg(test)]
pub const TEST_STOCK: &str = "%YAML 1.1\n---\nvars:\n  address-groups:\n    HOME_NET: \"[192.168.0.0/16,10.0.0.0/8]\"\n    EXTERNAL_NET: \"!$HOME_NET\"\n  port-groups:\n    HTTP_PORTS: \"80\"\n    TEREDO_PORTS: 3544\n\n##\ndefault-log-dir: /var/log/suricata/\n";

/// The small file: only what differs from the stock one, plus the stock `vars:` section (see `vars_block`).
#[must_use]
pub fn profile_yaml(name: &str, vars: &str) -> String {
    format!(
        "%YAML 1.1\n---\n# Written by vbsd-ids for the profile {name}. Everything not listed here comes from the stock file.\n\
         # To remove this profile: service suricata_{name} stop, delete this directory, {rules}, {script}, and the\n\
         # suricata_{name}_enable and suricata_{name}_interface lines of /etc/rc.conf.\n\
         include: {STOCK_YAML}\n\
         default-log-dir: {log}\n\
         default-rule-path: {rules}\n\
         rule-files:\n  - suricata.rules\n\
         threshold-file: {thr}\n\
         pid-file: {pid}\n\
         unix-command:\n  enabled: yes\n  filename: {sock}\n\
         {vars}",
        script = script_path(name),
        log = log_dir(name),
        rules = rules_dir(name),
        thr = threshold_path(name),
        pid = pid_path(name),
        sock = socket_path(name),
    )
}

/// The start script: a plain rc.subr script. The cards come from `suricata_NAME_interface` in rc.conf as
/// `--pcap=CARD`, like the stock script does.
#[must_use]
pub fn rc_script(name: &str) -> String {
    format!(
        r#"#!/bin/sh
{SCRIPT_MARK}: {name}
# Written by vbsd-ids. Remove: service suricata_{name} stop; delete this file and {dir};
# delete the suricata_{name}_enable and suricata_{name}_interface lines of /etc/rc.conf.

# PROVIDE: suricata_{name}
# REQUIRE: DAEMON
# KEYWORD: shutdown

. /etc/rc.subr

name="suricata_{name}"
rcvar="suricata_{name}_enable"
load_rc_config $name

: ${{suricata_{name}_enable:="NO"}}
: ${{suricata_{name}_interface:=""}}

command="/usr/local/bin/suricata"
pidfile="{pid}"
required_files="{yaml}"
start_precmd="suricata_{name}_prestart"
command_args="-D -c {yaml} --pidfile ${{pidfile}}"

suricata_{name}_prestart()
{{
	if [ -z "${{suricata_{name}_interface}}" ]; then
		echo "suricata_{name}_interface is empty in rc.conf: no card to capture on" >&2
		return 1
	fi
	# /var/log/suricata belongs to Suricata's account: never create or chown anything through a link there.
	if [ -L {logroot} ] || [ -L {log} ]; then
		echo "{log} is reached through a link: refusing to touch it" >&2
		return 1
	fi
	[ -d {logroot} ] || mkdir {logroot} || return 1
	[ -d {log} ] || mkdir {log} || return 1
	chown -h "$(stat -f %Su:%Sg /var/log/suricata)" {log}
	for i in ${{suricata_{name}_interface}}; do
		command_args="${{command_args}} --pcap=${{i}}"
	done
}}

run_rc_command "$1"
"#,
        dir = dir(name),
        pid = pid_path(name),
        yaml = yaml_path(name),
        log = log_dir(name),
        logroot = LOG_ROOT,
    )
}

/// `igb1 igb2.30` for the `suricata_NAME_interface` variable.
///
/// # Errors
/// A sentence when a card name is not a plain interface name, or none is given.
pub fn interface_value(cards: &[String]) -> Result<String, String> {
    if cards.is_empty() {
        return Err("a profile needs at least one card".into());
    }
    if cards.len() > 16 {
        return Err("more than 16 cards in one profile".into());
    }
    for c in cards {
        if !valid_iface(c) {
            return Err(format!("{c:?} is not a card name"));
        }
    }
    Ok(cards.join(" "))
}

/// What one profile looks like on the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub cards: Vec<String>,
    pub home: Vec<String>,
    pub running: bool,
    /// Resident memory in KiB when running.
    pub rss_kib: Option<u64>,
}

/// The cards of an rc.conf `suricata_NAME_interface="a b"` line.
#[must_use]
pub fn cards_from_rc(rc: &str, name: &str) -> Vec<String> {
    let key = format!("suricata_{name}_interface=");
    rc.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(&key).map(|v| v.trim().trim_matches('"').split_whitespace().map(str::to_string).collect()))
        .unwrap_or_default()
}

// ---- memory ----

/// What the machine reports about memory (bytes unless named otherwise).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemFacts {
    pub ram: u64,
    pub page: u64,
    pub free_pages: u64,
    pub inactive_pages: u64,
    pub cache_pages: u64,
    /// ZFS ARC size and its minimum (0 when ZFS is not in use).
    pub arc: u64,
    pub arc_min: u64,
    pub swap_used: u64,
}

pub const MB: u64 = 1024 * 1024;
/// What a first profile is assumed to need when nothing is running to measure. The figure was measured on
/// the test machine with one instance and the ET Open rules; it is shown as an estimate, never as a fact.
pub const TYPICAL_NEED: u64 = 600 * MB;

/// What can still be given without swapping: free, inactive and cache pages, plus what the ZFS cache would
/// give back, minus a margin of 10% of RAM (at least 256 MB) and what swap already holds.
#[must_use]
pub fn available(m: &MemFacts) -> u64 {
    let pages = (m.free_pages + m.inactive_pages + m.cache_pages).saturating_mul(m.page);
    let arc = m.arc.saturating_sub(m.arc_min);
    let margin = (m.ram / 10).max(256 * MB);
    pages.saturating_add(arc).saturating_sub(margin).saturating_sub(m.swap_used)
}

/// The need of one more instance: the largest running one, or the typical figure. The second value says
/// which of the two it is.
#[must_use]
pub fn need(running_rss_kib: &[u64]) -> (u64, bool) {
    match running_rss_kib.iter().max() {
        Some(k) => (k * 1024, true),
        None => (TYPICAL_NEED, false),
    }
}

fn mb(b: u64) -> u64 {
    b / MB
}

/// The warning shown before a profile is added, started or restarted; None when it fits.
#[must_use]
pub fn memory_warning(need: u64, measured: bool, avail: u64, swap_used: u64) -> Option<String> {
    if need <= avail {
        return None;
    }
    let basis = if measured { "the size of the largest running instance" } else { "a typical figure, not measured here" };
    let swap = if swap_used > 0 { format!(" The machine is already using {} MB of swap.", mb(swap_used)) } else { String::new() };
    Some(format!(
        "This profile needs about {} MB ({basis}); about {} MB can still be given without swapping.{swap} Starting it may push other things into swap or stop Suricata with an out-of-memory error. Remove a profile or start it anyway with a second confirm.",
        mb(need),
        mb(avail)
    ))
}

/// A card that is already in another profile, or in the stock instance's list.
#[must_use]
pub fn card_conflicts(want: &[String], others: &[(String, Vec<String>)]) -> Vec<String> {
    let mut out = Vec::new();
    for c in want {
        for (who, cards) in others {
            if cards.contains(c) {
                out.push(format!("{c} is already watched by {who}: every packet would alert twice"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn the_stdin_limits_hold_the_largest_list_the_screens_allow() {
        let net = "2001:0db8:0000:0000:0000:0000:0000:0000/128";
        assert_eq!(net.len(), 43);
        let homes: String = (0..crate::home::MAX_ENTRIES).map(|_| format!("{net}\n")).collect();
        assert!((homes.len() as u64) <= crate::home::LIST_BYTES, "{} > {}", homes.len(), crate::home::LIST_BYTES);
        let write: String = (0..16).map(|i| format!("card igb{i:02}.4094\n")).chain((0..crate::home::MAX_ENTRIES).map(|_| format!("home {net}\n"))).collect();
        assert!((write.len() as u64) <= WRITE_BYTES && write.lines().count() <= WRITE_LINES, "{}", write.len());
    }

    #[test]
    fn names_are_shell_safe_and_never_the_stock_instance() {
        for ok in ["iot", "guests", "wan2", "a"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "default", "stock", "suricata", "IoT", "2wan", "my-net", "a_b", "a b", "../x", "abcdefghijklmnopq", "a;b", "a/b"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    fn yaml(name: &str, home: &[&str]) -> String {
        profile_yaml(name, &vars_block(TEST_STOCK, &s(home)).unwrap())
    }

    #[test]
    fn the_vars_section_is_carried_whole_with_only_home_net_changed() {
        let v = vars_block(TEST_STOCK, &s(&["198.51.100.0/24"])).unwrap();
        assert!(v.starts_with("vars:\n") && v.contains("HOME_NET: \"198.51.100.0/24\"") && v.contains("EXTERNAL_NET") && v.contains("TEREDO_PORTS: 3544"), "{v}");
        assert!(!v.contains("default-log-dir") && !v.contains("192.168.0.0/16"), "{v}");
        assert!(vars_block("a: 1\n", &s(&["10.0.0.0/8"])).is_err());
        assert!(vars_block(TEST_STOCK, &[]).is_err());
    }

    #[test]
    fn the_yaml_carries_only_what_differs() {
        let y = yaml("iot", &["198.51.100.0/24"]);
        for w in ["include: /usr/local/etc/suricata/suricata.yaml", "default-log-dir: /var/log/suricata/profiles/iot", "pid-file: /var/run/suricata-iot.pid", "filename: /var/run/suricata-iot.socket", "HOME_NET: \"198.51.100.0/24\""] {
            assert!(y.contains(w), "{w}\n{y}");
        }
        assert!(yaml("iot", &["10.0.0.0/8", "192.0.2.0/24"]).contains("HOME_NET: \"[10.0.0.0/8,192.0.2.0/24]\""));
        for w in ["default-rule-path: /var/db/vbsd-ids/profiles/iot/rules", "rule-files:\n  - suricata.rules\n", "threshold-file: /usr/local/etc/suricata/profiles/iot/threshold.config"] {
            assert!(y.contains(w), "{w}\n{y}");
        }
    }

    #[test]
    fn the_script_is_marked_and_takes_its_cards_from_rc_conf() {
        let r = rc_script("iot");
        assert!(r.starts_with("#!/bin/sh\n# vbsd-ids profile script: iot\n"));
        for w in ["name=\"suricata_iot\"", "rcvar=\"suricata_iot_enable\"", "${suricata_iot_interface}", "--pcap=${i}", "pidfile=\"/var/run/suricata-iot.pid\"", "-c /usr/local/etc/suricata/profiles/iot/profile.yaml", "run_rc_command \"$1\"", ": ${suricata_iot_enable:=\"NO\"}"] {
            assert!(r.contains(w), "{w}\n{r}");
        }
    }

    #[test]
    fn cards_are_read_from_rc_conf() {
        assert_eq!(cards_from_rc("suricata_iot_enable=\"YES\"\nsuricata_iot_interface=\"igb2.30 igb2.40\"\nsuricata_wan_interface=\"igb0\"\n", "iot"), ["igb2.30", "igb2.40"]);
        assert!(cards_from_rc("x=1\n", "iot").is_empty());
        assert_eq!(interface_value(&s(&["igb1", "igb2.30"])).unwrap(), "igb1 igb2.30");
        assert!(interface_value(&[]).is_err() && interface_value(&s(&["a b"])).is_err() && interface_value(&s(&["-x"])).is_err());
    }

    #[test]
    fn available_memory_is_what_can_be_given_without_swapping() {
        let m = MemFacts { ram: 4096 * MB, page: 4096, free_pages: 100 * MB / 4096, inactive_pages: 300 * MB / 4096, cache_pages: 0, arc: 500 * MB, arc_min: 100 * MB, swap_used: 0 };
        // 100 + 300 + (500-100) = 800 MB, minus max(10% of 4096 = 409, 256) = 409 -> 391
        assert_eq!(mb(available(&m)), 390);
        let swapping = MemFacts { swap_used: 100 * MB, ..m };
        assert_eq!(mb(available(&swapping)), 290);
        assert_eq!(available(&MemFacts { ram: 1024 * MB, ..Default::default() }), 0, "never negative");
    }

    #[test]
    fn the_need_is_the_largest_running_instance_or_the_typical_figure() {
        assert_eq!(need(&[300_000, 600_000]), (600_000 * 1024, true));
        assert_eq!(need(&[]), (TYPICAL_NEED, false));
    }

    #[test]
    fn the_memory_warning_names_both_figures_and_is_silent_when_it_fits() {
        assert!(memory_warning(600 * MB, true, 700 * MB, 0).is_none());
        let w = memory_warning(600 * MB, true, 450 * MB, 0).unwrap();
        assert!(w.contains("needs about 600 MB") && w.contains("about 450 MB can still be given") && w.contains("second confirm") && w.contains("largest running"), "{w}");
        assert!(memory_warning(600 * MB, false, 0, 50 * MB).unwrap().contains("not measured here") );
        assert!(memory_warning(600 * MB, false, 0, 50 * MB).unwrap().contains("50 MB of swap"));
    }

    #[test]
    fn a_card_in_two_instances_is_named() {
        let c = card_conflicts(&s(&["igb1", "igb2"]), &[("the stock instance".into(), s(&["igb0", "igb2"]))]);
        assert_eq!(c, ["igb2 is already watched by the stock instance: every packet would alert twice"]);
    }
}
