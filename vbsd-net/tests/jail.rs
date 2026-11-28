#![allow(clippy::unwrap_used)]

//! The jail wrapper: it runs the helper inside an allowed, running jail, and nothing else.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    /// A folder with a copy of the wrapper that points at fake `jls`, `jexec` and an allowlist.
    fn new(tag: &str, allow: &str, running: &[&str]) -> Sandbox {
        let dir = std::env::temp_dir().join(format!("vbsd-net-jail-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("allow"), allow).unwrap();
        std::fs::write(dir.join("running"), running.join("\n")).unwrap();
        std::fs::write(dir.join("vnet"), "1").unwrap();
        // jls: `jls -j NAME jid` succeeds only for a running jail; `jls -j NAME vnet` prints the value.
        let jls = format!("#!/bin/sh\ngrep -qx \"$2\" \"{d}/running\" || exit 1\n[ \"$3\" = vnet ] && cat \"{d}/vnet\" 2>/dev/null\nexit 0\n", d = dir.display());
        write_exe(&dir.join("jls"), &jls);
        let jexec = format!("#!/bin/sh\necho \"JEXEC $*\" >> \"{d}/jexec.log\"\ncat >> \"{d}/stdin.log\"\n", d = dir.display());
        write_exe(&dir.join("jexec"), &jexec);
        let src = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contrib/freebsd/vbsd-net-jail")).unwrap();
        let script = src
            .replace("ALLOW=/usr/local/etc/vbsd-jails.allow", &format!("ALLOW={}/allow", dir.display()))
            .replace("JLS=/usr/sbin/jls", &format!("JLS={}/jls", dir.display()))
            .replace("JEXEC=/usr/sbin/jexec", &format!("JEXEC={}/jexec", dir.display()));
        std::fs::write(dir.join("wrapper"), script).unwrap();
        Sandbox { dir }
    }

    fn run(&self, args: &[&str], stdin: &str) -> (i32, String, String) {
        let mut child = Command::new("sh").arg(self.dir.join("wrapper")).args(args).env_clear().env("PATH", "/usr/bin:/bin").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
    }

    fn jexec_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("jexec.log")).unwrap_or_default()
    }
}

fn write_exe(path: &std::path::Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

const HELPER: &str = "/usr/local/sbin/vbsd-net-admin";

#[test]
fn the_card_reads_reach_the_helper_in_the_jail_and_take_no_arguments() {
    let verb = "show-hw";
    {
        let s = Sandbox::new("hw", "kea\n", &["kea"]);
        assert_eq!(s.run(&["kea", verb], "").0, 0, "{verb}");
        assert_eq!(s.jexec_log().trim(), format!("JEXEC kea {HELPER} {verb}"));
        let s = Sandbox::new("hwx", "kea\n", &["kea"]);
        assert_ne!(s.run(&["kea", verb, "extra"], "").0, 0, "{verb} with an argument");
    }
}

#[test]
fn the_arp_log_verbs_reach_the_helper_in_the_jail_with_exactly_their_words() {
    for words in [
        vec!["show-arp-log"],
        vec!["arp-log", "on"],
        vec!["arp-log", "off"],
    ] {
        let s = Sandbox::new("arp", "kea\n", &["kea"]);
        let mut args = vec!["kea"];
        args.extend(words.iter().copied());
        assert_eq!(s.run(&args, "").0, 0, "{words:?}");
        assert_eq!(
            s.jexec_log().trim(),
            format!("JEXEC kea {HELPER} {}", words.join(" "))
        );
    }
}

#[test]
fn an_allowed_running_vnet_jail_runs_the_helper_inside_with_exactly_the_given_words() {
    let s = Sandbox::new("ok", "# comment\n\nkea\n", &["kea"]);
    let (code, _, err) = s.run(&["kea", "show-rcconf"], "");
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.jexec_log().trim(), format!("JEXEC kea {HELPER} show-rcconf"));
    let s = Sandbox::new("args", "kea\n", &["kea"]);
    assert_eq!(s.run(&["kea", "apply", SHA, "--guard", "60"], "[ ]\n").0, 0);
    assert_eq!(s.jexec_log().trim(), format!("JEXEC kea {HELPER} apply {SHA} --guard 60"));
    assert_eq!(std::fs::read_to_string(s.dir.join("stdin.log")).unwrap(), "[ ]\n", "standard input goes through");
}

#[test]
fn a_jail_without_its_own_network_stack_is_refused_and_both_value_spellings_pass() {
    for ok in ["1", "new"] {
        let s = Sandbox::new("vnet-ok", "kea\n", &["kea"]);
        std::fs::write(s.dir.join("vnet"), ok).unwrap();
        assert_eq!(s.run(&["kea", "show-rcconf"], "").0, 0, "{ok}");
    }
    for bad in ["inherit", "0", ""] {
        let s = Sandbox::new("vnet-bad", "kea\n", &["kea"]);
        std::fs::write(s.dir.join("vnet"), bad).unwrap();
        let (code, _, err) = s.run(&["kea", "show-rcconf"], "");
        assert_eq!(code, 2, "{bad:?}");
        assert!(err.contains("vnet"), "{err}");
        assert_eq!(s.jexec_log(), "");
    }
}

#[test]
fn an_allowlist_line_may_name_the_helper_inside_the_jail() {
    let s = Sandbox::new("helper", "kea /opt/vbsd/vbsd-net-admin\ndns\n", &["kea", "dns"]);
    assert_eq!(s.run(&["kea", "show-rcconf"], "").0, 0);
    assert_eq!(s.jexec_log().trim(), "JEXEC kea /opt/vbsd/vbsd-net-admin show-rcconf");
    assert_eq!(s.run(&["dns", "show-rcconf"], "").0, 0);
    assert!(s.jexec_log().contains(&format!("JEXEC dns {HELPER} show-rcconf")));
}

#[test]
fn a_jail_that_is_not_listed_or_not_running_runs_nothing() {
    let s = Sandbox::new("unlisted", "kea\n", &["kea", "other"]);
    assert_eq!(s.run(&["other", "show-rcconf"], "").0, 2, "running but not on the allowlist");
    let s = Sandbox::new("stopped", "kea\n", &[]);
    let (code, _, err) = s.run(&["kea", "show-rcconf"], "");
    assert_eq!(code, 2);
    assert!(err.contains("not running"), "{err}");
    assert_eq!(s.jexec_log(), "");
}

#[test]
fn a_missing_allowlist_allows_nothing_and_a_name_is_matched_whole() {
    let s = Sandbox::new("none", "", &["kea"]);
    std::fs::remove_file(s.dir.join("allow")).unwrap();
    assert_eq!(s.run(&["kea", "show-rcconf"], "").0, 2);
    let s = Sandbox::new("whole", "kea-prod\nkea2 \n", &["kea", "kea-prod"]);
    assert_eq!(s.run(&["kea", "show-rcconf"], "").0, 2, "a prefix of an allowed name is not allowed");
    assert_eq!(s.run(&["kea-prod", "show-rcconf"], "").0, 0);
}

#[test]
fn hostile_names_verbs_and_arguments_are_refused_before_anything_runs() {
    let long = "k".repeat(33);
    let s = Sandbox::new("evil", &format!("kea\n../x\n-x\n{long}\n"), &["kea", "../x", "-x", long.as_str()]);
    let upper = SHA.to_uppercase();
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["kea"],
        vec!["../x", "show-rcconf"],
        vec!["-x", "show-rcconf"],
        vec!["", "show-rcconf"],
        vec!["kea;id", "show-rcconf"],
        vec!["kea\nid", "show-rcconf"],
        vec![long.as_str(), "show-rcconf"],
        vec!["kea", "frobnicate"],
        vec!["kea", "show-rcconf", "extra"],
        vec!["kea", "arp-log"],
        vec!["kea", "arp-log", "maybe"],
        vec!["kea", "arp-log", "on", "off"],
        vec!["kea", "show-arp-log", "x"],
        vec!["kea", "print-sudoers", "alice"],
        vec!["kea", "print-sudoers"],
        vec!["kea", "guard-run"],
        vec!["kea", "guard-run", "1794749707", "60"],
        vec!["kea", "apply"],
        vec!["kea", "apply", "short"],
        vec!["kea", "apply", upper.as_str()],
        vec!["kea", "apply", SHA, "--guard"],
        vec!["kea", "apply", SHA, "--other", "60"],
        vec!["kea", "apply", SHA, "--guard", "abc"],
        vec!["kea", "apply", SHA, "--guard", "60", "extra"],
        vec!["kea", "confirm"],
        vec!["kea", "confirm", "12a"],
        vec!["kea", "confirm", "1234567890123"],
        vec!["kea", "confirm", "1", "2"],
        vec!["kea", "restore", "now"],
    ];
    for c in cases {
        let (code, _, _) = s.run(&c, "");
        assert_eq!(code, 2, "{c:?}");
    }
    assert_eq!(s.jexec_log(), "", "nothing was run");
}

#[test]
fn an_allowlist_helper_path_with_odd_characters_is_refused() {
    for bad in ["kea relative/path", "kea /a b/c", "kea /a;id", "kea /a$(id)"] {
        let s = Sandbox::new("badpath", &format!("{bad}\n"), &["kea"]);
        assert_eq!(s.run(&["kea", "show-rcconf"], "").0, 2, "{bad}");
        assert_eq!(s.jexec_log(), "");
    }
}

#[test]
fn the_wrapper_parses() {
    let out = Command::new("sh").arg("-n").arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contrib/freebsd/vbsd-net-jail")).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
