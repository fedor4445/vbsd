#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
//! The program as a person runs it: arguments, `--status` over a fake ssh, and the packaging scripts.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn vbsd_fw() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vbsd-fw"))
}

#[test]
fn version_flag_prints_name_and_version() {
    let out = vbsd_fw().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("vbsd-fw "), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn the_helper_prints_usage_without_arguments_and_exits_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-fw-admin")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage: vbsd-fw-admin"));
}

fn empty_config(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vbsd-fw-cli-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = dir.join("config.toml");
    std::fs::write(&c, "").unwrap();
    c
}

#[test]
fn without_a_host_or_local_it_says_where_to_point_it_and_exits_1() {
    let out = vbsd_fw().arg("--config").arg(empty_config("nohost")).arg("--status").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--host") && err.contains("--local"), "{err}");
}

#[test]
fn local_and_host_together_are_refused() {
    let out = vbsd_fw().arg("--config").arg(empty_config("both")).args(["--local", "--host", "router.example", "--status"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("choose one"));
}

#[test]
fn a_host_ssh_could_misread_is_refused_before_ssh_starts() {
    let dir = fake_ssh("optionhost", false);
    let out = vbsd_fw().arg("--config").arg(empty_config("opt")).args(["--host=-oProxyCommand=x", "--status"]).env("PATH", path_with(&dir)).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!dir.join("ssh.log").exists(), "ssh was never started");
}

#[test]
fn a_bad_config_names_the_file_and_exits_1() {
    let c = empty_config("bad");
    std::fs::write(&c, "hots = \"x\"\n").unwrap();
    let out = vbsd_fw().arg("--config").arg(&c).arg("--status").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("config.toml") && err.contains("hots"), "{err}");
}

// ---- --status through a fake `ssh` that plays the router ----

const PF: &str = "set skip on lo0\n# vbsd-fw begin nat\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\n# vbsd-fw end nat\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\npass in quick on em1 inet proto tcp from any to (em1) port 22\nblock in on em1 inet all\n# vbsd-fw end filter\n";
const IFCONFIG: &str = "em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tinet 203.0.113.10 netmask 0xffffff00 broadcast 203.0.113.255\nem1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255\n";

/// A folder with a fake `ssh`: it logs its arguments and answers the helper's read verbs from
/// files, or fails like a router that cannot be reached.
fn fake_ssh(tag: &str, unreachable: bool) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("vbsd-fw-fakessh-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pf.conf"), PF).unwrap();
    std::fs::write(dir.join("ifconfig"), IFCONFIG).unwrap();
    let body = if unreachable {
        "echo 'ssh: connect to host router.example port 22: Connection timed out' >&2\nexit 255\n".to_string()
    } else {
        format!(
            "echo \"$@\" >> \"{d}/ssh.log\"\nfor a; do last=$a; done\ncase \"$last\" in\n  *show-pfconf) cat \"{d}/pf.conf\" ;;\n  *show-pf-rules) echo 'block drop in all' ;;\n  *show-pf-info) echo 'Status: Enabled for 0 days 00:01:00' ;;\n  *show-pf-enable) echo YES ;;\n  *show-ifconfig) cat \"{d}/ifconfig\" ;;\n  session) echo '192.0.2.77 1 192.0.2.1 22' ;;\n  *) exit 2 ;;\nesac\n",
            d = dir.display()
        )
    };
    let ssh = dir.join("ssh");
    std::fs::write(&ssh, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn path_with(dir: &Path) -> String {
    format!("{}:/usr/bin:/bin", dir.display())
}

fn status(dir: &Path, extra: &[&str]) -> Output {
    vbsd_fw().arg("--config").arg(empty_config("status")).args(["--host", "router.example", "--status"]).args(extra).env("PATH", path_with(dir)).output().unwrap()
}

#[test]
fn status_prints_one_line_over_ssh_and_exits_0() {
    let dir = fake_ssh("line", false);
    let out = status(&dir, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vbsd-fw: pf running, enabled at boot, nat 1, forwards 0, filter rules 2");
    let log = std::fs::read_to_string(dir.join("ssh.log")).unwrap();
    assert!(log.contains("BatchMode=yes") && log.contains("StrictHostKeyChecking=yes") && log.contains("-- fwadmin@router.example"), "{log}");
    assert!(log.contains("sudo -n /usr/local/sbin/vbsd-fw-admin show-pfconf"), "{log}");
}

#[test]
fn status_json_has_the_same_numbers() {
    let dir = fake_ssh("json", false);
    let out = status(&dir, &["--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((v["nat"].as_u64(), v["forwards"].as_u64(), v["filter"].as_u64()), (Some(1), Some(0), Some(2)));
    assert_eq!(v["pf_running"], true);
}

#[test]
fn status_exits_1_with_words_when_the_router_cannot_be_reached() {
    let dir = fake_ssh("down", true);
    let out = status(&dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot reach the router"), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
}

#[test]
fn help_names_every_flag() {
    let out = vbsd_fw().arg("--help").output().unwrap();
    let t = String::from_utf8_lossy(&out.stdout);
    for flag in ["--config", "--host", "--user", "--local", "--status", "--json", "--jail"] {
        assert!(t.contains(flag), "{flag} missing:\n{t}");
    }
}

// ---- contrib/freebsd scripts (run against a DESTDIR tree, never the real system) ----

fn script(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contrib/freebsd").join(name)
}

fn put(root: &Path, rel: &str, text: &str) -> PathBuf {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, text).unwrap();
    p
}

fn uninstall(dest: &Path, args: &[&str]) -> Output {
    Command::new("sh").arg(script("uninstall.sh")).args(args).env("DESTDIR", dest).output().unwrap()
}

/// A fake router tree: vbsd-fw installed, plus files that must survive.
fn fake_router(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vbsd-fw-un-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    put(&d, "usr/local/bin/vbsd-fw", "program");
    put(&d, "usr/local/sbin/vbsd-fw-admin", "helper");
    put(&d, "usr/local/libexec/vbsd-fw-gate", "gate");
    put(&d, "usr/local/etc/sudoers.d/vbsd-fw", "admin ALL=(root) NOPASSWD: /usr/local/sbin/vbsd-fw-admin restore\n");
    put(&d, "usr/local/bin/vbsd-fw.prev", "old program");
    put(&d, "usr/local/etc/sudoers.d/other", "someone else's entry\n");
    put(&d, "etc/pf.conf", PF);
    put(&d, "etc/rc.conf", "pf_enable=\"YES\"\n");
    put(&d, "var/db/vbsd-fw/backups/pf.conf.000000000001-00000", "old\n");
    d
}

#[test]
fn uninstall_removes_only_the_programs_the_gate_and_the_sudoers_file() {
    let d = fake_router("basic");
    let out = uninstall(&d, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for gone in ["usr/local/bin/vbsd-fw", "usr/local/sbin/vbsd-fw-admin", "usr/local/libexec/vbsd-fw-gate", "usr/local/etc/sudoers.d/vbsd-fw"] {
        assert!(!d.join(gone).exists(), "{gone} should be gone");
    }
    for kept in ["usr/local/bin/vbsd-fw.prev", "usr/local/etc/sudoers.d/other", "etc/pf.conf", "etc/rc.conf", "var/db/vbsd-fw/backups/pf.conf.000000000001-00000"] {
        assert!(d.join(kept).exists(), "{kept} must be left alone");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Left alone on purpose") && text.contains("pf.conf"), "{text}");
}

#[test]
fn uninstall_refuses_while_a_rollback_guard_is_waiting() {
    let d = fake_router("guard");
    put(&d, "var/db/vbsd-fw/pending", "1763000000 1763000060\n");
    let out = uninstall(&d, &[]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("rollback guard") && text.contains("vbsd-fw-admin restore"), "{text}");
    assert!(d.join("usr/local/bin/vbsd-fw").exists(), "nothing was removed");
}

#[test]
fn a_guard_that_was_decided_does_not_block_the_uninstall() {
    let d = fake_router("decided");
    put(&d, "var/db/vbsd-fw/pending", "1763000000 1763000060\n");
    put(&d, "var/db/vbsd-fw/decision-1763000000", "confirmed");
    let out = uninstall(&d, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!d.join("usr/local/bin/vbsd-fw").exists());
}

#[test]
fn purge_removes_the_backups_and_state_but_never_rc_conf() {
    let d = fake_router("purge");
    let out = uninstall(&d, &["--purge"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!d.join("var/db/vbsd-fw").exists(), "the backups and state go with --purge");
    assert!(d.join("etc/pf.conf").exists() && d.join("etc/rc.conf").exists());
}

#[test]
fn uninstalling_twice_or_when_nothing_is_installed_is_harmless() {
    let d = fake_router("twice");
    assert!(uninstall(&d, &[]).status.success());
    let out = uninstall(&d, &[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("not installed"), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(d.join("etc/pf.conf").exists());
}

#[test]
fn an_unknown_argument_is_refused_and_removes_nothing() {
    let d = fake_router("badarg");
    let out = uninstall(&d, &["--everything"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(d.join("usr/local/bin/vbsd-fw").exists());
}

#[test]
fn the_installer_refuses_to_run_without_root_and_without_an_account() {
    let out = Command::new("sh").arg(script("install.sh")).arg("alice").env_remove("DESTDIR").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("as root"), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn the_shell_scripts_parse() {
    for name in ["install.sh", "uninstall.sh", "vbsd-fw-gate", "vbsd-fw-jail"] {
        let out = Command::new("sh").arg("-n").arg(script(name)).output().unwrap();
        assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn the_rules_in_pf_conf_are_untouched_by_a_plain_uninstall() {
    let d = fake_router("rules");
    assert!(uninstall(&d, &[]).status.success());
    assert_eq!(std::fs::read_to_string(d.join("etc/pf.conf")).unwrap(), PF, "not one byte of pf.conf changed");
}

#[test]
fn strip_markers_removes_only_the_marker_comments_and_keeps_a_copy() {
    let d = fake_router("strip");
    let out = uninstall(&d, &["--strip-markers"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let after = std::fs::read_to_string(d.join("etc/pf.conf")).unwrap();
    assert_eq!(after, "set skip on lo0\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\npass in quick on em1 inet proto tcp from any to (em1) port 22\nblock in on em1 inet all\n");
    assert_eq!(std::fs::read_to_string(d.join("etc/pf.conf.before-vbsd-fw-removal")).unwrap(), PF);
}

#[test]
fn a_failing_grep_during_strip_markers_leaves_pf_conf_exactly_as_it_was() {
    use std::os::unix::fs::PermissionsExt;
    let d = fake_router("stripfail");
    let bin = std::env::temp_dir().join(format!("vbsd-fw-badgrep-{}", std::process::id()));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("grep"), "#!/bin/sh\necho 'grep: broken' >&2\nexit 2\n").unwrap();
    std::fs::set_permissions(bin.join("grep"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new("sh").arg(script("uninstall.sh")).arg("--strip-markers").env("DESTDIR", &d).env("PATH", format!("{}:/usr/bin:/bin", bin.display())).output().unwrap();
    assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(std::fs::read_to_string(d.join("etc/pf.conf")).unwrap(), PF, "not one byte changed");
    assert!(!d.join("etc/pf.conf.vbsd-fw-new").exists(), "no temp file left");
}

#[test]
fn strip_markers_keeps_the_files_mode() {
    use std::os::unix::fs::PermissionsExt;
    let d = fake_router("stripmode");
    std::fs::set_permissions(d.join("etc/pf.conf"), std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(uninstall(&d, &["--strip-markers"]).status.success());
    assert_eq!(std::fs::metadata(d.join("etc/pf.conf")).unwrap().permissions().mode() & 0o777, 0o640);
}

#[test]
fn strip_markers_leaves_other_comments_that_mention_the_tool() {
    let d = fake_router("strip2");
    put(&d, "etc/pf.conf", "# vbsd-fw begin nat\n# a note about # vbsd-fw begin nat\nx = \"# vbsd-fw end nat\"\n# vbsd-fw end nat\n");
    assert!(uninstall(&d, &["--strip-markers"]).status.success());
    assert_eq!(std::fs::read_to_string(d.join("etc/pf.conf")).unwrap(), "# a note about # vbsd-fw begin nat\nx = \"# vbsd-fw end nat\"\n");
}

#[test]
fn print_sudoers_lists_exact_entries_per_jail_and_refuses_bad_jail_names() {
    let admin = env!("CARGO_BIN_EXE_vbsd-fw-admin");
    let out = std::process::Command::new(admin).args(["print-sudoers", "alice", "kea", "dns"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("vbsd-fw-jail kea show-pfconf") && text.contains("vbsd-fw-jail dns restore") && !text.contains('*'), "{text}");
    let plain = std::process::Command::new(admin).args(["print-sudoers", "alice"]).output().unwrap();
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("-jail"), "no jail entries unless asked");
    for bad in ["-x", "a;b", "../x", "a b"] {
        let out = std::process::Command::new(admin).args(["print-sudoers", "alice", bad]).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad}");
    }
    let many: Vec<String> = (0..17).map(|i| format!("j{i}")).collect();
    let out = std::process::Command::new(admin).args(["print-sudoers", "alice"]).args(&many).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "at most 16 jails");
}

#[test]
fn a_jail_over_ssh_reads_through_the_wrapper() {
    let dir = fake_ssh("jail-ssh", false);
    let out = status(&dir, &["--jail", "kea"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let log = std::fs::read_to_string(dir.join("ssh.log")).unwrap();
    assert!(log.contains("sudo -n /usr/local/libexec/vbsd-fw-jail kea show-pfconf"), "{log}");
    assert!(!log.contains("/usr/local/sbin/vbsd-fw-admin"), "the host's helper is not used for a jail: {log}");
}

#[test]
fn a_hostile_jail_name_is_refused_before_ssh_starts() {
    let dir = fake_ssh("jail-evil", false);
    for bad in ["-x", "a;b", "../x", "a b", "", &"k".repeat(33)] {
        let out = status(&dir, &[&format!("--jail={bad}")]);
        assert_eq!(out.status.code(), Some(1), "{bad:?}");
    }
    assert!(!dir.join("ssh.log").exists(), "ssh was never started");
}
