#![allow(clippy::unwrap_used)]

//! `uninstall.sh --jail` and the jail arguments of `install.sh`, on a fake tree with a fake `jls` and `jexec`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn script(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contrib/freebsd").join(name)
}

fn put(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, text).unwrap();
}

/// A folder that is removed when the test ends (a copy of the helper binary in it is tens of MB).
pub struct Tree(PathBuf);

impl std::ops::Deref for Tree {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fake router with vbsd-vpn installed for the jails `kea` and `dns`; returns the tree and the fake bin folder.
fn tree(tag: &str) -> (Tree, PathBuf) {
    let d = std::env::temp_dir().join(format!("vbsd-vpn-jscripts-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    put(&d, "usr/local/bin/vbsd-vpn", "program");
    put(&d, "usr/local/libexec/vbsd-vpn-gate", "gate");
    put(&d, "usr/local/libexec/vbsd-vpn-jail", "wrapper");
    std::fs::create_dir_all(d.join("usr/local/sbin")).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_vbsd-vpn-admin"), d.join("usr/local/sbin/vbsd-vpn-admin")).unwrap();
    put(&d, "usr/local/etc/vbsd-jails.allow", "# jails the vbsd tools may manage\nkea\ndns\nother /opt/helper\n");
    let sudoers = vbsd_vpn::sudoers::render("alice", &["kea".to_string(), "dns".to_string()]).unwrap();
    put(&d, "usr/local/etc/sudoers.d/vbsd-vpn", &sudoers);
    let bin = d.join("fakebin");
    std::fs::create_dir_all(&bin).unwrap();
    let exe = |name: &str, body: &str| {
        std::fs::write(bin.join(name), format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    exe("jls", &format!("grep -qx \"$2\" \"{}/running\"\n", d.display()));
    exe("jexec", &format!("printf '%s\\n' \"$*\" >> \"{d}/jexec.log\"\ncase \"$*\" in\n  *'cat /var/db/vbsd-vpn/pending'*) cat \"{d}/pending\" 2>/dev/null ;;\n  *' test -e '*) exit 1 ;;\nesac\nexit 0\n", d = d.display()));
    std::fs::write(d.join("running"), "kea\ndns\nother\n").unwrap();
    (Tree(d), bin)
}

fn uninstall(d: &Path, bin: &Path, args: &[&str]) -> Output {
    Command::new("sh").arg(script("uninstall.sh")).args(args).env("DESTDIR", d).env("PATH", format!("{}:/usr/bin:/bin", bin.display())).output().unwrap()
}

fn read(d: &Path, rel: &str) -> String {
    std::fs::read_to_string(d.join(rel)).unwrap()
}

#[test]
fn uninstalling_one_jail_removes_its_helper_its_allowlist_line_and_its_sudoers_entries_only() {
    let (d, bin) = tree("one");
    let out = uninstall(&d, &bin, &["--jail", "kea"]);
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(read(&d, "jexec.log").contains("kea rm -f /usr/local/sbin/vbsd-vpn-admin /usr/local/sbin/vbsd-vpn-admin.new"));
    assert_eq!(read(&d, "usr/local/etc/vbsd-jails.allow"), "# jails the vbsd tools may manage\ndns\nother /opt/helper\n");
    let sudoers = read(&d, "usr/local/etc/sudoers.d/vbsd-vpn");
    assert!(!sudoers.contains("vbsd-vpn-jail kea ") && sudoers.contains("vbsd-vpn-jail dns show-vpn-conf") && sudoers.contains("alice ALL=(root) NOPASSWD: VBSD_VPN"), "{sudoers}");
    for kept in ["usr/local/bin/vbsd-vpn", "usr/local/libexec/vbsd-vpn-gate", "usr/local/libexec/vbsd-vpn-jail", "usr/local/sbin/vbsd-vpn-admin"] {
        assert!(d.join(kept).exists(), "{kept} stays: only the jail was removed");
    }
}

#[test]
fn the_last_jail_takes_the_wrapper_with_it_and_an_allowlisted_helper_path_is_used() {
    let (d, bin) = tree("last");
    assert!(uninstall(&d, &bin, &["--jail", "kea"]).status.success());
    assert!(uninstall(&d, &bin, &["--jail", "other"]).status.success());
    assert!(read(&d, "jexec.log").contains("other rm -f /opt/helper /opt/helper.new"));
    assert!(uninstall(&d, &bin, &["--jail", "dns"]).status.success());
    assert!(!d.join("usr/local/libexec/vbsd-vpn-jail").exists());
    assert!(!read(&d, "usr/local/etc/sudoers.d/vbsd-vpn").contains("vbsd-vpn-jail"));
}

#[test]
fn a_waiting_guard_a_stopped_jail_and_an_unlisted_one_change_nothing() {
    let (d, bin) = tree("refuse");
    std::fs::write(d.join("pending"), "1794749707 1794749767\n").unwrap();
    let allow = read(&d, "usr/local/etc/vbsd-jails.allow");
    let out = uninstall(&d, &bin, &["--jail", "kea"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("rollback guard"), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!read(&d, "jexec.log").contains("rm -f"), "nothing was removed");
    assert_eq!(read(&d, "usr/local/etc/vbsd-jails.allow"), allow);
    std::fs::remove_file(d.join("pending")).unwrap();
    std::fs::write(d.join("running"), "").unwrap();
    assert_eq!(uninstall(&d, &bin, &["--jail", "dns"]).status.code(), Some(1), "a stopped jail");
    std::fs::write(d.join("running"), "nobody\n").unwrap();
    let out = uninstall(&d, &bin, &["--jail", "nobody"]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("not on the allowlist"));
    assert_eq!(read(&d, "usr/local/etc/vbsd-jails.allow"), allow);
}

#[test]
fn bad_jail_arguments_are_refused_by_both_scripts() {
    let (d, bin) = tree("bad");
    for args in [vec!["--jail"], vec!["--jail", "-x"], vec!["--jail", "a b"], vec!["--jail", "../x"], vec!["--jail", "kea", "--purge"], vec!["--jail", "kea;id"]] {
        assert_eq!(uninstall(&d, &bin, &args).status.code(), Some(1), "{args:?}");
    }
    assert!(!d.join("jexec.log").exists());
    for bad in ["a b", "-x", "../x", "k".repeat(33).as_str()] {
        let out = Command::new("sh").arg(script("install.sh")).args(["alice", "--jail", bad]).env_remove("DESTDIR").output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{bad}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("usable jail name"));
    }
}

#[test]
fn the_plain_uninstall_removes_the_wrapper_but_leaves_the_jails_and_says_so() {
    let (d, bin) = tree("plain");
    let out = uninstall(&d, &bin, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!d.join("usr/local/libexec/vbsd-vpn-jail").exists());
    assert!(String::from_utf8_lossy(&out.stdout).contains("uninstall.sh --jail NAME"));
    assert!(d.join("usr/local/etc/vbsd-jails.allow").exists());
    assert!(!std::fs::read_to_string(d.join("jexec.log")).unwrap_or_default().contains("rm -f"));
}

#[test]
fn a_jail_stays_on_the_shared_allowlist_while_another_tool_still_uses_it() {
    let (d, bin) = tree("shared");
    put(&d, "usr/local/etc/sudoers.d/vbsd-other", "bob ALL=(root) NOPASSWD: /usr/local/libexec/vbsd-other-jail kea leases\n");
    let out = uninstall(&d, &bin, &["--jail", "kea"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stdout).contains("stays on"), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(read(&d, "usr/local/etc/vbsd-jails.allow").contains("kea\n"), "the other tool still needs it");
    assert!(read(&d, "jexec.log").contains("kea rm -f"), "this tool's helper was removed all the same");
    assert!(!read(&d, "usr/local/etc/sudoers.d/vbsd-vpn").contains("vbsd-vpn-jail kea "), "and its sudoers entries");
    // A jail that is no longer on the allowlist but is still in this tool's sudoers file can be removed.
    let (d, bin) = tree("unlisted");
    std::fs::write(d.join("usr/local/etc/vbsd-jails.allow"), "dns\n").unwrap();
    let out = uninstall(&d, &bin, &["--jail", "kea"]);
    assert!(out.status.success());
    assert!(read(&d, "jexec.log").contains("kea rm -f /usr/local/sbin/vbsd-vpn-admin"), "{}", read(&d, "jexec.log"));
}
