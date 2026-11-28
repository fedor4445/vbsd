#![allow(clippy::unwrap_used)]

//! The uninstall script under DESTDIR: it removes the programs and the sudoers file, refuses while
//! the Kea config still includes the file vbsd-dhcp made, and never touches Kea's files.

use std::path::{Path, PathBuf};
use std::process::Command;

fn tree(tag: &str, kea: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vbsd-dhcp-uninstall-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    for dir in ["usr/local/bin", "usr/local/sbin", "usr/local/libexec", "usr/local/etc/sudoers.d", "usr/local/etc/kea", "var/db/vbsd-dhcp/backups"] {
        std::fs::create_dir_all(d.join(dir)).unwrap();
    }
    for f in ["usr/local/bin/vbsd-dhcp", "usr/local/sbin/vbsd-dhcp-admin", "usr/local/libexec/vbsd-dhcp-gate", "usr/local/etc/sudoers.d/vbsd-dhcp", "usr/local/etc/kea/subnets.json", "var/db/vbsd-dhcp/backups/one"] {
        std::fs::write(d.join(f), "x").unwrap();
    }
    std::fs::write(d.join("usr/local/etc/kea/kea-dhcp4.conf"), kea).unwrap();
    d
}

fn run(dest: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new("sh").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/freebsd/uninstall.sh")).args(args).env("DESTDIR", dest).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
}

const PLAIN: &str = "{ \"Dhcp4\": { \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\" } ] } }";
const INCLUDING: &str = "{ \"Dhcp4\": { \"subnet4\": <?include \"/usr/local/etc/kea/subnets.json\"?> } }";

#[test]
fn after_an_eject_it_removes_the_programs_and_the_sudoers_file_and_leaves_everything_else() {
    let d = tree("plain", PLAIN);
    let (code, out) = run(&d, &[]);
    assert_eq!(code, 0, "{out}");
    for gone in ["usr/local/bin/vbsd-dhcp", "usr/local/sbin/vbsd-dhcp-admin", "usr/local/libexec/vbsd-dhcp-gate", "usr/local/etc/sudoers.d/vbsd-dhcp"] {
        assert!(!d.join(gone).exists(), "{gone} should be removed");
    }
    for kept in ["usr/local/etc/kea/kea-dhcp4.conf", "usr/local/etc/kea/subnets.json", "var/db/vbsd-dhcp/backups/one"] {
        assert!(d.join(kept).exists(), "{kept} must stay");
    }
    assert_eq!(std::fs::read_to_string(d.join("usr/local/etc/kea/kea-dhcp4.conf")).unwrap(), PLAIN);
}

#[test]
fn while_the_config_still_includes_the_tools_file_nothing_is_removed() {
    let d = tree("including", INCLUDING);
    let (code, out) = run(&d, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("press E") || out.contains("E (eject)"), "{out}");
    for kept in ["usr/local/bin/vbsd-dhcp", "usr/local/sbin/vbsd-dhcp-admin", "usr/local/libexec/vbsd-dhcp-gate", "usr/local/etc/sudoers.d/vbsd-dhcp", "usr/local/etc/kea/subnets.json"] {
        assert!(d.join(kept).exists(), "{kept} must stay");
    }
}

#[test]
fn a_commented_out_include_does_not_block_the_uninstall() {
    let d = tree("commented", "{ \"Dhcp4\": {\n // \"subnet4\": <?include \"/usr/local/etc/kea/subnets.json\"?>\n \"subnet4\": [ ] } }");
    assert_eq!(run(&d, &[]).0, 0);
}

#[test]
fn a_second_run_says_there_is_nothing_to_do_and_odd_arguments_are_refused() {
    let d = tree("twice", PLAIN);
    assert_eq!(run(&d, &[]).0, 0);
    let (code, out) = run(&d, &[]);
    assert_eq!(code, 0);
    assert!(out.contains("not installed"), "{out}");
    let d = tree("args", PLAIN);
    for a in [vec!["--purge"], vec!["--jail"], vec!["--jail", "-x"], vec!["--jail", "a b"]] {
        assert_eq!(run(&d, &a).0, 1, "{a:?}");
    }
    assert!(d.join("usr/local/bin/vbsd-dhcp").exists());
}
