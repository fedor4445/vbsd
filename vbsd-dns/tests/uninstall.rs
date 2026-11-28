#![allow(clippy::unwrap_used)]

//! The uninstall script under DESTDIR: it removes the programs and the sudoers file and never the
//! resolver's own files or the file vbsd-dns wrote.

use std::path::{Path, PathBuf};
use std::process::Command;

fn tree(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vbsd-dns-uninstall-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    for dir in ["usr/local/bin", "usr/local/sbin", "usr/local/libexec", "usr/local/etc/sudoers.d", "var/unbound/conf.d", "var/db/vbsd-dns/backups"] {
        std::fs::create_dir_all(d.join(dir)).unwrap();
    }
    for f in ["usr/local/bin/vbsd-dns", "usr/local/sbin/vbsd-dns-admin", "usr/local/libexec/vbsd-dns-gate", "usr/local/etc/sudoers.d/vbsd-dns", "var/unbound/conf.d/vbsd-dns.conf", "var/unbound/unbound.conf", "var/db/vbsd-dns/backups/one"] {
        std::fs::write(d.join(f), "x").unwrap();
    }
    d
}

fn run(dest: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new("sh").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/freebsd/uninstall.sh")).args(args).env("DESTDIR", dest).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr))
}

#[test]
fn it_removes_the_programs_and_the_sudoers_file_and_leaves_everything_else() {
    let d = tree("plain");
    let (code, out) = run(&d, &[]);
    assert_eq!(code, 0, "{out}");
    for gone in ["usr/local/bin/vbsd-dns", "usr/local/sbin/vbsd-dns-admin", "usr/local/libexec/vbsd-dns-gate", "usr/local/etc/sudoers.d/vbsd-dns"] {
        assert!(!d.join(gone).exists(), "{gone} should be removed");
    }
    for kept in ["var/unbound/conf.d/vbsd-dns.conf", "var/unbound/unbound.conf", "var/db/vbsd-dns/backups/one"] {
        assert!(d.join(kept).exists(), "{kept} must stay");
    }
    assert!(out.contains("keeps working"), "{out}");
}

#[test]
fn a_second_run_says_there_is_nothing_to_do() {
    let d = tree("twice");
    assert_eq!(run(&d, &[]).0, 0);
    let (code, out) = run(&d, &[]);
    assert_eq!(code, 0);
    assert!(out.contains("not installed"), "{out}");
}

#[test]
fn arguments_it_does_not_know_are_refused() {
    let d = tree("args");
    for a in [vec!["--purge"], vec!["--jail"], vec!["--jail", "-x"], vec!["--jail", "a b"]] {
        let (code, _) = run(&d, &a);
        assert_eq!(code, 1, "{a:?}");
    }
    assert!(d.join("usr/local/bin/vbsd-dns").exists());
}
