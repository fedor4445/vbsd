#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use std::process::Command;

#[test]
fn version_flag_prints_name_and_version() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-dns")).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vbsd-dns 0.1.0");
}

#[test]
fn admin_binary_prints_usage_without_arguments() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-dns-admin")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    for verb in ["show-conf", "apply", "flush", "restore", "print-sudoers"] {
        assert!(err.contains(verb), "usage should name {verb}: {err}");
    }
}

#[test]
fn print_sudoers_works_from_the_real_binary_and_has_no_wildcard() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-dns-admin")).args(["print-sudoers", "alice", "dns1"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("alice ALL=(root) NOPASSWD: VBSD_DNS") && text.contains("vbsd-dns-jail dns1 apply") && !text.contains('*'), "{text}");
}

#[test]
fn a_bad_config_prints_a_clear_error_and_exits_1_before_touching_the_terminal() {
    let dir = std::env::temp_dir().join(format!("vbsd-dns-cli-badconfig-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.toml");
    std::fs::write(&file, "hots = \"x\"\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-dns")).arg("--config").arg(&file).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("hots") && err.contains("config.toml") && !err.contains("panicked"), "{err}");
    assert!(out.stdout.is_empty());
}

#[test]
fn a_host_that_ssh_could_misread_is_refused_before_any_connection() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-dns")).args(["--status", "--host=-oProxyCommand=x"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("safely"), "{}", String::from_utf8_lossy(&out.stderr));
}
