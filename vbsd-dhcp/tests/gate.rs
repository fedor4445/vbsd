#![allow(clippy::unwrap_used)]

//! The forced-command script of the remote account: it passes on only the helper's verbs.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A folder with a fake `sudo` that prints what it was given and then its standard input.
fn fake_bin(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vbsd-dhcp-gate-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sudo = dir.join("sudo");
    std::fs::write(&sudo, "#!/bin/sh\necho \"SUDO $*\"\ncat\n").unwrap();
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// Run the gate with this `SSH_ORIGINAL_COMMAND`; returns (exit code, stdout).
fn gate(tag: &str, command: Option<&str>, stdin: &str) -> (i32, String) {
    let bin = fake_bin(tag);
    let mut c = Command::new("sh");
    c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/freebsd/vbsd-dhcp-gate"))
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("SSH_CONNECTION", "192.0.2.5 5555 192.0.2.1 22")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cmd) = command {
        c.env("SSH_ORIGINAL_COMMAND", cmd);
    }
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string())
}

const HELPER: &str = "/usr/local/sbin/vbsd-dhcp-admin";
const WRAPPER: &str = "/usr/local/libexec/vbsd-dhcp-jail";

#[test]
fn the_verbs_pass_through_sudo_with_exactly_the_given_words() {
    for (i, verb) in ["leases", "show-kea-conf", "show-ifconfig", "subnets-restore", "setup-restore"].iter().enumerate() {
        let (code, out) = gate(&format!("v{i}"), Some(&format!("sudo -n {HELPER} {verb}")), "");
        assert_eq!(code, 0, "{verb}");
        assert_eq!(out.trim(), format!("SUDO -n {HELPER} {verb}"));
    }
}

#[test]
fn the_hash_verbs_pass_and_the_applying_ones_pass_their_input_through() {
    for verb in ["subnets-apply", "interfaces-apply", "setup-apply", "setup-revert"] {
        let (code, out) = gate("apply", Some(&format!("sudo -n {HELPER} {verb} {SHA}")), "[\"em1\"]");
        assert_eq!(code, 0, "{verb}");
        assert!(out.starts_with(&format!("SUDO -n {HELPER} {verb} {SHA}")) && out.contains("em1"), "{out}");
    }
}

#[test]
fn everything_else_is_refused_with_exit_2() {
    let evil = [
        None,
        Some(String::new()),
        Some("sh".into()),
        Some("sudo -n /bin/sh".into()),
        Some(format!("sudo -n {HELPER}")),
        Some(format!("sudo -n {HELPER} frobnicate")),
        Some(format!("sudo -n {HELPER} leases extra")),
        Some(format!("sudo -n {HELPER} leases; id")),
        Some(format!("sudo -n {HELPER} leases && id")),
        Some(format!("sudo -n {HELPER} leases | cat")),
        Some(format!("sudo -n {HELPER} leases $(id)")),
        Some(format!("sudo -n {HELPER} leases `id`")),
        Some(format!("sudo -n {HELPER} show-*")),
        Some(format!("sudo -n {HELPER} show-kea-conf\nid")),
        Some(format!("sudo -n {HELPER} setup-restore now")),
        Some(format!("sudo -n {HELPER} subnets-restore 1")),
        Some(format!("sudo -n {HELPER} subnets-apply")),
        Some(format!("sudo -n {HELPER} subnets-apply {}", &SHA[..63])),
        Some(format!("sudo -n {HELPER} interfaces-apply {}", SHA.to_uppercase())),
        Some(format!("sudo -n {HELPER} setup-apply {SHA} extra")),
        Some(format!("sudo -n {HELPER} setup-revert")),
        Some(format!("sudo -n {HELPER} print-sudoers alice")),
        Some(format!("sudo -u root {HELPER} leases")),
        Some(format!("sudo {HELPER} leases")),
        Some(format!("/usr/bin/sudo -n {HELPER} leases")),
        Some("sudo -n /usr/local/sbin/other leases".to_string()),
        Some(format!("sudo -n {WRAPPER} -x leases")),
        Some(format!("sudo -n {WRAPPER} a/b leases")),
        Some(format!("sudo -n {WRAPPER} {} leases", "a".repeat(33))),
        Some(format!("sudo -n {WRAPPER} kea1 subnets-apply")),
        Some("session".into()),
    ];
    for (i, cmd) in evil.iter().enumerate() {
        let (code, out) = gate(&format!("e{i}"), cmd.as_deref(), "");
        assert_eq!(code, 2, "{cmd:?}");
        assert!(!out.contains("SUDO"), "sudo must never be reached for {cmd:?}: {out}");
    }
}

/// A command from the sudoers list with real values in place of the character classes.
fn sample(pattern: &str) -> String {
    pattern.replace(&"[0-9a-f]".repeat(64), SHA)
}

#[test]
fn the_gate_passes_exactly_what_the_sudoers_file_allows() {
    let commands = vbsd_dhcp::sudoers::commands();
    assert!(commands.len() >= 9);
    for (i, c) in commands.iter().enumerate() {
        let line = sample(c);
        assert!(!line.contains('['), "{line}");
        let (code, out) = gate(&format!("s{i}"), Some(&format!("sudo -n {HELPER} {line}")), "");
        assert_eq!(code, 0, "{line}");
        assert!(out.starts_with(&format!("SUDO -n {HELPER} {line}")), "{out}");
    }
}

#[test]
fn the_jail_family_passes_through_sudo_with_the_name_and_the_words_and_the_input() {
    let (code, out) = gate("jail-leases", Some(&format!("sudo -n {WRAPPER} kea1 leases")), "");
    assert_eq!((code, out.trim()), (0, format!("SUDO -n {WRAPPER} kea1 leases").as_str()));
    let (code, out) = gate("jail-apply", Some(&format!("sudo -n {WRAPPER} kea-1_a subnets-apply {SHA}")), "{}");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {WRAPPER} kea-1_a subnets-apply {SHA}")) && out.contains("{}"), "{out}");
    for (i, c) in vbsd_dhcp::sudoers::jail_commands(&["kea1".to_string()]).iter().enumerate() {
        let line = sample(c);
        let (code, _) = gate(&format!("jc{i}"), Some(&format!("sudo -n {WRAPPER} {line}")), "");
        assert_eq!(code, 0, "{line}");
    }
}
