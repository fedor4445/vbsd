#![allow(clippy::unwrap_used)]

//! The forced-command script of the remote account: it passes on only the helper's verbs.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A folder with a fake `sudo` that prints what it was given and then its standard input.
fn fake_bin(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vbsd-dns-gate-{tag}-{}", std::process::id()));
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
    c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/freebsd/vbsd-dns-gate"))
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

const HELPER: &str = "/usr/local/sbin/vbsd-dns-admin";
const WRAPPER: &str = "/usr/local/libexec/vbsd-dns-jail";

#[test]
fn the_verbs_pass_through_sudo_with_exactly_the_given_words() {
    for (i, verb) in ["show-conf", "show-system", "show-ifconfig", "status", "flush", "restore"].iter().enumerate() {
        let (code, out) = gate(&format!("v{i}"), Some(&format!("sudo -n {HELPER} {verb}")), "");
        assert_eq!(code, 0, "{verb}");
        assert_eq!(out.trim(), format!("SUDO -n {HELPER} {verb}"));
    }
}

#[test]
fn apply_passes_its_input_through() {
    let (code, out) = gate("apply", Some(&format!("sudo -n {HELPER} apply {SHA}")), "{\"listen\": []}");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {HELPER} apply {SHA}")) && out.contains("listen"), "{out}");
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
        Some(format!("sudo -n {HELPER} status extra")),
        Some(format!("sudo -n {HELPER} status; id")),
        Some(format!("sudo -n {HELPER} status && id")),
        Some(format!("sudo -n {HELPER} status | cat")),
        Some(format!("sudo -n {HELPER} status $(id)")),
        Some(format!("sudo -n {HELPER} status `id`")),
        Some(format!("sudo -n {HELPER} show-*")),
        Some(format!("sudo -n {HELPER} show-conf\nid")),
        Some(format!("sudo -n {HELPER} flush now")),
        Some(format!("sudo -n {HELPER} restore 1")),
        Some(format!("sudo -n {HELPER} apply")),
        Some(format!("sudo -n {HELPER} apply {}", &SHA[..63])),
        Some(format!("sudo -n {HELPER} apply {}", SHA.to_uppercase())),
        Some(format!("sudo -n {HELPER} apply {SHA} extra")),
        Some(format!("sudo -n {HELPER} print-sudoers alice")),
        Some(format!("sudo -u root {HELPER} status")),
        Some(format!("sudo {HELPER} status")),
        Some(format!("/usr/bin/sudo -n {HELPER} status")),
        Some("sudo -n /usr/local/sbin/other status".to_string()),
        Some(format!("sudo -n {WRAPPER} -x status")),
        Some(format!("sudo -n {WRAPPER} a/b status")),
        Some(format!("sudo -n {WRAPPER} {} status", "a".repeat(33))),
        Some(format!("sudo -n {WRAPPER} dns1 apply")),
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
    let commands = vbsd_dns::sudoers::commands();
    assert!(commands.len() >= 7);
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
    let (code, out) = gate("jail-status", Some(&format!("sudo -n {WRAPPER} dns1 status")), "");
    assert_eq!((code, out.trim()), (0, format!("SUDO -n {WRAPPER} dns1 status").as_str()));
    let (code, out) = gate("jail-apply", Some(&format!("sudo -n {WRAPPER} dns-1_a apply {SHA}")), "{}");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {WRAPPER} dns-1_a apply {SHA}")) && out.contains("{}"), "{out}");
    for (i, c) in vbsd_dns::sudoers::jail_commands(&["dns1".to_string()]).iter().enumerate() {
        let line = sample(c);
        let (code, _) = gate(&format!("jc{i}"), Some(&format!("sudo -n {WRAPPER} {line}")), "");
        assert_eq!(code, 0, "{line}");
    }
}
