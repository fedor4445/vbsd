#![allow(clippy::unwrap_used)]

//! The forced-command script of the remote account: it passes on only the helper's verbs.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A folder with a fake `sudo` that prints what it was given and then its standard input.
fn fake_bin(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vbsd-devices-gate-{tag}-{}", std::process::id()));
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
    c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/freebsd/vbsd-devices-gate"))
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

const HELPER: &str = "/usr/local/sbin/vbsd-devices-admin";

#[test]
fn the_verbs_pass_through_sudo_with_exactly_the_given_words() {
    for (i, verb) in ["leases", "show-kea-conf", "show-arp", "setup-restore"].iter().enumerate() {
        let (code, out) = gate(&format!("v{i}"), Some(&format!("sudo -n {HELPER} {verb}")), "");
        assert_eq!(code, 0, "{verb}");
        assert_eq!(out.trim(), format!("SUDO -n {HELPER} {verb}"));
    }
    for line in ["reservations-restore 12".to_string(), "wake 3 aa:bb:cc:01:02:03".to_string(), format!("setup-apply {SHA}"), format!("setup-revert {SHA}")] {
        let (code, out) = gate("v-arg", Some(&format!("sudo -n {HELPER} {line}")), "");
        assert_eq!((code, out.trim()), (0, format!("SUDO -n {HELPER} {line}").as_str()), "{line}");
    }
}

#[test]
fn reservations_apply_passes_its_input_through() {
    let (code, out) = gate("apply", Some(&format!("sudo -n {HELPER} reservations-apply 3 {SHA}")), "[ {\"ip-address\": \"192.0.2.9\"} ]");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {HELPER} reservations-apply 3 {SHA}")) && out.contains("192.0.2.9"), "{out}");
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
        Some(format!("sudo -n {HELPER} show-arp -a")),
        Some(format!("sudo -n {HELPER} reservations-restore")),
        Some(format!("sudo -n {HELPER} reservations-restore 12a")),
        Some(format!("sudo -n {HELPER} reservations-restore 1234567890")),
        Some(format!("sudo -n {HELPER} reservations-restore 1 2")),
        Some(format!("sudo -n {HELPER} wake")),
        Some(format!("sudo -n {HELPER} wake 1")),
        Some(format!("sudo -n {HELPER} wake x aa:bb:cc:01:02:03")),
        Some(format!("sudo -n {HELPER} wake 1234567890 aa:bb:cc:01:02:03")),
        Some(format!("sudo -n {HELPER} wake 1 AA:BB:CC:01:02:03")),
        Some(format!("sudo -n {HELPER} wake 1 aa:bb:cc:01:02")),
        Some(format!("sudo -n {HELPER} wake 1 aa:bb:cc:01:02:03:04")),
        Some(format!("sudo -n {HELPER} wake 1 ff:ff:ff:ff:ff:ff")),
        Some(format!("sudo -n {HELPER} wake 1 01:00:5e:00:00:01")),
        Some(format!("sudo -n {HELPER} wake 1 aa:bb:cc:01:02:03 extra")),
        Some(format!("sudo -n {HELPER} wake 1 aa:bb:cc:01:02:03; id")),
        Some(format!("sudo -n {HELPER} wake 1 aa:bb:cc:01:02:0g")),
        Some(format!("sudo -n {HELPER} reservations-apply 1")),
        Some(format!("sudo -n {HELPER} reservations-apply x {SHA}")),
        Some(format!("sudo -n {HELPER} reservations-apply 1 {}", &SHA[..63])),
        Some(format!("sudo -n {HELPER} reservations-apply 1 {}", SHA.to_uppercase())),
        Some(format!("sudo -n {HELPER} reservations-apply 1 {SHA} extra")),
        Some(format!("sudo -n {HELPER} reservations-apply 1234567890 {SHA}")),
        Some(format!("sudo -n {HELPER} setup-apply")),
        Some(format!("sudo -n {HELPER} setup-apply {}", &SHA[..63])),
        Some(format!("sudo -n {HELPER} setup-revert {SHA} extra")),
        Some(format!("sudo -n {HELPER} setup-restore now")),
        Some(format!("sudo -n {HELPER} print-sudoers alice")),
        Some(format!("sudo -u root {HELPER} leases")),
        Some(format!("sudo {HELPER} leases")),
        Some(format!("/usr/bin/sudo -n {HELPER} leases")),
        Some("sudo -n /usr/local/sbin/other leases".to_string()),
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
    let mut s = pattern.replace(&["[0-9a-f][0-9a-f]"; 6].join("\\:"), "aa:bb:cc:01:02:03").replace(&"[0-9a-f]".repeat(64), SHA);
    for n in (1..=12).rev() {
        s = s.replace(&"[0-9]".repeat(n), &"7".repeat(n));
    }
    s
}

#[test]
fn the_gate_passes_exactly_what_the_sudoers_file_allows() {
    let commands = vbsd_devices::sudoers::commands();
    assert!(commands.len() >= 10);
    for (i, c) in commands.iter().enumerate() {
        let line = sample(c);
        assert!(!line.contains('['), "{line}");
        let (code, out) = gate(&format!("s{i}"), Some(&format!("sudo -n {HELPER} {line}")), "");
        assert_eq!(code, 0, "{line}");
        assert!(out.starts_with(&format!("SUDO -n {HELPER} {line}")), "{out}");
    }
}

const WRAPPER: &str = "/usr/local/libexec/vbsd-devices-jail";

#[test]
fn the_jail_family_passes_through_sudo_with_the_name_and_the_words_and_the_input() {
    let (code, out) = gate("jail-leases", Some(&format!("sudo -n {WRAPPER} kea leases")), "");
    assert_eq!((code, out.trim()), (0, format!("SUDO -n {WRAPPER} kea leases").as_str()));
    let (code, out) = gate("jail-apply", Some(&format!("sudo -n {WRAPPER} dns-1_a reservations-apply 3 {SHA}")), "[1]");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {WRAPPER} dns-1_a reservations-apply 3 {SHA}")) && out.contains("[1]"), "{out}");
}

#[test]
fn bad_jail_names_and_everything_else_through_the_wrapper_is_refused() {
    let long = "k".repeat(33);
    let evil = vec![
        format!("sudo -n {WRAPPER}"),
        format!("sudo -n {WRAPPER} kea"),
        format!("sudo -n {WRAPPER} -x leases"),
        format!("sudo -n {WRAPPER} ../x leases"),
        format!("sudo -n {WRAPPER} kea;id leases"),
        format!("sudo -n {WRAPPER} {long} leases"),
        format!("sudo -n {WRAPPER} kea frobnicate"),
        format!("sudo -n {WRAPPER} kea leases extra"),
        format!("sudo -n {WRAPPER} kea print-sudoers alice"),
        format!("sudo -n {WRAPPER} kea reservations-apply 1"),
        format!("sudo -n {WRAPPER} kea reservations-apply 1 {}", &SHA[..63]),
        format!("sudo -n {WRAPPER} kea leases $(id)"),
        format!("sudo -u root {WRAPPER} kea leases"),
        format!("sudo {WRAPPER} kea leases"),
        "sudo -n /usr/local/libexec/other-jail kea leases".to_string(),
    ];
    for (i, cmd) in evil.iter().enumerate() {
        let (code, out) = gate(&format!("je{i}"), Some(cmd), "");
        assert_eq!(code, 2, "{cmd}");
        assert!(!out.contains("SUDO"), "sudo must never be reached for {cmd}: {out}");
    }
}

#[test]
fn the_gate_passes_exactly_what_the_sudoers_file_allows_for_each_listed_jail() {
    let jails = vec!["kea".to_string(), "dns-1".to_string()];
    let commands = vbsd_devices::sudoers::jail_commands(&jails);
    assert_eq!(commands.len(), 2 * vbsd_devices::sudoers::commands().len());
    for (i, c) in commands.iter().enumerate() {
        let line = sample(c);
        assert!(!line.contains('['), "{line}");
        let (code, out) = gate(&format!("js{i}"), Some(&format!("sudo -n {WRAPPER} {line}")), "");
        assert_eq!(code, 0, "{line}");
        assert!(out.starts_with(&format!("SUDO -n {WRAPPER} {line}")), "{out}");
    }
}
