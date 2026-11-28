#![allow(clippy::unwrap_used)]

//! The forced-command script of the remote account: it passes on only the helper's verbs.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A folder with a fake `sudo` that prints what it was given and then its standard input.
fn fake_bin(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vbsd-vpn-gate-{tag}-{}", std::process::id()));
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
    c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/freebsd/vbsd-vpn-gate"))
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

const HELPER: &str = "/usr/local/sbin/vbsd-vpn-admin";

#[test]
fn the_verbs_pass_through_sudo_with_exactly_the_given_words() {
    for (i, verb) in ["show-vpn-conf", "show-wg", "show-rcconf", "show-ifconfig", "show-guard", "restore", "guard-clear", "show-ts", "show-ts-prefs", "ts-enable", "ts-disable", "ts-login-url", "ts-login-key"].iter().enumerate() {
        let (code, out) = gate(&format!("v{i}"), Some(&format!("sudo -n {HELPER} {verb}")), "");
        assert_eq!(code, 0, "{verb}");
        assert_eq!(out.trim(), format!("SUDO -n {HELPER} {verb}"));
    }
    let (code, out) = gate("confirm", Some(&format!("sudo -n {HELPER} confirm 1794749707")), "");
    assert_eq!((code, out.trim()), (0, format!("SUDO -n {HELPER} confirm 1794749707").as_str()), "a guard id is a unix time: ten digits");
}

#[test]
fn apply_passes_its_input_through() {
    let (code, out) = gate("apply", Some(&format!("sudo -n {HELPER} apply {SHA}")), "[1]");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {HELPER} apply {SHA}")) && out.contains("[1]"), "{out}");
    let (code, out) = gate("applyg", Some(&format!("sudo -n {HELPER} apply {SHA} --guard 60")), "[2]");
    assert_eq!(code, 0);
    assert!(out.contains("--guard 60") && out.contains("[2]"), "{out}");
}

#[test]
fn session_is_answered_by_the_gate_itself_without_sudo() {
    let (code, out) = gate("session", Some("session"), "");
    assert_eq!((code, out.trim()), (0, "192.0.2.5 5555 192.0.2.1 22"));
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
        Some(format!("sudo -n {HELPER} show-vpn-conf extra")),
        Some(format!("sudo -n {HELPER} show-vpn-conf; id")),
        Some(format!("sudo -n {HELPER} show-vpn-conf && id")),
        Some(format!("sudo -n {HELPER} show-vpn-conf | cat")),
        Some(format!("sudo -n {HELPER} show-vpn-conf $(id)")),
        Some(format!("sudo -n {HELPER} show-vpn-conf `id`")),
        Some(format!("sudo -n {HELPER} show-*")),
        Some(format!("sudo -n {HELPER} show-vpn-conf\nid")),
        Some(format!("sudo -n {HELPER} confirm 12a")),
        Some(format!("sudo -n {HELPER} confirm 1234567890123")),
        Some(format!("sudo -n {HELPER} confirm ")),
        Some(format!("sudo -n {HELPER} confirm 1 2")),
        Some(format!("sudo -n {HELPER} apply {}", &SHA[..63])),
        Some(format!("sudo -n {HELPER} apply {}", SHA.to_uppercase())),
        Some(format!("sudo -n {HELPER} apply {SHA} --guard")),
        Some(format!("sudo -n {HELPER} apply {SHA} --guard abc")),
        Some(format!("sudo -n {HELPER} apply {SHA} --other 60")),
        Some(format!("sudo -n {HELPER} apply {SHA} --guard 60 extra")),
        Some(format!("sudo -n {HELPER} guard-run")),
        Some(format!("sudo -n {HELPER} guard-run 1 2")),
        Some(format!("sudo -n {HELPER} guard-run 1794749707 60")),
        Some(format!("sudo -n {HELPER} show-pfconf")),
        Some(format!("sudo -n {HELPER} show-pf-rules")),
        Some(format!("sudo -n {HELPER} print-sudoers alice")),
        Some(format!("sudo -n {HELPER} show-wg wg0")),
        Some(format!("sudo -u root {HELPER} restore")),
        Some(format!("sudo {HELPER} restore")),
        Some(format!("/usr/bin/sudo -n {HELPER} restore")),
        Some("sudo -n /usr/local/sbin/other restore".to_string()),
        Some("session extra".into()),
    ];
    for (i, cmd) in evil.iter().enumerate() {
        let (code, out) = gate(&format!("e{i}"), cmd.as_deref(), "");
        assert_eq!(code, 2, "{cmd:?}");
        assert!(!out.contains("SUDO"), "sudo must never be reached for {cmd:?}: {out}");
    }
}

/// A command from the sudoers list with real values in place of the character classes.
fn sample(pattern: &str) -> String {
    let mut s = pattern.replace(&"[0-9a-f]".repeat(64), SHA);
    for n in (1..=12).rev() {
        s = s.replace(&"[0-9]".repeat(n), &"7".repeat(n));
    }
    s
}

#[test]
fn the_gate_passes_exactly_what_the_sudoers_file_allows() {
    let commands = vbsd_vpn::sudoers::commands();
    assert!(commands.len() >= 10);
    for (i, c) in commands.iter().enumerate() {
        let line = sample(c);
        assert!(!line.contains('['), "{line}");
        let (code, out) = gate(&format!("s{i}"), Some(&format!("sudo -n {HELPER} {line}")), "");
        assert_eq!(code, 0, "{line}");
        assert!(out.starts_with(&format!("SUDO -n {HELPER} {line}")), "{out}");
    }
}

const WRAPPER: &str = "/usr/local/libexec/vbsd-vpn-jail";

#[test]
fn the_jail_family_passes_through_sudo_with_the_name_and_the_words_and_the_input() {
    let (code, out) = gate("jail-show", Some(&format!("sudo -n {WRAPPER} kea show-vpn-conf")), "");
    assert_eq!((code, out.trim()), (0, format!("SUDO -n {WRAPPER} kea show-vpn-conf").as_str()));
    let (code, out) = gate("jail-apply", Some(&format!("sudo -n {WRAPPER} dns-1_a apply {SHA} --guard 60")), "[1]");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {WRAPPER} dns-1_a apply {SHA} --guard 60")) && out.contains("[1]"), "{out}");
}

#[test]
fn bad_jail_names_and_everything_else_through_the_wrapper_is_refused() {
    let long = "k".repeat(33);
    let evil = vec![
        format!("sudo -n {WRAPPER}"),
        format!("sudo -n {WRAPPER} kea"),
        format!("sudo -n {WRAPPER} -x show-vpn-conf"),
        format!("sudo -n {WRAPPER} ../x show-vpn-conf"),
        format!("sudo -n {WRAPPER} kea;id show-vpn-conf"),
        format!("sudo -n {WRAPPER} {long} show-vpn-conf"),
        format!("sudo -n {WRAPPER} kea frobnicate"),
        format!("sudo -n {WRAPPER} kea show-vpn-conf extra"),
        format!("sudo -n {WRAPPER} kea print-sudoers alice"),
        format!("sudo -n {WRAPPER} kea guard-run 1794749707 60"),
        format!("sudo -n {WRAPPER} kea apply"),
        format!("sudo -n {WRAPPER} kea apply {}", &SHA[..63]),
        format!("sudo -n {WRAPPER} kea show-vpn-conf $(id)"),
        format!("sudo -u root {WRAPPER} kea show-vpn-conf"),
        format!("sudo {WRAPPER} kea show-vpn-conf"),
        "sudo -n /usr/local/libexec/other-jail kea show-vpn-conf".to_string(),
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
    let commands = vbsd_vpn::sudoers::jail_commands(&jails);
    assert_eq!(commands.len(), 2 * vbsd_vpn::sudoers::commands().len());
    for (i, c) in commands.iter().enumerate() {
        let line = sample(c);
        assert!(!line.contains('['), "{line}");
        let (code, out) = gate(&format!("js{i}"), Some(&format!("sudo -n {WRAPPER} {line}")), "");
        assert_eq!(code, 0, "{line}");
        assert!(out.starts_with(&format!("SUDO -n {WRAPPER} {line}")), "{out}");
    }
}

#[test]
fn ts_apply_and_the_key_login_keep_their_input_and_refuse_extra_words() {
    let (code, out) = gate("tsapply", Some(&format!("sudo -n {HELPER} ts-apply {SHA}")), "[1]");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {HELPER} ts-apply {SHA}")) && out.contains("[1]"), "{out}");
    let (code, out) = gate("tsguard", Some(&format!("sudo -n {HELPER} ts-apply {SHA} --guard 60")), "[1]");
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("SUDO -n {HELPER} ts-apply {SHA} --guard 60")), "{out}");
    let (code, _) = gate("tsguardbad", Some(&format!("sudo -n {HELPER} ts-apply {SHA} --guard x")), "");
    assert_eq!(code, 2);
    let (code, out) = gate("tskey", Some(&format!("sudo -n {HELPER} ts-login-key")), "tskey-auth-secret-input");
    assert_eq!(code, 0);
    assert!(out.contains("tskey-auth-secret-input") && out.starts_with(&format!("SUDO -n {HELPER} ts-login-key")), "{out}");
    for (i, bad) in ["ts-apply", "ts-apply zz", "ts-apply --guard 30", "ts-apply 0123 --guard 30", "ts-login-key tskey-auth-abc", "ts-enable now", "show-ts x"].iter().enumerate() {
        let (code, _) = gate(&format!("tsbad{i}"), Some(&format!("sudo -n {HELPER} {bad}")), "");
        assert_eq!(code, 2, "{bad}");
    }
    let (code, _) = gate("tsbadsha", Some(&format!("sudo -n {HELPER} ts-apply {}", SHA.to_uppercase())), "");
    assert_eq!(code, 2);
}
