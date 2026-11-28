//! Reaching the router from another machine: every read and every change is
//! `ssh USER@HOST sudo -n vbsd-devices-admin VERB ...`, answered by the same root helper that the
//! local mode runs through `sudo`. The remote account is restricted to the gate script.

use crate::hostuser::{valid_host, valid_user};
use crate::job::{KeaApplier, SetupApplier, Waker};
use crate::sudoers::{valid_jail, HELPER, JAIL_WRAPPER};
use std::fmt;
use std::io::{self, Write as _};

/// What a finished process said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOut {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Starts processes (real ones, or fakes in tests). Arguments are never run through a shell.
pub trait Exec: Sync {
    /// # Errors
    /// An I/O error if the program cannot be started.
    fn exec(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<ExecOut>;
}

pub struct SystemExec;

impl Exec for SystemExec {
    fn exec(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<ExecOut> {
        let mut child = std::process::Command::new(program)
            .args(args)
            .stdin(if stdin.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            // A program that exits early closes its input: that is its answer, not our error.
            let _ = pipe.write_all(text.as_bytes());
        }
        let out = child.wait_with_output()?;
        Ok(ExecOut { code: out.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&out.stdout).to_string(), stderr: String::from_utf8_lossy(&out.stderr).to_string() })
    }
}

/// Something to read from the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Read {
    /// The Kea config and every file it includes (`show-kea-conf`).
    KeaConf,
    /// The lease file (`leases`).
    Leases,
    /// The neighbour table (`show-arp`).
    Arp,
}

fn read_verb(what: Read) -> &'static str {
    match what {
        Read::KeaConf => "show-kea-conf",
        Read::Leases => "leases",
        Read::Arp => "show-arp",
    }
}

fn first_line(text: &str) -> String {
    text.lines().find(|l| !l.trim().is_empty()).unwrap_or("it printed nothing").trim().to_string()
}

/// One sentence for a failed ssh run or a refusing helper.
fn explain(out: &ExecOut, over_ssh: bool) -> String {
    let err = out.stderr.as_str();
    if over_ssh && out.code == 255 {
        return if err.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
            "router host key CHANGED, ssh refused; check known_hosts".to_string()
        } else if err.contains("Permission denied") {
            "the router refused the key (Permission denied)".to_string()
        } else if err.contains("timed out") {
            "cannot reach the router (connection timed out)".to_string()
        } else if err.contains("Connection refused") {
            "cannot reach the router (connection refused)".to_string()
        } else if err.contains("Could not resolve") {
            "cannot find the router by that name".to_string()
        } else {
            format!("ssh failed: {}", first_line(err))
        };
    }
    let line = first_line(err);
    line.strip_prefix("vbsd-devices-admin: ").or_else(|| line.strip_prefix("vbsd-devices-jail: ")).unwrap_or(&line).to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError(pub String);

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostError {}

/// A subnet id or a SHA-256 on a command line: letters and digits only.
fn word(text: &str) -> Result<&str, String> {
    if !text.is_empty() && text.len() <= 64 && text.chars().all(|c| c.is_ascii_alphanumeric()) {
        Ok(text)
    } else {
        Err("a remote command argument may only use letters and digits".to_string())
    }
}

/// How the helper is reached.
enum Route {
    /// `ssh USER@HOST sudo -n ...` (the router is another machine).
    Ssh { host: String, user: String },
    /// `sudo -n ...` on this machine (the helper is in a jail on this machine).
    Sudo,
}

/// Calls the root helper: over ssh, or through `sudo` for a jail on this machine; in a jail the
/// call goes through the jail wrapper, which runs the helper inside the jail.
pub struct HelperClient<E: Exec> {
    pub(crate) exec: E,
    route: Route,
    jail: Option<String>,
}

/// The ssh flavour, named as before.
pub type SshHelper<E> = HelperClient<E>;

impl<E: Exec> HelperClient<E> {
    /// A router on another machine.
    ///
    /// # Errors
    /// [`HostError`] when the host or user could be read by ssh as an option or a command.
    pub fn new(exec: E, host: &str, user: &str) -> Result<Self, HostError> {
        if !valid_host(host) {
            return Err(HostError(format!("{host:?} is not a host name or address ssh can safely be given")));
        }
        if !valid_user(user) {
            return Err(HostError(format!("{user:?} is not a usable account name")));
        }
        Ok(HelperClient { exec, route: Route::Ssh { host: host.to_string(), user: user.to_string() }, jail: None })
    }

    /// The helper on this machine, for a jail (see [`HelperClient::with_jail`]).
    pub fn local(exec: E) -> Self {
        HelperClient { exec, route: Route::Sudo, jail: None }
    }

    /// Reach the helper inside this jail, through the wrapper.
    ///
    /// # Errors
    /// [`HostError`] when the name is not a jail name.
    pub fn with_jail(mut self, name: &str) -> Result<Self, HostError> {
        if !valid_jail(name) {
            return Err(HostError(format!("{name:?} is not a usable jail name (letters, digits, _ -; at most 32)")));
        }
        self.jail = Some(name.to_string());
        Ok(self)
    }

    /// The program and the words before the verb: the helper, or the wrapper and the jail's name.
    fn lead(&self) -> Vec<String> {
        match &self.jail {
            Some(j) => vec![JAIL_WRAPPER.to_string(), j.clone()],
            None => vec![HELPER.to_string()],
        }
    }

    /// The exact argument list for one remote command (words of letters, digits and `-` only).
    ///
    /// # Errors
    /// A sentence for a word with any other character, or when this client does not use ssh.
    pub fn ssh_args(&self, words: &[&str]) -> Result<Vec<String>, String> {
        let Route::Ssh { host, user } = &self.route else { return Err("this client does not use ssh".into()) };
        check_words(words)?;
        let command = format!("sudo -n {} {}", self.lead().join(" "), words.join(" "));
        let mut a: Vec<String> = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "--"].iter().map(|s| (*s).to_string()).collect();
        a.push(format!("{user}@{host}"));
        a.push(command);
        Ok(a)
    }

    fn remote_run(&self, words: &[&str], stdin: Option<&str>) -> Result<String, String> {
        check_words(words)?;
        let (out, over_ssh) = match &self.route {
            Route::Ssh { .. } => {
                let args = self.ssh_args(words)?;
                (self.exec.exec("ssh", &args, stdin).map_err(|e| format!("cannot run ssh: {e}"))?, true)
            }
            Route::Sudo => {
                let mut args = vec!["-n".to_string()];
                args.extend(self.lead());
                args.extend(words.iter().map(|w| (*w).to_string()));
                (self.exec.exec("sudo", &args, stdin).map_err(|e| format!("cannot run sudo: {e}"))?, false)
            }
        };
        if out.code == 0 {
            Ok(out.stdout)
        } else {
            Err(explain(&out, over_ssh))
        }
    }

    /// The text a read verb printed.
    ///
    /// # Errors
    /// One sentence: ssh failed, or the helper refused.
    pub fn read(&self, what: Read) -> Result<String, String> {
        self.remote_run(&[read_verb(what)], None)
    }
}

fn check_words(words: &[&str]) -> Result<(), String> {
    // A word is letters, digits and `-`, or a MAC address in the one form the helper accepts (colons).
    let ok = |w: &&str| !w.is_empty() && (w.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || crate::wake::parse_target(w).is_ok());
    if words.is_empty() || !words.iter().all(ok) {
        return Err("a remote command word may only use letters, digits and -".into());
    }
    Ok(())
}

impl<E: Exec> KeaApplier for HelperClient<E> {
    fn apply(&self, subnet_id: u32, new_text: &str, expect_sha: &str) -> Result<bool, String> {
        let id = subnet_id.to_string();
        self.remote_run(&["reservations-apply", word(&id)?, word(expect_sha)?], Some(new_text)).map(|t| !t.trim_end().ends_with("stopped"))
    }

    fn restore(&self, subnet_id: u32) -> Result<(), String> {
        let id = subnet_id.to_string();
        self.remote_run(&["reservations-restore", word(&id)?], None).map(|_| ())
    }
}

impl<E: Exec> Waker for HelperClient<E> {
    fn wake(&self, subnet_id: u32, mac: &str) -> Result<String, String> {
        let id = subnet_id.to_string();
        // A MAC has colons, which the generic word check refuses; check it by its own rule first.
        crate::wake::parse_target(mac)?;
        self.remote_run(&["wake", word(&id)?, mac], None).map(|t| t.trim().to_string())
    }
}

impl<E: Exec> SetupApplier for HelperClient<E> {
    fn setup_apply(&self, sha: &str) -> Result<(), String> {
        self.remote_run(&["setup-apply", word(sha)?], None).map(|_| ())
    }

    fn setup_revert(&self, sha: &str) -> Result<(), String> {
        self.remote_run(&["setup-revert", word(sha)?], None).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{Call, FakeExec};

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn ssh() -> SshHelper<FakeExec> {
        SshHelper::new(FakeExec::default(), "router.example", "devadmin").unwrap()
    }

    fn calls(h: &SshHelper<FakeExec>) -> Vec<Call> {
        h.exec.calls()
    }

    #[test]
    fn ssh_args_are_exact_and_never_use_a_shell() {
        let h = ssh();
        assert_eq!(
            h.ssh_args(&["reservations-apply", "3", SHA]).unwrap(),
            vec![
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "--", "devadmin@router.example",
                &format!("sudo -n /usr/local/sbin/vbsd-devices-admin reservations-apply 3 {SHA}"),
            ]
        );
    }

    #[test]
    fn a_host_or_user_that_could_be_read_as_an_option_or_a_command_is_refused() {
        for bad in ["-oProxyCommand=x", "", "a b", "a;b", "a$(x)", "a/b", "-x"] {
            assert!(SshHelper::new(FakeExec::default(), bad, "devadmin").is_err(), "host {bad:?}");
            assert!(SshHelper::new(FakeExec::default(), "router", bad).is_err(), "user {bad:?}");
        }
        for good in ["router", "router.example", "192.0.2.1", "2001:db8::1", "my-router_1"] {
            assert!(SshHelper::new(FakeExec::default(), good, "devadmin").is_ok(), "{good}");
        }
    }

    #[test]
    fn the_reads_use_the_three_read_verbs_and_return_their_text() {
        let h = ssh();
        h.exec.answer("show-kea-conf", 0, "@@ file 2 a\nhi\n", "");
        h.exec.answer("leases", 0, "address,hwaddr\n", "");
        h.exec.answer("show-arp", 0, "? (192.0.2.7) at aa:bb:cc:00:00:07\n", "");
        assert_eq!(h.read(Read::KeaConf).unwrap(), "@@ file 2 a\nhi\n");
        assert_eq!(h.read(Read::Leases).unwrap(), "address,hwaddr\n");
        assert!(h.read(Read::Arp).unwrap().contains("192.0.2.7"));
        let cmds: Vec<String> = calls(&h).iter().map(|c| c.1.last().cloned().unwrap_or_default()).collect();
        assert_eq!(cmds, ["show-kea-conf", "leases", "show-arp"].map(|v| format!("sudo -n /usr/local/sbin/vbsd-devices-admin {v}")));
    }

    #[test]
    fn the_answer_says_whether_kea_was_running() {
        let h = ssh();
        h.exec.answer("reservations-apply", 0, "ok abc\n", "");
        assert_eq!(h.apply(3, "[ ]\n", SHA), Ok(true));
        h.exec.answer("reservations-apply", 0, "ok abc stopped\n", "");
        assert_eq!(h.apply(3, "[ ]\n", SHA), Ok(false));
    }

    #[test]
    fn wake_goes_over_ssh_with_the_subnet_and_the_mac_and_a_bad_mac_never_reaches_ssh() {
        let h = ssh();
        h.wake(3, "aa:bb:cc:01:02:03").unwrap();
        for bad in ["AA:BB:CC:01:02:03", "aa:bb:cc:01:02:03; id", "ff:ff:ff:ff:ff:ff", "aa:bb:cc:01:02", ""] {
            assert!(h.wake(3, bad).is_err(), "{bad:?}");
        }
        let cmds: Vec<String> = calls(&h).iter().map(|c| c.1.last().cloned().unwrap_or_default()).collect();
        assert_eq!(cmds, vec!["sudo -n /usr/local/sbin/vbsd-devices-admin wake 3 aa:bb:cc:01:02:03".to_string()], "only the good one was sent");
    }

    #[test]
    fn a_change_sends_the_new_text_on_stdin_and_nothing_in_the_arguments() {
        let h = ssh();
        h.apply(3, "[ {\"ip-address\": \"192.0.2.9\"} ]\n", SHA).unwrap();
        let c = calls(&h);
        assert_eq!(c[0].2.as_deref(), Some("[ {\"ip-address\": \"192.0.2.9\"} ]\n"));
        assert!(!c[0].1.join(" ").contains("192.0.2.9"));
        h.restore(3).unwrap();
        h.setup_apply(SHA).unwrap();
        h.setup_revert(SHA).unwrap();
        let cmds: Vec<String> = calls(&h).iter().map(|c| c.1.last().cloned().unwrap_or_default()).collect();
        assert_eq!(cmds[1], "sudo -n /usr/local/sbin/vbsd-devices-admin reservations-restore 3");
        assert_eq!(cmds[2], format!("sudo -n /usr/local/sbin/vbsd-devices-admin setup-apply {SHA}"));
        assert_eq!(cmds[3], format!("sudo -n /usr/local/sbin/vbsd-devices-admin setup-revert {SHA}"));
    }

    #[test]
    fn arguments_with_odd_characters_are_refused_before_ssh_starts() {
        let h = ssh();
        assert!(h.apply(1, "[]", "not-a-sha;reboot").is_err());
        assert!(h.apply(1, "[]", "").is_err());
        assert!(h.setup_apply("a b").is_err());
        assert!(h.ssh_args(&["leases;id"]).is_err());
        assert!(h.ssh_args(&[]).is_err());
        assert!(calls(&h).is_empty(), "ssh was never started");
    }

    #[test]
    fn a_change_that_kea_refuses_or_sudo_denies_comes_back_in_the_helpers_own_words() {
        let h = ssh();
        h.exec.answer("reservations-apply", 1, "", "vbsd-devices-admin: Kea refused the new reservations (duplicate address); the old file is back\n");
        let e = h.apply(1, "[]", SHA).unwrap_err();
        assert_eq!(e, "Kea refused the new reservations (duplicate address); the old file is back");
        let h = ssh();
        h.exec.answer("vbsd-devices-admin", 1, "", "sudo: a password is required\n");
        assert_eq!(h.setup_revert(SHA).unwrap_err(), "sudo: a password is required");
        // A change over a dead connection says so and never claims success.
        let h = ssh();
        h.exec.answer("vbsd-devices-admin", 255, "", "ssh: connect to host router port 22: Connection refused");
        assert!(h.apply(1, "[]", SHA).unwrap_err().contains("cannot reach the router"));
    }

    // ---- a jail: the same calls through the wrapper ----

    fn jail_ssh() -> SshHelper<FakeExec> {
        ssh().with_jail("kea").unwrap()
    }

    #[test]
    fn a_jail_over_ssh_goes_through_the_wrapper_with_its_name() {
        let h = jail_ssh();
        assert_eq!(
            h.ssh_args(&["reservations-apply", "3", SHA]).unwrap().last().unwrap(),
            &format!("sudo -n /usr/local/libexec/vbsd-devices-jail kea reservations-apply 3 {SHA}")
        );
        h.exec.answer("show-arp", 0, "x\n", "");
        h.read(Read::Arp).unwrap();
        h.apply(3, "[ ]\n", SHA).unwrap();
        let c = calls(&h);
        assert_eq!(c[0].1.last().unwrap(), "sudo -n /usr/local/libexec/vbsd-devices-jail kea show-arp");
        assert_eq!(c[1].2.as_deref(), Some("[ ]\n"), "the new text still goes on standard input");
    }

    #[test]
    fn a_jail_on_this_machine_is_reached_through_sudo_and_the_wrapper() {
        let h = SshHelper::local(FakeExec::default()).with_jail("dns-1").unwrap();
        h.exec.answer("leases", 0, "address,hwaddr\n", "");
        assert_eq!(h.read(Read::Leases).unwrap(), "address,hwaddr\n");
        h.restore(7).unwrap();
        h.setup_apply(SHA).unwrap();
        let c = calls(&h);
        assert_eq!(c[0].0, "sudo");
        assert_eq!(c[0].1, ["-n", "/usr/local/libexec/vbsd-devices-jail", "dns-1", "leases"]);
        assert_eq!(c[1].1, ["-n", "/usr/local/libexec/vbsd-devices-jail", "dns-1", "reservations-restore", "7"]);
        assert!(h.ssh_args(&["leases"]).is_err(), "no ssh for a local client");
        // Without a jail the helper itself is called.
        let plain = SshHelper::local(FakeExec::default());
        plain.read(Read::Leases).unwrap();
        assert_eq!(calls(&plain)[0].1, ["-n", "/usr/local/sbin/vbsd-devices-admin", "leases"]);
    }

    #[test]
    fn a_hostile_jail_name_is_refused_before_anything_runs() {
        for bad in ["", "-x", "a b", "a;b", "../x", "a\nb", "$(id)", &"k".repeat(33)] {
            assert!(ssh().with_jail(bad).is_err(), "{bad:?}");
            assert!(SshHelper::local(FakeExec::default()).with_jail(bad).is_err(), "{bad:?}");
        }
        assert!(ssh().with_jail("a_b-9").is_ok());
    }

    #[test]
    fn a_refusing_wrapper_says_why_in_its_own_words_and_a_local_255_is_not_an_ssh_failure() {
        let h = SshHelper::local(FakeExec::default()).with_jail("kea").unwrap();
        h.exec.answer("vbsd-devices-jail", 2, "", "vbsd-devices-jail: the jail kea is not running\n");
        assert_eq!(h.read(Read::Leases).unwrap_err(), "the jail kea is not running");
        let h = SshHelper::local(FakeExec::default());
        h.exec.answer("vbsd-devices-admin", 255, "", "vbsd-devices-admin: something odd\n");
        assert_eq!(h.read(Read::Leases).unwrap_err(), "something odd");
    }

    #[test]
    fn ssh_failures_and_helper_refusals_are_one_line_of_words() {
        let cases = [
            (255, "ssh: connect to host router port 22: Connection timed out", "cannot reach the router"),
            (255, "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nmore", "host key CHANGED"),
            (255, "devadmin@router: Permission denied (publickey).", "refused the key"),
            (1, "vbsd-devices-admin: the file changed since the preview was made", "the file changed since the preview was made"),
            (2, "usage: vbsd-devices-admin leases | ...", "usage"),
        ];
        for (code, stderr, want) in cases {
            let h = ssh();
            h.exec.answer("vbsd-devices-admin", code, "", stderr);
            let e = h.read(Read::Leases).unwrap_err();
            assert!(e.contains(want) && !e.contains('\n'), "{code}: {e}");
            let e = h.restore(1).unwrap_err();
            assert!(e.contains(want), "{e}");
        }
    }
}
