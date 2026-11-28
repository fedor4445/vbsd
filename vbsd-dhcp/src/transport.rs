//! Reaching the helper: over ssh (`ssh USER@HOST sudo -n vbsd-dhcp-admin VERB ...`, answered by the
//! same root helper the local mode runs through `sudo`) or, for a jail or this machine, through
//! `sudo` directly. The remote account is restricted to the gate script.

use crate::hostuser::{valid_host, valid_user};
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
    /// The interfaces and their addresses (`show-ifconfig`).
    Ifconfig,
}

fn read_verb(what: Read) -> &'static str {
    match what {
        Read::KeaConf => "show-kea-conf",
        Read::Leases => "leases",
        Read::Ifconfig => "show-ifconfig",
    }
}

/// What a successful change reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// The SHA-256 of the file afterwards.
    pub sha: String,
    /// Kea was running and was reloaded; false when it was stopped (the file was only saved).
    pub kea_was_running: bool,
}

/// What the screens need from the helper, however it is reached.
pub trait Helper {
    /// # Errors
    /// One sentence: ssh failed, or the helper refused.
    fn read(&self, what: Read) -> Result<String, String>;
    /// Send the subnets (JSON) to be checked, written and loaded; `expect_sha` is the SHA-256 of
    /// the subnets file the preview was made from. Returns the SHA-256 afterwards.
    ///
    /// # Errors
    /// One sentence: stale, refused by Kea's checker, or what failed and whether it was put back.
    fn subnets_apply(&self, expect_sha: &str, json: &str) -> Result<Done, String>;
    /// # Errors
    /// One sentence.
    fn subnets_restore(&self) -> Result<(), String>;
    /// Set the interfaces Kea listens on (a JSON list of names) in the main config.
    ///
    /// # Errors
    /// One sentence.
    fn interfaces_apply(&self, expect_sha: &str, json: &str) -> Result<Done, String>;
    /// The one-time setup: move the subnet list into the file vbsd-dhcp owns.
    ///
    /// # Errors
    /// One sentence.
    fn setup_apply(&self, expect_sha: &str) -> Result<Done, String>;
    /// The reverse: put the subnets back inline in the main config.
    ///
    /// # Errors
    /// One sentence.
    fn setup_revert(&self, expect_sha: &str) -> Result<Done, String>;
    /// Put the newest backup of the main config back.
    ///
    /// # Errors
    /// One sentence.
    fn setup_restore(&self) -> Result<(), String>;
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
    line.strip_prefix("vbsd-dhcp-admin: ").or_else(|| line.strip_prefix("vbsd-dhcp-jail: ")).unwrap_or(&line).to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError(pub String);

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostError {}

enum Route {
    /// `ssh USER@HOST sudo -n ...` (the router is another machine).
    Ssh { host: String, user: String },
    /// `sudo -n ...` on this machine.
    Sudo,
}

/// Calls the root helper: over ssh, or through `sudo` on this machine; in a jail the call goes
/// through the jail wrapper, which runs the helper inside the jail.
pub struct HelperClient<E: Exec> {
    pub(crate) exec: E,
    route: Route,
    jail: Option<String>,
}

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

    /// The helper on this machine.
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
}

fn check_words(words: &[&str]) -> Result<(), String> {
    if words.is_empty() || words.iter().any(|w| w.is_empty() || !w.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) {
        return Err("a remote command word may only use letters, digits and -".into());
    }
    Ok(())
}

fn sha_of(out: &str) -> Result<Done, String> {
    let mut words = out.split_whitespace();
    let sha = if words.next() == Some("ok") { words.next().unwrap_or_default() } else { "" };
    if sha.len() == 64 && sha.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        Ok(Done { sha: sha.to_string(), kea_was_running: words.next() != Some("stopped") })
    } else {
        Err("the helper's answer was not understood".to_string())
    }
}

impl<E: Exec> Helper for HelperClient<E> {
    fn read(&self, what: Read) -> Result<String, String> {
        self.remote_run(&[read_verb(what)], None)
    }

    fn subnets_apply(&self, expect_sha: &str, json: &str) -> Result<Done, String> {
        sha_of(&self.remote_run(&["subnets-apply", expect_sha], Some(json))?)
    }

    fn subnets_restore(&self) -> Result<(), String> {
        self.remote_run(&["subnets-restore"], None).map(|_| ())
    }

    fn interfaces_apply(&self, expect_sha: &str, json: &str) -> Result<Done, String> {
        sha_of(&self.remote_run(&["interfaces-apply", expect_sha], Some(json))?)
    }

    fn setup_apply(&self, expect_sha: &str) -> Result<Done, String> {
        sha_of(&self.remote_run(&["setup-apply", expect_sha], None)?)
    }

    fn setup_revert(&self, expect_sha: &str) -> Result<Done, String> {
        sha_of(&self.remote_run(&["setup-revert", expect_sha], None)?)
    }

    fn setup_restore(&self) -> Result<(), String> {
        self.remote_run(&["setup-restore"], None).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeExec;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn ssh() -> HelperClient<FakeExec> {
        HelperClient::new(FakeExec::default(), "router.example", "dhcpadmin").unwrap()
    }

    #[test]
    fn ssh_args_are_exact_and_never_use_a_shell() {
        let h = ssh();
        assert_eq!(
            h.ssh_args(&["subnets-apply", SHA]).unwrap(),
            vec![
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "--", "dhcpadmin@router.example",
                &format!("sudo -n /usr/local/sbin/vbsd-dhcp-admin subnets-apply {SHA}"),
            ]
        );
    }

    #[test]
    fn a_host_or_user_that_could_be_read_as_an_option_or_a_command_is_refused() {
        for bad in ["-oProxyCommand=x", "", "a b", "a;b", "a$(x)", "a/b", "-x"] {
            assert!(HelperClient::new(FakeExec::default(), bad, "dhcpadmin").is_err(), "host {bad:?}");
            assert!(HelperClient::new(FakeExec::default(), "router", bad).is_err(), "user {bad:?}");
        }
    }

    #[test]
    fn the_reads_use_the_read_verbs() {
        let h = ssh();
        h.exec.answer("leases", 0, "address,hwaddr\n", "");
        assert_eq!(h.read(Read::Leases).unwrap(), "address,hwaddr\n");
        h.read(Read::KeaConf).unwrap();
        h.read(Read::Ifconfig).unwrap();
        let cmds: Vec<String> = h.exec.calls().iter().map(|c| c.1.last().cloned().unwrap_or_default()).collect();
        assert_eq!(cmds, ["leases", "show-kea-conf", "show-ifconfig"].map(|v| format!("sudo -n /usr/local/sbin/vbsd-dhcp-admin {v}")));
    }

    #[test]
    fn a_change_sends_the_data_on_stdin_and_returns_the_new_hash() {
        let h = ssh();
        let new = "f".repeat(64);
        h.exec.answer("subnets-apply", 0, &format!("ok {new}\n"), "");
        h.exec.answer("interfaces-apply", 0, &format!("ok {new}\n"), "");
        assert_eq!(h.subnets_apply(SHA, "[{\"id\":1}]").unwrap(), Done { sha: new.clone(), kea_was_running: true });
        assert_eq!(h.interfaces_apply(SHA, "[\"em0\"]").unwrap().sha, new);
        h.exec.answer("setup-apply", 0, &format!("ok {new} stopped\n"), "");
        assert!(!h.setup_apply(SHA).unwrap().kea_was_running, "a stopped Kea is reported");
        let c = h.exec.calls();
        assert_eq!(c[0].2.as_deref(), Some("[{\"id\":1}]"));
        assert!(!c[0].1.join(" ").contains("\"id\""));
        assert_eq!(c[1].2.as_deref(), Some("[\"em0\"]"));
    }

    #[test]
    fn setup_and_restore_verbs_take_a_hash_or_nothing() {
        let h = ssh();
        h.exec.answer("setup-apply", 0, &format!("ok {SHA}"), "");
        h.exec.answer("setup-revert", 0, &format!("ok {SHA}"), "");
        h.setup_apply(SHA).unwrap();
        h.setup_revert(SHA).unwrap();
        h.setup_restore().unwrap();
        h.subnets_restore().unwrap();
        let cmds: Vec<String> = h.exec.calls().iter().map(|c| c.1.last().cloned().unwrap_or_default().replace("sudo -n /usr/local/sbin/vbsd-dhcp-admin ", "")).collect();
        assert_eq!(cmds, [format!("setup-apply {SHA}"), format!("setup-revert {SHA}"), "setup-restore".into(), "subnets-restore".into()]);
    }

    #[test]
    fn an_answer_that_is_not_ok_and_a_hash_is_an_error_and_odd_words_never_reach_the_line() {
        let h = ssh();
        h.exec.answer("subnets-apply", 0, "ok\n", "");
        assert!(h.subnets_apply(SHA, "{}").is_err());
        assert!(h.subnets_apply("a;id", "{}").is_err());
        assert_eq!(h.exec.calls().len(), 1);
    }

    #[test]
    fn a_jail_goes_through_the_wrapper_and_a_local_one_through_sudo() {
        let h = HelperClient::local(FakeExec::default()).with_jail("kea1").unwrap();
        h.read(Read::Leases).unwrap();
        let c = h.exec.calls();
        assert_eq!(c[0].0, "sudo");
        assert_eq!(c[0].1, ["-n", "/usr/local/libexec/vbsd-dhcp-jail", "kea1", "leases"]);
        assert!(HelperClient::local(FakeExec::default()).with_jail("-x").is_err());
    }

    #[test]
    fn failures_are_one_plain_sentence() {
        let h = ssh();
        h.exec.answer("leases", 255, "", "ssh: connect to host x port 22: Connection refused\n");
        assert_eq!(h.read(Read::Leases).unwrap_err(), "cannot reach the router (connection refused)");
        h.exec.answer("setup-restore", 1, "", "vbsd-dhcp-admin: there is no backup to restore\n");
        assert_eq!(h.setup_restore().unwrap_err(), "there is no backup to restore");
    }
}
