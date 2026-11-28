//! How the TUI reaches the router: locally (on the router itself) or over ssh. Both end in the
//! same root helper, so a change is made by exactly one piece of code.

use crate::names::{valid_host, valid_user};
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
    /// The config files, keys hidden, each with its hash (`show-vpn-conf`).
    VpnConf,
    /// The status of every `wg` interface that is up (`show-wg`).
    Wg,
    /// The rc.conf variables the tool owns (`show-rcconf`).
    RcConf,
    Ifconfig,
    /// `SSH_CONNECTION` of the session the tool is using (empty on a console).
    Session,
    /// The Tailscale status, whitelisted fields only (`show-ts`).
    Ts,
    /// The Tailscale preferences with their hash (`show-ts-prefs`).
    TsPrefs,
    /// Whether a rollback guard is waiting (`show-guard`; the state folder is root's).
    Guard,
}

/// What the helper said after a successful `apply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyAnswer {
    pub new_sha: String,
    /// The guard's id and its deadline (unix time), when one was armed.
    pub guard: Option<(String, u64)>,
    /// How many seconds of the guard's window were left when the helper finished (its own clock),
    /// when it says: the countdown should be this long, not the whole window.
    pub left: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// ssh itself failed (cannot reach, key refused, host key changed).
    Ssh(String),
    /// The helper refused or failed; its own words.
    Helper(String),
    /// The request was refused before anything was sent.
    Refused(String),
    Io(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Ssh(m) | TransportError::Helper(m) | TransportError::Refused(m) | TransportError::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for TransportError {}

/// The ways to reach a router. The same calls work locally and remotely.
pub trait Transport: Sync {
    /// # Errors
    /// A [`TransportError`] saying why the router could not be read.
    fn read(&self, what: Read) -> Result<String, TransportError>;
    /// Apply a JSON list of edits (see the helper) to the config with this hash.
    ///
    /// # Errors
    /// A [`TransportError`]; the helper's own words when it refused.
    fn apply(&self, sha: &str, requests_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError>;
    /// # Errors
    /// A [`TransportError`]; "too late" when the guard already restored.
    fn confirm(&self, id: &str) -> Result<(), TransportError>;
    /// # Errors
    /// A [`TransportError`].
    fn restore(&self) -> Result<(), TransportError>;
    /// True when the tool runs somewhere other than the router.
    fn remote(&self) -> bool;

    /// Run one Tailscale helper verb (`ts-enable`, `ts-apply SHA`, ...) with optional standard
    /// input. The helper's answer text comes back.
    ///
    /// # Errors
    /// A [`TransportError`]; the helper's own words when it refused.
    fn ts_call(&self, words: &[&str], stdin: Option<&str>) -> Result<String, TransportError>;

    /// Change Tailscale preferences (a JSON list of edits) when they still hash to `sha`. With
    /// `guard`, the rollback timer is armed first and the answer carries it.
    ///
    /// # Errors
    /// A [`TransportError`].
    fn ts_apply(&self, sha: &str, edits_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError> {
        check_sha(sha)?;
        let secs = guard.map(|g| g.to_string()).unwrap_or_default();
        let mut words = vec!["ts-apply", sha];
        if guard.is_some() {
            words.extend(["--guard", secs.as_str()]);
        }
        parse_apply(&self.ts_call(&words, Some(edits_json))?)
    }

    /// Turn the Tailscale service on (now and at boot).
    ///
    /// # Errors
    /// A [`TransportError`].
    fn ts_enable(&self) -> Result<(), TransportError> {
        self.ts_call(&["ts-enable"], None).map(|_| ())
    }

    /// Turn it off (now and at boot).
    ///
    /// # Errors
    /// A [`TransportError`].
    fn ts_disable(&self) -> Result<(), TransportError> {
        self.ts_call(&["ts-disable"], None).map(|_| ())
    }

    /// Start a login with no key and get the page to open.
    ///
    /// # Errors
    /// A [`TransportError`].
    fn ts_login_url(&self) -> Result<String, TransportError> {
        let out = self.ts_call(&["ts-login-url"], None)?;
        match out.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["url", u] if u.starts_with("https://") => Ok((*u).to_string()),
            _ => Err(TransportError::Helper(format!("the helper's answer is not understood: {}", first_line(&out)))),
        }
    }

    /// Log in with an auth key; the key travels on standard input only.
    ///
    /// # Errors
    /// A [`TransportError`], which never contains the key.
    fn ts_login_key(&self, key: &str) -> Result<(), TransportError> {
        self.ts_call(&["ts-login-key"], Some(key)).map(|_| ())
    }
}

fn read_verb(what: Read) -> &'static str {
    match what {
        Read::VpnConf => "show-vpn-conf",
        Read::Wg => "show-wg",
        Read::RcConf => "show-rcconf",
        Read::Ifconfig => "show-ifconfig",
        Read::Session => "session",
        Read::Guard => "show-guard",
        Read::Ts => "show-ts",
        Read::TsPrefs => "show-ts-prefs",
    }
}

fn first_line(text: &str) -> String {
    text.lines().find(|l| !l.trim().is_empty()).unwrap_or("it printed nothing").trim().to_string()
}

/// One sentence for a failed ssh run or a refusing helper.
fn explain(out: &ExecOut, over_ssh: bool) -> TransportError {
    let err = out.stderr.as_str();
    if over_ssh && out.code == 255 {
        let words = if err.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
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
        return TransportError::Ssh(words);
    }
    let line = first_line(err);
    TransportError::Helper(line.strip_prefix("vbsd-vpn-admin: ").or_else(|| line.strip_prefix("vbsd-vpn-jail: ")).unwrap_or(&line).to_string())
}

fn check_sha(sha: &str) -> Result<(), TransportError> {
    if sha.len() == 64 && sha.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        Ok(())
    } else {
        Err(TransportError::Refused("not a SHA-256 (64 lower-case hex digits)".into()))
    }
}

/// A guard id is a unix time: digits only, at most twelve.
fn check_digits(text: &str) -> Result<(), TransportError> {
    if !text.is_empty() && text.len() <= 12 && text.bytes().all(|c| c.is_ascii_digit()) {
        Ok(())
    } else {
        Err(TransportError::Refused("an id is digits only".into()))
    }
}

fn parse_apply(stdout: &str) -> Result<ApplyAnswer, TransportError> {
    let t: Vec<&str> = stdout.split_whitespace().collect();
    let bad = || TransportError::Helper("the helper's answer is not understood".into());
    if t.get(1).is_some_and(|sha| check_sha(sha).is_err()) {
        return Err(TransportError::Helper(format!("the helper's answer is not understood: {}", first_line(stdout))));
    }
    match t.as_slice() {
        ["ok", sha] => Ok(ApplyAnswer { new_sha: (*sha).to_string(), guard: None, left: None }),
        ["ok", sha, "guard", id, deadline] => Ok(ApplyAnswer { new_sha: (*sha).to_string(), guard: Some(((*id).to_string(), deadline.parse().map_err(|_| bad())?)), left: None }),
        ["ok", sha, "guard", id, deadline, left] => Ok(ApplyAnswer { new_sha: (*sha).to_string(), guard: Some(((*id).to_string(), deadline.parse().map_err(|_| bad())?)), left: Some(left.parse().map_err(|_| bad())?) }),
        _ => Err(TransportError::Helper(format!("the helper's answer is not understood: {}", first_line(stdout)))),
    }
}

fn apply_args<'a>(sha: &'a str, secs: &'a str, guard: bool) -> Vec<&'a str> {
    let mut v = vec!["apply", sha];
    if guard {
        v.push("--guard");
        v.push(secs);
    }
    v
}

/// Runs on the router: runs the helper with sudo (the config is root's), asks `ifconfig` directly.
pub struct LocalTransport<E: Exec> {
    pub(crate) exec: E,
    jail: Option<String>,
    ssh_connection: Option<String>,
}

impl<E: Exec> LocalTransport<E> {
    pub fn new(exec: E, ssh_connection: Option<String>) -> Self {
        LocalTransport { exec, jail: None, ssh_connection }
    }


    /// Manage the helper inside this jail, through the jail wrapper.
    ///
    /// # Errors
    /// [`TransportError::Refused`] when the name is not a jail name.
    pub fn with_jail(mut self, name: &str) -> Result<Self, TransportError> {
        if !valid_jail(name) {
            return Err(TransportError::Refused(format!("{name:?} is not a usable jail name (letters, digits, _ -; at most 32)")));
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

    fn helper(&self, args: &[&str], stdin: Option<&str>) -> Result<String, TransportError> {
        let mut a = vec!["-n".to_string()];
        a.extend(self.lead());
        a.extend(args.iter().map(|x| (*x).to_string()));
        let out = self.exec.exec("sudo", &a, stdin).map_err(|e| TransportError::Io(format!("cannot run sudo: {e}")))?;
        if out.code == 0 {
            Ok(out.stdout)
        } else {
            Err(explain(&out, false))
        }
    }
}

impl<E: Exec> Transport for LocalTransport<E> {
    fn read(&self, what: Read) -> Result<String, TransportError> {
        if self.jail.is_some() && what != Read::Session {
            // The files and interfaces are the jail's: only the helper inside it can read them.
            return self.helper(&[read_verb(what)], None);
        }
        match what {
            Read::Ifconfig => {
                let out = self.exec.exec("/sbin/ifconfig", &["-a".to_string()], None).map_err(|e| TransportError::Io(format!("cannot run ifconfig: {e}")))?;
                if out.code == 0 {
                    Ok(out.stdout)
                } else {
                    Err(TransportError::Io(format!("ifconfig failed: {}", first_line(&out.stderr))))
                }
            }
            Read::Session => Ok(self.ssh_connection.clone().unwrap_or_default()),
            other => self.helper(&[read_verb(other)], None),
        }
    }

    fn apply(&self, sha: &str, requests_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError> {
        check_sha(sha)?;
        let secs = guard.map(|g| g.to_string()).unwrap_or_default();
        parse_apply(&self.helper(&apply_args(sha, &secs, guard.is_some()), Some(requests_json))?)
    }

    fn confirm(&self, id: &str) -> Result<(), TransportError> {
        check_digits(id)?;
        self.helper(&["confirm", id], None).map(|_| ())
    }

    fn restore(&self) -> Result<(), TransportError> {
        self.helper(&["restore"], None).map(|_| ())
    }

    fn remote(&self) -> bool {
        false
    }

    fn ts_call(&self, words: &[&str], stdin: Option<&str>) -> Result<String, TransportError> {
        self.helper(words, stdin)
    }
}

/// Runs anywhere: every read and every change is `ssh <user>@<host> sudo -n vbsd-vpn-admin ...`.
pub struct SshTransport<E: Exec> {
    pub(crate) exec: E,
    jail: Option<String>,
    host: String,
    user: String,
}

impl<E: Exec> SshTransport<E> {
    /// # Errors
    /// [`TransportError::Refused`] when the host or user could be read by ssh as an option or a command.
    pub fn new(exec: E, host: &str, user: &str) -> Result<Self, TransportError> {
        if !valid_host(host) {
            return Err(TransportError::Refused(format!("{host:?} is not a host name or address ssh can safely be given")));
        }
        if !valid_user(user) {
            return Err(TransportError::Refused(format!("{user:?} is not a usable account name")));
        }
        Ok(SshTransport { exec, jail: None, host: host.to_string(), user: user.to_string() })
    }

    /// Manage the helper inside this jail, through the jail wrapper.
    ///
    /// # Errors
    /// [`TransportError::Refused`] when the name is not a jail name.
    pub fn with_jail(mut self, name: &str) -> Result<Self, TransportError> {
        if !valid_jail(name) {
            return Err(TransportError::Refused(format!("{name:?} is not a usable jail name (letters, digits, _ -; at most 32)")));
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
    /// [`TransportError::Refused`] for a word with any other character.
    pub fn ssh_args(&self, words: &[&str]) -> Result<Vec<String>, TransportError> {
        if words.is_empty() || words.iter().any(|w| w.is_empty() || !w.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) {
            return Err(TransportError::Refused("a remote command word may only use letters, digits and -".into()));
        }
        let command = if words == ["session"] { "session".to_string() } else { format!("sudo -n {} {}", self.lead().join(" "), words.join(" ")) };
        let mut a: Vec<String> = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "--"].iter().map(|s| (*s).to_string()).collect();
        a.push(format!("{}@{}", self.user, self.host));
        a.push(command);
        Ok(a)
    }

    fn remote_run(&self, words: &[&str], stdin: Option<&str>) -> Result<String, TransportError> {
        let args = self.ssh_args(words)?;
        let out = self.exec.exec("ssh", &args, stdin).map_err(|e| TransportError::Ssh(format!("cannot run ssh: {e}")))?;
        if out.code == 0 {
            Ok(out.stdout)
        } else {
            Err(explain(&out, true))
        }
    }
}

impl<E: Exec> Transport for SshTransport<E> {
    fn read(&self, what: Read) -> Result<String, TransportError> {
        let r = self.remote_run(&[read_verb(what)], None);
        match (what, r) {
            // Without the gate script there is no session answer: lockout detection is simply off.
            (Read::Session, Err(_)) => Ok(String::new()),
            (_, r) => r,
        }
    }

    fn apply(&self, sha: &str, requests_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError> {
        check_sha(sha)?;
        // Whether a change needs the rollback guard is the caller's call (it knows whether the
        // change touches the interface the session arrives on).
        let secs = guard.map(|g| g.to_string()).unwrap_or_default();
        parse_apply(&self.remote_run(&apply_args(sha, &secs, guard.is_some()), Some(requests_json))?)
    }

    fn confirm(&self, id: &str) -> Result<(), TransportError> {
        check_digits(id)?;
        self.remote_run(&["confirm", id], None).map(|_| ())
    }

    fn restore(&self) -> Result<(), TransportError> {
        self.remote_run(&["restore"], None).map(|_| ())
    }

    fn remote(&self) -> bool {
        true
    }

    fn ts_call(&self, words: &[&str], stdin: Option<&str>) -> Result<String, TransportError> {
        self.remote_run(words, stdin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A fake process runner: records every call, answers by a word in the command line.
    type Call = (String, Vec<String>, Option<String>);

    #[derive(Default)]
    struct FakeExec {
        calls: Mutex<Vec<Call>>,
        answers: Mutex<Vec<(String, ExecOut)>>,
    }

    impl FakeExec {
        fn answer(&self, needle: &str, code: i32, stdout: &str, stderr: &str) {
            self.answers.lock().unwrap().push((needle.to_string(), ExecOut { code, stdout: stdout.into(), stderr: stderr.into() }));
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Exec for FakeExec {
        fn exec(&self, program: &str, args: &[String], stdin: Option<&str>) -> std::io::Result<ExecOut> {
            self.calls.lock().unwrap().push((program.to_string(), args.to_vec(), stdin.map(str::to_string)));
            let line = format!("{program} {}", args.join(" "));
            let hit = self.answers.lock().unwrap().iter().find(|(k, _)| line.contains(k.as_str())).map(|(_, o)| o.clone());
            Ok(hit.unwrap_or(ExecOut { code: 0, stdout: String::new(), stderr: String::new() }))
        }
    }

    trait ExecCalls {
        fn exec_calls(&self) -> Vec<Call>;
    }

    impl ExecCalls for SshTransport<FakeExec> {
        fn exec_calls(&self) -> Vec<Call> {
            self.exec.calls()
        }
    }

    impl ExecCalls for LocalTransport<FakeExec> {
        fn exec_calls(&self) -> Vec<Call> {
            self.exec.calls()
        }
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const EDITS: &str = r#"[{"op":"remove_peer","iface":"wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]"#;

    fn ssh(exec: FakeExec) -> SshTransport<FakeExec> {
        SshTransport::new(exec, "router.example", "admin").unwrap()
    }

    #[test]
    fn ssh_args_are_exact_and_never_use_a_shell() {
        let t = ssh(FakeExec::default());
        assert_eq!(
            t.ssh_args(&["apply", SHA, "--guard", "60"]).unwrap(),
            vec![
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "--", "admin@router.example",
                &format!("sudo -n /usr/local/sbin/vbsd-vpn-admin apply {SHA} --guard 60"),
            ]
        );
        assert_eq!(t.ssh_args(&["session"]).unwrap().last().unwrap(), "session", "the session question is answered by the gate");
    }

    #[test]
    fn a_host_or_user_that_could_be_read_as_an_option_or_a_command_is_refused() {
        for bad in ["-oProxyCommand=x", "", "a b", "a;b", "a$(x)", "a/b", "-x"] {
            assert!(SshTransport::new(FakeExec::default(), bad, "admin").is_err(), "host {bad:?}");
            assert!(SshTransport::new(FakeExec::default(), "router", bad).is_err(), "user {bad:?}");
        }
        for good in ["router", "router.example", "192.0.2.1", "2001:db8::1", "my-router_1"] {
            assert!(SshTransport::new(FakeExec::default(), good, "admin").is_ok(), "{good}");
        }
    }

    #[test]
    fn arguments_with_odd_characters_are_refused_before_ssh_starts() {
        let t = ssh(FakeExec::default());
        assert!(t.confirm("12;reboot").is_err());
        assert!(t.apply("not-a-sha", "[]", Some(60)).is_err());
        assert!(t.exec_calls().is_empty(), "ssh was never started");
    }

    #[test]
    fn ssh_failures_are_one_line_of_words() {
        let cases = [
            (255, "ssh: connect to host router port 22: Connection timed out", "cannot reach the router"),
            (255, "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nmore", "host key CHANGED"),
            (255, "admin@router: Permission denied (publickey).", "refused the key"),
            (1, "vbsd-vpn-admin: the config changed since the preview was made", "the config changed since the preview was made"),
            (2, "usage: vbsd-vpn-admin apply SHA256", "usage"),
        ];
        for (code, stderr, want) in cases {
            let exec = FakeExec::default();
            exec.answer("vbsd-vpn-admin", code, "", stderr);
            let e = ssh(exec).read(Read::VpnConf).unwrap_err();
            let text = e.to_string();
            assert!(text.contains(want) && !text.contains('\n'), "{code}: {text}");
        }
    }

    #[test]
    fn remote_apply_may_run_without_a_guard_when_the_caller_says_so() {
        let exec = FakeExec::default();
        exec.answer("apply", 0, &format!("ok {SHA}\n"), "");
        let t = ssh(exec);
        let a = t.apply(SHA, "[]", None).unwrap();
        assert_eq!(a, ApplyAnswer { new_sha: SHA.into(), guard: None, left: None });
        assert_eq!(t.exec_calls()[0].1.last().unwrap(), &format!("sudo -n /usr/local/sbin/vbsd-vpn-admin apply {SHA}"));
        assert!(t.remote());
    }

    #[test]
    fn remote_apply_sends_the_changes_on_stdin_and_parses_the_answer() {
        let exec = FakeExec::default();
        exec.answer("apply", 0, &format!("ok {SHA} guard 1000 1060 35\n"), "");
        let t = ssh(exec);
        let a = t.apply(SHA, EDITS, Some(60)).unwrap();
        assert_eq!(a, ApplyAnswer { new_sha: SHA.into(), guard: Some(("1000".into(), 1060)), left: Some(35) });
        let calls = t.exec_calls();
        assert_eq!(calls[0].0, "ssh");
        assert_eq!(calls[0].2.as_deref(), Some(EDITS));
    }

    #[test]
    fn local_apply_may_run_without_a_guard_and_runs_the_helper_through_sudo() {
        let exec = FakeExec::default();
        exec.answer("apply", 0, &format!("ok {SHA}\n"), "");
        let t = LocalTransport::new(exec, None);
        let a = t.apply(SHA, "[]", None).unwrap();
        assert_eq!(a, ApplyAnswer { new_sha: SHA.into(), guard: None, left: None });
        let calls = t.exec_calls();
        assert_eq!(calls[0].0, "sudo");
        assert_eq!(calls[0].1, vec!["-n".to_string(), "/usr/local/sbin/vbsd-vpn-admin".into(), "apply".into(), SHA.into()]);
        assert!(!t.remote());
    }

    #[test]
    fn local_and_remote_read_the_same_router_the_same_way() {
        let local_exec = FakeExec::default();
        local_exec.answer("ifconfig", 0, "wg9: flags=1<UP>\n", "");
        local_exec.answer("show-vpn-conf", 0, "@@ wg9 sha256=x start_if=ours\n", "");
        local_exec.answer("show-wg", 0, "interface wg9 - -\n", "");
        local_exec.answer("show-rcconf", 0, "cloned_interfaces=wg9\n", "");
        let local = LocalTransport::new(local_exec, Some("192.0.2.5 1 192.0.2.1 22".into()));
        let remote_exec = FakeExec::default();
        remote_exec.answer("show-vpn-conf", 0, "@@ wg9 sha256=x start_if=ours\n", "");
        remote_exec.answer("show-wg", 0, "interface wg9 - -\n", "");
        remote_exec.answer("show-rcconf", 0, "cloned_interfaces=wg9\n", "");
        remote_exec.answer("show-ifconfig", 0, "wg9: flags=1<UP>\n", "");
        remote_exec.answer("session", 0, "192.0.2.5 1 192.0.2.1 22\n", "");
        let remote = ssh(remote_exec);
        for what in [Read::VpnConf, Read::Wg, Read::RcConf, Read::Ifconfig, Read::Session] {
            assert_eq!(local.read(what).unwrap().trim(), remote.read(what).unwrap().trim(), "{what:?}");
        }
        let calls = local.exec_calls();
        assert!(calls.iter().filter(|c| c.0 == "sudo").count() == 3, "config, status and rc reads go through the helper: {calls:?}");
    }

    #[test]
    fn a_missing_ssh_connection_reads_as_empty() {
        let local = LocalTransport::new(FakeExec::default(), None);
        assert_eq!(local.read(Read::Session).unwrap(), "");
    }

    #[test]
    fn an_answer_without_the_remaining_seconds_is_still_understood() {
        let a = parse_apply(&format!("ok {SHA} guard 1000 1060\n")).unwrap();
        assert_eq!((a.guard, a.left), (Some(("1000".to_string(), 1060)), None));
        assert!(parse_apply(&format!("ok {SHA} guard 1000 1060 x\n")).is_err());
        assert!(parse_apply(&format!("ok {SHA} guard 1000 1060 35 9\n")).is_err());
    }

    #[test]
    fn a_ten_digit_guard_id_is_accepted_and_a_longer_one_refused() {
        let exec = FakeExec::default();
        exec.answer("confirm", 0, "ok kept\n", "");
        let t = ssh(exec);
        t.confirm("1794749707").unwrap();
        assert!(t.confirm("1234567890123").is_err());
        assert!(t.confirm("").is_err());
    }

    #[test]
    fn confirm_and_restore_go_through_the_helper() {
        let exec = FakeExec::default();
        exec.answer("confirm", 0, "ok kept\n", "");
        exec.answer("restore", 0, "ok restored\n", "");
        let t = ssh(exec);
        t.confirm("1000").unwrap();
        t.restore().unwrap();
        let cmds: Vec<String> = t.exec_calls().iter().map(|c| c.1.last().cloned().unwrap_or_default()).collect();
        assert_eq!(cmds, vec!["sudo -n /usr/local/sbin/vbsd-vpn-admin confirm 1000".to_string(), "sudo -n /usr/local/sbin/vbsd-vpn-admin restore".to_string()]);
    }
    // ---- a jail: the same calls through the wrapper ----

    #[test]
    fn a_jail_over_ssh_goes_through_the_wrapper_with_its_name() {
        let t = ssh(FakeExec::default()).with_jail("kea").unwrap();
        assert_eq!(
            t.ssh_args(&["apply", SHA, "--guard", "60"]).unwrap().last().unwrap(),
            &format!("sudo -n /usr/local/libexec/vbsd-vpn-jail kea apply {SHA} --guard 60")
        );
        t.read(Read::Ifconfig).unwrap();
        t.restore().unwrap();
        let cmds: Vec<String> = t.exec_calls().iter().map(|c| c.1.last().cloned().unwrap_or_default()).collect();
        assert_eq!(cmds[0], "sudo -n /usr/local/libexec/vbsd-vpn-jail kea show-ifconfig");
        assert_eq!(cmds[1], "sudo -n /usr/local/libexec/vbsd-vpn-jail kea restore");
        let plain = ssh(FakeExec::default());
        assert!(plain.ssh_args(&["restore"]).unwrap().last().unwrap().starts_with("sudo -n /usr/local/sbin/vbsd-vpn-admin restore"));
    }

    #[test]
    fn a_jail_on_this_machine_reads_everything_through_the_wrapper_and_only_the_session_stays_local() {
        let exec = FakeExec::default();
        exec.answer("apply", 0, &format!("ok {SHA}\n"), "");
        let t = LocalTransport::new(exec, None).with_jail("dns-1").unwrap();
        t.read(Read::Ifconfig).unwrap();
        t.apply(SHA, "[]", Some(60)).unwrap();
        let calls = t.exec_calls();
        assert_eq!(calls[0].0, "sudo");
        assert_eq!(calls[0].1, ["-n", "/usr/local/libexec/vbsd-vpn-jail", "dns-1", "show-ifconfig"]);
        assert_eq!(calls[1].1, ["-n", "/usr/local/libexec/vbsd-vpn-jail", "dns-1", "apply", SHA, "--guard", "60"]);
        assert_eq!(t.read(Read::Session).unwrap(), "");
        assert_eq!(t.exec_calls().len(), 2, "the session answer ran nothing");
    }

    #[test]
    fn a_hostile_jail_name_is_refused_before_anything_runs() {
        for bad in ["", "-x", "a b", "a;b", "../x", "a\nb", "$(id)", &"k".repeat(33)] {
            assert!(ssh(FakeExec::default()).with_jail(bad).is_err(), "{bad:?}");
            assert!(LocalTransport::new(FakeExec::default(), None).with_jail(bad).is_err(), "{bad:?}");
        }
        assert!(ssh(FakeExec::default()).with_jail("a_b-9").is_ok());
    }

    #[test]
    fn a_refusing_wrapper_says_why_in_its_own_words() {
        let exec = FakeExec::default();
        exec.answer("vbsd-vpn-jail", 2, "", "vbsd-vpn-jail: the jail kea is not running\n");
        let t = LocalTransport::new(exec, None).with_jail("kea").unwrap();
        let e = t.read(Read::Ifconfig).unwrap_err();
        assert_eq!(e.to_string(), "the jail kea is not running");
    }

    #[test]
    fn tailscale_verbs_go_through_the_helper_with_the_key_on_standard_input_only() {
        const KEY: &str = "tskey-auth-kABCDEF1234CNTRL-0123456789abcdef";
        let exec = FakeExec::default();
        exec.answer("ts-login-key", 0, "ok\n", "");
        exec.answer("ts-apply", 0, &format!("ok {}\n", "b".repeat(64)), "");
        exec.answer("ts-login-url", 0, "url https://login.example.com/a/xyz\n", "");
        exec.answer("ts-enable", 0, "ok\n", "");
        let local = LocalTransport::new(exec, None);
        local.ts_login_key(KEY).unwrap();
        assert_eq!(local.ts_apply(SHA, "[]", None).unwrap().new_sha, "b".repeat(64));
        assert_eq!(local.ts_login_url().unwrap(), "https://login.example.com/a/xyz");
        local.ts_enable().unwrap();
        let calls = local.exec_calls();
        assert_eq!(calls[0].1, vec!["-n".to_string(), "/usr/local/sbin/vbsd-vpn-admin".into(), "ts-login-key".into()]);
        assert_eq!(calls[0].2.as_deref(), Some(KEY));
        assert!(calls.iter().all(|c| !c.1.join(" ").contains(KEY)), "the key is in an argument: {calls:?}");
        assert_eq!(calls[1].2.as_deref(), Some("[]"));
        let exec = FakeExec::default();
        exec.answer("ts-login-key", 0, "ok\n", "");
        let remote = ssh(exec);
        remote.ts_login_key(KEY).unwrap();
        let c = remote.exec_calls();
        assert_eq!(c[0].0, "ssh");
        assert!(!c[0].1.join(" ").contains(KEY) && c[0].1.last().unwrap().ends_with("ts-login-key"), "{c:?}");
        assert_eq!(c[0].2.as_deref(), Some(KEY));
    }

    #[test]
    fn a_failed_key_login_shows_the_helpers_words_and_odd_answers_are_refused() {
        let exec = FakeExec::default();
        exec.answer("ts-login-key", 1, "", "vbsd-vpn-admin: that does not look like a Tailscale auth key\n");
        let local = LocalTransport::new(exec, None);
        assert_eq!(local.ts_login_key("x").unwrap_err().to_string(), "that does not look like a Tailscale auth key");
        let exec = FakeExec::default();
        exec.answer("ts-apply", 0, "ok nonsense\n", "");
        exec.answer("ts-login-url", 0, "url http://insecure.example\n", "");
        let local = LocalTransport::new(exec, None);
        assert!(local.ts_apply(SHA, "[]", None).is_err());
        assert!(local.ts_login_url().is_err());
        assert!(matches!(local.ts_apply("short", "[]", None), Err(TransportError::Refused(_))));
    }

    #[test]
    fn a_guarded_tailscale_change_asks_for_the_timer_and_reads_the_guard_back() {
        let exec = FakeExec::default();
        exec.answer("ts-apply", 0, &format!("ok {} guard 1794749707 1794749767 58\n", "c".repeat(64)), "");
        let local = LocalTransport::new(exec, None);
        let a = local.ts_apply(SHA, "[]", Some(60)).unwrap();
        assert_eq!((a.guard, a.left), (Some(("1794749707".to_string(), 1_794_749_767)), Some(58)));
        assert_eq!(local.exec_calls()[0].1, vec!["-n".to_string(), "/usr/local/sbin/vbsd-vpn-admin".into(), "ts-apply".into(), SHA.into(), "--guard".into(), "60".into()]);
    }

    #[test]
    fn tailscale_reads_use_their_own_verbs_in_a_jail_too() {
        let exec = FakeExec::default();
        exec.answer("show-ts", 0, "ts Running - - -\n", "");
        let local = LocalTransport::new(exec, None).with_jail("kea").unwrap();
        local.read(Read::Ts).unwrap();
        let c = local.exec_calls();
        assert_eq!(c[0].1, vec!["-n".to_string(), JAIL_WRAPPER.into(), "kea".into(), "show-ts".into()]);
    }
}
