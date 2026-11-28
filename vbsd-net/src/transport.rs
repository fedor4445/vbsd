//! How the TUI reaches the router: locally (on the router itself) or over ssh. Both end in the
//! same root helper, so a change is made by exactly one piece of code.

use crate::sudoers::{valid_jail, HELPER, JAIL_WRAPPER};
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;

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
    RcConf,
    /// `/etc/rc.conf.local`, which wins over `rc.conf` (empty when there is none).
    RcConfLocal,
    Ifconfig,
    Routes,
    /// `SSH_CONNECTION` of the session the tool is using (empty on a console).
    Session,
    /// The network cards the drivers registered, with their descriptions (`show-hw`).
    Hardware,
    /// The three ARP-log sysctls (`show-arp-log`).
    ArpLog,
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
    /// when it says: the apply can take a while after the guard started.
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
    /// Apply a JSON list of `rc.conf` changes (see the helper) to the `rc.conf` with this hash.
    ///
    /// # Errors
    /// A [`TransportError`]; the helper's own words when it refused.
    fn apply(&self, sha: &str, changes_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError>;
    /// # Errors
    /// A [`TransportError`]; "too late" when the guard already restored.
    fn confirm(&self, id: &str) -> Result<(), TransportError>;
    /// # Errors
    /// A [`TransportError`].
    fn restore(&self) -> Result<(), TransportError>;
    /// Switch the kernel's ARP log messages on (the default) or off, now and at boot.
    ///
    /// # Errors
    /// A [`TransportError`].
    fn arp_log(&self, on: bool) -> Result<(), TransportError>;
    /// True when the tool runs somewhere other than the router.
    fn remote(&self) -> bool;
}

fn read_verb(what: Read) -> &'static str {
    match what {
        Read::RcConf => "show-rcconf",
        Read::RcConfLocal => "show-rcconf-local",
        Read::Ifconfig => "show-ifconfig",
        Read::Routes => "show-routes",
        Read::Session => "session",
        Read::Hardware => "show-hw",
        Read::ArpLog => "show-arp-log",
        Read::Guard => "show-guard",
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
    TransportError::Helper(line.strip_prefix("vbsd-net-admin: ").or_else(|| line.strip_prefix("vbsd-net-jail: ")).unwrap_or(&line).to_string())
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

/// Runs on the router: reads the files and commands directly, runs the helper with sudo.
pub struct LocalTransport<E: Exec> {
    pub(crate) exec: E,
    jail: Option<String>,
    rc_conf: PathBuf,
    ssh_connection: Option<String>,
}

impl<E: Exec> LocalTransport<E> {
    pub fn new(exec: E, rc_conf: PathBuf, ssh_connection: Option<String>) -> Self {
        LocalTransport { exec, jail: None, rc_conf, ssh_connection }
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
        let run = |program: &str, args: &[&str]| {
            let a: Vec<String> = args.iter().map(|x| (*x).to_string()).collect();
            let out = self.exec.exec(program, &a, None).map_err(|e| TransportError::Io(format!("cannot run {program}: {e}")))?;
            if out.code == 0 {
                Ok(out.stdout)
            } else {
                Err(TransportError::Io(format!("{program} failed: {}", first_line(&out.stderr))))
            }
        };
        match what {
            Read::RcConf => {
                let mut text = String::new();
                std::fs::File::open(&self.rc_conf).and_then(|f| f.take(1024 * 1024).read_to_string(&mut text)).map_err(|e| TransportError::Io(format!("cannot read {}: {e}", self.rc_conf.display())))?;
                Ok(text)
            }
            Read::RcConfLocal => {
                let path = PathBuf::from(format!("{}.local", self.rc_conf.display()));
                let mut text = String::new();
                match std::fs::File::open(&path) {
                    Ok(f) => f.take(1024 * 1024).read_to_string(&mut text).map_err(|e| TransportError::Io(format!("cannot read {}: {e}", path.display())))?,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
                    Err(e) => return Err(TransportError::Io(format!("cannot read {}: {e}", path.display()))),
                };
                Ok(text)
            }
            Read::Ifconfig => run("/sbin/ifconfig", &["-a", "-m"]),
            Read::Routes => run("/usr/bin/netstat", &["-rn"]),
            Read::Hardware => {
                // Needs no root: the same questions the helper asks, put here directly.
                let mut text = String::new();
                for name in run("/sbin/ifconfig", &["-l"])?.split_whitespace().filter(|n| crate::nics::valid_name(n)).take(64) {
                    let at = name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
                    let (driver, unit) = name.split_at(at);
                    let Ok(desc) = run("/sbin/sysctl", &["-n", &format!("dev.{driver}.{unit}.%desc")]) else { continue };
                    let parent = run("/sbin/sysctl", &["-n", &format!("dev.{driver}.{unit}.%parent")]).unwrap_or_default();
                    if !desc.trim().is_empty() {
                        text.push_str(&crate::nics::hw_line(name, &parent, &desc));
                    }
                }
                Ok(text)
            }
            Read::ArpLog => run("/sbin/sysctl", &crate::arplog::NAMES),
            Read::Guard => self.helper(&[read_verb(what)], None),
            Read::Session => Ok(self.ssh_connection.clone().unwrap_or_default()),
        }
    }

    fn apply(&self, sha: &str, changes_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError> {
        check_sha(sha)?;
        let secs = guard.map(|g| g.to_string()).unwrap_or_default();
        parse_apply(&self.helper(&apply_args(sha, &secs, guard.is_some()), Some(changes_json))?)
    }

    fn confirm(&self, id: &str) -> Result<(), TransportError> {
        check_digits(id)?;
        self.helper(&["confirm", id], None).map(|_| ())
    }

    fn restore(&self) -> Result<(), TransportError> {
        self.helper(&["restore"], None).map(|_| ())
    }

    fn arp_log(&self, on: bool) -> Result<(), TransportError> {
        self.helper(&["arp-log", if on { "on" } else { "off" }], None)
            .map(|_| ())
    }

    fn remote(&self) -> bool {
        false
    }
}

/// A host name or address that is safe to hand to ssh: letters, digits and `. - _ :`, not starting
/// with `-` (ssh would read it as an option).
#[must_use]
pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && !h.starts_with('-') && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// A unix account name that is safe to hand to ssh (never `root`: these tools do not log in as root).
#[must_use]
pub fn valid_user(u: &str) -> bool {
    let first = u.chars().next();
    !u.is_empty() && u.len() <= 32 && first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) && u != "root"
}

/// Runs anywhere: every read and every change is `ssh <user>@<host> sudo -n vbsd-net-admin ...`.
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

    fn apply(&self, sha: &str, changes_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError> {
        check_sha(sha)?;
        let Some(secs) = guard else {
            return Err(TransportError::Refused("a remote change always runs with the rollback guard".into()));
        };
        parse_apply(&self.remote_run(&apply_args(sha, &secs.to_string(), true), Some(changes_json))?)
    }

    fn confirm(&self, id: &str) -> Result<(), TransportError> {
        check_digits(id)?;
        self.remote_run(&["confirm", id], None).map(|_| ())
    }

    fn restore(&self) -> Result<(), TransportError> {
        self.remote_run(&["restore"], None).map(|_| ())
    }

    fn arp_log(&self, on: bool) -> Result<(), TransportError> {
        self.remote_run(&["arp-log", if on { "on" } else { "off" }], None)
            .map(|_| ())
    }

    fn remote(&self) -> bool {
        true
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

    fn ssh(exec: FakeExec) -> SshTransport<FakeExec> {
        SshTransport::new(exec, "router.example", "netadmin").unwrap()
    }

    #[test]
    fn ssh_args_are_exact_and_never_use_a_shell() {
        let t = ssh(FakeExec::default());
        assert_eq!(
            t.ssh_args(&["apply", SHA, "--guard", "60"]).unwrap(),
            vec![
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "--", "netadmin@router.example",
                &format!("sudo -n /usr/local/sbin/vbsd-net-admin apply {SHA} --guard 60"),
            ]
        );
        assert_eq!(t.ssh_args(&["session"]).unwrap().last().unwrap(), "session", "the session question is answered by the gate");
    }

    #[test]
    fn a_host_or_user_that_could_be_read_as_an_option_or_a_command_is_refused() {
        for bad in ["-oProxyCommand=x", "", "a b", "a;b", "a$(x)", "a/b", "-x"] {
            assert!(SshTransport::new(FakeExec::default(), bad, "netadmin").is_err(), "host {bad:?}");
            assert!(SshTransport::new(FakeExec::default(), "router", bad).is_err(), "user {bad:?}");
        }
        assert!(SshTransport::new(FakeExec::default(), "router", "root").is_err(), "these tools never log in as root");
        for good in ["router", "router.example", "192.0.2.1", "2001:db8::1", "my-router_1"] {
            assert!(SshTransport::new(FakeExec::default(), good, "netadmin").is_ok(), "{good}");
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
            (255, "netadmin@router: Permission denied (publickey).", "refused the key"),
            (1, "vbsd-net-admin: rc.conf changed since the preview was made", "rc.conf changed since the preview was made"),
            (2, "usage: vbsd-net-admin apply SHA256", "usage"),
        ];
        for (code, stderr, want) in cases {
            let exec = FakeExec::default();
            exec.answer("vbsd-net-admin", code, "", stderr);
            let e = ssh(exec).read(Read::RcConf).unwrap_err();
            let text = e.to_string();
            assert!(text.contains(want) && !text.contains('\n'), "{code}: {text}");
        }
    }

    #[test]
    fn remote_apply_without_a_guard_is_refused() {
        let t = ssh(FakeExec::default());
        let e = t.apply(SHA, "[]", None).unwrap_err();
        assert!(matches!(e, TransportError::Refused(ref m) if m.contains("guard")), "{e:?}");
        assert!(t.exec_calls().is_empty());
        assert!(t.remote());
    }

    #[test]
    fn remote_apply_sends_the_changes_on_stdin_and_parses_the_answer() {
        let exec = FakeExec::default();
        exec.answer("apply", 0, &format!("ok {SHA} guard 1000 1060\n"), "");
        let t = ssh(exec);
        let a = t.apply(SHA, r#"[{"name":"gateway_enable","value":"YES"}]"#, Some(60)).unwrap();
        assert_eq!(a, ApplyAnswer { new_sha: SHA.into(), guard: Some(("1000".into(), 1060)), left: None });
        let calls = t.exec_calls();
        assert_eq!(calls[0].0, "ssh");
        assert_eq!(calls[0].2.as_deref(), Some(r#"[{"name":"gateway_enable","value":"YES"}]"#));
    }

    #[test]
    fn local_apply_may_run_without_a_guard_and_runs_the_helper_through_sudo() {
        let exec = FakeExec::default();
        exec.answer("apply", 0, &format!("ok {SHA}\n"), "");
        let t = LocalTransport::new(exec, std::path::PathBuf::from("/nonexistent/rc.conf"), None);
        let a = t.apply(SHA, "[]", None).unwrap();
        assert_eq!(a, ApplyAnswer { new_sha: SHA.into(), guard: None, left: None });
        let calls = t.exec_calls();
        assert_eq!(calls[0].0, "sudo");
        assert_eq!(calls[0].1, vec!["-n".to_string(), "/usr/local/sbin/vbsd-net-admin".into(), "apply".into(), SHA.into()]);
        assert!(!t.remote());
    }

    #[test]
    fn local_and_remote_read_the_same_router_the_same_way() {
        let dir = std::env::temp_dir().join(format!("vbsd-net-transport-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rc = dir.join("rc.conf");
        std::fs::write(&rc, "hostname=\"h\"\n").unwrap();
        let local_exec = FakeExec::default();
        local_exec.answer("ifconfig", 0, "em0: flags=1<UP>\n", "");
        local_exec.answer("netstat", 0, "Internet:\n", "");
        let local = LocalTransport::new(local_exec, rc, Some("192.0.2.5 1 192.0.2.1 22".into()));
        let remote_exec = FakeExec::default();
        remote_exec.answer("show-rcconf-local", 0, "", "");
        remote_exec.answer("show-rcconf", 0, "hostname=\"h\"\n", "");
        remote_exec.answer("show-ifconfig", 0, "em0: flags=1<UP>\n", "");
        remote_exec.answer("show-routes", 0, "Internet:\n", "");
        remote_exec.answer("session", 0, "192.0.2.5 1 192.0.2.1 22\n", "");
        let remote = ssh(remote_exec);
        for what in [Read::RcConf, Read::RcConfLocal, Read::Ifconfig, Read::Routes, Read::Session] {
            assert_eq!(local.read(what).unwrap().trim(), remote.read(what).unwrap().trim(), "{what:?}");
        }
    }

    #[test]
    fn a_missing_ssh_connection_reads_as_empty() {
        let local = LocalTransport::new(FakeExec::default(), std::path::PathBuf::from("/nonexistent"), None);
        assert_eq!(local.read(Read::Session).unwrap(), "");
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
        assert_eq!(cmds, vec!["sudo -n /usr/local/sbin/vbsd-net-admin confirm 1000".to_string(), "sudo -n /usr/local/sbin/vbsd-net-admin restore".to_string()]);
    }

    #[test]
    fn the_arp_log_verbs_go_through_the_helper_with_exactly_their_words() {
        let exec = FakeExec::default();
        exec.answer("arp-log", 0, "ok arp-log off\n", "");
        let t = ssh(exec);
        t.arp_log(false).unwrap();
        t.arp_log(true).unwrap();
        let cmds: Vec<String> = t
            .exec_calls()
            .iter()
            .map(|c| c.1.last().cloned().unwrap_or_default())
            .collect();
        assert_eq!(
            cmds,
            vec![
                "sudo -n /usr/local/sbin/vbsd-net-admin arp-log off".to_string(),
                "sudo -n /usr/local/sbin/vbsd-net-admin arp-log on".to_string()
            ]
        );
    }

    // ---- a jail: the same calls through the wrapper ----

    #[test]
    fn a_jail_over_ssh_goes_through_the_wrapper_with_its_name() {
        let t = ssh(FakeExec::default()).with_jail("kea").unwrap();
        assert_eq!(
            t.ssh_args(&["apply", SHA, "--guard", "60"]).unwrap().last().unwrap(),
            &format!("sudo -n /usr/local/libexec/vbsd-net-jail kea apply {SHA} --guard 60")
        );
        t.read(Read::Ifconfig).unwrap();
        t.restore().unwrap();
        let cmds: Vec<String> = t.exec_calls().iter().map(|c| c.1.last().cloned().unwrap_or_default()).collect();
        assert_eq!(cmds[0], "sudo -n /usr/local/libexec/vbsd-net-jail kea show-ifconfig");
        assert_eq!(cmds[1], "sudo -n /usr/local/libexec/vbsd-net-jail kea restore");
        let plain = ssh(FakeExec::default());
        assert!(plain.ssh_args(&["restore"]).unwrap().last().unwrap().starts_with("sudo -n /usr/local/sbin/vbsd-net-admin restore"));
    }

    #[test]
    fn a_jail_on_this_machine_reads_everything_through_the_wrapper_and_only_the_session_stays_local() {
        let exec = FakeExec::default();
        exec.answer("apply", 0, &format!("ok {SHA}\n"), "");
        let t = LocalTransport::new(exec, PathBuf::from("/etc/rc.conf"), None).with_jail("dns-1").unwrap();
        t.read(Read::Ifconfig).unwrap();
        t.apply(SHA, "[]", Some(60)).unwrap();
        let calls = t.exec_calls();
        assert_eq!(calls[0].0, "sudo");
        assert_eq!(calls[0].1, ["-n", "/usr/local/libexec/vbsd-net-jail", "dns-1", "show-ifconfig"]);
        assert_eq!(calls[1].1, ["-n", "/usr/local/libexec/vbsd-net-jail", "dns-1", "apply", SHA, "--guard", "60"]);
        assert_eq!(t.read(Read::Session).unwrap(), "");
        assert_eq!(t.exec_calls().len(), 2, "the session answer ran nothing");
    }

    #[test]
    fn a_hostile_jail_name_is_refused_before_anything_runs() {
        for bad in ["", "-x", "a b", "a;b", "../x", "a\nb", "$(id)", &"k".repeat(33)] {
            assert!(ssh(FakeExec::default()).with_jail(bad).is_err(), "{bad:?}");
            assert!(LocalTransport::new(FakeExec::default(), PathBuf::from("/etc/rc.conf"), None).with_jail(bad).is_err(), "{bad:?}");
        }
        assert!(ssh(FakeExec::default()).with_jail("a_b-9").is_ok());
    }

    #[test]
    fn a_refusing_wrapper_says_why_in_its_own_words() {
        let exec = FakeExec::default();
        exec.answer("vbsd-net-jail", 2, "", "vbsd-net-jail: the jail kea is not running\n");
        let t = LocalTransport::new(exec, PathBuf::from("/etc/rc.conf"), None).with_jail("kea").unwrap();
        let e = t.read(Read::Ifconfig).unwrap_err();
        assert_eq!(e.to_string(), "the jail kea is not running");
    }
}
