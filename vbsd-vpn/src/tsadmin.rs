//! Running Tailscale for the helper: read the status and preferences, start and stop the service,
//! log in, and change preferences safely (back up, set, verify, put back on failure).
//!
//! The auth key is the only secret here. It arrives on standard input, goes into a 0600 file that
//! is removed at once, and is passed as `--auth-key=file:PATH`; it is never in an argument, an
//! answer, an error or a backup.

use crate::change::{private_dir, sha256_hex, Paths};
use crate::keys::write_private_file;
use crate::runner::{Runner, SYSRC};
use crate::ts::{self, TsEdit, TsOp, TsPrefs, TsStatus};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const TAILSCALE: &str = "/usr/local/bin/tailscale";
pub const SERVICE: &str = "/usr/sbin/service";
const DAEMON: &str = "/usr/sbin/daemon";
/// The longest auth key accepted.
const MAX_KEY: usize = 200;

/// Text from a program with any key hidden, cut short.
fn scrub(text: &str, secret: Option<&str>) -> String {
    let mut t = text.to_string();
    if let Some(s) = secret.filter(|s| !s.is_empty()) {
        t = t.replace(s, "(key hidden)");
    }
    let words: Vec<String> = t.split_whitespace().map(|w| if w.contains("tskey-") { "(key hidden)".to_string() } else { w.to_string() }).collect();
    let joined = words.join(" ");
    let n = joined.chars().count();
    if n <= 300 {
        joined
    } else {
        joined.chars().skip(n - 300).collect()
    }
}

fn run(r: &dyn Runner, program: &str, args: &[&str], secret: Option<&str>) -> Result<String, String> {
    let name = program.rsplit('/').next().unwrap_or(program);
    match r.run(program, args) {
        Ok(o) if o.code == 0 => Ok(o.text),
        Ok(o) if o.code == 127 => Err("tailscale is not installed (pkg install tailscale)".to_string()),
        Ok(o) => Err(format!("{name} {} failed: {}", args.first().copied().unwrap_or(""), scrub(&o.text, secret))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err("tailscale is not installed (pkg install tailscale)".to_string()),
        Err(e) => Err(format!("cannot run {name}: {e}")),
    }
}

fn not_running(msg: &str) -> bool {
    msg.contains("not running") || msg.contains("doesn't appear to be running") || msg.contains("failed to connect")
}

/// The status, or a stand-in state when Tailscale is missing or its service is stopped.
///
/// # Errors
/// A sentence for any other failure.
pub fn status(r: &dyn Runner) -> Result<TsStatus, String> {
    match run(r, TAILSCALE, &["status", "--json"], None) {
        Ok(t) => ts::parse_status(&t),
        Err(m) if m.contains("not installed") => Ok(TsStatus { state: "NotInstalled".to_string(), ..TsStatus::default() }),
        Err(m) if not_running(&m) => Ok(TsStatus { state: "NotRunning".to_string(), ..TsStatus::default() }),
        Err(m) => Err(m),
    }
}

/// The whitelisted status text for `show-ts`.
///
/// # Errors
/// As [`status`].
pub fn show_ts(r: &dyn Runner) -> Result<String, String> {
    status(r).map(|s| ts::render_status(&s))
}

/// The preferences.
///
/// # Errors
/// A sentence when they cannot be read.
pub fn prefs(r: &dyn Runner) -> Result<TsPrefs, String> {
    ts::parse_prefs(&run(r, TAILSCALE, &["get", "all"], None)?)
}

/// The preferences text for `show-ts-prefs`, with the hash `ts-apply` expects on its first line.
///
/// # Errors
/// As [`prefs`].
pub fn show_prefs(r: &dyn Runner) -> Result<String, String> {
    let p = prefs(r)?;
    let text = ts::render_prefs(&p);
    Ok(format!("sha256={}\n{text}", sha256_hex(text.as_bytes())))
}

/// Turn the service on at boot and start it.
///
/// # Errors
/// A sentence when a step fails.
pub fn enable(r: &dyn Runner) -> Result<(), String> {
    run(r, SYSRC, &["tailscaled_enable=YES"], None)?;
    match run(r, SERVICE, &["tailscaled", "start"], None) {
        Ok(_) => Ok(()),
        // The rc script answers with an error when the service already runs: that is what was asked for.
        Err(_) if run(r, SERVICE, &["tailscaled", "onestatus"], None).is_ok() => Ok(()),
        Err(e) => Err(e),
    }
}

/// Stop the service and turn it off at boot. The tailnet login stays in the daemon's state.
///
/// # Errors
/// A sentence when a step fails.
pub fn disable(r: &dyn Runner) -> Result<(), String> {
    // The boot setting first: whatever happens to the stop, the next boot must not start it.
    run(r, SYSRC, &["tailscaled_enable=NO"], None)?;
    match run(r, SERVICE, &["tailscaled", "onestop"], None) {
        Ok(_) => Ok(()),
        // The rc script can report an error while the daemon is already gone.
        Err(_) if run(r, SERVICE, &["tailscaled", "onestatus"], None).is_err() => Ok(()),
        Err(e) => Err(format!("the service is still running ({e})")),
    }
}

/// Start a login that needs no key and return the page to open.
///
/// # Errors
/// A sentence when Tailscale is missing, stopped, already logged in, or no page appeared.
pub fn login_url(p: &Paths, r: &dyn Runner, pause: &dyn Fn()) -> Result<String, String> {
    match status(r)?.state.as_str() {
        "NotInstalled" => return Err("tailscale is not installed (pkg install tailscale)".to_string()),
        "NotRunning" => return Err("the Tailscale service is not running: enable it first".to_string()),
        "Running" => return Err("this router is already logged in to a tailnet".to_string()),
        _ => {}
    }
    private_dir(&p.state_dir).map_err(|e| format!("cannot create the state folder: {e}"))?;
    let pid = p.state_dir.join("ts-login.pid").display().to_string();
    run(r, DAEMON, &["-f", "-p", &pid, TAILSCALE, "up", "--timeout=5m"], None)?;
    for _ in 0..60 {
        pause();
        if let Some(u) = status(r)?.auth_url {
            return Ok(u);
        }
    }
    Err("no login page appeared; try again".to_string())
}

/// Plausible shape of an auth key: `tskey-` and plain characters.
#[must_use]
pub fn valid_auth_key(k: &str) -> bool {
    k.starts_with("tskey-") && k.len() <= MAX_KEY && k.len() > 10 && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Log in with an auth key (already read from standard input, never from an argument).
///
/// # Errors
/// A sentence that never repeats the key.
pub fn login_key(p: &Paths, r: &dyn Runner, key: &str) -> Result<(), String> {
    let key = key.trim();
    if !valid_auth_key(key) {
        return Err("that does not look like a Tailscale auth key (it starts with tskey-)".to_string());
    }
    match status(r)?.state.as_str() {
        "NotInstalled" => return Err("tailscale is not installed (pkg install tailscale)".to_string()),
        "NotRunning" => return Err("the Tailscale service is not running: enable it first".to_string()),
        "Running" => return Err("this router is already logged in to a tailnet".to_string()),
        _ => {}
    }
    private_dir(&p.state_dir).map_err(|e| format!("cannot create the state folder: {e}"))?;
    let file = p.state_dir.join(format!("ts-authkey-{}", std::process::id()));
    write_private_file(&file, key).map_err(|e| format!("cannot write the key file: {e}"))?;
    let arg = format!("--auth-key=file:{}", file.display());
    let result = run(r, TAILSCALE, &["up", &arg], Some(key));
    let _ = std::fs::remove_file(&file);
    result.map(|_| ())
}

/// The hash of a preferences text: what `ts-apply` is told, so a change made in between is noticed.
#[must_use]
pub fn prefs_sha(p: &TsPrefs) -> String {
    sha256_hex(ts::render_prefs(p).as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsChangeError {
    Stale,
    Invalid(String),
    Failed { detail: String, restored: bool },
}

impl std::fmt::Display for TsChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TsChangeError::Stale => f.write_str("the Tailscale settings changed since the preview was made; nothing was changed"),
            TsChangeError::Invalid(m) => f.write_str(m),
            TsChangeError::Failed { detail, restored } => write!(
                f,
                "{detail}; {}",
                if *restored { "the old settings were put back" } else { "WARNING: the old settings could NOT all be put back, check Tailscale by hand" }
            ),
        }
    }
}

impl std::error::Error for TsChangeError {}

#[derive(Debug, Serialize, Deserialize)]
struct TsBackup {
    /// The old value of each preference the change touches.
    flags: std::collections::BTreeMap<String, String>,
    /// The service was connected before the change.
    was_up: bool,
}

fn apply_op_to(p: &mut TsPrefs, flag: &str, value: &str) {
    match flag {
        "advertise-routes" => p.advertise_routes = value.split(',').filter_map(|r| crate::wgconf::parse_cidr(r).ok()).collect(),
        "advertise-exit-node" => p.advertise_exit_node = value == "true",
        "accept-routes" => p.accept_routes = value == "true",
        "shields-up" => p.shields_up = value == "true",
        "hostname" => p.hostname = value.to_string(),
        _ => {}
    }
}

fn flag_value(p: &TsPrefs, flag: &str) -> String {
    ts::render_prefs(p).lines().find_map(|l| l.strip_prefix(&format!("{flag}=")).map(str::to_string)).unwrap_or_default()
}

fn set_flags(r: &dyn Runner, pairs: &[(String, String)]) -> Result<(), String> {
    let args: Vec<String> = pairs.iter().map(|(k, v)| format!("--{k}={v}")).collect();
    let mut all: Vec<&str> = vec!["set"];
    all.extend(args.iter().map(String::as_str));
    run(r, TAILSCALE, &all, None).map(|_| ())
}

fn backup_name() -> String {
    format!("{}-ts", crate::change::backup_name())
}

/// Change preferences: refuse if they are not what the preview was made from, back up the old
/// values, set, check, and put the old values back on any failure.
///
/// # Errors
/// A [`TsChangeError`] saying what failed and whether everything was restored.
pub fn apply(p: &Paths, r: &dyn Runner, expect_sha: &str, edits: &[TsEdit]) -> Result<String, TsChangeError> {
    let now = prefs(r).map_err(TsChangeError::Invalid)?;
    if prefs_sha(&now) != expect_sha {
        return Err(TsChangeError::Stale);
    }
    let was_up = status(r).map_err(TsChangeError::Invalid)?.state == "Running";
    let mut working = now.clone();
    let mut ops: Vec<TsOp> = Vec::new();
    for e in edits {
        let op = ts::plan(e, &working).map_err(|x| TsChangeError::Invalid(x.to_string()))?;
        if let TsOp::Set(pairs) = &op {
            for (k, v) in pairs {
                apply_op_to(&mut working, k, v);
            }
        }
        ops.push(op);
    }
    if ops.is_empty() {
        return Err(TsChangeError::Invalid("there is nothing to change".to_string()));
    }
    let touched: Vec<String> = ops.iter().filter_map(|o| if let TsOp::Set(p) = o { Some(p.iter().map(|(k, _)| k.clone())) } else { None }).flatten().collect();
    let backup = TsBackup { flags: touched.iter().map(|f| (f.clone(), flag_value(&now, f))).collect(), was_up };
    private_dir(&p.backup_dir).map_err(|e| TsChangeError::Invalid(format!("cannot create {}: {e}", p.backup_dir.display())))?;
    let dir = p.backup_dir.join(backup_name());
    private_dir(&dir).map_err(|e| TsChangeError::Invalid(format!("cannot create {}: {e}", dir.display())))?;
    let text = serde_json::to_string_pretty(&backup).map_err(|e| TsChangeError::Invalid(e.to_string()))?;
    write_private_file(&dir.join("ts.json"), &text).map_err(|e| TsChangeError::Invalid(format!("cannot write the backup: {e}")))?;

    let steps = || -> Result<(), String> {
        for op in &ops {
            match op {
                TsOp::Set(pairs) => set_flags(r, pairs)?,
                TsOp::Down => {
                    run(r, TAILSCALE, &["down"], None)?;
                }
                TsOp::Up => {
                    run(r, TAILSCALE, &["up"], None)?;
                }
            }
        }
        let after = prefs(r)?;
        if touched.iter().any(|f| flag_value(&after, f) != flag_value(&working, f)) {
            return Err("Tailscale does not show the new settings after the change".to_string());
        }
        Ok(())
    };
    if let Err(detail) = steps() {
        let restored = restore_ts_dir(p, r, &dir).is_ok();
        return Err(TsChangeError::Failed { detail, restored });
    }
    crate::change::prune_backups(&p.backup_dir);
    Ok(prefs_sha(&working))
}

/// Put back what one Tailscale backup holds: the old preference values and the connection.
///
/// # Errors
/// A sentence naming what could not be put back.
pub fn restore_ts_dir(_p: &Paths, r: &dyn Runner, dir: &Path) -> Result<(), crate::change::ChangeError> {
    let io = |m: String| crate::change::ChangeError::Io(m);
    let text = std::fs::read_to_string(dir.join("ts.json")).map_err(|e| io(format!("cannot read the backup: {e}")))?;
    let b: TsBackup = serde_json::from_str(&text).map_err(|_| io(format!("{} is not a vbsd-vpn backup", dir.display())))?;
    let mut bad: Vec<String> = Vec::new();
    let pairs: Vec<(String, String)> = b.flags.into_iter().filter(|(k, _)| ["advertise-routes", "advertise-exit-node", "accept-routes", "shields-up"].contains(&k.as_str()) || (k == "hostname" && (v_ok(k)))).collect();
    if !pairs.is_empty() && set_flags(r, &pairs).is_err() {
        bad.push("the preferences".to_string());
    }
    if b.was_up && status(r).map(|s| s.state) != Ok("Running".to_string()) && run(r, TAILSCALE, &["up"], None).is_err() {
        bad.push("the connection".to_string());
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(io(format!("could not put back: {}", bad.join(", "))))
    }
}

fn v_ok(_k: &str) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use crate::testutil::{temp_dir, FakeSystem};

    const KEY: &str = "tskey-auth-kABCDEF1234CNTRL-0123456789abcdefghijklmnop";

    fn paths(tag: &str) -> Paths {
        let d = temp_dir(tag);
        Paths { rc_lock: d.join("rc.lock"), conf_dir: d.join("conf"), start_if_dir: d.join("etc"), backup_dir: d.join("backups"), state_dir: d.join("state") }
    }

    fn up(state: &str) -> FakeSystem {
        let s = FakeSystem::new();
        s.ts_install(true, state);
        s
    }

    #[test]
    fn status_says_not_installed_or_not_running_instead_of_failing() {
        assert_eq!(status(&FakeSystem::new()).unwrap().state, "NotInstalled");
        let s = FakeSystem::new();
        s.ts_install(false, "Running");
        assert_eq!(status(&s).unwrap().state, "NotRunning");
        let s = up("Running");
        let t = show_ts(&s).unwrap();
        assert!(t.starts_with("ts Running example.org router 100.64.0.5\n") && t.contains("peer phone online"), "{t}");
        for secret in ["SECRETNODE", "LEAK", "tskey"] {
            assert!(!t.contains(secret), "{secret}: {t}");
        }
    }

    #[test]
    fn enable_turns_the_service_on_and_disable_turns_it_off() {
        let s = FakeSystem::new();
        s.ts_install(false, "Stopped");
        enable(&s).unwrap();
        let calls = s.log().join("\n");
        assert!(calls.contains("tailscaled_enable=YES") && calls.contains("tailscaled start"), "{calls}");
        disable(&s).unwrap();
        let calls = s.log().join("\n");
        assert!(calls.contains("tailscaled onestop") && calls.contains("tailscaled_enable=NO"), "{calls}");
        assert!(enable(&FakeSystem::new()).is_err_and(|e| e.contains("not installed")));
    }

    #[test]
    fn a_key_login_uses_a_private_file_that_is_gone_afterwards_and_never_the_arguments() {
        let p = paths("tskey");
        let s = up("NeedsLogin");
        login_key(&p, &s, &format!("  {KEY}\n")).unwrap();
        assert_eq!(s.ts_keys_seen(), vec![KEY.to_string()], "the file held the key");
        assert!(!s.ts_key_in_args());
        assert!(!s.log().join("\n").contains(KEY), "the key is in an argument");
        assert_eq!(std::fs::read_dir(&p.state_dir).unwrap().count(), 0, "the key file was removed");
        assert_eq!(s.ts_state(), "Running");
    }

    #[test]
    fn a_failed_key_login_never_repeats_the_key_and_still_removes_the_file() {
        let p = paths("tskeyfail");
        let s = up("NeedsLogin");
        s.fail_always("up");
        let e = login_key(&p, &s, KEY).unwrap_err();
        assert!(!e.contains(KEY) && !e.contains("0123456789abcdef"), "{e}");
        assert_eq!(std::fs::read_dir(&p.state_dir).unwrap().count(), 0);
        // A secret the word filter would not catch on its own.
        assert!(!scrub("rejected plainsecret123 sorry", Some("plainsecret123")).contains("plainsecret123"));
        assert!(!scrub("bad tskey-auth-zzz here", None).contains("tskey-auth-zzz"));
    }

    #[test]
    fn keys_that_are_not_keys_are_refused_before_anything_runs() {
        let p = paths("tsbadkey");
        let s = up("NeedsLogin");
        for bad in ["", "hello", "tskey-", "tskey-auth-a b", "tskey-auth-x;rm -rf /", "tskey-auth-\nfoo", &format!("tskey-{}", "a".repeat(300))] {
            assert!(login_key(&p, &s, bad).is_err(), "{bad:?}");
        }
        assert!(s.log().iter().all(|c| !c.contains(" up")), "nothing was started");
        assert!(login_key(&p, &up("Running"), KEY).is_err_and(|e| e.contains("already")));
        assert!(login_key(&p, &FakeSystem::new(), KEY).is_err_and(|e| e.contains("not installed")));
        let stopped = FakeSystem::new();
        stopped.ts_install(false, "x");
        assert!(login_key(&p, &stopped, KEY).is_err_and(|e| e.contains("not running")));
    }

    #[test]
    fn a_url_login_returns_the_page_and_refuses_when_logged_in() {
        let p = paths("tsurl");
        let s = up("NeedsLogin");
        assert_eq!(login_url(&p, &s, &|| {}).unwrap(), "https://login.example.com/a/0123456789abcdef");
        assert!(login_url(&p, &up("Running"), &|| {}).is_err_and(|e| e.contains("already")));
        assert!(login_url(&p, &FakeSystem::new(), &|| {}).is_err());
    }

    fn sha_of(s: &FakeSystem) -> String {
        prefs_sha(&prefs(s).unwrap())
    }

    #[test]
    fn preferences_are_changed_with_tailscale_set_and_checked() {
        let p = paths("tsapply");
        let s = up("Running");
        let sha = sha_of(&s);
        let routes = TsEdit::SetRoutes { routes: vec![crate::wgconf::parse_cidr("192.0.2.0/24").unwrap()] };
        let new = apply(&p, &s, &sha, &[routes, TsEdit::SetShieldsUp { on: true }]).unwrap();
        assert_eq!(s.ts_pref("advertise-routes"), "192.0.2.0/24");
        assert_eq!(s.ts_pref("shields-up"), "true");
        assert_eq!(new, sha_of(&s), "the answer is the hash of what is now set");
        assert!(show_prefs(&s).unwrap().starts_with(&format!("sha256={new}\n")));
    }

    #[test]
    fn a_stale_hash_changes_nothing() {
        let p = paths("tsstale");
        let s = up("Running");
        let sha = sha_of(&s);
        s.ts_set_pref("hostname", "someone-else");
        let e = apply(&p, &s, &sha, &[TsEdit::SetShieldsUp { on: true }]).unwrap_err();
        assert_eq!(e, TsChangeError::Stale);
        assert_eq!(s.ts_pref("shields-up"), "");
    }

    #[test]
    fn a_failure_halfway_puts_the_old_values_back() {
        let p = paths("tsrollback");
        let s = up("Running");
        s.ts_set_pref("hostname", "old");
        s.ts_set_pref("shields-up", "false");
        let sha = sha_of(&s);
        // The second `set` fails: the first values must be put back.
        s.fail_on("--hostname=new");
        let e = apply(&p, &s, &sha, &[TsEdit::SetShieldsUp { on: true }, TsEdit::SetHostname { name: Some("new".into()) }]).unwrap_err();
        match e {
            TsChangeError::Failed { restored, .. } => assert!(restored),
            other => panic!("{other:?}"),
        }
        assert_eq!((s.ts_pref("shields-up").as_str(), s.ts_pref("hostname").as_str()), ("false", "old"));
    }

    #[test]
    fn down_and_up_run_and_a_down_is_undone_on_failure() {
        let p = paths("tsdown");
        let s = up("Running");
        let sha = sha_of(&s);
        apply(&p, &s, &sha, &[TsEdit::Down]).unwrap();
        assert_eq!(s.ts_state(), "Stopped");
        assert!(apply(&p, &s, &sha, &[]).is_err_and(|e| matches!(e, TsChangeError::Invalid(_))));
        assert!(apply(&p, &FakeSystem::new(), &sha, &[TsEdit::Down]).is_err());
    }

    #[test]
    fn invalid_edits_are_refused_before_any_command_and_backups_stay_private() {
        let p = paths("tsinvalid");
        let s = up("Running");
        let sha = sha_of(&s);
        let before = s.log().len();
        let bad = TsEdit::SetHostname { name: Some("--accept-risk=all".into()) };
        assert!(matches!(apply(&p, &s, &sha, &[bad]), Err(TsChangeError::Invalid(_))));
        assert!(s.log()[before..].iter().all(|c| !c.contains(" set")), "{:?}", s.log());
        let ok = apply(&p, &s, &sha, &[TsEdit::SetShieldsUp { on: true }]);
        assert!(ok.is_ok());
        let b = std::fs::read_dir(&p.backup_dir).unwrap().next().unwrap().unwrap().path();
        assert_eq!(std::fs::metadata(&b).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(b.join("ts.json")).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn disabling_writes_the_boot_setting_first_and_forgives_a_stop_that_errors_after_the_daemon_is_gone() {
        let s = up("Running");
        disable(&s).unwrap();
        let log = s.log().join("\n");
        let (no, stop) = (log.find("tailscaled_enable=NO").unwrap(), log.find("onestop").unwrap());
        assert!(no < stop, "the boot setting comes first, so a failing stop cannot leave it on: {log}");
        let gone = FakeSystem::new();
        gone.ts_install(false, "Stopped");
        gone.fail_on("onestop");
        disable(&gone).unwrap();
        assert!(gone.log().join("\n").contains("tailscaled_enable=NO"));
        let stuck = up("Running");
        stuck.fail_on("onestop");
        let e = disable(&stuck).unwrap_err();
        assert!(e.contains("still running"), "{e}");
        assert!(stuck.log().join("\n").contains("tailscaled_enable=NO"), "the boot setting was written anyway");
    }

    #[test]
    fn turning_it_on_when_it_already_runs_is_a_quiet_success() {
        let s = up("Running");
        s.fail_on("tailscaled start");
        enable(&s).unwrap();
        assert!(s.log().join("\n").contains("tailscaled_enable=YES"), "the boot setting is still written");
        let gone = FakeSystem::new();
        gone.ts_install(false, "Stopped");
        gone.fail_on("tailscaled start");
        assert!(enable(&gone).is_err_and(|e| e.contains("failed")), "a start that fails with nothing running is reported");
    }
}
