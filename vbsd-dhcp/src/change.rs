//! The safe way to change a file Kea reads: validate a scratch copy with Kea's own checker,
//! back up, install atomically, reload, and put the old file back if anything fails.

use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The result of running a command: its exit code and its output (both streams, tail only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOut {
    pub code: i32,
    pub text: String,
}

/// Runs commands. The real one starts processes; tests use a fake.
pub trait Runner {
    /// # Errors
    /// An I/O error if the program cannot be started.
    fn run(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> io::Result<RunOut>;

    /// Like [`Runner::run`] but feeds `input` to the program's standard input.
    ///
    /// # Errors
    /// An I/O error if the program cannot be started or written to.
    fn run_input(&self, program: &str, args: &[&str], env: &[(&str, &str)], input: &str) -> io::Result<RunOut> {
        let _ = (program, args, env, input);
        Err(io::Error::new(io::ErrorKind::Unsupported, "this runner cannot send input"))
    }
}

/// Starts real processes.
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> io::Result<RunOut> {
        let out = std::process::Command::new(program).args(args).envs(env.iter().copied()).stdin(std::process::Stdio::null()).output()?;
        Ok(SystemRunner::collect(&out))
    }

    fn run_input(&self, program: &str, args: &[&str], env: &[(&str, &str)], input: &str) -> io::Result<RunOut> {
        let mut child = std::process::Command::new(program)
            .args(args)
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // A program that exits early closes its input: that is its answer, not our error.
            let _ = stdin.write_all(input.as_bytes());
        }
        Ok(SystemRunner::collect(&child.wait_with_output()?))
    }
}

impl SystemRunner {
    fn collect(out: &std::process::Output) -> RunOut {
        let mut text = String::from_utf8_lossy(&out.stdout).to_string();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        RunOut { code: out.status.code().unwrap_or(-1), text: text.trim().to_string() }
    }
}

/// Where Kea's files are and which commands check and reload it.
#[derive(Debug, Clone)]
pub struct KeaPaths {
    /// The main Kea DHCPv4 config.
    pub conf: PathBuf,
    /// Where backups and scratch copies go (root-owned).
    pub backup_dir: PathBuf,
    /// The lock every vbsd tool that changes Kea's files takes (vbsd-dhcp and vbsd-devices use the
    /// same path), so two tools never write or reload at the same time.
    pub lock_file: PathBuf,
    /// The checker, run with the config path appended (`kea-dhcp4 -t`).
    pub check: Vec<String>,
    /// Reload Kea (signal SIGHUP; see docs/findings.md).
    pub reload: Vec<String>,
    /// Ask whether Kea is running (`keactrl status -s dhcp4`); empty means "do not ask".
    pub status: Vec<String>,
}

/// The one Kea lock file. Both vbsd-dhcp and vbsd-devices must use exactly this path.
pub const SHARED_KEA_LOCK: &str = "/var/db/vbsd-kea.lock";

impl KeaPaths {
    /// The FreeBSD package locations. The reload command is confirmed in the live verification.
    #[must_use]
    pub fn freebsd_default() -> Self {
        KeaPaths {
            conf: PathBuf::from("/usr/local/etc/kea/kea-dhcp4.conf"),
            backup_dir: PathBuf::from("/var/db/vbsd-dhcp/backups"),
            lock_file: PathBuf::from(SHARED_KEA_LOCK),
            check: vec!["/usr/local/sbin/kea-dhcp4".into(), "-t".into()],
            reload: vec!["/usr/local/sbin/keactrl".into(), "reload".into(), "-s".into(), "dhcp4".into()],
            status: vec!["/usr/local/sbin/keactrl".into(), "status".into(), "-s".into(), "dhcp4".into()],
        }
    }
}

/// The SHA-256 of some bytes as lower-case hex (the guard against changing a file that changed).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// The file is not what the preview was made from.
    Stale,
    /// Kea's own checker refused the new file; nothing was changed.
    CheckFailed(String),
    Io(String),
    /// Kea could not be reloaded. `restored` says whether the old file was put back.
    ReloadFailed { detail: String, restored: bool },
    /// Kea reloaded but the live config no longer passes its checker.
    VerifyFailed { detail: String, restored: bool },
    NoBackup,
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let back = |restored: &bool| if *restored { "the old file was put back" } else { "the old file could NOT be put back: check it by hand" };
        match self {
            ChangeError::Stale => f.write_str("the file changed since the preview was made; nothing was changed. Reload and try again"),
            ChangeError::CheckFailed(t) => write!(f, "Kea's own check refused the new file, so nothing was changed: {t}"),
            ChangeError::Io(t) => write!(f, "file error: {t}"),
            ChangeError::ReloadFailed { detail, restored } => write!(f, "Kea could not be reloaded ({detail}); {}", back(restored)),
            ChangeError::VerifyFailed { detail, restored } => write!(f, "Kea's check failed after the reload ({detail}); {}", back(restored)),
            ChangeError::NoBackup => f.write_str("there is no backup to restore"),
        }
    }
}

impl std::error::Error for ChangeError {}

/// What a successful change left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// Kea was running, so it was reloaded; when false only the file was changed.
    pub kea_running: bool,
    /// The copy of the old file, if there was one.
    pub backup: Option<PathBuf>,
    pub old_sha: String,
    pub new_sha: String,
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> ChangeError {
    ChangeError::Io(format!("{what} {}: {e}", path.display()))
}

fn nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

/// Create a folder only its owner can enter (and tighten it if it already exists).
fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// Write a new file only its owner can read (the main Kea config can hold database credentials).
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn install_atomic(target: &Path, bytes: &[u8], mode: u32) -> Result<(), ChangeError> {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".vbsd-dhcp-new");
    let tmp = target.with_file_name(name);
    // The new file belongs to whoever owned the old one (Kea may run as another user and read its
    // config through a group); only a file that did not exist yet is left to the creator.
    let owner = std::fs::metadata(target).ok().map(|m| (m.uid(), m.gid()));
    let write = || -> io::Result<()> {
        // A link left at the temporary name (by an account that can write this folder) is removed,
        // never followed, and the file is then created exclusively: nothing is written through a link.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, target)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io_err("cannot write", target, &e)
    })
}

fn run_args(r: &dyn Runner, command: &[String], extra: &[&str], env: &[(&str, &str)]) -> Result<RunOut, String> {
    let Some((program, args)) = command.split_first() else {
        return Err("no command is configured".into());
    };
    let mut all: Vec<&str> = args.iter().map(String::as_str).collect();
    all.extend_from_slice(extra);
    r.run(program, &all, env).map_err(|e| format!("cannot run {program}: {e}"))
}

/// The last 2000 characters of a program's output, for an error message (data a caller parses is
/// never cut).
fn tail(text: String) -> String {
    let n = text.chars().count();
    if n <= 2000 {
        text
    } else {
        text.chars().skip(n - 2000).collect::<String>().trim().to_string()
    }
}

/// The reason in what Kea's checker printed. Kea starts with warnings that are not the problem and
/// ends with the error, so the error line is picked out; with no error line, the tail is kept.
fn kea_reason(text: &str) -> String {
    let reason = kea_reason_raw(text);
    if reason.contains("Can't open include file") {
        // Found live (Kea 3.2.1): a relative include is looked up in Kea's working directory, which
        // is `/` under `service kea start`, not in the config's folder.
        return format!("{reason} (Kea looks for a relative include file in its working directory, not next to the config: write the full path)");
    }
    reason
}

fn kea_reason_raw(text: &str) -> String {
    if let Some(r) = text.lines().rev().find_map(|l| l.split_once("Error encountered:").map(|(_, r)| r.trim().to_string())) {
        return r;
    }
    let errors: Vec<&str> = text.lines().filter(|l| l.contains(" ERROR ")).collect();
    if errors.is_empty() {
        tail(text.to_string())
    } else {
        errors.join(" ")
    }
}

fn check_config(p: &KeaPaths, r: &dyn Runner, conf: &Path, scratch: &Path) -> Result<(), String> {
    let lock = scratch.display().to_string();
    let out = run_args(r, &p.check, &[&conf.display().to_string()], &[("KEA_LOCKFILE_DIR", &lock), ("KEA_PIDFILE_DIR", &lock)])?;
    if out.code == 0 {
        Ok(())
    } else {
        Err(kea_reason(&out.text))
    }
}

fn reload(p: &KeaPaths, r: &dyn Runner) -> Result<(), String> {
    let out = run_args(r, &p.reload, &[], &[])?;
    if out.code != 0 {
        return Err(tail(out.text));
    }
    alive(p, r)
}

/// Is Kea running now? (When the question cannot be asked, it is assumed to be.)
fn kea_running(p: &KeaPaths, r: &dyn Runner) -> bool {
    if p.status.is_empty() {
        return true;
    }
    run_args(r, &p.status, &[], &[]).map_or(true, |o| !dhcp4_inactive(&o.text))
}

/// Does `keactrl status` say the DHCPv4 server is inactive? It lists every Kea service, and the
/// DHCPv6 and DDNS lines say "inactive" on a router that only runs DHCPv4, so only the DHCPv4 line
/// counts. Output with no DHCPv4 line is not taken to mean "stopped".
fn dhcp4_inactive(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim().to_ascii_lowercase();
        l.starts_with("dhcpv4 server:") && l.contains("inactive")
    })
}

/// After a reload, Kea must still be running. (A reload that Kea rejects at run time keeps the old
/// config alive and cannot be seen from here; see docs/findings.md.)
fn alive(p: &KeaPaths, r: &dyn Runner) -> Result<(), String> {
    if p.status.is_empty() {
        return Ok(());
    }
    let out = run_args(r, &p.status, &[], &[])?;
    if dhcp4_inactive(&out.text) {
        return Err("Kea is not running after the reload".to_string());
    }
    Ok(())
}

/// Take an exclusive lock, waiting at most `limit`: a stuck helper must make this one say so, not
/// hang the screen for ever.
fn lock_within(f: &std::fs::File, limit: std::time::Duration) -> io::Result<()> {
    let start = std::time::Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < limit => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(std::fs::TryLockError::WouldBlock) => return Err(io::Error::new(io::ErrorKind::TimedOut, "another change is still running (waited 30 s)")),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// One change at a time: the check, the backup and the install of two helper runs must not
/// interleave. Held until the returned file is dropped.
///
/// # Errors
/// A [`ChangeError`] when the lock file cannot be opened or is still held after 30 s.
pub fn lock(p: &KeaPaths) -> Result<std::fs::File, ChangeError> {
    private_dir(&p.backup_dir).map_err(|e| io_err("cannot create", &p.backup_dir, &e))?;
    let path = p.lock_file.clone();
    let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path).map_err(|e| io_err("cannot open", &path, &e))?;
    lock_within(&f, std::time::Duration::from_secs(30)).map_err(|e| io_err("cannot lock", &path, &e))?;
    Ok(f)
}

/// Change one managed file Kea includes. Steps: refuse if the file is not the one the preview was
/// made from; check a scratch copy of the config (pointing at the new file) with Kea's checker;
/// back the old file up; install the new one atomically; reload Kea; check the live config again.
/// Any failure after the install puts the old file back.
///
/// # Errors
/// A [`ChangeError`] saying which step failed and whether the old file was restored.
pub fn apply_managed_file(p: &KeaPaths, r: &dyn Runner, target: &Path, new_text: &str, expect_old_sha: &str) -> Result<Applied, ChangeError> {
    let _lock = lock(p)?;
    apply_managed_file_locked(p, r, target, new_text, expect_old_sha)
}

/// [`apply_managed_file`] for a caller that already holds [`lock`] (the one-time setup, which also
/// creates files and must keep other Kea tools out for all of it).
///
/// # Errors
/// As [`apply_managed_file`].
pub fn apply_managed_file_locked(p: &KeaPaths, r: &dyn Runner, target: &Path, new_text: &str, expect_old_sha: &str) -> Result<Applied, ChangeError> {
    let old = match std::fs::read(target) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io_err("cannot read", target, &e)),
    };
    let old_sha = sha256_hex(old.as_deref().unwrap_or(&[]));
    if old_sha != expect_old_sha {
        return Err(ChangeError::Stale);
    }

    let scratch = Scratch(p.backup_dir.join(format!(".scratch-{}-{}", std::process::id(), nanos())));
    private_dir(&scratch.0).map_err(|e| io_err("cannot create", &scratch.0, &e))?;
    let scratch_file = scratch.0.join(target.file_name().unwrap_or_default());
    write_private(&scratch_file, new_text.as_bytes()).map_err(|e| io_err("cannot write", &scratch_file, &e))?;
    let conf_text = std::fs::read_to_string(&p.conf).map_err(|e| io_err("cannot read", &p.conf, &e))?;
    let scratch_conf = scratch.0.join("check-main.conf");
    // Checking the main config itself means checking the new text; any other file is checked
    // through a copy of the main config that includes the scratch file instead.
    let replaced = if target == p.conf { new_text.to_string() } else { conf_text.replace(&target.display().to_string(), &scratch_file.display().to_string()) };
    write_private(&scratch_conf, replaced.as_bytes()).map_err(|e| io_err("cannot write", &scratch_conf, &e))?;
    check_config(p, r, &scratch_conf, &scratch.0).map_err(ChangeError::CheckFailed)?;

    let backup = match &old {
        Some(bytes) => {
            let name = format!("{}.{:020}", target.file_name().unwrap_or_default().to_string_lossy(), nanos());
            let path = p.backup_dir.join(name);
            write_private(&path, bytes).map_err(|e| io_err("cannot write the backup", &path, &e))?;
            Some(path)
        }
        None => None,
    };
    let mode = std::fs::metadata(target).map_or(0o644, |m| m.permissions().mode() & 0o777);
    // A Kea that is stopped has nothing to reload: the checked file is saved for when it starts.
    let running = kea_running(p, r);
    install_atomic(target, new_text.as_bytes(), mode)?;

    let step = if running { reload(p, r).map_err(|d| (d, true)) } else { Ok(()) }.and_then(|()| check_config(p, r, &p.conf, &scratch.0).map_err(|d| (d, false)));
    if let Err((detail, was_reload)) = step {
        let restored = match &old {
            Some(bytes) => install_atomic(target, bytes, mode).is_ok(),
            None => std::fs::remove_file(target).is_ok(),
        };
        let _ = reload(p, r);
        return Err(if was_reload { ChangeError::ReloadFailed { detail, restored } } else { ChangeError::VerifyFailed { detail, restored } });
    }
    prune_backups(p, target);
    Ok(Applied { kea_running: running, backup, old_sha, new_sha: sha256_hex(new_text.as_bytes()) })
}

/// How many backups are kept; older ones are removed after a successful change.
pub const KEEP_BACKUPS: usize = 50;

/// Remove the oldest backups of `target` beyond [`KEEP_BACKUPS`] (only files named `NAME.` and digits).
fn prune_backups(p: &KeaPaths, target: &Path) {
    let prefix = format!("{}.", target.file_name().unwrap_or_default().to_string_lossy());
    let mut found: Vec<String> = std::fs::read_dir(&p.backup_dir)
        .map(|d| d.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.strip_prefix(&prefix).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|c| c.is_ascii_digit()))).collect())
        .unwrap_or_default();
    found.sort();
    let cut = found.len().saturating_sub(KEEP_BACKUPS);
    for name in found.iter().take(cut) {
        let _ = std::fs::remove_file(p.backup_dir.join(name));
    }
}

/// The newest backup of `target`, if there is one.
#[must_use]
pub fn latest_backup(p: &KeaPaths, target: &Path) -> Option<PathBuf> {
    let prefix = format!("{}.", target.file_name().unwrap_or_default().to_string_lossy());
    let mut found: Vec<PathBuf> = std::fs::read_dir(&p.backup_dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| e.path())
        .collect();
    found.sort();
    found.pop()
}

/// Put the newest backup of `target` back, through the same steps as any change (checked on a
/// scratch copy first, the current file backed up, Kea reloaded and checked). Undoing twice
/// therefore puts the change back.
///
/// # Errors
/// [`ChangeError::NoBackup`] when there is none, or any error of [`apply_managed_file`].
pub fn restore_latest(p: &KeaPaths, r: &dyn Runner, target: &Path) -> Result<(), ChangeError> {
    let Some(latest) = latest_backup(p, target) else {
        return Err(ChangeError::NoBackup);
    };
    let bytes = std::fs::read(&latest).map_err(|e| io_err("cannot read", &latest, &e))?;
    let text = String::from_utf8(bytes).map_err(|_| ChangeError::Io(format!("{} is not text", latest.display())))?;
    let current = std::fs::read(target).map_err(|e| io_err("cannot read", target, &e))?;
    apply_managed_file(p, r, target, &text, &sha256_hex(&current)).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_include_failure_says_where_kea_looks() {
        // What Kea 3.2.1 printed on FreeBSD for a relative include checked from another folder.
        let got = kea_reason("Syntax check failed with: Can't open include file subs.json");
        assert!(got.contains("Can't open include file subs.json") && got.contains("working directory") && got.contains("full path"), "{got}");
        assert_eq!(kea_reason("some other failure"), "some other failure");
    }

    #[test]
    fn a_held_lock_makes_the_next_taker_give_up_instead_of_hanging() {
        let path = std::env::temp_dir().join(format!("vbsd-locktest-{}-{}", std::process::id(), line!()));
        let a = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path).unwrap();
        lock_within(&a, std::time::Duration::from_secs(1)).unwrap();
        let b = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let e = lock_within(&b, std::time::Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        drop(a);
        lock_within(&b, std::time::Duration::from_millis(300)).unwrap();
        let _ = std::fs::remove_file(&path);
    }

    use crate::testutil::{sample_kea_tree, FakeRunner};
    use std::os::unix::fs::PermissionsExt;

    const NEW: &str = "[ {\"hw-address\": \"aa:bb:cc:00:00:01\", \"ip-address\": \"192.0.2.20\"} ]\n";

    fn sha_of_file(p: &std::path::Path) -> String {
        sha256_hex(&std::fs::read(p).unwrap())
    }

    fn backups(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|n| !n.starts_with('.'))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn system_runner_keeps_all_of_a_long_answer() {
        let out = SystemRunner.run("sh", &["-c", "seq 1 3000"], &[]).unwrap();
        assert_eq!(out.text.lines().count(), 3000, "data a caller parses must not be cut");
    }

    #[test]
    fn a_long_checker_error_is_cut_to_its_tail() {
        let t = sample_kea_tree("longerr");
        let r = FakeRunner::new();
        r.script("kea-dhcp4", &[1]);
        r.fail_text("kea-dhcp4", &"x".repeat(5000));
        let e = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha_of_file(&t.managed)).unwrap_err();
        let ChangeError::CheckFailed(text) = e else { panic!("{e:?}") };
        assert!(text.chars().count() <= 2000, "{}", text.len());
    }

    #[test]
    fn only_the_dhcpv4_line_of_keactrl_status_counts() {
        let running = "DHCPv4 server: active\nDHCPv6 server: inactive\nDHCP DDNS: inactive\nNETCONF: inactive\nKea DHCPv4 configuration file: /x";
        assert!(!dhcp4_inactive(running), "DHCPv4 runs; the other services being inactive is normal");
        assert!(dhcp4_inactive("DHCPv4 server: inactive\nDHCPv6 server: inactive"));
        assert!(!dhcp4_inactive("DHCPv6 server: inactive"), "no DHCPv4 line: not taken to mean stopped");
        assert!(!dhcp4_inactive(""));
        let t = sample_kea_tree("realstatus");
        let r = FakeRunner::new();
        r.answer("kea-status", running);
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let done = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap();
        assert!(done.kea_running, "a running Kea with other services inactive must be reloaded");
        assert!(r.calls().iter().any(|c| c.starts_with("keactrl reload")));
    }

    #[test]
    fn the_error_line_is_the_reason_not_the_first_warning() {
        let text = "2026 WARN [kea-dhcp4.dhcpsrv/1] DHCPSRV_MT_DISABLED_QUEUE_CONTROL disabling dhcp queue control\n2026 ERROR [kea-dhcp4.dhcp4/1] DHCP4_PARSER_FAIL failed to create or run parser for configuration element subnet4: specified reservation '192.0.2.201' is not within the IPv4 subnet '192.0.4.0/24'\n2026 INFO [x] y\nError encountered: specified reservation '192.0.2.201' is not within the IPv4 subnet '192.0.4.0/24'";
        assert_eq!(kea_reason(text), "specified reservation '192.0.2.201' is not within the IPv4 subnet '192.0.4.0/24'");
        let only_logged = "2026 WARN [a] B c\n2026 ERROR [kea-dhcp4.dhcp4/1] DHCP4_X something broke\n";
        assert!(kea_reason(only_logged).contains("something broke") && !kea_reason(only_logged).contains("WARN"));
        assert_eq!(kea_reason("plain text without levels"), "plain text without levels");
    }

    #[test]
    fn a_refused_check_carries_that_reason_to_the_caller() {
        let t = sample_kea_tree("reason");
        let r = FakeRunner::new();
        r.script("kea-dhcp4", &[1]);
        r.fail_text("kea-dhcp4", "2026 WARN [a] NOISE first\nError encountered: reservation is not within the subnet");
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let e = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap_err();
        assert_eq!(e.to_string(), "Kea's own check refused the new file, so nothing was changed: reservation is not within the subnet");
    }

    #[test]
    fn a_link_left_at_the_temporary_name_is_never_written_through() {
        let t = sample_kea_tree("linkguard");
        let victim = t.dir.join("victim");
        std::fs::write(&victim, "precious").unwrap();
        let tmp = t.managed.with_file_name("reservations-1.json.vbsd-dhcp-new");
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        let r = FakeRunner::new();
        apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha_of_file(&t.managed)).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious", "the file the link pointed to is untouched");
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), NEW);
    }

    #[test]
    fn sha256_hex_matches_the_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn good_change_installs_checks_then_reloads_then_rechecks() {
        let t = sample_kea_tree("good");
        let r = FakeRunner::new();
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let applied = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha_of_file(&t.managed)).unwrap();
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), NEW);
        let b = backups(&t.backups);
        assert_eq!(b.len(), 1, "{b:?}");
        assert_eq!(std::fs::read_to_string(applied.backup.unwrap()).unwrap(), old);
        let calls = r.calls();
        assert_eq!(calls.len(), 5, "{calls:?}");
        assert!(calls[0].starts_with("kea-dhcp4 -t "), "{calls:?}");
        assert!(calls[1].starts_with("kea-status"), "it asks first whether Kea is running: {calls:?}");
        assert!(calls[2].starts_with("keactrl reload"), "{calls:?}");
        assert!(calls[3].starts_with("kea-status"), "Kea must still be running after the reload: {calls:?}");
        assert!(calls[4].ends_with(&t.conf.display().to_string()), "the last check is on the live config: {calls:?}");
        assert!(applied.kea_running);
        assert_eq!(applied.new_sha, sha256_hex(NEW.as_bytes()));
    }

    #[test]
    fn check_failure_leaves_the_live_file_untouched_and_makes_no_backup() {
        let t = sample_kea_tree("checkfail");
        let r = FakeRunner::new();
        r.script("kea-dhcp4", &[1]);
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let e = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap_err();
        assert!(matches!(e, ChangeError::CheckFailed(_)), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), old);
        assert!(backups(&t.backups).is_empty());
        assert_eq!(r.calls().len(), 1, "no reload after a failed check");
    }

    #[test]
    fn reload_failure_restores_the_backup_and_reloads_again() {
        let t = sample_kea_tree("reloadfail");
        let r = FakeRunner::new();
        r.script("keactrl", &[1, 0]);
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let e = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap_err();
        assert!(matches!(e, ChangeError::ReloadFailed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), old);
        let reloads = r.calls().iter().filter(|c| c.starts_with("keactrl")).count();
        assert_eq!(reloads, 2, "the old file is loaded again");
    }

    #[test]
    fn a_failed_recheck_also_restores() {
        let t = sample_kea_tree("recheck");
        let r = FakeRunner::new();
        r.script("kea-dhcp4", &[0, 1]);
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let e = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap_err();
        assert!(matches!(e, ChangeError::VerifyFailed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), old);
    }

    #[test]
    fn stale_file_is_refused_and_nothing_happens() {
        let t = sample_kea_tree("stale");
        let r = FakeRunner::new();
        let e = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(b"something else")).unwrap_err();
        assert_eq!(e, ChangeError::Stale);
        assert!(backups(&t.backups).is_empty());
        assert!(r.calls().is_empty());
    }

    #[test]
    fn scratch_copy_is_what_check_sees() {
        let t = sample_kea_tree("scratch");
        let r = FakeRunner::new();
        r.watch(&t.managed);
        let old = std::fs::read_to_string(&t.managed).unwrap();
        apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap();
        let checked = r.checked();
        let (path, text) = &checked[0];
        assert_ne!(path, &t.conf, "the first check is not on the live config");
        assert!(text.contains("<?include") && !text.contains(&t.managed.display().to_string()), "the scratch config points at the scratch file: {text}");
        assert_eq!(r.watched()[0].as_deref(), Some(old.as_str()), "the live file was untouched while the scratch copy was checked");
        assert!(r.envs()[0].iter().any(|(k, _)| k == "KEA_LOCKFILE_DIR"), "the check must not write into Kea's run directory");
        assert!(std::fs::read_dir(&t.backups).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".scratch")), "the scratch folder is removed");
    }

    #[test]
    fn install_is_atomic_and_keeps_the_mode() {
        let t = sample_kea_tree("mode");
        std::fs::set_permissions(&t.managed, std::fs::Permissions::from_mode(0o640)).unwrap();
        let r = FakeRunner::new();
        apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha_of_file(&t.managed)).unwrap();
        assert_eq!(std::fs::metadata(&t.managed).unwrap().permissions().mode() & 0o777, 0o640);
        let names: Vec<String> = std::fs::read_dir(&t.dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        assert!(!names.iter().any(|n| n.ends_with(".vbsd-dhcp-new")), "{names:?}");
    }

    #[test]
    fn install_keeps_the_owner_and_group_of_the_old_file() {
        let t = sample_kea_tree("owner");
        let me = std::fs::metadata(&t.managed).unwrap();
        // A group the test user belongs to, other than the one new files get.
        let groups = std::process::Command::new("id").arg("-G").output().unwrap();
        let other = String::from_utf8_lossy(&groups.stdout).split_whitespace().filter_map(|g| g.parse::<u32>().ok()).find(|g| *g != me.gid());
        let Some(other) = other else { return };
        std::os::unix::fs::chown(&t.managed, None, Some(other)).unwrap();
        let r = FakeRunner::new();
        apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha_of_file(&t.managed)).unwrap();
        let after = std::fs::metadata(&t.managed).unwrap();
        assert_eq!((after.uid(), after.gid()), (me.uid(), other));
    }

    #[test]
    fn restore_latest_picks_the_newest_backup_and_reloads() {
        let t = sample_kea_tree("restore");
        let r = FakeRunner::new();
        let a = std::fs::read_to_string(&t.managed).unwrap();
        let b_text = "[ ]\n";
        apply_managed_file(&t.paths, &r, &t.managed, b_text, &sha256_hex(a.as_bytes())).unwrap();
        apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(b_text.as_bytes())).unwrap();
        assert_eq!(backups(&t.backups).len(), 2);
        let before = r.calls().len();
        restore_latest(&t.paths, &r, &t.managed).unwrap();
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), b_text, "the newest backup holds the state before the last change");
        assert!(r.calls().len() > before, "Kea is reloaded after a restore");
    }

    #[test]
    fn changing_the_main_config_checks_the_new_text_not_the_old() {
        let t = sample_kea_tree("mainconf");
        let r = FakeRunner::new();
        let old = std::fs::read_to_string(&t.conf).unwrap();
        let new_main = "{ \"Dhcp4\": { \"subnet4\": [] } }\n";
        apply_managed_file(&t.paths, &r, &t.conf, new_main, &sha256_hex(old.as_bytes())).unwrap();
        assert_eq!(r.checked()[0].1, new_main, "the scratch check must see the NEW main config");
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), new_main);
    }

    #[test]
    fn backups_and_scratch_copies_are_owner_only() {
        // The main Kea config can hold database credentials: nothing derived from it may be world-readable.
        let t = sample_kea_tree("private");
        let r = FakeRunner::new();
        let old = std::fs::read_to_string(&t.conf).unwrap();
        apply_managed_file(&t.paths, &r, &t.conf, "{ \"Dhcp4\": { \"subnet4\": [] } }\n", &sha256_hex(old.as_bytes())).unwrap();
        let (file_mode, dir_mode) = r.modes()[0];
        assert_eq!((file_mode, dir_mode), (0o600, 0o700), "the scratch copy and its folder");
        assert_eq!(std::fs::metadata(&t.backups).unwrap().permissions().mode() & 0o777, 0o700, "the backup folder");
        for e in std::fs::read_dir(&t.backups).unwrap() {
            let e = e.unwrap();
            assert_eq!(e.metadata().unwrap().permissions().mode() & 0o777, 0o600, "{:?}", e.file_name());
        }
    }

    #[test]
    fn a_looser_existing_backup_folder_is_tightened() {
        let t = sample_kea_tree("tighten");
        std::fs::set_permissions(&t.backups, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = FakeRunner::new();
        apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha_of_file(&t.managed)).unwrap();
        assert_eq!(std::fs::metadata(&t.backups).unwrap().permissions().mode() & 0o777, 0o700);
    }

    /// Says Kea is running until it has been asked `alive_for` times, then that it is not.
    struct Dies {
        inner: FakeRunner,
        asked: std::cell::Cell<usize>,
        alive_for: usize,
    }

    impl Runner for Dies {
        fn run(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> io::Result<RunOut> {
            let mut out = self.inner.run(program, args, env)?;
            if program.contains("kea-status") {
                self.asked.set(self.asked.get() + 1);
                out.text = if self.asked.get() <= self.alive_for { "DHCPv4 server: active".into() } else { "DHCPv4 server: inactive".into() };
            }
            Ok(out)
        }
    }

    #[test]
    fn a_kea_that_is_gone_after_the_reload_puts_the_old_file_back() {
        let t = sample_kea_tree("notalive");
        let r = Dies { inner: FakeRunner::new(), asked: std::cell::Cell::new(0), alive_for: 1 };
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let e = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap_err();
        assert!(matches!(&e, ChangeError::ReloadFailed { detail, restored: true } if detail.contains("not running")), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), old);
    }

    #[test]
    fn a_kea_that_is_stopped_gets_the_checked_file_and_no_reload() {
        let t = sample_kea_tree("stopped");
        let r = FakeRunner::new();
        r.answer("kea-status", "DHCPv4 server: inactive");
        let old = std::fs::read_to_string(&t.managed).unwrap();
        let done = apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap();
        assert!(!done.kea_running);
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), NEW);
        assert!(!r.calls().iter().any(|c| c.starts_with("keactrl")), "nothing to reload: {:?}", r.calls());
        assert!(r.calls().iter().any(|c| c.starts_with("kea-dhcp4 -t ")), "the file is still checked");
        // A bad file is refused even when Kea is stopped.
        let r2 = FakeRunner::new();
        r2.answer("kea-status", "inactive");
        r2.script("kea-dhcp4", &[1]);
        assert!(matches!(apply_managed_file(&t.paths, &r2, &t.managed, old.as_str(), &sha256_hex(NEW.as_bytes())).unwrap_err(), ChangeError::CheckFailed(_)));
    }

    #[test]
    fn the_default_lock_is_the_one_shared_with_the_other_kea_tool() {
        assert_eq!(KeaPaths::freebsd_default().lock_file, PathBuf::from("/var/db/vbsd-kea.lock"));
        assert_ne!(KeaPaths::freebsd_default().lock_file.parent(), Some(KeaPaths::freebsd_default().backup_dir.as_path()), "not inside one tool's own folder");
    }

    #[test]
    fn two_changes_at_once_are_done_one_after_the_other() {
        let t = sample_kea_tree("locked");
        std::fs::create_dir_all(&t.paths.backup_dir).unwrap();
        let held = lock(&t.paths).unwrap();
        let paths = t.paths.clone();
        let managed = t.managed.clone();
        let sha = sha256_hex(&std::fs::read(&managed).unwrap());
        let start = std::time::Instant::now();
        let worker = std::thread::spawn(move || {
            let r = FakeRunner::new();
            apply_managed_file(&paths, &r, &managed, NEW, &sha).map(|_| start.elapsed())
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!worker.is_finished(), "the second change must wait for the first");
        drop(held);
        let waited = worker.join().unwrap().unwrap();
        assert!(waited >= std::time::Duration::from_millis(250), "{waited:?}");
    }

    #[test]
    fn restore_goes_through_the_checker_and_a_bad_backup_is_refused() {
        let t = sample_kea_tree("restorecheck");
        let r = FakeRunner::new();
        let old = std::fs::read_to_string(&t.managed).unwrap();
        apply_managed_file(&t.paths, &r, &t.managed, NEW, &sha256_hex(old.as_bytes())).unwrap();
        let r2 = FakeRunner::new();
        r2.script("kea-dhcp4", &[1]);
        let e = restore_latest(&t.paths, &r2, &t.managed).unwrap_err();
        assert!(matches!(e, ChangeError::CheckFailed(_)), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), NEW, "the file did not change");
        let r3 = FakeRunner::new();
        restore_latest(&t.paths, &r3, &t.managed).unwrap();
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), old);
        assert!(r3.calls().iter().any(|c| c.starts_with("kea-dhcp4 -t ")), "{:?}", r3.calls());
    }

    #[test]
    fn restore_with_no_backup_says_so() {
        let t = sample_kea_tree("nobackup");
        let r = FakeRunner::new();
        assert_eq!(restore_latest(&t.paths, &r, &t.managed).unwrap_err(), ChangeError::NoBackup);
    }
}
