//! The safe apply flow: hash guard, backup, validate the whole candidate with `pfctl -nf`, install
//! atomically, load, verify, restore on any failure.

use crate::edit::Changes;
use crate::pffile::{parse, BlockName};
use crate::rules::canonical;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// What a finished command said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOut {
    pub code: i32,
    /// Standard output and error together.
    pub text: String,
}

/// Starts programs (real ones, or fakes in tests).
pub trait Runner {
    /// # Errors
    /// An I/O error if the program cannot be started.
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut>;
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        let out = std::process::Command::new(program).args(args).stdin(std::process::Stdio::null()).output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).to_string();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok(RunOut { code: out.status.code().unwrap_or(-1), text: text.trim().to_string() })
    }
}

/// Where the files are.
#[derive(Debug, Clone)]
pub struct Paths {
    pub pf_conf: PathBuf,
    /// Backups of `pf.conf` (root only).
    pub backup_dir: PathBuf,
    /// The rollback guard's flag files.
    pub state_dir: PathBuf,
}

impl Paths {
    #[must_use]
    pub fn freebsd_default() -> Self {
        Paths { pf_conf: PathBuf::from("/etc/pf.conf"), backup_dir: PathBuf::from("/var/db/vbsd-fw/backups"), state_dir: PathBuf::from("/var/db/vbsd-fw") }
    }
}

/// The SHA-256 of some bytes as lower-case hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

/// One step of building the new file, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Add an empty block before this line (0-based).
    Place(BlockName, usize),
    /// Replace the bodies of these blocks.
    Set(Changes),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// `pf.conf` is not the file the preview was made from.
    Stale,
    /// A request this tool refuses, or a candidate `pfctl` refuses.
    Invalid(String),
    LoadFailed { detail: String, restored: bool },
    VerifyFailed { detail: String, restored: bool },
    Io(String),
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said = |restored: bool| if restored { "pf.conf was put back as it was and loaded again" } else { "WARNING: the old pf.conf could NOT be put back and loaded again, check pf.conf and the running rules (pfctl -sr) by hand" };
        match self {
            ChangeError::Stale => f.write_str("pf.conf changed since the preview was made; nothing was changed"),
            ChangeError::Invalid(m) | ChangeError::Io(m) => f.write_str(m),
            ChangeError::LoadFailed { detail, restored } => write!(f, "pfctl could not load the new rules ({detail}); {}", said(*restored)),
            ChangeError::VerifyFailed { detail, restored } => write!(f, "the new rules did not check out ({detail}); {}", said(*restored)),
        }
    }
}

impl std::error::Error for ChangeError {}

fn io_err(what: &str, path: &Path, e: &io::Error) -> ChangeError {
    ChangeError::Io(format!("{what} {}: {e}", path.display()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub backup: PathBuf,
    pub new_sha: String,
}

/// What to add to a pfctl error when the cause is that pf is not in the kernel: pfctl then cannot
/// even check a file, and says "Failed to open netlink" or names /dev/pf.
fn pf_hint(text: &str) -> &'static str {
    if text.contains("netlink") || text.contains("/dev/pf") {
        " (pf is not loaded in the kernel, so pfctl cannot even check a file: load it with `kldload pf`, or set pf_enable=\"YES\" in rc.conf and reboot, then try again)"
    } else {
        ""
    }
}

fn tail(text: &str) -> String {
    let n = text.chars().count();
    if n <= 400 {
        text.to_string()
    } else {
        text.chars().skip(n - 400).collect()
    }
}

/// Create a folder only its owner can enter (the backups and the guard's state).
pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Replace `target` atomically, keeping its mode, owner and group (a new file gets 0644).
fn install_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    // A symlink stays a symlink: the file it points at is the one that changes.
    let resolved = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let target = resolved.as_path();
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".vbsd-fw-new");
    let tmp = target.with_file_name(name);
    let meta = std::fs::metadata(target).ok();
    let mode = meta.as_ref().map_or(0o644, |m| m.permissions().mode() & 0o777);
    let result = (|| {
        // A link left at the temporary name (by an account that can write this folder) is removed,
        // never followed, and the file is then created exclusively: nothing is written through a link.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        if let Some(m) = &meta {
            std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// A missing pf.conf counts as an empty one.
fn read_or_empty(path: &Path) -> Result<Vec<u8>, ChangeError> {
    match std::fs::read(path) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(io_err("cannot read", path, &e)),
    }
}

fn backup_name(dir: &Path) -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let existing = std::fs::read_dir(dir).map_or(0, |d| d.filter_map(Result::ok).count());
    format!("pf.conf.{secs:012}-{existing:05}")
}

fn load(r: &dyn Runner, path: &Path) -> Result<(), String> {
    match r.run("/sbin/pfctl", &["-f", &path.display().to_string()]) {
        Ok(o) if o.code == 0 => Ok(()),
        Ok(o) => Err(tail(&o.text)),
        Err(e) => Err(format!("cannot run pfctl: {e}")),
    }
}

/// Build the new file text from the old one; every line written must be one the tool writes.
fn build(old: &str, ops: &[Op]) -> Result<String, ChangeError> {
    let invalid = ChangeError::Invalid;
    let mut text = old.to_string();
    let mut file = parse(&text, &canonical);
    for op in ops {
        text = match op {
            Op::Place(b, at) => file.place(*b, *at).map_err(invalid)?,
            Op::Set(changes) => {
                for (b, lines) in changes {
                    if let Some(l) = lines.iter().find(|l| !canonical(*b, l)) {
                        return Err(invalid(format!("{l:?} is not a rule vbsd-fw writes in the {b} block")));
                    }
                }
                file.render(changes).map_err(invalid)?
            }
        };
        file = parse(&text, &canonical);
    }
    if text == old {
        return Err(invalid("there is nothing to change".into()));
    }
    Ok(text)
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

/// One change of `pf.conf` at a time (an apply and a restore must not interleave); held until the
/// returned file is dropped.
fn lock(p: &Paths) -> Result<std::fs::File, ChangeError> {
    private_dir(&p.state_dir).map_err(|e| io_err("cannot create", &p.state_dir, &e))?;
    let path = p.state_dir.join("apply.lock");
    let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path).map_err(|e| io_err("cannot open", &path, &e))?;
    lock_within(&f, std::time::Duration::from_secs(30)).map_err(|e| io_err("cannot lock", &path, &e))?;
    Ok(f)
}

/// Drop every pf state (`pfctl -F states`): the open connections through the router end and are made
/// again by the clients. `pf.conf` and the loaded rules are not touched, so there is nothing to undo.
/// Taken under the same lock as an apply so it cannot run in the middle of one.
///
/// # Errors
/// [`ChangeError::Io`] when the lock cannot be taken or `pfctl` fails (pf not running, for one).
pub fn reset_states(p: &Paths, r: &dyn Runner) -> Result<(), ChangeError> {
    let _lock = lock(p)?;
    let out = r.run("/sbin/pfctl", &["-F", "states"]).map_err(|e| ChangeError::Io(format!("cannot run pfctl: {e}")))?;
    if out.code != 0 {
        return Err(ChangeError::Io(format!("pfctl could not clear the states: {}", tail(&out.text))));
    }
    Ok(())
}

/// Apply operations to `pf.conf`: refuse if the file is not the one the preview was made from,
/// build the new text, have `pfctl -nf` check the whole candidate, back up, install, load, check
/// the loaded rules; on any failure put the old file back and load it again.
///
/// # Errors
/// A [`ChangeError`] saying which step failed and whether `pf.conf` was restored.
pub fn apply(p: &Paths, r: &dyn Runner, ops: &[Op], expect_sha: &str) -> Result<Applied, ChangeError> {
    let _lock = lock(p)?;
    let old_bytes = read_or_empty(&p.pf_conf)?;
    if sha256_hex(&old_bytes) != expect_sha {
        return Err(ChangeError::Stale);
    }
    let old_text = String::from_utf8(old_bytes.clone()).map_err(|_| ChangeError::Invalid("pf.conf is not plain UTF-8 text: this tool will not edit it".into()))?;
    let new_text = build(&old_text, ops)?;

    let mut name = p.pf_conf.file_name().unwrap_or_default().to_os_string();
    name.push(".vbsd-fw-check");
    let check = p.pf_conf.with_file_name(name);
    let _ = std::fs::remove_file(&check);
    write_private(&check, new_text.as_bytes()).map_err(|e| io_err("cannot write", &check, &e))?;
    let verdict = r.run("/sbin/pfctl", &["-nf", &check.display().to_string()]);
    let _ = std::fs::remove_file(&check);
    match verdict {
        Ok(o) if o.code == 0 => {}
        Ok(o) => return Err(ChangeError::Invalid(format!("pfctl refuses the new pf.conf, so nothing was changed: {}{}", tail(&o.text), pf_hint(&o.text)))),
        Err(e) => return Err(ChangeError::Io(format!("cannot run pfctl: {e}"))),
    }

    private_dir(&p.backup_dir).map_err(|e| io_err("cannot create", &p.backup_dir, &e))?;
    let backup = p.backup_dir.join(backup_name(&p.backup_dir));
    write_private(&backup, &old_bytes).map_err(|e| io_err("cannot write", &backup, &e))?;

    install_atomic(&p.pf_conf, new_text.as_bytes()).map_err(|e| io_err("cannot write", &p.pf_conf, &e))?;
    let undo = || {
        // Only "restored" when the old file is back AND the firewall is running it again; if the
        // reload fails the running rules are still the new ones.
        let restored = install_atomic(&p.pf_conf, &old_bytes).is_ok() && load(r, &p.pf_conf).is_ok();
        if restored {
            // The backup is the file as it now is again: left behind it would hide an older one.
            let _ = std::fs::remove_file(&backup);
        }
        restored
    };
    if let Err(detail) = load(r, &p.pf_conf) {
        return Err(ChangeError::LoadFailed { detail, restored: undo() });
    }
    match r.run("/sbin/pfctl", &["-sr"]) {
        Ok(o) if o.code == 0 => {}
        Ok(o) => return Err(ChangeError::VerifyFailed { detail: tail(&o.text), restored: undo() }),
        Err(e) => return Err(ChangeError::VerifyFailed { detail: format!("cannot run pfctl: {e}"), restored: undo() }),
    }
    Ok(Applied { backup, new_sha: sha256_hex(new_text.as_bytes()) })
}

/// Put the newest backup back as `pf.conf` and load it.
///
/// # Errors
/// [`ChangeError::Io`] when there is no backup, it cannot be installed, or loading it failed.
pub fn restore_latest(p: &Paths, r: &dyn Runner) -> Result<(), ChangeError> {
    let _lock = lock(p)?;
    let mut found: Vec<String> = std::fs::read_dir(&p.backup_dir)
        .map_err(|_| ChangeError::Io(format!("no backup in {}", p.backup_dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("pf.conf."))
        .collect();
    found.sort();
    let Some(newest) = found.last() else { return Err(ChangeError::Io(format!("no backup in {}", p.backup_dir.display()))) };
    let path = p.backup_dir.join(newest);
    let bytes = std::fs::read(&path).map_err(|e| io_err("cannot read", &path, &e))?;
    install_atomic(&p.pf_conf, &bytes).map_err(|e| io_err("cannot restore", &p.pf_conf, &e))?;
    load(r, &p.pf_conf).map_err(|e| ChangeError::Io(format!("pf.conf was put back, but loading it failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pffile::BlockName;
    use crate::rules::canonical;
    use crate::testutil::{pf_tree, FakeRunner};
    use std::os::unix::fs::PermissionsExt;

    const NAT: &str = "match out on em0 inet from 192.0.2.0/24 to any nat-to (em0)";
    const PF: &str = "set skip on lo0\n# vbsd-fw begin nat\n# vbsd-fw end nat\nblock in all\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\n# vbsd-fw end filter\n";

    fn set_nat() -> Vec<Op> {
        vec![Op::Set(vec![(BlockName::Nat, vec![NAT.to_string()])])]
    }

    fn sha_of(p: &std::path::Path) -> String {
        sha256_hex(&std::fs::read(p).unwrap())
    }

    fn pf_text(t: &crate::testutil::PfTree) -> String {
        std::fs::read_to_string(&t.pf).unwrap()
    }

    #[test]
    fn sha256_hex_matches_the_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn a_good_change_backs_up_checks_installs_loads_and_verifies() {
        let t = pf_tree("good", Some(PF));
        std::fs::set_permissions(&t.pf, std::fs::Permissions::from_mode(0o640)).unwrap();
        let r = FakeRunner::new();
        let a = apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap();
        let after = pf_text(&t);
        assert!(after.contains(&format!("# vbsd-fw begin nat\n{NAT}\n# vbsd-fw end nat\n")), "{after}");
        assert!(after.starts_with("set skip on lo0\n") && after.contains("block in all\n"), "outside the markers is untouched: {after}");
        assert_eq!(a.new_sha, sha_of(&t.pf));
        let calls = r.calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(calls[0].starts_with("pfctl -nf ") && calls[0].contains("pf.conf"), "{calls:?}");
        assert_eq!(calls[1], format!("pfctl -f {}", t.pf.display()));
        assert!(calls[2].starts_with("pfctl -sr"), "{calls:?}");
        assert_eq!(std::fs::read_to_string(&a.backup).unwrap(), PF, "the backup is the old file");
        assert_eq!(std::fs::metadata(&t.backups).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&a.backup).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&t.pf).unwrap().permissions().mode() & 0o777, 0o640, "the mode is kept");
        let leftovers: Vec<_> = std::fs::read_dir(&t.dir).unwrap().filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().to_string()).collect();
        assert!(leftovers.iter().all(|n| n == "pf.conf" || n == "backups" || n == "state"), "no temp files left: {leftovers:?}");
    }

    #[test]
    fn a_symlinked_pf_conf_stays_a_symlink_and_the_real_file_is_changed() {
        let t = pf_tree("symlink", Some(PF));
        let real = t.dir.join("real-pf.conf");
        std::fs::rename(&t.pf, &real).unwrap();
        std::os::unix::fs::symlink(&real, &t.pf).unwrap();
        let r = FakeRunner::new();
        apply(&t.paths, &r, &set_nat(), &sha256_hex(PF.as_bytes())).unwrap();
        assert!(std::fs::symlink_metadata(&t.pf).unwrap().file_type().is_symlink(), "the link is still a link");
        assert!(std::fs::read_to_string(&real).unwrap().contains(NAT), "the real file has the change");
        restore_latest(&t.paths, &r).unwrap();
        assert!(std::fs::symlink_metadata(&t.pf).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), PF);
    }

    #[test]
    fn a_changed_file_is_refused_and_nothing_runs() {
        let t = pf_tree("stale", Some(PF));
        let r = FakeRunner::new();
        let e = apply(&t.paths, &r, &set_nat(), &sha256_hex(b"something else")).unwrap_err();
        assert_eq!(e, ChangeError::Stale);
        assert!(r.calls().is_empty());
        assert_eq!(pf_text(&t), PF);
        assert!(!t.backups.exists());
    }

    #[test]
    fn a_pf_that_is_not_loaded_is_explained_not_left_as_a_netlink_error() {
        let t = pf_tree("notloaded", Some(PF));
        let r = FakeRunner::new();
        r.script("pfctl -nf", &[1]);
        r.fail_text("pfctl -nf", "pfctl: Failed to open netlink: No such file or directory");
        let e = apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap_err();
        let ChangeError::Invalid(m) = &e else { panic!("{e:?}") };
        assert!(m.contains("netlink") && m.contains("pf is not loaded in the kernel") && m.contains("kldload pf"), "{m}");
        assert_eq!(pf_text(&t), PF);
        assert_eq!(pf_hint("pfctl: /dev/pf: No such file or directory"), pf_hint("netlink"));
        assert_eq!(pf_hint("syntax error"), "", "a real syntax error gets no hint");
    }

    #[test]
    fn a_link_left_at_the_temporary_name_is_never_written_through() {
        let t = pf_tree("linkguard", Some(PF));
        let victim = t.dir.join("victim");
        std::fs::write(&victim, "precious").unwrap();
        std::os::unix::fs::symlink(&victim, t.pf.with_file_name("pf.conf.vbsd-fw-new")).unwrap();
        let r = FakeRunner::new();
        apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious", "the file the link pointed to is untouched");
        assert!(pf_text(&t).contains(NAT));
    }

    #[test]
    fn a_candidate_pfctl_refuses_changes_nothing_and_loads_nothing() {
        let t = pf_tree("badcand", Some(PF));
        let r = FakeRunner::new();
        r.script("pfctl -nf", &[1]);
        let e = apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap_err();
        assert!(matches!(&e, ChangeError::Invalid(m) if m.contains("pfctl")), "{e:?}");
        assert_eq!(pf_text(&t), PF);
        assert!(!r.calls().iter().any(|c| c.starts_with("pfctl -f ")), "{:?}", r.calls());
        assert!(!t.backups.exists(), "nothing was backed up because nothing was going to change");
        let names: Vec<_> = std::fs::read_dir(&t.dir).unwrap().filter_map(Result::ok).filter(|e| e.file_name() != "state").collect();
        assert_eq!(names.len(), 1, "the check file is removed");
    }

    #[test]
    fn a_failed_load_puts_the_old_file_back_and_loads_it_again() {
        let t = pf_tree("badload", Some(PF));
        let r = FakeRunner::new();
        r.script("pfctl -f ", &[1, 0]);
        let e = apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap_err();
        assert!(matches!(e, ChangeError::LoadFailed { restored: true, .. }), "{e:?}");
        assert_eq!(pf_text(&t), PF);
        let loads = r.calls().iter().filter(|c| c.starts_with("pfctl -f ")).count();
        assert_eq!(loads, 2, "the new file, then the old one: {:?}", r.calls());
        assert!(e.to_string().contains("put back"), "{e}");
    }

    #[test]
    fn a_failed_reload_of_the_old_file_is_not_reported_as_restored() {
        let t = pf_tree("badreload", Some(PF));
        let r = FakeRunner::new();
        r.script("pfctl -f ", &[1, 1]);
        let e = apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap_err();
        assert!(matches!(e, ChangeError::LoadFailed { restored: false, .. }), "{e:?}");
        assert!(e.to_string().contains("WARNING"), "{e}");
    }

    #[test]
    fn a_failed_verify_restores_too() {
        let t = pf_tree("badverify", Some(PF));
        let r = FakeRunner::new();
        r.script("pfctl -sr", &[1]);
        let e = apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap_err();
        assert!(matches!(e, ChangeError::VerifyFailed { restored: true, .. }), "{e:?}");
        assert_eq!(pf_text(&t), PF);
    }

    #[test]
    fn lines_the_tool_would_not_write_and_edits_to_missing_blocks_are_refused_before_anything_runs() {
        let t = pf_tree("refuse", Some(PF));
        let r = FakeRunner::new();
        let sha = sha_of(&t.pf);
        for bad in ["pass all", "nat on em0 from any to any -> (em0)", "match out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\npass all", ""] {
            let ops = vec![Op::Set(vec![(BlockName::Nat, vec![bad.to_string()])])];
            assert!(matches!(apply(&t.paths, &r, &ops, &sha), Err(ChangeError::Invalid(_))), "{bad:?}");
        }
        let wrong_block = vec![Op::Set(vec![(BlockName::Rdr, vec![NAT.to_string()])])];
        assert!(matches!(apply(&t.paths, &r, &wrong_block, &sha), Err(ChangeError::Invalid(_))));
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        let no_blocks = pf_tree("noblocks", Some("pass all\n"));
        assert!(matches!(apply(&no_blocks.paths, &r, &set_nat(), &sha_of(&no_blocks.pf)), Err(ChangeError::Invalid(m)) if m.contains("place")));
        let broken = pf_tree("broken", Some("# vbsd-fw begin nat\n"));
        assert!(matches!(apply(&broken.paths, &r, &set_nat(), &sha_of(&broken.pf)), Err(ChangeError::Invalid(_))));
        assert_eq!(pf_text(&t), PF);
    }

    #[test]
    fn placing_blocks_then_filling_one_works_in_one_apply_and_a_missing_file_counts_as_empty() {
        let t = pf_tree("place", None);
        let r = FakeRunner::new();
        let ops = vec![Op::Place(BlockName::Nat, 0), Op::Set(vec![(BlockName::Nat, vec![NAT.to_string()])])];
        apply(&t.paths, &r, &ops, &sha256_hex(b"")).unwrap();
        assert_eq!(pf_text(&t), format!("# vbsd-fw begin nat\n{NAT}\n# vbsd-fw end nat\n"));
        assert_eq!(std::fs::metadata(&t.pf).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(canonical(BlockName::Nat, NAT));
    }

    #[test]
    fn restore_latest_puts_the_newest_backup_back_and_reloads() {
        let t = pf_tree("restore", Some(PF));
        let r = FakeRunner::new();
        apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap();
        r.clear();
        restore_latest(&t.paths, &r).unwrap();
        assert_eq!(pf_text(&t), PF);
        assert_eq!(r.calls(), vec![format!("pfctl -f {}", t.pf.display())]);
    }

    #[test]
    fn reset_states_runs_pfctl_flush_states_and_nothing_else_and_leaves_pf_conf_alone() {
        let t = pf_tree("reset", Some(PF));
        let r = FakeRunner::new();
        reset_states(&t.paths, &r).unwrap();
        assert_eq!(r.calls(), vec!["pfctl -F states".to_string()]);
        assert_eq!(pf_text(&t), PF);
        assert!(!t.backups.exists() || std::fs::read_dir(&t.backups).unwrap().count() == 0, "no backup for a change that is not a file change");
    }

    #[test]
    fn reset_states_reports_a_pfctl_failure_and_waits_for_a_running_apply() {
        let t = pf_tree("reset2", Some(PF));
        let r = FakeRunner::new();
        r.script("pfctl -F states", &[1]);
        assert!(matches!(reset_states(&t.paths, &r), Err(ChangeError::Io(m)) if m.contains("could not clear")));
        let held = lock(&t.paths).unwrap();
        let t2 = t.paths.clone();
        let h = std::thread::spawn(move || reset_states(&t2, &FakeRunner::new()));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!h.is_finished(), "an apply holds the lock, so the reset waits");
        drop(held);
        h.join().unwrap().unwrap();
    }

    #[test]
    fn restore_reports_a_reload_that_failed_and_a_missing_backup() {
        let t = pf_tree("restore2", Some(PF));
        let r = FakeRunner::new();
        assert!(matches!(restore_latest(&t.paths, &r), Err(ChangeError::Io(m)) if m.contains("no backup")));
        apply(&t.paths, &r, &set_nat(), &sha_of(&t.pf)).unwrap();
        r.script("pfctl -f ", &[1]);
        let e = restore_latest(&t.paths, &r).unwrap_err();
        assert!(matches!(&e, ChangeError::Io(m) if m.contains("put back") && m.contains("loading")), "{e:?}");
        assert_eq!(pf_text(&t), PF, "the file is back even though loading failed");
    }
}
