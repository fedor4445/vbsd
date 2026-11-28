//! The safe way to change the file the resolver reads: check a scratch copy with Unbound's own
//! checker, back up, install atomically, reload (or restart), confirm it is answering, and put the
//! old file back if anything fails.

use crate::dnsconf::MARK;
use crate::runner::{RunOut, Runner};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Where the resolver's files are and which commands check and restart it.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The file the tool owns.
    pub drop_in: PathBuf,
    /// The resolver's main config, which must include the drop-in folder.
    pub main_conf: PathBuf,
    /// Backups and scratch copies (root only).
    pub backup_dir: PathBuf,
    /// The checker, with the config path appended.
    pub check: Vec<String>,
    /// `service local_unbound`, with `reload` or `restart` appended.
    pub service: Vec<String>,
    /// The control program, with a command appended.
    pub control: Vec<String>,
}

impl Paths {
    /// The base system's `local_unbound`.
    #[must_use]
    pub fn freebsd_default() -> Self {
        Paths {
            drop_in: PathBuf::from("/var/unbound/conf.d/vbsd-dns.conf"),
            main_conf: PathBuf::from("/var/unbound/unbound.conf"),
            backup_dir: PathBuf::from("/var/db/vbsd-dns/backups"),
            check: vec!["/usr/sbin/local-unbound-checkconf".into()],
            service: vec!["/usr/sbin/service".into(), "local_unbound".into()],
            control: vec!["/usr/sbin/local-unbound-control".into()],
        }
    }

    fn drop_in_dir(&self) -> PathBuf {
        self.drop_in.parent().map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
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
    /// A request this tool refuses (the file is not ours, the resolver does not include the folder).
    Invalid(String),
    /// Unbound's own checker refused the new file; nothing was changed.
    CheckFailed(String),
    Io(String),
    /// The resolver did not take the change. `restored` says whether the old file is back and answering.
    Failed { detail: String, restored: bool },
    NoBackup,
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeError::Stale => f.write_str("the file changed since the preview was made; nothing was changed. Reload and try again"),
            ChangeError::Invalid(m) => f.write_str(m),
            ChangeError::CheckFailed(t) => write!(f, "the resolver's own check refused the new settings, so nothing was changed: {t}"),
            ChangeError::Io(t) => write!(f, "file error: {t}"),
            ChangeError::Failed { detail, restored } => write!(
                f,
                "{detail}; {}",
                if *restored { "the old settings were put back and the resolver answers again" } else { "WARNING: the old settings could NOT be put back and confirmed, check the resolver by hand" }
            ),
            ChangeError::NoBackup => f.write_str("there is no backup to restore"),
        }
    }
}

impl std::error::Error for ChangeError {}

/// What a successful change left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub backup: PathBuf,
    pub new_sha: String,
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> ChangeError {
    ChangeError::Io(format!("{what} {}: {e}", path.display()))
}

fn tail(text: &str) -> String {
    let t = text.trim();
    let n = t.chars().count();
    if n <= 600 {
        t.to_string()
    } else {
        t.chars().skip(n - 600).collect()
    }
}

/// Create a folder only its owner can enter (and tighten it if it already exists).
///
/// # Errors
/// The error from creating it or setting its mode.
pub fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Write `bytes` to `target` through a new file and a rename, mode 0644.
fn install_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".vbsd-dns-new");
    let tmp = target.with_file_name(name);
    // The folder may belong to a less trusted account (the resolver's own user owns conf.d on
    // FreeBSD), which could leave a link at the temporary name. A link is removed (never followed),
    // and the file is then created exclusively, so nothing is ever written through a link.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let go = || -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(&tmp, target)
    };
    go().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

fn run_cmd(r: &dyn Runner, command: &[String], extra: &[&str]) -> Result<RunOut, String> {
    let Some((program, args)) = command.split_first() else {
        return Err("no command is configured".into());
    };
    let mut all: Vec<&str> = args.iter().map(String::as_str).collect();
    all.extend_from_slice(extra);
    r.run(program, &all).map_err(|e| format!("cannot run {program}: {e}"))
}

/// Does the checker's output report a problem even though it exited with success?
/// (Unbound prints "error: duplicate forward zone . ignored." and still exits 0.)
fn reports_error(text: &str) -> bool {
    text.lines().any(|l| l.to_ascii_lowercase().contains("error") && !l.to_ascii_lowercase().contains("no errors"))
}

fn explain_check(text: &str) -> String {
    let t = tail(text);
    if t.contains("duplicate forward zone .") {
        return "the system already forwards everything (\".\") in its own forwarder file, and the resolver ignores a second one; forward only particular domains here, or change the system's forwarders".to_string();
    }
    t
}

/// Check what the resolver would read with `new_text` in place of the drop-in file: a scratch copy
/// of the main config whose include of the drop-in folder reads a scratch folder holding the other
/// files of the folder and the new text.
fn check_text(p: &Paths, r: &dyn Runner, scratch: &Path, new_text: &str) -> Result<(), ChangeError> {
    let dir = p.drop_in_dir();
    let main = read_regular(&p.main_conf).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|e| io_err("cannot read", &p.main_conf, &e))?;
    let want = format!("include: {}/*.conf", dir.display());
    if !main.lines().any(|l| l.trim() == want) {
        return Err(ChangeError::Invalid(format!("the resolver's config {} does not contain the line `{want}`, so vbsd-dns cannot manage it", p.main_conf.display())));
    }
    let scratch_dir = scratch.join("conf.d");
    private_dir(&scratch_dir).map_err(|e| io_err("cannot create", &scratch_dir, &e))?;
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.filter_map(Result::ok) {
            let path = e.path();
            if path != p.drop_in && path.extension().is_some_and(|x| x == "conf") {
                // The folder may be written by the resolver's account and this runs as root: a link
                // (to a secret, whose first bad word the checker would then print back) or a fifo is
                // refused, never followed or waited on.
                let bytes = read_regular(&path).map_err(|e| ChangeError::Invalid(format!("{} is not a plain file ({e}); vbsd-dns will not read it, so it cannot check a change. Remove or replace it first", path.display())))?;
                write_private(&scratch_dir.join(e.file_name()), &bytes).map_err(|e| io_err("cannot write", &scratch_dir, &e))?;
            }
        }
    }
    let ours = scratch_dir.join(p.drop_in.file_name().unwrap_or_default());
    write_private(&ours, new_text.as_bytes()).map_err(|e| io_err("cannot write", &ours, &e))?;
    let replaced: String = main
        .lines()
        .map(|l| if l.trim() == want { format!("include: {}/*.conf", scratch_dir.display()) } else { l.to_string() })
        .collect::<Vec<_>>()
        .join("\n");
    let scratch_main = scratch.join("check-main.conf");
    write_private(&scratch_main, replaced.as_bytes()).map_err(|e| io_err("cannot write", &scratch_main, &e))?;
    let out = run_cmd(r, &p.check, &[&scratch_main.display().to_string()]).map_err(ChangeError::Io)?;
    if out.code != 0 || reports_error(&out.text) {
        return Err(ChangeError::CheckFailed(explain_check(&out.text)));
    }
    Ok(())
}

/// Ask the running resolver whether it is up, a few times (a restart takes a moment).
fn confirm_running(p: &Paths, r: &dyn Runner) -> Result<(), String> {
    let mut last = String::new();
    for i in 0..10 {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        match run_cmd(r, &p.control, &["status"]) {
            Ok(o) if o.code == 0 => return Ok(()),
            Ok(o) => last = tail(&o.text),
            Err(e) => last = e,
        }
    }
    Err(format!("the resolver does not answer its control channel afterwards ({last})"))
}

fn reload(p: &Paths, r: &dyn Runner, restart: bool) -> Result<(), String> {
    let out = run_cmd(r, &p.service, &[if restart { "restart" } else { "reload" }])?;
    if out.code != 0 {
        return Err(format!("the resolver could not be {} ({})", if restart { "restarted" } else { "reloaded" }, tail(&out.text)));
    }
    confirm_running(p, r)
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
fn lock(p: &Paths) -> Result<std::fs::File, ChangeError> {
    private_dir(&p.backup_dir).map_err(|e| io_err("cannot create", &p.backup_dir, &e))?;
    let path = p.backup_dir.join(".lock");
    let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path).map_err(|e| io_err("cannot open", &path, &e))?;
    lock_within(&f, std::time::Duration::from_secs(30)).map_err(|e| io_err("cannot lock", &path, &e))?;
    Ok(f)
}

/// A name that sorts after every earlier one (the second, then the nanoseconds in it), whatever has
/// been pruned since.
fn backup_name() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{:012}-{:09}", now.as_secs(), now.subsec_nanos())
}
/// How many backups are kept; older ones are removed after a successful change.
pub const KEEP_BACKUPS: usize = 50;

/// Is this the name of a backup folder the tool made (twelve digits, a dash, digits)?
fn is_backup_name(n: &str) -> bool {
    n.len() > 13 && n.as_bytes().get(12) == Some(&b'-') && n.bytes().enumerate().all(|(i, c)| i == 12 || c.is_ascii_digit())
}

/// Remove the oldest backup folders beyond [`KEEP_BACKUPS`]. Only folders named like the tool's own
/// (twelve digits, a dash, digits) are ever touched.
fn prune_backups(dir: &Path) {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .map(|d| d.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| is_backup_name(n)).collect())
        .unwrap_or_default();
    found.sort();
    let cut = found.len().saturating_sub(KEEP_BACKUPS);
    for name in found.iter().take(cut) {
        let _ = std::fs::remove_dir_all(dir.join(name));
    }
}

/// Open a file for reading only if it is a regular file and not a link: these files sit in a folder
/// the resolver's account can write to, and this runs as root, so a link (to a secret) or a fifo
/// (that never ends) put there must not be followed or waited on.
///
/// # Errors
/// The open's error, or `InvalidInput` when the path is not a regular file.
pub fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc_nofollow_nonblock()).open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(f)
}

/// `O_NOFOLLOW | O_NONBLOCK` for FreeBSD (0x100 | 0x4) and Linux (0x20000 | 0x800).
const fn libc_nofollow_nonblock() -> i32 {
    if cfg!(target_os = "freebsd") {
        0x100 | 0x4
    } else {
        0x2_0000 | 0x800
    }
}

/// Read a whole regular file (see [`open_regular`]).
fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    let mut f = open_regular(path)?;
    let mut v = Vec::new();
    io::Read::read_to_end(&mut f, &mut v)?;
    Ok(v)
}

fn read_opt(path: &Path) -> Result<Option<Vec<u8>>, ChangeError> {
    match read_regular(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err("cannot read", path, &e)),
    }
}

/// Put `old` (or nothing) back as the drop-in file and bring the resolver back to it.
fn put_back(p: &Paths, r: &dyn Runner, old: Option<&[u8]>) -> bool {
    let wrote = match old {
        Some(b) => install_atomic(&p.drop_in, b).is_ok(),
        None => std::fs::remove_file(&p.drop_in).is_ok() || !p.drop_in.exists(),
    };
    wrote && reload(p, r, true).is_ok()
}

/// Change the drop-in file. Steps: refuse if the file is not the one the preview was made from or
/// not ours; check a scratch copy with the resolver's checker; back the old file up; install the
/// new one atomically; reload (or restart, when `restart` says a listening address changed);
/// confirm the resolver answers. Any failure after the install puts the old file back.
///
/// # Errors
/// A [`ChangeError`] saying which step failed and whether the old file was restored.
pub fn apply(p: &Paths, r: &dyn Runner, new_text: &str, expect_old_sha: &str, restart: bool) -> Result<Applied, ChangeError> {
    let _lock = lock(p)?;
    let old = read_opt(&p.drop_in)?;
    if sha256_hex(old.as_deref().unwrap_or_default()) != expect_old_sha {
        return Err(ChangeError::Stale);
    }
    if let Some(b) = &old {
        if !b.is_empty() && String::from_utf8_lossy(b).lines().next() != Some(MARK) {
            return Err(ChangeError::Invalid(format!("{} exists and vbsd-dns did not write it; nothing was changed", p.drop_in.display())));
        }
    }
    if new_text.lines().next() != Some(MARK) {
        return Err(ChangeError::Invalid("the new text is not a vbsd-dns file".to_string()));
    }
    private_dir(&p.backup_dir).map_err(|e| io_err("cannot create", &p.backup_dir, &e))?;
    let scratch = Scratch(p.backup_dir.join(format!(".scratch-{}-{}", std::process::id(), nanos())));
    private_dir(&scratch.0).map_err(|e| io_err("cannot create", &scratch.0, &e))?;
    check_text(p, r, &scratch.0, new_text)?;

    let dir = p.backup_dir.join(backup_name());
    private_dir(&dir).map_err(|e| io_err("cannot create", &dir, &e))?;
    match &old {
        Some(b) => write_private(&dir.join("conf"), b).map_err(|e| io_err("cannot write", &dir, &e))?,
        None => write_private(&dir.join("absent"), b"").map_err(|e| io_err("cannot write", &dir, &e))?,
    }
    install_atomic(&p.drop_in, new_text.as_bytes()).map_err(|e| io_err("cannot write", &p.drop_in, &e))?;
    if let Err(detail) = reload(p, r, restart) {
        let restored = put_back(p, r, old.as_deref());
        return Err(ChangeError::Failed { detail, restored });
    }
    prune_backups(&p.backup_dir);
    Ok(Applied { backup: dir, new_sha: sha256_hex(new_text.as_bytes()) })
}

/// Put back the newest backup (or remove the file, when the backup says there was none).
///
/// # Errors
/// [`ChangeError::NoBackup`], or a failed step.
pub fn restore_latest(p: &Paths, r: &dyn Runner) -> Result<(), ChangeError> {
    let _lock = lock(p)?;
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&p.backup_dir)
        .map_err(|_| ChangeError::NoBackup)?
        .filter_map(Result::ok)
        .filter(|e| is_backup_name(&e.file_name().to_string_lossy()) && e.path().is_dir())
        .map(|e| e.path())
        .collect();
    dirs.sort();
    let newest = dirs.pop().ok_or(ChangeError::NoBackup)?;
    let old = read_opt(&newest.join("conf"))?;
    if old.is_none() && !newest.join("absent").exists() {
        return Err(ChangeError::NoBackup);
    }
    if put_back(p, r, old.as_deref()) {
        Ok(())
    } else {
        Err(ChangeError::Failed { detail: "the backup could not be installed and confirmed".to_string(), restored: false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    use crate::dnsconf::{empty_text, render, DnsConf, Record};
    use crate::testutil::{FakeRunner, TempDir};

    struct Env {
        _t: TempDir,
        p: Paths,
    }

    fn env(include: bool) -> Env {
        let t = TempDir::new("change");
        let root = t.path();
        std::fs::create_dir_all(root.join("conf.d")).unwrap();
        let main = if include { format!("server:\n\tport: 53\ninclude: {}/conf.d/*.conf\ninclude: {}/other.conf\n", root.display(), root.display()) } else { "server:\n".to_string() };
        std::fs::write(root.join("unbound.conf"), main).unwrap();
        let p = Paths {
            drop_in: root.join("conf.d/vbsd-dns.conf"),
            main_conf: root.join("unbound.conf"),
            backup_dir: root.join("backups"),
            check: vec!["/fake/checkconf".into()],
            service: vec!["/fake/service".into(), "local_unbound".into()],
            control: vec!["/fake/control".into()],
        };
        Env { _t: t, p }
    }

    fn text(name: &str) -> String {
        render(&DnsConf { records: vec![Record::Host { name: name.into(), addr: "192.0.2.5".into(), ptr: false }], ..DnsConf::default() }).unwrap()
    }

    fn ok() -> FakeRunner {
        FakeRunner::new(|prog, _| Ok(RunOut { code: 0, text: if prog.ends_with("checkconf") { "unbound-checkconf: no errors in x".into() } else { String::new() } }))
    }

    #[test]
    fn a_change_is_checked_backed_up_installed_reloaded_and_confirmed() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        let old_sha = sha256_hex(empty_text().as_bytes());
        let r = ok();
        let new = text("a.example");
        let done = apply(&e.p, &r, &new, &old_sha, false).unwrap();
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), new);
        assert_eq!(done.new_sha, sha256_hex(new.as_bytes()));
        assert_eq!(std::fs::read_to_string(done.backup.join("conf")).unwrap(), empty_text());
        let log = r.log();
        assert!(log[0].starts_with("/fake/checkconf "), "{log:?}");
        assert_eq!(log[1], "/fake/service local_unbound reload");
        assert_eq!(log[2], "/fake/control status");
        assert_eq!(std::fs::metadata(&e.p.drop_in).unwrap().permissions().mode() & 0o777, 0o644);
    }

    #[test]
    fn the_checker_sees_the_new_text_and_the_other_files_but_not_the_old_one() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        std::fs::write(e.p.drop_in.with_file_name("other-tool.conf"), "server:\n\tprefetch: yes\n").unwrap();
        let new = text("seen.example");
        let seen = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let s2 = seen.clone();
        let r = FakeRunner::new(move |prog, args| {
            if prog.ends_with("checkconf") {
                let main = std::fs::read_to_string(args[0]).unwrap();
                let inc = main.lines().find(|l| l.contains("conf.d")).unwrap().trim_start_matches("include: ").trim_end_matches("/*.conf").to_string();
                let mut files: Vec<String> = std::fs::read_dir(&inc).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
                files.sort();
                *s2.borrow_mut() = format!("{main}\n--\n{}\n--\n{}", files.join(","), std::fs::read_to_string(format!("{inc}/vbsd-dns.conf")).unwrap());
                return Ok(RunOut { code: 0, text: "no errors".into() });
            }
            Ok(RunOut { code: 0, text: String::new() })
        });
        apply(&e.p, &r, &new, &sha256_hex(empty_text().as_bytes()), false).unwrap();
        let s = seen.borrow().clone();
        assert!(s.contains("other-tool.conf,vbsd-dns.conf"), "{s}");
        assert!(s.contains("seen.example"), "{s}");
        assert!(!s.contains(&format!("include: {}/conf.d/*.conf", e.p.main_conf.parent().unwrap().display())), "the real folder is still included: {s}");
        assert!(s.contains("other.conf"), "other includes stay: {s}");
    }

    #[test]
    fn a_link_or_fifo_in_the_folder_is_never_read_for_the_check() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        let secret = e.p.main_conf.with_file_name("secret.txt");
        std::fs::write(&secret, "root:*:0:0:TOP-SECRET\n").unwrap();
        let link = e.p.drop_in.with_file_name("evil.conf");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let r = ok();
        let err = apply(&e.p, &r, &text("a.example"), &sha256_hex(empty_text().as_bytes()), false).unwrap_err();
        assert!(matches!(err, ChangeError::Invalid(_)), "{err:?}");
        assert!(!err.to_string().contains("TOP-SECRET"));
        assert!(r.log().is_empty(), "the checker never ran: {:?}", r.log());
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), empty_text());
        std::fs::remove_file(&link).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(&link).status().unwrap().success());
        assert!(matches!(apply(&e.p, &r, &text("a.example"), &sha256_hex(empty_text().as_bytes()), false), Err(ChangeError::Invalid(_))));
    }

    #[test]
    fn only_the_newest_backups_are_kept_and_only_the_tools_own_folders_are_removed() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        std::fs::create_dir_all(&e.p.backup_dir).unwrap();
        for i in 0..(KEEP_BACKUPS + 5) {
            std::fs::create_dir_all(e.p.backup_dir.join(format!("{:012}-{:09}", 1000 + i, 0))).unwrap();
        }
        std::fs::create_dir_all(e.p.backup_dir.join("mine-keep")).unwrap();
        apply(&e.p, &ok(), &text("a.example"), &sha256_hex(empty_text().as_bytes()), false).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&e.p.backup_dir).unwrap().map(|d| d.unwrap().file_name().to_string_lossy().to_string()).filter(|n| n.as_bytes().get(12) == Some(&b'-')).collect();
        names.sort();
        assert_eq!(names.len(), KEEP_BACKUPS);
        assert!(e.p.backup_dir.join("mine-keep").exists());
        assert!(!names.contains(&format!("{:012}-{:09}", 1000, 0)), "the oldest went");
        let undone = restore_latest(&e.p, &ok());
        assert!(undone.is_ok(), "{undone:?}");
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), empty_text());
    }

    #[test]
    fn a_changed_file_is_refused_before_anything_runs() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        let r = ok();
        assert_eq!(apply(&e.p, &r, &text("a.example"), &sha256_hex(b"something else"), false), Err(ChangeError::Stale));
        assert!(r.log().is_empty());
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), empty_text());
    }

    #[test]
    fn a_file_the_tool_did_not_write_is_never_replaced() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, "server:\n\tprefetch: yes\n").unwrap();
        let sha = sha256_hex(b"server:\n\tprefetch: yes\n");
        let r = ok();
        let err = apply(&e.p, &r, &text("a.example"), &sha, false).unwrap_err();
        assert!(matches!(err, ChangeError::Invalid(ref m) if m.contains("did not write")), "{err}");
        assert!(r.log().is_empty());
    }

    #[test]
    fn a_missing_file_is_created_and_the_backup_says_there_was_none() {
        let e = env(true);
        let r = ok();
        let done = apply(&e.p, &r, &text("a.example"), &sha256_hex(b""), false).unwrap();
        assert!(done.backup.join("absent").exists());
        restore_latest(&e.p, &r).unwrap();
        assert!(!e.p.drop_in.exists());
    }

    #[test]
    fn a_main_config_without_the_include_cannot_be_managed() {
        let e = env(false);
        let r = ok();
        let err = apply(&e.p, &r, &text("a.example"), &sha256_hex(b""), false).unwrap_err();
        assert!(matches!(err, ChangeError::Invalid(ref m) if m.contains("cannot manage")), "{err}");
        assert!(!e.p.drop_in.exists());
    }

    #[test]
    fn a_refusing_checker_changes_nothing() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        let r = FakeRunner::new(|_, _| Ok(RunOut { code: 1, text: "fatal error: bad".into() }));
        let err = apply(&e.p, &r, &text("a.example"), &sha256_hex(empty_text().as_bytes()), false).unwrap_err();
        assert!(matches!(err, ChangeError::CheckFailed(ref m) if m.contains("fatal error: bad")), "{err}");
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), empty_text());
        assert_eq!(r.log().len(), 1);
    }

    #[test]
    fn an_error_line_with_exit_zero_is_still_a_refusal_with_a_plain_reason() {
        let e = env(true);
        let r = FakeRunner::new(|_, _| Ok(RunOut { code: 0, text: "[1] unbound-checkconf[2:0] error: duplicate forward zone . ignored.\nunbound-checkconf: no errors in x".into() }));
        let err = apply(&e.p, &r, &text("a.example"), &sha256_hex(b""), false).unwrap_err();
        assert!(matches!(err, ChangeError::CheckFailed(ref m) if m.contains("already forwards everything")), "{err}");
        assert!(!e.p.drop_in.exists());
    }

    #[test]
    fn a_link_left_at_the_temporary_name_is_never_written_through() {
        let e = env(true);
        let victim = e.p.main_conf.with_file_name("victim");
        std::fs::write(&victim, "precious").unwrap();
        let tmp = e.p.drop_in.with_file_name("vbsd-dns.conf.vbsd-dns-new");
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        let r = ok();
        apply(&e.p, &r, &text("a.example"), &sha256_hex(b""), false).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious", "the file the link pointed to is untouched");
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), text("a.example"));
        assert!(!tmp.exists() || !std::fs::symlink_metadata(&tmp).unwrap().file_type().is_symlink());
    }

    #[test]
    fn scratch_copies_do_not_stay_behind() {
        let e = env(true);
        let r = ok();
        apply(&e.p, &r, &text("a.example"), &sha256_hex(b""), false).unwrap();
        let hidden = std::fs::read_dir(&e.p.backup_dir).unwrap().filter(|d| { let n = d.as_ref().unwrap().file_name().to_string_lossy().to_string(); n.starts_with('.') && n != ".lock" }).count();
        assert_eq!(hidden, 0);
    }

    #[test]
    fn a_failed_reload_puts_the_old_file_back_and_restarts() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        let n = std::cell::Cell::new(0);
        let r = FakeRunner::new(move |prog, args| {
            if prog.ends_with("service") && args.contains(&"reload") {
                n.set(n.get() + 1);
                return Ok(RunOut { code: 1, text: "reload failed".into() });
            }
            Ok(RunOut { code: 0, text: "no errors".into() })
        });
        let err = apply(&e.p, &r, &text("a.example"), &sha256_hex(empty_text().as_bytes()), false).unwrap_err();
        assert!(matches!(err, ChangeError::Failed { restored: true, .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), empty_text());
        assert!(r.log().iter().any(|c| c.ends_with("local_unbound restart")), "{:?}", r.log());
    }

    #[test]
    fn a_resolver_that_does_not_answer_after_the_change_is_put_back() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        let calls = std::cell::Cell::new(0);
        let r = FakeRunner::new(move |prog, _| {
            if prog.ends_with("control") {
                calls.set(calls.get() + 1);
                // The first ten tries (after the change) fail, later ones (after the restore) succeed.
                if calls.get() <= 10 {
                    return Ok(RunOut { code: 1, text: "connection refused".into() });
                }
            }
            Ok(RunOut { code: 0, text: "no errors".into() })
        });
        let err = apply(&e.p, &r, &text("a.example"), &sha256_hex(empty_text().as_bytes()), true).unwrap_err();
        assert!(matches!(err, ChangeError::Failed { restored: true, .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), empty_text());
    }

    #[test]
    fn two_changes_at_once_are_done_one_after_the_other() {
        let e = env(true);
        let held = lock(&e.p).unwrap();
        let p = e.p.clone();
        let new = text("a.example");
        let start = std::time::Instant::now();
        let worker = std::thread::spawn(move || apply(&p, &ok(), &new, &sha256_hex(b""), false).map(|_| start.elapsed()));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!worker.is_finished(), "the second change must wait for the first");
        drop(held);
        assert!(worker.join().unwrap().unwrap() >= std::time::Duration::from_millis(250));
    }

    #[test]
    fn restore_latest_puts_back_the_newest_backup() {
        let e = env(true);
        std::fs::write(&e.p.drop_in, empty_text()).unwrap();
        let r = ok();
        apply(&e.p, &r, &text("a.example"), &sha256_hex(empty_text().as_bytes()), false).unwrap();
        restore_latest(&e.p, &r).unwrap();
        assert_eq!(std::fs::read_to_string(&e.p.drop_in).unwrap(), empty_text());
        let none = env(true);
        assert_eq!(restore_latest(&none.p, &ok()), Err(ChangeError::NoBackup));
    }
}
