//! The safe apply flow for one change: hash guard, private backup, write the files, run `wg`,
//! `ifconfig` and `sysrc`, verify, and put everything back if any step fails.
//!
//! Undo works from the backup alone (`restore_dir`), so the same code serves a failed apply, the
//! `restore` command and the rollback guard.

use crate::edit::{Changes, ConfigOp, RcOp, StartIfOp};
use crate::keys::{generate_key, generate_psk, write_private_file};
use crate::runner::{Runner, IFCONFIG, SYSRC, WG};
use crate::wgconf::{valid_iface, valid_key, WgFile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The first line of a `start_if` file the tool wrote.
pub const START_IF_MARK: &str = "# vbsd-vpn: written by vbsd-vpn; removed by it; do not edit";

/// Where the files are.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The lock shared with vbsd-net for every change to rc.conf ([`SHARED_RC_LOCK`]).
    pub rc_lock: PathBuf,
    /// Holds `wgN.conf` (root only).
    pub conf_dir: PathBuf,
    /// Holds `start_if.wgN` (`/etc`).
    pub start_if_dir: PathBuf,
    /// Backups (root only).
    pub backup_dir: PathBuf,
    /// The rollback guard's flag files.
    pub state_dir: PathBuf,
}

impl Paths {
    #[must_use]
    pub fn freebsd_default() -> Self {
        Paths {
            rc_lock: PathBuf::from(SHARED_RC_LOCK),
            conf_dir: PathBuf::from("/usr/local/etc/vbsd-vpn"),
            start_if_dir: PathBuf::from("/etc"),
            backup_dir: PathBuf::from("/var/db/vbsd-vpn/backups"),
            state_dir: PathBuf::from("/var/db/vbsd-vpn"),
        }
    }

    #[must_use]
    pub fn conf(&self, iface: &str) -> PathBuf {
        self.conf_dir.join(format!("{iface}.conf"))
    }

    #[must_use]
    pub fn start_if(&self, iface: &str) -> PathBuf {
        self.start_if_dir.join(format!("start_if.{iface}"))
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// The config file is not the one the preview was made from.
    Stale,
    /// A request this tool refuses.
    Invalid(String),
    /// A step failed; `restored` says whether everything was put back.
    Failed { detail: String, restored: bool },
    Io(String),
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeError::Stale => f.write_str("the config changed since the preview was made; nothing was changed"),
            ChangeError::Invalid(m) | ChangeError::Io(m) => f.write_str(m),
            ChangeError::Failed { detail, restored } => write!(
                f,
                "{detail}; {}",
                if *restored { "everything was put back as it was" } else { "WARNING: the old settings could NOT all be put back, check the tunnel by hand" }
            ),
        }
    }
}

impl std::error::Error for ChangeError {}

fn io_err(what: &str, path: &Path, e: &io::Error) -> ChangeError {
    ChangeError::Io(format!("{what} {}: {e}", path.display()))
}

/// The one lock for changes to `/etc/rc.conf`. vbsd-net and vbsd-vpn must use exactly this path, so
/// their `sysrc` writes and restores never interleave (`sysrc` itself does not lock).
pub const SHARED_RC_LOCK: &str = "/var/db/vbsd-rcconf.lock";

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

/// Take the rc.conf lock; held until the returned file is dropped.
///
/// # Errors
/// A [`ChangeError`] when the lock file cannot be opened or is still held after 30 s.
pub fn rc_lock(p: &Paths) -> Result<std::fs::File, ChangeError> {
    let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&p.rc_lock).map_err(|e| io_err("cannot open", &p.rc_lock, &e))?;
    lock_within(&f, std::time::Duration::from_secs(30)).map_err(|e| io_err("cannot lock", &p.rc_lock, &e))?;
    Ok(f)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub backup: PathBuf,
    /// The SHA-256 of the config file afterwards (of nothing, when it was removed).
    pub new_sha: String,
}

/// Text from a program, cut short, with anything that looks like a key hidden.
fn scrub(text: &str) -> String {
    let words: Vec<String> = text.split_whitespace().map(|w| if valid_key(w) || w.len() >= 43 && w.ends_with('=') { "(key hidden)".to_string() } else { w.to_string() }).collect();
    let s = words.join(" ");
    let n = s.chars().count();
    if n <= 300 {
        s
    } else {
        s.chars().skip(n - 300).collect()
    }
}

/// Create a folder (and parents) readable only by its owner.
///
/// # Errors
/// The error from creating it or setting its mode.
pub fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

fn read_opt(path: &Path) -> Result<Option<Vec<u8>>, ChangeError> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err("cannot read", path, &e)),
    }
}

fn write_start_if(path: &Path, text: &str) -> io::Result<()> {
    write_private_file(path, text)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
}

#[derive(Debug, Serialize, Deserialize)]
struct Meta {
    iface: String,
    had_conf: bool,
    had_start_if: bool,
    /// The old value of each rc.conf variable the change touches (`None` = was not set).
    rc: BTreeMap<String, Option<String>>,
    live_existed: bool,
    /// Addresses on the interface before, as `ADDR/PREFIX`.
    addrs: Vec<String>,
}

fn run(r: &dyn Runner, program: &str, args: &[&str]) -> Result<String, String> {
    match r.run(program, args) {
        Ok(o) if o.code == 0 => Ok(o.text),
        Ok(o) => Err(format!("{} {} failed: {}", program.rsplit('/').next().unwrap_or(program), args.iter().take(2).copied().collect::<Vec<_>>().join(" "), scrub(&o.text))),
        Err(e) => Err(format!("cannot run {program}: {e}")),
    }
}

pub(crate) fn read_rc(r: &dyn Runner, var: &str) -> Option<String> {
    match r.run(SYSRC, &["-n", "-i", var]) {
        Ok(o) if o.code == 0 => Some(o.text.trim().to_string()),
        _ => None,
    }
}

/// `ADDR/PREFIX` for each global address in `ifconfig` output (link-local ones are not ours).
#[must_use]
pub fn parse_ifconfig_addrs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["inet", addr, "netmask", mask, ..] => {
                if let Some(bits) = mask.strip_prefix("0x").and_then(|m| u32::from_str_radix(m, 16).ok()) {
                    out.push(format!("{addr}/{}", bits.count_ones()));
                }
            }
            ["inet6", addr, "prefixlen", p, ..] if !addr.starts_with("fe80") => out.push(format!("{addr}/{p}")),
            _ => {}
        }
    }
    out
}

fn live_addrs(r: &dyn Runner, iface: &str) -> Option<Vec<String>> {
    match r.run(IFCONFIG, &[iface]) {
        Ok(o) if o.code == 0 => Some(parse_ifconfig_addrs(&o.text)),
        _ => None,
    }
}

fn is_v6(addr: &str) -> bool {
    addr.contains(':')
}

fn rc_vars(ch: &Changes) -> BTreeSet<String> {
    ch.rc
        .iter()
        .map(|op| match op {
            RcOp::ClonedAdd(_) | RcOp::ClonedRemove(_) => "cloned_interfaces".to_string(),
            RcOp::Set(v, _) | RcOp::Unset(v) => v.clone(),
        })
        .collect()
}

/// A name that sorts after every earlier one (the second, then the nanoseconds in it), whatever has
/// been pruned since.
pub(crate) fn backup_name() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{:012}-{:09}", now.as_secs(), now.subsec_nanos())
}
/// How many backups are kept; older ones are removed after a successful change.
pub const KEEP_BACKUPS: usize = 50;

/// Remove the oldest backup folders beyond [`KEEP_BACKUPS`]. Only folders named like the tool's own
/// (twelve digits, a dash, then digits, optionally `-ts`) are ever touched.
pub(crate) fn prune_backups(dir: &Path) {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| {
                    let b = n.strip_suffix("-ts").unwrap_or(n);
                    b.len() > 13 && b.as_bytes().get(12) == Some(&b'-') && b.bytes().enumerate().all(|(i, c)| i == 12 || c.is_ascii_digit())
                })
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    let cut = found.len().saturating_sub(KEEP_BACKUPS);
    for name in found.iter().take(cut) {
        let _ = std::fs::remove_dir_all(dir.join(name));
    }
}

/// What rc.conf will say about one of the interface's variables after the change: the last
/// operation of the change on it, else what is set now.
fn final_rc(r: &dyn Runner, ch: &Changes, var: &str) -> Option<String> {
    let last = ch.rc.iter().rev().find_map(|op| match op {
        RcOp::Set(v, val) if v == var => Some(Some(val.clone())),
        RcOp::Unset(v) if v == var => Some(None),
        _ => None,
    });
    last.unwrap_or_else(|| read_rc(r, var))
}

/// The addresses the interface should carry after the change, as `(is_v6, ADDR/PREFIX)`.
fn final_addrs(r: &dyn Runner, ch: &Changes) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    if let Some(a) = final_rc(r, ch, &format!("ifconfig_{}", ch.iface)).and_then(|v| v.strip_prefix("inet ").map(str::to_string)) {
        out.push((false, a));
    }
    if let Some(a) = final_rc(r, ch, &format!("ifconfig_{}_ipv6", ch.iface)).and_then(|v| v.strip_prefix("inet6 ").map(str::to_string)) {
        out.push((true, a));
    }
    out
}

/// The addresses a change wants on the interface: the `inet ...` and `inet6 ...` rc values.
fn wanted_addrs(ch: &Changes) -> Vec<(bool, String)> {
    ch.rc
        .iter()
        .filter_map(|op| match op {
            RcOp::Set(v, val) if *v == format!("ifconfig_{}", ch.iface) => val.strip_prefix("inet ").map(|a| (false, a.to_string())),
            RcOp::Set(v, val) if *v == format!("ifconfig_{}_ipv6", ch.iface) => val.strip_prefix("inet6 ").map(|a| (true, a.to_string())),
            _ => None,
        })
        .collect()
}

fn add_addr(r: &dyn Runner, iface: &str, v6: bool, addr: &str) -> Result<(), String> {
    if v6 {
        run(r, IFCONFIG, &[iface, "inet6", addr]).map(|_| ())
    } else {
        run(r, IFCONFIG, &[iface, "inet", addr, "up"]).map(|_| ())
    }
}

fn del_addr(r: &dyn Runner, iface: &str, addr: &str) -> Result<(), String> {
    let host = addr.split('/').next().unwrap_or(addr);
    run(r, IFCONFIG, &[iface, if is_v6(addr) { "inet6" } else { "inet" }, host, "-alias"]).map(|_| ())
}

#[allow(clippy::too_many_lines)]
fn steps(p: &Paths, r: &dyn Runner, ch: &Changes, new_conf: Option<&str>, meta: &Meta) -> Result<(), String> {
    let iface = ch.iface.as_str();
    let conf = p.conf(iface);
    let conf_s = conf.display().to_string();
    match &ch.config {
        ConfigOp::Write(_) => {
            private_dir(&p.conf_dir).map_err(|e| format!("cannot create {}: {e}", p.conf_dir.display()))?;
            write_private_file(&conf, new_conf.unwrap_or_default()).map_err(|e| format!("cannot write {}: {e}", conf.display()))?;
        }
        ConfigOp::Remove => {
            std::fs::remove_file(&conf).map_err(|e| format!("cannot remove {}: {e}", conf.display()))?;
        }
        ConfigOp::Keep => {}
    }
    match ch.start_if {
        StartIfOp::Write => {
            let text = format!("{START_IF_MARK}\n{WG} setconf {iface} {conf_s}\n");
            write_start_if(&p.start_if(iface), &text).map_err(|e| format!("cannot write {}: {e}", p.start_if(iface).display()))?;
        }
        StartIfOp::Remove => {
            std::fs::remove_file(p.start_if(iface)).map_err(|e| format!("cannot remove {}: {e}", p.start_if(iface).display()))?;
        }
        StartIfOp::Keep => {}
    }
    for op in &ch.rc {
        match op {
            RcOp::ClonedAdd(w) => {
                run(r, SYSRC, &[&format!("cloned_interfaces+={w}")])?;
            }
            RcOp::ClonedRemove(w) => {
                run(r, SYSRC, &[&format!("cloned_interfaces-={w}")])?;
                if read_rc(r, "cloned_interfaces").is_some_and(|v| v.is_empty()) {
                    run(r, SYSRC, &["-x", "cloned_interfaces"])?;
                }
            }
            RcOp::Set(v, val) => {
                run(r, SYSRC, &[&format!("{v}={val}")])?;
            }
            RcOp::Unset(v) => {
                if meta.rc.get(v).is_some_and(Option::is_some) {
                    run(r, SYSRC, &["-x", v])?;
                }
            }
        }
    }
    let existed = meta.live_existed;
    if ch.destroy {
        if existed {
            run(r, IFCONFIG, &[iface, "destroy"])?;
        }
    } else if ch.create || (ch.sync && !existed) {
        // A new interface, or one that is configured but not up right now: bring it up from what
        // rc.conf will say after this change, as the boot would.
        run(r, IFCONFIG, &[iface, "create"])?;
        run(r, WG, &["setconf", iface, &conf_s])?;
        for (v6, a) in final_addrs(r, ch) {
            add_addr(r, iface, v6, &a)?;
        }
        if let Some(d) = final_rc(r, ch, &format!("ifconfig_{iface}_descr")) {
            run(r, IFCONFIG, &[iface, "description", &d])?;
        }
    } else if !existed {
        // Only settings change and the interface is not up: nothing live to do.
    } else {
        if ch.sync {
            run(r, WG, &["syncconf", iface, &conf_s])?;
        }
        if ch.readdress {
            for a in &meta.addrs {
                del_addr(r, iface, a)?;
            }
            for (v6, a) in wanted_addrs(ch) {
                add_addr(r, iface, v6, &a)?;
            }
        }
    }
    verify(r, ch, new_conf)
}

fn verify(r: &dyn Runner, ch: &Changes, new_conf: Option<&str>) -> Result<(), String> {
    let iface = ch.iface.as_str();
    if ch.destroy {
        return match r.run(IFCONFIG, &[iface]) {
            Ok(o) if o.code != 0 => Ok(()),
            _ => Err(format!("{iface} is still there after it was removed")),
        };
    }
    if let Some(text) = new_conf {
        let file = crate::wgconf::parse(text);
        let want: BTreeSet<String> = file.peers.iter().filter(|p| !p.disabled).map(|p| p.public_key.clone()).collect();
        let shown = run(r, WG, &["show", iface, "peers"])?;
        let have: BTreeSet<String> = shown.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        if want != have {
            return Err(format!("{iface} does not list the expected peers after the change"));
        }
    }
    if ch.create || (ch.readdress && live_addrs(r, iface).is_some()) {
        let have = live_addrs(r, iface).ok_or_else(|| format!("{iface} is not there after the change"))?;
        for (_, a) in wanted_addrs(ch) {
            let host = a.split('/').next().unwrap_or(&a);
            if !have.iter().any(|h| h.split('/').next() == Some(host)) {
                return Err(format!("{iface} does not carry {a} after the change"));
            }
        }
    }
    Ok(())
}

fn fill(file: &WgFile, r: &dyn Runner) -> Result<String, ChangeError> {
    let mut f = file.clone();
    crate::edit::fill_secrets(&mut f, || generate_key(r), || generate_psk(r)).map_err(|e| ChangeError::Invalid(format!("{e}; nothing was changed")))?;
    f.render().map_err(|e| ChangeError::Invalid(format!("{e}; nothing was changed")))
}

/// Apply one change: refuse if the config is not the one the preview was made from, back up,
/// write, run, verify; on any failure undo it all.
///
/// # Errors
/// A [`ChangeError`] saying which step failed and whether everything was restored.
#[allow(clippy::too_many_lines)]
pub fn apply(p: &Paths, r: &dyn Runner, ch: &Changes, expect_sha: &str) -> Result<Applied, ChangeError> {
    let _rc_lock = rc_lock(p)?;
    let iface = ch.iface.as_str();
    if !valid_iface(iface) {
        return Err(ChangeError::Invalid(format!("{iface:?} is not a WireGuard interface name")));
    }
    let conf = p.conf(iface);
    let old_conf = read_opt(&conf)?;
    let old_bytes = old_conf.clone().unwrap_or_default();
    if sha256_hex(&old_bytes) != expect_sha {
        return Err(ChangeError::Stale);
    }
    let start_if = p.start_if(iface);
    let old_start_if = read_opt(&start_if)?;
    let ours = old_start_if.as_ref().is_some_and(|b| String::from_utf8_lossy(b).lines().next() == Some(START_IF_MARK));
    if ch.start_if != StartIfOp::Keep && old_start_if.is_some() && !ours {
        return Err(ChangeError::Invalid(format!("{} exists and vbsd-vpn did not write it; nothing was changed", start_if.display())));
    }
    let new_conf = match &ch.config {
        ConfigOp::Write(f) => Some(fill(f, r)?),
        ConfigOp::Remove | ConfigOp::Keep => None,
    };

    let live = live_addrs(r, iface);
    let rc: BTreeMap<String, Option<String>> = rc_vars(ch).into_iter().map(|v| { let old = read_rc(r, &v); (v, old) }).collect();
    let meta = Meta { iface: iface.to_string(), had_conf: old_conf.is_some(), had_start_if: old_start_if.is_some(), rc, live_existed: live.is_some(), addrs: live.unwrap_or_default() };
    private_dir(&p.backup_dir).map_err(|e| io_err("cannot create", &p.backup_dir, &e))?;
    let dir = p.backup_dir.join(backup_name());
    private_dir(&dir).map_err(|e| io_err("cannot create", &dir, &e))?;
    if let Some(b) = &old_conf {
        write_private_file(&dir.join("conf"), &String::from_utf8_lossy(b)).map_err(|e| io_err("cannot write", &dir, &e))?;
    }
    if let Some(b) = &old_start_if {
        write_private_file(&dir.join("start_if"), &String::from_utf8_lossy(b)).map_err(|e| io_err("cannot write", &dir, &e))?;
    }
    let meta_text = serde_json::to_string_pretty(&meta).map_err(|e| ChangeError::Io(e.to_string()))?;
    write_private_file(&dir.join("meta.json"), &meta_text).map_err(|e| io_err("cannot write", &dir, &e))?;

    if let Err(detail) = steps(p, r, ch, new_conf.as_deref(), &meta) {
        let restored = restore_dir_locked(p, r, &dir).is_ok();
        return Err(ChangeError::Failed { detail, restored });
    }
    let new_sha = match &new_conf {
        Some(t) => sha256_hex(t.as_bytes()),
        None if ch.config == ConfigOp::Remove => sha256_hex(b""),
        None => sha256_hex(&old_bytes),
    };
    prune_backups(&p.backup_dir);
    Ok(Applied { backup: dir, new_sha })
}

/// Put back everything one backup holds: the config, `start_if`, the rc.conf values and the
/// interface (created or destroyed as it was, with its old addresses).
///
/// # Errors
/// [`ChangeError::Io`] naming what could not be put back; the rest was still tried.
pub fn restore_dir(p: &Paths, r: &dyn Runner, dir: &Path) -> Result<(), ChangeError> {
    let _rc_lock = rc_lock(p)?;
    restore_dir_locked(p, r, dir)
}

/// [`restore_dir`] for a caller that already holds the rc.conf lock (`apply`'s own undo).
fn restore_dir_locked(p: &Paths, r: &dyn Runner, dir: &Path) -> Result<(), ChangeError> {
    let meta_path = dir.join("meta.json");
    let text = std::fs::read_to_string(&meta_path).map_err(|e| io_err("cannot read", &meta_path, &e))?;
    let meta: Meta = serde_json::from_str(&text).map_err(|_| ChangeError::Io(format!("{} is not a vbsd-vpn backup", dir.display())))?;
    if !valid_iface(&meta.iface) {
        return Err(ChangeError::Io(format!("{} is not a vbsd-vpn backup", dir.display())));
    }
    let iface = meta.iface.as_str();
    let mut bad: Vec<String> = Vec::new();
    let conf = p.conf(iface);
    if meta.had_conf {
        match std::fs::read_to_string(dir.join("conf")) {
            Ok(t) => {
                if private_dir(&p.conf_dir).and_then(|()| write_private_file(&conf, &t)).is_err() {
                    bad.push("the config file".to_string());
                }
            }
            Err(_) => bad.push("the config file (backup unreadable)".to_string()),
        }
    } else if conf.exists() && std::fs::remove_file(&conf).is_err() {
        bad.push("removing the new config file".to_string());
    }
    let si = p.start_if(iface);
    if meta.had_start_if {
        match std::fs::read_to_string(dir.join("start_if")) {
            Ok(t) => {
                if write_start_if(&si, &t).is_err() {
                    bad.push("start_if".to_string());
                }
            }
            Err(_) => bad.push("start_if (backup unreadable)".to_string()),
        }
    } else if si.exists() && std::fs::remove_file(&si).is_err() {
        bad.push("removing the new start_if".to_string());
    }
    for (var, old) in &meta.rc {
        let done = match old {
            Some(v) => run(r, SYSRC, &[&format!("{var}={v}")]).is_ok(),
            None => read_rc(r, var).is_none() || run(r, SYSRC, &["-x", var]).is_ok(),
        };
        if !done {
            bad.push(format!("rc.conf {var}"));
        }
    }
    let now = live_addrs(r, iface);
    let conf_s = conf.display().to_string();
    if meta.live_existed {
        if now.is_none() && run(r, IFCONFIG, &[iface, "create"]).is_err() {
            bad.push("creating the interface".to_string());
        }
        if meta.had_conf {
            let how = if now.is_none() { "setconf" } else { "syncconf" };
            if run(r, WG, &[how, iface, &conf_s]).is_err() {
                bad.push("the interface's peers".to_string());
            }
        }
        let cur = live_addrs(r, iface).unwrap_or_default();
        for a in cur.iter().filter(|a| !meta.addrs.contains(a)) {
            if del_addr(r, iface, a).is_err() {
                bad.push(format!("removing {a}"));
            }
        }
        for a in meta.addrs.iter().filter(|a| !cur.contains(a)) {
            if add_addr(r, iface, is_v6(a), a).is_err() {
                bad.push(format!("restoring {a}"));
            }
        }
    } else if now.is_some() && run(r, IFCONFIG, &[iface, "destroy"]).is_err() {
        bad.push("removing the new interface".to_string());
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(ChangeError::Io(format!("could not put back: {}", bad.join(", "))))
    }
}

/// The newest backup folder, if any.
#[must_use]
pub fn latest_backup(p: &Paths) -> Option<PathBuf> {
    let mut found: Vec<String> = std::fs::read_dir(&p.backup_dir).ok()?.filter_map(Result::ok).filter(|e| e.path().join("meta.json").exists() || e.path().join("ts.json").exists()).map(|e| e.file_name().to_string_lossy().to_string()).collect();
    found.sort();
    found.last().map(|n| p.backup_dir.join(n))
}

/// Put the newest backup back.
///
/// # Errors
/// [`ChangeError::Io`] when there is no backup or something could not be put back.
pub fn restore_latest(p: &Paths, r: &dyn Runner) -> Result<(), ChangeError> {
    let Some(dir) = latest_backup(p) else { return Err(ChangeError::Io(format!("no backup in {}", p.backup_dir.display()))) };
    // A Tailscale change keeps its old settings in `ts.json`, a tunnel change in `meta.json`.
    if dir.join("ts.json").exists() {
        return crate::tsadmin::restore_ts_dir(p, r, &dir);
    }
    restore_dir(p, r, &dir)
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

    use crate::edit::{apply_edit, Edit, Live, StartIf, WgState};
    use crate::runner::RunOut;
    use crate::testutil::{temp_dir, FakeIface, FakeSystem};
    use crate::wgconf::parse_cidr;

    const K1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const K2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";

    struct Tree {
        p: Paths,
    }

    fn tree(tag: &str) -> Tree {
        let dir = temp_dir(tag);
        let p = Paths { rc_lock: dir.join("rc.lock"), conf_dir: dir.join("etc-vbsd-vpn"), start_if_dir: dir.join("etc"), backup_dir: dir.join("backups"), state_dir: dir.join("state") };
        std::fs::create_dir_all(&p.start_if_dir).unwrap();
        Tree { p }
    }

    fn c(s: &str) -> crate::wgconf::Cidr {
        parse_cidr(s).unwrap()
    }

    fn create_edit() -> Edit {
        Edit::AddInterface { iface: "wg9".into(), listen_port: 51899, v4: Some(c("10.77.0.1/24")), v6: Some(c("fd00:77::1/64")), role: Some("Road".into()) }
    }

    fn state_of(t: &Tree, sys: &FakeSystem) -> WgState {
        let conf = std::fs::read_to_string(t.p.conf("wg9")).ok();
        let si = std::fs::read_to_string(t.p.start_if("wg9")).ok();
        let start_if = match si {
            None => StartIf::Absent,
            Some(s) if s.lines().next() == Some(START_IF_MARK) => StartIf::Ours,
            Some(_) => StartIf::Foreign,
        };
        let rc = |v: &str| sys.rc(v);
        WgState::read("wg9", conf.as_deref(), rc("cloned_interfaces").is_some_and(|v| v.split_whitespace().any(|w| w == "wg9")), rc("ifconfig_wg9").as_deref(), rc("ifconfig_wg9_ipv6").as_deref(), rc("ifconfig_wg9_descr").as_deref(), start_if)
    }

    fn sha(t: &Tree) -> String {
        sha256_hex(&std::fs::read(t.p.conf("wg9")).unwrap_or_default())
    }

    fn do_edit(t: &Tree, sys: &FakeSystem, e: &Edit) -> Result<Applied, ChangeError> {
        let (ch, _) = apply_edit(&state_of(t, sys), &Live::default(), None, e).unwrap();
        apply(&t.p, sys, &ch, &sha(t))
    }

    fn add_peer(key: &str) -> Edit {
        Edit::AddPeer { iface: "wg9".into(), public_key: key.into(), label: Some("Phone".into()), allowed: vec![c("10.77.0.2/32")], endpoint: None, keepalive: Some(25), preshared: true }
    }

    fn created() -> (Tree, FakeSystem) {
        let t = tree("chg");
        let sys = FakeSystem::new();
        sys.set_rc("cloned_interfaces", "lo1");
        do_edit(&t, &sys, &create_edit()).unwrap();
        (t, sys)
    }

    #[test]
    fn sha256_hex_matches_the_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn a_new_interface_writes_files_sets_rc_creates_loads_and_verifies() {
        let t = tree("create");
        let sys = FakeSystem::new();
        sys.set_rc("cloned_interfaces", "lo1");
        let a = do_edit(&t, &sys, &create_edit()).unwrap();
        let conf = std::fs::read_to_string(t.p.conf("wg9")).unwrap();
        assert!(conf.contains("PrivateKey = priv") && conf.contains("ListenPort = 51899") && !conf.contains("(hidden)"), "{conf}");
        assert_eq!(a.new_sha, sha256_hex(conf.as_bytes()));
        assert_eq!(std::fs::metadata(t.p.conf("wg9")).unwrap().permissions().mode() & 0o777, 0o600);
        let si = std::fs::read_to_string(t.p.start_if("wg9")).unwrap();
        assert_eq!(si, format!("{START_IF_MARK}\n/usr/bin/wg setconf wg9 {}\n", t.p.conf("wg9").display()));
        assert_eq!(sys.rc("cloned_interfaces").as_deref(), Some("lo1 wg9"));
        assert_eq!(sys.rc("ifconfig_wg9").as_deref(), Some("inet 10.77.0.1/24"));
        assert_eq!(sys.rc("ifconfig_wg9_ipv6").as_deref(), Some("inet6 fd00:77::1/64"));
        assert_eq!(sys.rc("ifconfig_wg9_descr").as_deref(), Some("Road"));
        let i = sys.iface("wg9").unwrap();
        assert_eq!(i.addrs, vec!["10.77.0.1/24", "fd00:77::1/64"]);
        assert_eq!((i.port, i.description.as_deref()), (Some(51899), Some("Road")));
        let log = sys.log().join("\n");
        let (create, setconf) = (log.find("ifconfig wg9 create").unwrap(), log.find("wg setconf wg9").unwrap());
        assert!(create < setconf && setconf < log.find("ifconfig wg9 inet 10.77.0.1/24 up").unwrap(), "{log}");
        assert!(!log.contains("priv0"), "keys must not be passed as arguments: {log}");
    }

    #[test]
    fn a_stale_hash_changes_nothing_and_runs_nothing() {
        let t = tree("stale");
        let sys = FakeSystem::new();
        let (ch, _) = apply_edit(&WgState::empty("wg9"), &Live::default(), None, &create_edit()).unwrap();
        assert_eq!(apply(&t.p, &sys, &ch, "deadbeef"), Err(ChangeError::Stale));
        assert!(sys.log().is_empty() && !t.p.conf("wg9").exists() && !t.p.backup_dir.exists());
        // The hash of "no file" is the hash of empty text.
        assert!(apply(&t.p, &sys, &ch, &sha256_hex(b"")).is_ok());
    }

    #[test]
    fn a_peer_edit_uses_syncconf_only() {
        let (t, sys) = created();
        let before = sys.log().len();
        do_edit(&t, &sys, &add_peer(K1)).unwrap();
        let new: Vec<String> = sys.log().into_iter().skip(before).collect();
        let text = new.join("\n");
        assert!(text.contains("wg syncconf wg9") && !text.contains("create") && !text.contains("sysrc") && !text.contains("destroy"), "{text}");
        assert_eq!(sys.iface("wg9").unwrap().peers, vec![K1]);
        let conf = std::fs::read_to_string(t.p.conf("wg9")).unwrap();
        assert!(conf.contains("PresharedKey = psk") && conf.contains("# name: Phone"), "{conf}");
    }

    #[test]
    fn every_failing_step_of_a_create_puts_everything_back() {
        for step in ["wg setconf", "ifconfig wg9 create", "ifconfig wg9 inet 10.77.0.1/24", "ifconfig wg9 inet6", "ifconfig wg9 description", "sysrc ifconfig_wg9=", "sysrc cloned_interfaces+=", "sysrc ifconfig_wg9_descr="] {
            let t = tree("failc");
            let sys = FakeSystem::new();
            sys.set_rc("cloned_interfaces", "lo1");
            sys.fail_on(step);
            let e = do_edit(&t, &sys, &create_edit()).unwrap_err();
            assert!(matches!(e, ChangeError::Failed { restored: true, .. }), "{step}: {e:?}");
            assert!(!t.p.conf("wg9").exists() && !t.p.start_if("wg9").exists(), "{step}");
            assert_eq!(sys.rc("cloned_interfaces").as_deref(), Some("lo1"), "{step}");
            assert!(sys.rc("ifconfig_wg9").is_none() && sys.rc("ifconfig_wg9_ipv6").is_none() && sys.rc("ifconfig_wg9_descr").is_none(), "{step}");
            assert!(sys.iface("wg9").is_none(), "{step}: the interface must be gone");
        }
    }

    #[test]
    fn a_failing_syncconf_restores_the_old_config_and_peers() {
        let (t, sys) = created();
        do_edit(&t, &sys, &add_peer(K1)).unwrap();
        let before = std::fs::read(t.p.conf("wg9")).unwrap();
        sys.fail_on("wg syncconf");
        let e = do_edit(&t, &sys, &Edit::RemovePeer { iface: "wg9".into(), public_key: K1.into() }).unwrap_err();
        assert!(matches!(e, ChangeError::Failed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read(t.p.conf("wg9")).unwrap(), before);
        assert_eq!(sys.iface("wg9").unwrap().peers, vec![K1]);
    }

    #[test]
    fn a_failed_verification_is_undone_too() {
        let (t, sys) = created();
        sys.fail_on("wg show wg9 peers");
        let before = std::fs::read(t.p.conf("wg9")).unwrap();
        let e = do_edit(&t, &sys, &add_peer(K2)).unwrap_err();
        assert!(matches!(e, ChangeError::Failed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read(t.p.conf("wg9")).unwrap(), before);
        assert!(sys.iface("wg9").unwrap().peers.is_empty());
    }

    #[test]
    fn readdressing_moves_the_live_address_and_undoes_on_failure() {
        let (t, sys) = created();
        let e = Edit::SetAddress { iface: "wg9".into(), v4: Some(c("10.78.0.1/24")), v6: None };
        do_edit(&t, &sys, &e).unwrap();
        assert_eq!(sys.iface("wg9").unwrap().addrs, vec!["10.78.0.1/24"]);
        assert_eq!(sys.rc("ifconfig_wg9").as_deref(), Some("inet 10.78.0.1/24"));
        assert!(sys.rc("ifconfig_wg9_ipv6").is_none());
        let back = Edit::SetAddress { iface: "wg9".into(), v4: Some(c("10.77.0.1/24")), v6: Some(c("fd00:77::1/64")) };
        sys.fail_on("ifconfig wg9 inet6 fd00:77::1/64");
        let err = do_edit(&t, &sys, &back).unwrap_err();
        assert!(matches!(err, ChangeError::Failed { restored: true, .. }), "{err:?}");
        assert_eq!(sys.iface("wg9").unwrap().addrs, vec!["10.78.0.1/24"]);
        assert_eq!(sys.rc("ifconfig_wg9").as_deref(), Some("inet 10.78.0.1/24"));
        assert!(sys.rc("ifconfig_wg9_ipv6").is_none());
    }

    #[test]
    fn an_interface_that_is_configured_but_down_comes_up_with_its_address_when_a_peer_is_added() {
        let (t, sys) = created();
        sys.run(IFCONFIG, &["wg9", "destroy"]).unwrap();
        assert!(sys.iface("wg9").is_none());
        do_edit(&t, &sys, &add_peer(K1)).unwrap();
        let i = sys.iface("wg9").expect("brought up from its files");
        assert_eq!((i.peers, i.addrs, i.description.as_deref()), (vec![K1.to_string()], vec!["10.77.0.1/24".to_string(), "fd00:77::1/64".to_string()], Some("Road")));
    }

    #[test]
    fn changing_the_address_of_an_interface_that_is_down_changes_the_settings_only() {
        let (t, sys) = created();
        sys.run(IFCONFIG, &["wg9", "destroy"]).unwrap();
        do_edit(&t, &sys, &Edit::SetAddress { iface: "wg9".into(), v4: Some(c("10.78.0.1/24")), v6: None }).unwrap();
        assert!(sys.iface("wg9").is_none(), "nothing is brought up by an address change");
        assert_eq!(sys.rc("ifconfig_wg9").as_deref(), Some("inet 10.78.0.1/24"));
        assert!(sys.rc("ifconfig_wg9_ipv6").is_none());
    }

    #[test]
    fn a_foreign_start_if_refuses_the_whole_change() {
        let t = tree("foreign");
        std::fs::write(t.p.start_if("wg9"), "echo mine\n").unwrap();
        let sys = FakeSystem::new();
        let (ch, _) = apply_edit(&WgState::empty("wg9"), &Live::default(), None, &create_edit()).unwrap();
        let e = apply(&t.p, &sys, &ch, &sha256_hex(b"")).unwrap_err();
        assert!(matches!(&e, ChangeError::Invalid(m) if m.contains("did not write")), "{e:?}");
        assert!(sys.log().is_empty() && !t.p.conf("wg9").exists() && !t.p.backup_dir.exists());
        assert_eq!(std::fs::read_to_string(t.p.start_if("wg9")).unwrap(), "echo mine\n");
    }

    #[test]
    fn removing_an_interface_and_restoring_brings_it_back_whole() {
        let (t, sys) = created();
        do_edit(&t, &sys, &add_peer(K1)).unwrap();
        let conf = std::fs::read(t.p.conf("wg9")).unwrap();
        let si = std::fs::read(t.p.start_if("wg9")).unwrap();
        do_edit(&t, &sys, &Edit::RemoveInterface { iface: "wg9".into() }).unwrap();
        assert!(!t.p.conf("wg9").exists() && !t.p.start_if("wg9").exists() && sys.iface("wg9").is_none());
        assert_eq!(sys.rc("cloned_interfaces").as_deref(), Some("lo1"));
        assert!(sys.rc("ifconfig_wg9").is_none() && sys.rc("ifconfig_wg9_descr").is_none());
        restore_latest(&t.p, &sys).unwrap();
        assert_eq!(std::fs::read(t.p.conf("wg9")).unwrap(), conf);
        assert_eq!(std::fs::read(t.p.start_if("wg9")).unwrap(), si);
        assert_eq!(sys.rc("cloned_interfaces").as_deref(), Some("lo1 wg9"));
        assert_eq!(sys.rc("ifconfig_wg9").as_deref(), Some("inet 10.77.0.1/24"));
        let i = sys.iface("wg9").unwrap();
        assert_eq!((i.peers, i.addrs), (vec![K1.to_string()], vec!["10.77.0.1/24".to_string(), "fd00:77::1/64".to_string()]));
    }

    #[test]
    fn removing_the_only_cloned_interface_leaves_no_empty_variable() {
        let t = tree("only");
        let sys = FakeSystem::new();
        do_edit(&t, &sys, &create_edit()).unwrap();
        assert_eq!(sys.rc("cloned_interfaces").as_deref(), Some("wg9"));
        do_edit(&t, &sys, &Edit::RemoveInterface { iface: "wg9".into() }).unwrap();
        assert_eq!(sys.rc("cloned_interfaces"), None);
    }

    #[test]
    fn restore_latest_undoes_the_last_change_and_reports_what_it_could_not() {
        let (t, sys) = created();
        do_edit(&t, &sys, &add_peer(K1)).unwrap();
        restore_latest(&t.p, &sys).unwrap();
        assert!(sys.iface("wg9").unwrap().peers.is_empty());
        assert!(!std::fs::read_to_string(t.p.conf("wg9")).unwrap().contains(K1));
        sys.fail_on("wg syncconf");
        let e = restore_latest(&t.p, &sys).unwrap_err();
        assert!(e.to_string().contains("peers"), "{e}");
        assert!(restore_latest(&tree("none").p, &sys).is_err());
    }

    #[test]
    fn backups_are_private_and_hold_only_the_old_files() {
        let (t, sys) = created();
        let a = do_edit(&t, &sys, &add_peer(K1)).unwrap();
        assert_eq!(std::fs::metadata(&t.p.backup_dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&a.backup).unwrap().permissions().mode() & 0o777, 0o700);
        let mut names: Vec<String> = std::fs::read_dir(&a.backup).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        names.sort();
        assert_eq!(names, vec!["conf", "meta.json", "start_if"]);
        for n in &names {
            assert_eq!(std::fs::metadata(a.backup.join(n)).unwrap().permissions().mode() & 0o777, 0o600, "{n}");
        }
        let meta = std::fs::read_to_string(a.backup.join("meta.json")).unwrap();
        assert!(!meta.contains("priv") && !meta.contains("PrivateKey"), "no key in the meta file: {meta}");
    }

    struct Leaky<'a>(&'a FakeSystem);

    impl Runner for Leaky<'_> {
        fn run(&self, p: &str, a: &[&str]) -> io::Result<RunOut> {
            let mut o = self.0.run(p, a)?;
            if o.code != 0 {
                o.text.push_str(" PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=");
            }
            Ok(o)
        }

        fn run_stdin(&self, p: &str, a: &[&str], s: &str) -> io::Result<RunOut> {
            self.0.run_stdin(p, a, s)
        }
    }

    #[test]
    fn errors_never_carry_a_key_from_a_failing_program() {
        let t = tree("leak");
        let sys = FakeSystem::new();
        sys.fail_on("wg setconf");
        let leaky = Leaky(&sys);
        let (ch, _) = apply_edit(&WgState::empty("wg9"), &Live::default(), None, &create_edit()).unwrap();
        let e = apply(&t.p, &leaky, &ch, &sha256_hex(b"")).unwrap_err();
        let s = format!("{e} {e:?}");
        assert!(!s.contains("yAnz5") && !s.contains("priv0"), "{s}");
        assert!(s.contains("key hidden"));
    }

    #[test]
    fn a_failed_key_generation_changes_nothing() {
        let t = tree("nokey");
        let sys = FakeSystem::new();
        sys.fail_on("wg genkey");
        let (ch, _) = apply_edit(&WgState::empty("wg9"), &Live::default(), None, &create_edit()).unwrap();
        let e = apply(&t.p, &sys, &ch, &sha256_hex(b"")).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(_)), "{e:?}");
        assert!(!t.p.conf("wg9").exists() && !t.p.backup_dir.exists());
        assert!(sys.rc("cloned_interfaces").is_none());
    }

    #[test]
    fn a_hand_changed_config_is_refused_by_the_hash_guard() {
        let (t, sys) = created();
        let (ch, _) = apply_edit(&state_of(&t, &sys), &Live::default(), None, &add_peer(K1)).unwrap();
        let sha_then = sha(&t);
        let mut text = std::fs::read_to_string(t.p.conf("wg9")).unwrap();
        text.push_str("# a hand edit\n");
        std::fs::write(t.p.conf("wg9"), &text).unwrap();
        assert_eq!(apply(&t.p, &sys, &ch, &sha_then), Err(ChangeError::Stale));
        assert_eq!(std::fs::read_to_string(t.p.conf("wg9")).unwrap(), text);
    }

    #[test]
    fn an_interface_that_was_up_before_is_left_up_when_a_change_fails() {
        // A live interface without our files: a peer edit is refused earlier; here the undo of a
        // change on a managed interface must never destroy an interface that existed before.
        let (t, sys) = created();
        sys.fail_on("wg syncconf");
        let _ = do_edit(&t, &sys, &add_peer(K1)).unwrap_err();
        assert!(sys.iface("wg9").is_some());
        let other = FakeSystem::new();
        other.add_iface("wg9", FakeIface::default());
        let t2 = tree("exists");
        let (ch, _) = apply_edit(&WgState::empty("wg9"), &Live::default(), None, &create_edit()).unwrap();
        let e = apply(&t2.p, &other, &ch, &sha256_hex(b"")).unwrap_err();
        assert!(matches!(e, ChangeError::Failed { .. }), "{e:?}");
        assert!(other.iface("wg9").is_some(), "the pre-existing interface must stay");
    }

    #[test]
    fn the_default_rc_lock_is_the_one_shared_with_vbsd_net() {
        assert_eq!(Paths::freebsd_default().rc_lock, PathBuf::from("/var/db/vbsd-rcconf.lock"));
    }

    #[test]
    fn restoring_waits_while_another_tool_holds_the_rc_conf_lock_and_apply_does_not_deadlock_on_its_own_undo() {
        let dir = temp_dir("rc-lock");
        let p = Paths { rc_lock: dir.join("rc.lock"), conf_dir: dir.join("conf"), start_if_dir: dir.join("etc"), backup_dir: dir.join("backups"), state_dir: dir.join("state") };
        std::fs::create_dir_all(&dir).unwrap();
        let held = rc_lock(&p).unwrap();
        let p2 = p.clone();
        let worker = std::thread::spawn(move || {
            let sys = FakeSystem::new();
            let _ = restore_dir(&p2, &sys, &p2.backup_dir.join("nothing"));
            true
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!worker.is_finished(), "must wait for the other tool");
        drop(held);
        assert!(worker.join().unwrap());
        // The lock is free again afterwards (nothing kept it).
        drop(rc_lock(&p).unwrap());
    }
}
