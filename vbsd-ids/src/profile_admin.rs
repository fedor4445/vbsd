//! The privileged side of profiles: write one (its yaml, its rc script, two `rc.conf` variables), remove it,
//! and start, stop or restart it. A profile is plain files; nothing here edits the stock `suricata.yaml`
//! or the stock instance's start script.

use crate::admin::{copy_regular, io, log_line, new_backup_dir, plain_file, prune_backups, read_regular, say, Paths, Report, Runner};
use crate::capture_admin::{check_yaml_at, service_with};
use crate::{home, profile};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn profile_dir(paths: &Paths, name: &str) -> PathBuf {
    paths.profiles_dir.join(name)
}
fn script(paths: &Paths, name: &str) -> PathBuf {
    paths.rc_dir.join(profile::service_name(name))
}
fn log_file(paths: &Paths, name: &str) -> PathBuf {
    paths.profile_log_root.join(name).join("suricata.log")
}

/// Whether a script at `path` is one this tool wrote.
fn is_ours(path: &Path) -> bool {
    read_regular(path).is_ok_and(|t| t.lines().nth(1).is_some_and(|l| l.starts_with(profile::SCRIPT_MARK)))
}

/// A file made new beside its place and renamed over it: never written through a link.
fn write_file(path: &Path, data: &str, mode: u32) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".vbsd-ids-new");
    let tmp = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).map_err(|e| io("cannot write a profile file", e))?;
    f.write_all(data.as_bytes()).and_then(|()| f.sync_all()).map_err(|e| io("cannot write a profile file", e))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| io("cannot set the mode of a profile file", e))?;
    fs::rename(&tmp, path).map_err(|e| io("cannot install a profile file", e))
}

fn existing(paths: &Paths) -> Vec<String> {
    fs::read_dir(&paths.profiles_dir)
        .map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.path().join("profile.yaml").is_file()).filter_map(|e| e.file_name().into_string().ok()).collect())
        .unwrap_or_default()
}

fn is_running(name: String) -> impl Fn(&dyn Runner) -> bool {
    move |r: &dyn Runner| r.run("/bin/pgrep", &["-f", &format!("profiles/{name}/profile.yaml")]).map(|o| o.code == Some(0)).unwrap_or(false)
}

/// What one call made, so that a failure takes back exactly that and nothing that was there before.
#[derive(Default)]
struct Made(Vec<PathBuf>);

impl Made {
    /// `create_dir_all` that remembers each directory it really created (mode 0755, owned by root).
    fn dirs(&mut self, path: &Path) -> Result<(), String> {
        let mut missing: Vec<&Path> = path.ancestors().take_while(|p| fs::symlink_metadata(p).is_err()).collect();
        missing.reverse();
        for d in missing {
            fs::create_dir(d).map_err(|e| io("cannot create a profile directory", e))?;
            self.0.push(d.to_path_buf());
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).map_err(|e| io("cannot set the mode of a profile directory", e))?;
        }
        Ok(())
    }

    /// A file made new (root's, mode 0644), remembered.
    fn file(&mut self, path: &Path, data: &str) -> Result<(), String> {
        write_file(path, data, 0o644)?;
        self.0.push(path.to_path_buf());
        Ok(())
    }

    fn made(&self, path: &Path) -> bool {
        self.0.iter().any(|p| p == path)
    }

    /// Remove what was made, last first; a directory only if it is empty by then.
    fn undo(self) {
        for p in self.0.iter().rev() {
            if fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) {
                let _ = fs::remove_dir(p);
            } else {
                let _ = fs::remove_file(p);
            }
        }
    }
}

/// Give a profile its own rule set: a copy of the stock rules and of the three lists that shape them
/// (disable.conf, enable.conf, threshold.config). Each piece is made only when it is not there, so a profile
/// keeps what it has and a half-made one is completed. The files are root's, readable by everyone: Suricata
/// only reads them, and nothing here is owned by the account Suricata runs as.
fn ensure_rule_files(paths: &Paths, name: &str, made: &mut Made) -> Result<(), String> {
    let p = paths.for_profile(name);
    if let Some(dir) = p.rules.parent() {
        made.dirs(dir)?;
    }
    if !p.rules.is_file() {
        plain_file(&paths.rules)?;
        let rules = read_regular(&paths.rules).map_err(|e| io("cannot read the stock rules", e))?;
        made.file(&p.rules, &rules)?;
    }
    for (stock, own) in [(&paths.disable_conf, &p.disable_conf), (&paths.enable_conf, &p.enable_conf), (&paths.threshold_conf, &p.threshold_conf)] {
        if own.is_file() {
            continue;
        }
        let text = read_regular(stock).unwrap_or_else(|_| "# vbsd-ids: nothing here yet\n".to_string());
        made.file(own, &text)?;
    }
    Ok(())
}

/// Give a profile its own `suricata-update` data directory: the enabled sources (with their keys, private as
/// they were) and the download cache, copied from the stock ones, so that a profile can switch sources on and
/// off without touching the stock instance and can rebuild its rules offline. Made once; later kept.
fn ensure_source_files(paths: &Paths, name: &str, made: &mut Made) -> Result<(), String> {
    let p = paths.for_profile(name);
    if p.data_dir.is_none() || p.sources_dir.is_dir() {
        return Ok(());
    }
    made.dirs(&p.sources_dir)?;
    made.dirs(&p.cache_dir)?;
    for (from, to) in [(&paths.sources_dir, &p.sources_dir), (&paths.cache_dir, &p.cache_dir)] {
        let Ok(rd) = fs::read_dir(from) else { continue };
        for e in rd.flatten() {
            let src = e.path();
            if !fs::symlink_metadata(&src).is_ok_and(|m| m.file_type().is_file()) {
                continue;
            }
            let dst = to.join(e.file_name());
            // `fs::copy` keeps the mode, so a source file with a key stays private.
            fs::copy(&src, &dst).map_err(|e| io("cannot copy a source file", e))?;
            made.0.push(dst);
        }
    }
    Ok(())
}

/// Open `name` inside the directory `dir` without following a link, making it when `create` is set.
fn open_child(dir: &std::os::fd::OwnedFd, name: &str, create: bool) -> Result<std::os::fd::OwnedFd, String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let c = std::ffi::CString::new(name).map_err(|_| "a name with a NUL byte".to_string())?;
    // SAFETY: plain system calls on a valid directory descriptor and a NUL-terminated name; the returned
    // descriptor is wrapped at once so it is closed.
    unsafe {
        if create && libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o755) != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(io(&format!("cannot create {name}"), e));
            }
        }
        let fd = libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(format!("{name} is a link or not a directory ({}); refusing to go through it", std::io::Error::last_os_error()));
        }
        Ok(std::os::fd::OwnedFd::from_raw_fd(fd))
    }
}

/// Make the profile's log directory and give it to the owner of the directory above the profile logs (the
/// account Suricata runs as). That directory belongs to Suricata's account, so every step opens without
/// following a link and the chown is made on the open descriptor: a link planted there is refused, and root never
/// changes the owner of anything but the directory it made.
fn make_log_dir(paths: &Paths, name: &str) -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let root = &paths.profile_log_root;
    let (Some(parent), Some(leaf)) = (root.parent(), root.file_name().and_then(|l| l.to_str())) else { return Err("bad profile log path".into()) };
    let c = std::ffi::CString::new(parent.as_os_str().as_bytes()).map_err(|_| "bad profile log path".to_string())?;
    // SAFETY: a plain open of a fixed path, wrapped at once.
    let top = unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io(&format!("cannot open {}", parent.display()), std::io::Error::last_os_error()));
        }
        std::os::fd::OwnedFd::from_raw_fd(fd)
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat on a valid descriptor into a zeroed struct.
    if unsafe { libc::fstat(top.as_raw_fd(), &mut st) } != 0 {
        return Err(io("cannot stat the log directory", std::io::Error::last_os_error()));
    }
    let profiles = open_child(&top, leaf, true)?;
    let logdir = open_child(&profiles, name, true)?;
    // SAFETY: fchown on the descriptor just opened (it names the directory itself, never a link).
    if unsafe { libc::fchown(logdir.as_raw_fd(), st.st_uid, st.st_gid) } != 0 {
        let e = std::io::Error::last_os_error();
        // Not being root (a test) and already owning it is fine.
        if e.kind() != std::io::ErrorKind::PermissionDenied {
            return Err(io("cannot give the log directory to Suricata's account", e));
        }
    }
    Ok(())
}

/// The cards already watched by something else: the stock instance and every other profile.
fn cards_taken(paths: &Paths, name: &str) -> Vec<(String, String)> {
    let rc = fs::read_to_string(&paths.rc_conf).unwrap_or_default();
    let yaml = fs::read_to_string(&paths.suricata_yaml).unwrap_or_default();
    let mut taken: Vec<(String, String)> = Vec::new();
    if let Ok((_, cards)) = crate::capture::detect(&rc, &yaml) {
        taken.extend(cards.into_iter().map(|c| (c, "the stock instance".to_string())));
    }
    for other in existing(paths).into_iter().filter(|o| o != name) {
        taken.extend(profile::cards_from_rc(&rc, &other).into_iter().map(|c| (c, format!("the profile {other}"))));
    }
    taken
}

/// The paths of one existing profile for the instance verbs of the helper.
///
/// # Errors
/// A sentence when the name is bad or there is no such profile with its rules.
pub fn instance_paths(paths: &Paths, name: &str) -> Result<Paths, String> {
    if !profile::valid_name(name) {
        return Err(format!("{name:?} is not a profile name"));
    }
    if !paths.profiles_dir.join(name).join("profile.yaml").is_file() {
        return Err(format!("there is no profile {name}"));
    }
    let p = paths.for_profile(name);
    if !p.rules.is_file() {
        return Err(format!("the profile {name} has no rules of its own; write it again to give it some"));
    }
    Ok(p)
}

/// Write (or rewrite) a profile.
///
/// # Errors
/// A sentence: a bad name, card or network, a card another instance already watches, a script that is not
/// ours, Suricata rejecting the file, or sysrc failing.
pub fn profile_write(paths: &Paths, runner: &dyn Runner, name: &str, cards: &[String], homenets: &[String]) -> Result<Report, String> {
    let mut rep = Report::default();
    if !profile::valid_name(name) {
        return Err(format!("{name:?} is not a profile name (a letter, then letters and digits, at most 16; not default)"));
    }
    let value = profile::interface_value(cards)?;
    if homenets.is_empty() || homenets.len() > home::MAX_ENTRIES || !homenets.iter().all(|h| home::valid_entry(h)) {
        return Err("the home networks must be 1 to 64 addresses or networks".into());
    }
    let _lock = crate::update::begin(paths, runner)?;
    let dir = profile_dir(paths, name);
    let sc = script(paths, name);
    let known = existing(paths);
    if !known.iter().any(|n| n == name) && known.len() >= profile::MAX_PROFILES {
        return Err(format!("there are already {} profiles; remove one first", profile::MAX_PROFILES));
    }
    if fs::symlink_metadata(&sc).is_ok() && !is_ours(&sc) {
        return Err(format!("{} exists and was not written by vbsd-ids; it is left alone", sc.display()));
    }
    // A card belongs to one instance: two would capture every packet twice (the screen checks this too).
    let taken = cards_taken(paths, name);
    if let Some((card, by)) = cards.iter().find_map(|c| taken.iter().find(|(t, _)| t == c).map(|(t, by)| (t.clone(), by.clone()))) {
        return Err(format!("{card} is already watched by {by}: a card belongs to one instance"));
    }
    // The log directory first: Suricata's own check wants it.
    make_log_dir(paths, name)?;
    let mut made = Made::default();
    let built = made.dirs(&dir).and_then(|()| ensure_rule_files(paths, name, &mut made)).and_then(|()| ensure_source_files(paths, name, &mut made));
    if let Err(e) = built {
        made.undo();
        return Err(e);
    }
    let rules_made = made.made(&paths.for_profile(name).rules);
    let yaml_path = dir.join("profile.yaml");
    let stock = read_regular(&paths.suricata_yaml).map_err(|e| io("cannot read the stock suricata.yaml", e))?;
    let new_yaml = match profile::vars_block(&stock, homenets) {
        Ok(v) => profile::profile_yaml(name, &v),
        Err(e) => {
            made.undo();
            return Err(e);
        }
    };
    // Suricata checks the candidate where it will live (its include: line is absolute).
    let cand = dir.join("profile.yaml.vbsd-ids-cand");
    let _ = fs::remove_file(&cand);
    write_file(&cand, &new_yaml, 0o644)?;
    let checked = check_yaml_at(paths, runner, &cand);
    let _ = fs::remove_file(&cand);
    if let Err(e) = checked {
        made.undo();
        return Err(e);
    }
    let old = read_regular(&yaml_path).ok();
    if old.is_some() {
        let (backup, _) = new_backup_dir(paths)?;
        fs::write(backup.join(format!("profile-{name}.yaml")), old.unwrap_or_default()).map_err(|e| io("backup of profile.yaml", e))?;
    }
    write_file(&yaml_path, &new_yaml, 0o644)?;
    fs::create_dir_all(&paths.rc_dir).map_err(|e| io("cannot create the rc.d directory", e))?;
    write_file(&sc, &profile::rc_script(name), 0o555)?;
    plain_file(&paths.rc_conf)?;
    let rc = paths.rc_conf.to_string_lossy().into_owned();
    for assignment in [format!("suricata_{name}_interface={value}"), format!("suricata_{name}_enable=YES")] {
        let o = runner.run(&paths.sysrc, &["-f", &rc, &assignment])?;
        if o.code != Some(0) {
            return Err(format!("sysrc did not set {assignment}: {}; the profile files are written, rc.conf is not", o.stderr.trim()));
        }
    }
    prune_backups(&paths.backup_root);
    log_line(paths, runner, &format!("profile {name} written: cards {value}, home {}", homenets.join(",")));
    say(&mut rep, format!("profile {name}: {}", yaml_path.display()));
    say(&mut rep, format!("rules of its own: {}{}", paths.for_profile(name).rules.display(), if rules_made { " (a copy of the stock rules)" } else { " (kept as they were)" }));
    say(&mut rep, format!("start script: {} (cards in suricata_{name}_interface in rc.conf)", sc.display()));
    say(&mut rep, "it is not started: start it with the start key");
    Ok(rep)
}

/// Remove a profile: stop it, delete its script and yaml, and its two rc.conf variables. Its logs stay. The
/// profile's own lists are saved in a backup first, and if that fails nothing is removed.
///
/// # Errors
/// A sentence: no such profile, a script that is not ours, the instance would not stop, or the backup failed.
pub fn profile_remove(paths: &Paths, runner: &dyn Runner, name: &str) -> Result<Report, String> {
    let mut rep = Report::default();
    if !profile::valid_name(name) {
        return Err(format!("{name:?} is not a profile name"));
    }
    let sc = script(paths, name);
    let dir = profile_dir(paths, name);
    if !dir.join("profile.yaml").is_file() && fs::symlink_metadata(&sc).is_err() {
        return Err(format!("there is no profile {name}"));
    }
    if fs::symlink_metadata(&sc).is_ok() && !is_ours(&sc) {
        return Err(format!("{} was not written by vbsd-ids; it is left alone", sc.display()));
    }
    // The helper lock first, so nothing else changes the profile while it is stopped and taken apart.
    let _lock = crate::update::begin(paths, runner)?;
    // The profile's own choices (what it switched off or on, its silences) are kept in a backup before anything goes.
    let own = paths.for_profile(name);
    if own.disable_conf.is_file() || own.enable_conf.is_file() || own.threshold_conf.is_file() {
        let (backup, _) = new_backup_dir(paths)?;
        for f in [&own.disable_conf, &own.enable_conf, &own.threshold_conf] {
            if f.is_file() {
                let to = backup.join(format!("profile-{name}-{}", f.file_name().unwrap_or_default().to_string_lossy()));
                copy_regular(f, to).map_err(|e| io("backup of the profile's lists (nothing was removed)", e))?;
            }
        }
        say(&mut rep, format!("the profile's lists are saved in {}", backup.display()));
    }
    let running = is_running(name.to_string());
    if running(runner) {
        service_with(paths, runner, &profile::service_name(name), &log_file(paths, name), &running, "stop")?;
    }
    let rc = paths.rc_conf.to_string_lossy().into_owned();
    for var in [format!("suricata_{name}_enable"), format!("suricata_{name}_interface")] {
        let _ = runner.run(&paths.sysrc, &["-f", &rc, "-x", &var]);
    }
    let _ = fs::remove_file(&sc);
    for f in ["profile.yaml", "disable.conf", "enable.conf", "threshold.config"] {
        let _ = fs::remove_file(dir.join(f));
    }
    let _ = fs::remove_dir_all(paths.profile_data_root.join(name));
    let left = fs::remove_dir(&dir).is_err() && dir.exists();
    prune_backups(&paths.backup_root);
    log_line(paths, runner, &format!("profile {name} removed"));
    say(&mut rep, format!("profile {name} removed (script, yaml, rules, lists and rc.conf lines); its logs are left in {}", paths.profile_log_root.join(name).display()));
    if left {
        say(&mut rep, format!("{} still holds files that are not the tool's and was left", dir.display()));
    }
    Ok(rep)
}

/// Start, stop or restart a profile through its own script.
///
/// # Errors
/// As `capture_admin::service`.
pub fn profile_service(paths: &Paths, runner: &dyn Runner, name: &str, action: &str) -> Result<Report, String> {
    if !profile::valid_name(name) {
        return Err(format!("{name:?} is not a profile name"));
    }
    if !is_ours(&script(paths, name)) {
        return Err(format!("there is no profile {name}"));
    }
    service_with(paths, runner, &profile::service_name(name), &log_file(paths, name), &is_running(name.to_string()), action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::Out;
    use std::cell::RefCell;

    struct Fake {
        calls: RefCell<Vec<String>>,
        check: i32,
        running: RefCell<bool>,
        log: PathBuf,
        rc: PathBuf,
    }

    fn out(code: i32, o: &str, e: &str) -> Result<Out, String> {
        Ok(Out { code: Some(code), stdout: o.into(), stderr: e.into() })
    }

    impl Runner for Fake {
        fn run(&self, prog: &str, args: &[&str]) -> Result<Out, String> {
            self.calls.borrow_mut().push(format!("{prog} {}", args.join(" ")));
            match prog {
                "/usr/bin/id" => out(0, "0\n", ""),
                "/bin/pgrep" if args[0] == "-f" && args[1].contains("profile.yaml") => out(i32::from(!*self.running.borrow()), "", ""),
                "/bin/pgrep" | "/bin/ps" => out(1, "", ""),
                "/usr/bin/logger" => out(0, "", ""),
                "/usr/bin/timeout" => out(self.check, "", if self.check == 0 { "" } else { "E: bad profile" }),
                "sysrc" => {
                    let mut text = fs::read_to_string(&self.rc).unwrap_or_default();
                    if args[2] == "-x" {
                        text = text.lines().filter(|l| !l.starts_with(&format!("{}=", args[3]))).map(|l| format!("{l}\n")).collect();
                    } else {
                        let (k, v) = args[2].split_once('=').unwrap();
                        text = text.lines().filter(|l| !l.starts_with(&format!("{k}="))).map(|l| format!("{l}\n")).collect::<String>() + &format!("{k}=\"{v}\"\n");
                    }
                    fs::write(&self.rc, text).unwrap();
                    out(0, "", "")
                }
                "svc" => {
                    if args[1] == "stop" {
                        *self.running.borrow_mut() = false;
                    } else {
                        *self.running.borrow_mut() = true;
                        use std::io::Write;
                        fs::create_dir_all(self.log.parent().unwrap()).unwrap();
                        let mut f = fs::OpenOptions::new().create(true).append(true).open(&self.log).unwrap();
                        writeln!(f, "<Notice> -- engine started.").unwrap();
                    }
                    out(0, "", "")
                }
                other => panic!("unexpected program {other}"),
            }
        }
    }

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup(tag: &str) -> (Tmp, Paths, Fake) {
        let d = std::env::temp_dir().join(format!("vbsd-ids-prof-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let p = Paths {
            disable_conf: d.join("disable.conf"),
            enable_conf: d.join("enable.conf"),
            threshold_conf: d.join("threshold.config"),
            suricata_yaml: d.join("suricata.yaml"),
            suricata_bin: "sur".into(),
            rules: d.join("suricata.rules"),
            build_dir: d.join("build"),
            backup_root: d.join("backups"),
            cache_dir: d.join("cache"),
            update_log: d.join("update.log"),
            suricata_log: d.join("suricata.log"),
            eve_dir: d.join("eve"),
            lock: d.join("lock"),
            log: d.join("log"),
            suricata_update: "su".into(),
            suricatasc: "sc".into(),
            sources_dir: d.join("sources"),
            rc_conf: d.join("rc.conf"),
            sysrc: "sysrc".into(),
            service: "svc".into(),
            require_root: false,
            reload_wait_secs: 0,
            start_wait_secs: 0,
            profiles_dir: d.join("profiles"),
            rc_dir: d.join("rc.d"),
            profile_log_root: d.join("profile-logs"),
            profile_data_root: d.join("profile-data"),
            instance: None,
            data_dir: None,
        };
        fs::write(&p.rc_conf, "hostname=\"r\"\n").unwrap();
        fs::write(&p.rules, "alert tcp any any -> any any (msg:\"ET SCAN a\"; sid:100; rev:1;)\n").unwrap();
        fs::write(&p.suricata_yaml, profile::TEST_STOCK).unwrap();
        fs::write(&p.disable_conf, "2200000\n").unwrap();
        fs::write(&p.threshold_conf, "suppress gen_id 1, sig_id 100, track by_src, ip 10.0.0.9\n").unwrap();
        let f = Fake { calls: RefCell::new(vec![]), check: 0, running: RefCell::new(false), log: p.profile_log_root.join("iot/suricata.log"), rc: p.rc_conf.clone() };
        (Tmp(d), p, f)
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn a_profile_is_written_as_plain_files_and_two_rc_conf_lines() {
        let (_t, p, f) = setup("write");
        profile_write(&p, &f, "iot", &s(&["igb2.30", "igb2.31"]), &s(&["198.51.100.0/24"])).unwrap();
        let y = fs::read_to_string(p.profiles_dir.join("iot/profile.yaml")).unwrap();
        assert_eq!(y, profile::profile_yaml("iot", &profile::vars_block(profile::TEST_STOCK, &s(&["198.51.100.0/24"])).unwrap()));
        let sc = p.rc_dir.join("suricata_iot");
        assert!(fs::read_to_string(&sc).unwrap().contains(profile::SCRIPT_MARK));
        assert_eq!(fs::metadata(&sc).unwrap().permissions().mode() & 0o777, 0o555);
        let rc = fs::read_to_string(&p.rc_conf).unwrap();
        assert!(rc.contains("suricata_iot_interface=\"igb2.30 igb2.31\"") && rc.contains("suricata_iot_enable=\"YES\"") && rc.contains("hostname"), "{rc}");
        assert!(!p.profiles_dir.join("iot/profile.yaml.vbsd-ids-cand").exists());
        assert!(f.calls.borrow().iter().any(|c| c.starts_with("/usr/bin/timeout 300 sur -T -c ") && c.contains("profile.yaml.vbsd-ids-cand")), "{:?}", f.calls);
        assert!(!p.lock.exists());
    }

    #[test]
    fn a_new_profile_gets_its_own_copy_of_the_rules_and_lists_and_keeps_them_when_rewritten() {
        let (_t, p, f) = setup("own");
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        let own = p.for_profile("iot");
        assert_eq!(fs::read_to_string(&own.rules).unwrap(), fs::read_to_string(&p.rules).unwrap());
        assert_eq!(fs::read_to_string(&own.disable_conf).unwrap(), "2200000\n");
        assert!(fs::read_to_string(&own.threshold_conf).unwrap().contains("suppress"));
        assert!(fs::read_to_string(&own.enable_conf).unwrap().starts_with('#'), "no stock enable.conf: an empty list is made");
        // The profile's own choices survive a rewrite (new cards) and do not touch the stock files.
        fs::write(&own.disable_conf, "2200000\n2200001\n").unwrap();
        profile_write(&p, &f, "iot", &s(&["igb2"]), &s(&["10.0.0.0/8"])).unwrap();
        assert_eq!(fs::read_to_string(&own.disable_conf).unwrap(), "2200000\n2200001\n");
        assert_eq!(fs::read_to_string(&p.disable_conf).unwrap(), "2200000\n");
    }

    #[test]
    fn a_new_profile_gets_its_own_sources_and_cache_and_keys_stay_private() {
        let (_t, p, f) = setup("src");
        fs::create_dir_all(&p.sources_dir).unwrap();
        fs::create_dir_all(&p.cache_dir).unwrap();
        fs::write(p.sources_dir.join("et-pro.yaml"), "params:\n  secret-code: ABCDEF\n").unwrap();
        fs::set_permissions(p.sources_dir.join("et-pro.yaml"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(p.cache_dir.join("index.yaml"), "sources: {}\n").unwrap();
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        let own = p.for_profile("iot");
        assert_eq!(own.su_base(), ["--data-dir".to_string(), own.data_dir.clone().unwrap().to_string_lossy().into_owned()]);
        assert!(fs::read_to_string(own.sources_dir.join("et-pro.yaml")).unwrap().contains("ABCDEF"));
        assert_eq!(fs::metadata(own.sources_dir.join("et-pro.yaml")).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(own.cache_dir.join("index.yaml").is_file());
        // A rewrite keeps the profile's own choice of sources.
        fs::remove_file(own.sources_dir.join("et-pro.yaml")).unwrap();
        profile_write(&p, &f, "iot", &s(&["igb2"]), &s(&["10.0.0.0/8"])).unwrap();
        assert!(!own.sources_dir.join("et-pro.yaml").exists());
        assert!(p.su_base().is_empty());
    }

    #[test]
    fn a_rejected_new_profile_leaves_no_rule_files_behind() {
        let (_t, p, f) = setup("rejected");
        let bad = Fake { check: 1, ..f };
        assert!(profile_write(&p, &bad, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).is_err());
        assert!(!p.profile_data_root.join("iot").exists() && !p.profiles_dir.join("iot/disable.conf").exists());
    }

    #[test]
    fn instance_paths_need_an_existing_profile_with_rules() {
        let (_t, p, f) = setup("inst");
        assert!(instance_paths(&p, "iot").unwrap_err().contains("no profile"));
        assert!(instance_paths(&p, "../x").is_err());
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        let ip = instance_paths(&p, "iot").unwrap();
        assert!(ip.instance.is_some() && ip.rules.ends_with("profile-data/iot/rules/suricata.rules"));
        fs::remove_file(&ip.rules).unwrap();
        assert!(instance_paths(&p, "iot").unwrap_err().contains("no rules of its own"));
    }

    #[test]
    fn removing_a_profile_saves_its_lists_first() {
        let (_t, p, f) = setup("save");
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        fs::write(p.for_profile("iot").disable_conf, "9999\n").unwrap();
        profile_remove(&p, &f, "iot").unwrap();
        assert!(!p.profile_data_root.join("iot").exists());
        let mut saved = false;
        for d in fs::read_dir(&p.backup_root).unwrap() {
            let f = d.unwrap().path().join("profile-iot-disable.conf");
            saved |= fs::read_to_string(f).is_ok_and(|t| t == "9999\n");
        }
        assert!(saved, "the profile's disable.conf is in a backup");
    }

    #[test]
    fn bad_input_and_a_failing_check_write_nothing() {
        let (_t, p, f) = setup("bad");
        for (n, c, h) in [("default", "igb1", "10.0.0.0/8"), ("My-Net", "igb1", "10.0.0.0/8"), ("iot", "a b", "10.0.0.0/8"), ("iot", "igb1", "any"), ("iot", "igb1", "10.0.0.0/99")] {
            assert!(profile_write(&p, &f, n, &s(&[c]), &s(&[h])).is_err(), "{n} {c} {h}");
        }
        assert!(profile_write(&p, &f, "iot", &[], &s(&["10.0.0.0/8"])).is_err());
        assert!(profile_write(&p, &f, "iot", &s(&["igb1"]), &[]).is_err());
        assert!(!p.rc_dir.join("suricata_iot").exists() && !p.profiles_dir.join("iot/profile.yaml").exists());
        let bad = Fake { check: 1, ..setup("bad2").2 };
        let e = profile_write(&p, &bad, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap_err();
        assert!(e.contains("rejected") && e.contains("bad profile"), "{e}");
        assert!(!p.rc_dir.join("suricata_iot").exists() && !p.profiles_dir.join("iot/profile.yaml").exists());
        assert!(!fs::read_to_string(&p.rc_conf).unwrap().contains("suricata_iot"));
    }

    #[test]
    fn a_script_that_is_not_ours_is_never_replaced_or_removed() {
        let (_t, p, f) = setup("foreign");
        fs::create_dir_all(&p.rc_dir).unwrap();
        fs::write(p.rc_dir.join("suricata_iot"), "#!/bin/sh\n# mine\n").unwrap();
        assert!(profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap_err().contains("not written by vbsd-ids"));
        assert!(profile_remove(&p, &f, "iot").unwrap_err().contains("not written by vbsd-ids"));
        assert_eq!(fs::read_to_string(p.rc_dir.join("suricata_iot")).unwrap(), "#!/bin/sh\n# mine\n");
    }

    #[test]
    fn start_waits_for_the_engine_and_remove_stops_then_cleans_up() {
        let (_t, p, f) = setup("life");
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        let r = profile_service(&p, &f, "iot", "start").unwrap();
        assert!(r.lines.iter().any(|l| l.contains("running")), "{r:?}");
        assert!(f.calls.borrow().iter().any(|c| c == "svc suricata_iot start"));
        profile_remove(&p, &f, "iot").unwrap();
        assert!(f.calls.borrow().iter().any(|c| c == "svc suricata_iot stop"), "a running profile is stopped first");
        assert!(!p.rc_dir.join("suricata_iot").exists() && !p.profiles_dir.join("iot").exists());
        assert!(!fs::read_to_string(&p.rc_conf).unwrap().contains("suricata_iot"));
        assert!(profile_service(&p, &f, "iot", "start").unwrap_err().contains("no profile"));
        assert!(profile_remove(&p, &f, "iot").unwrap_err().contains("no profile"));
    }

    #[test]
    fn a_link_planted_where_the_log_directory_goes_is_refused_and_nothing_is_chowned_through_it() {
        let (t, p, f) = setup("loglink");
        let elsewhere = t.0.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &p.profile_log_root).unwrap();
        let e = profile_write(&p, &f, "periodic", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap_err();
        assert!(e.contains("link") && e.contains("refusing"), "{e}");
        assert!(!elsewhere.join("periodic").exists(), "nothing was made through the link");
        // The same for the profile's own directory.
        fs::remove_file(&p.profile_log_root).unwrap();
        fs::create_dir_all(&p.profile_log_root).unwrap();
        std::os::unix::fs::symlink(&elsewhere, p.profile_log_root.join("iot")).unwrap();
        assert!(profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap_err().contains("link"));
        assert!(!p.profiles_dir.join("iot/profile.yaml").exists());
    }

    #[test]
    fn the_rule_files_are_roots_and_nothing_is_made_under_a_directory_suricatas_account_owns() {
        let (_t, p, f) = setup("owner");
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        let own = p.for_profile("iot");
        for file in [&own.rules, &own.disable_conf, &own.enable_conf, &own.threshold_conf] {
            assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o644, "{}", file.display());
        }
        assert!(crate::profile::DATA_ROOT.starts_with("/var/db/"), "the rules live under /var/db, not under /var/lib/suricata");
    }

    #[test]
    fn a_card_another_instance_watches_is_refused_by_the_helper_too() {
        let (_t, p, f) = setup("taken");
        fs::write(&p.rc_conf, "suricata_interface=\"igb0\"\n").unwrap();
        assert!(profile_write(&p, &f, "iot", &s(&["igb0"]), &s(&["10.0.0.0/8"])).unwrap_err().contains("stock instance"));
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        let e = profile_write(&p, &f, "guests", &s(&["igb1", "igb2"]), &s(&["10.0.0.0/8"])).unwrap_err();
        assert!(e.contains("igb1") && e.contains("profile iot"), "{e}");
        // A profile may be written again with its own cards.
        profile_write(&p, &f, "iot", &s(&["igb1", "igb3"]), &s(&["10.0.0.0/8"])).unwrap();
        assert!(!p.rc_dir.join("suricata_guests").exists());
    }

    #[test]
    fn a_half_made_profile_is_completed_and_a_failed_rewrite_never_deletes_what_was_there() {
        let (_t, p, f) = setup("half");
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        let own = p.for_profile("iot");
        // A list is missing (an earlier run stopped halfway): the next write makes just that one.
        fs::write(&own.disable_conf, "9999\n").unwrap();
        fs::remove_file(&own.threshold_conf).unwrap();
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        assert_eq!(fs::read_to_string(&own.disable_conf).unwrap(), "9999\n", "what was there is kept");
        assert!(own.threshold_conf.is_file(), "the missing list is made again");
        // An old profile without a rules file, but with its lists: a rewrite that Suricata rejects takes back
        // only what it made, so the lists survive.
        fs::remove_file(&own.rules).unwrap();
        fs::write(&own.enable_conf, "5\n").unwrap();
        let bad = Fake { check: 1, ..f };
        assert!(profile_write(&p, &bad, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).is_err());
        assert_eq!(fs::read_to_string(&own.disable_conf).unwrap(), "9999\n");
        assert_eq!(fs::read_to_string(&own.enable_conf).unwrap(), "5\n");
        assert!(!own.rules.exists(), "the rules file this call made is taken back");
    }

    #[test]
    fn a_failed_backup_stops_a_removal_before_anything_is_removed() {
        let (t, p, f) = setup("rmfail");
        profile_write(&p, &f, "iot", &s(&["igb1"]), &s(&["10.0.0.0/8"])).unwrap();
        // The backup root is a plain file, so no backup directory can be made.
        fs::remove_dir_all(&p.backup_root).ok();
        fs::write(&p.backup_root, "x").unwrap();
        let e = profile_remove(&p, &f, "iot").unwrap_err();
        assert!(e.contains("backup") || e.contains("directory"), "{e}");
        assert!(p.rc_dir.join("suricata_iot").exists() && p.profiles_dir.join("iot/profile.yaml").exists(), "nothing was removed");
        assert!(fs::read_to_string(&p.rc_conf).unwrap().contains("suricata_iot_enable"), "rc.conf still names the profile");
        drop(t);
    }

    #[test]
    fn the_number_of_profiles_is_limited() {
        let (_t, p, f) = setup("many");
        for i in 0..profile::MAX_PROFILES {
            profile_write(&p, &f, &format!("p{i}"), &s(&[&format!("igb{}", i + 1)]), &s(&["10.0.0.0/8"])).unwrap();
        }
        assert!(profile_write(&p, &f, "extra", &s(&["igb77"]), &s(&["10.0.0.0/8"])).is_err());
        profile_write(&p, &f, "p0", &s(&["igb88"]), &s(&["10.0.0.0/8"])).unwrap();
    }
}
