//! The privileged side of choosing the capture cards: change the list (in `rc.conf` or in
//! `suricata.yaml`), put the previous list back, and start, stop or restart Suricata.
//!
//! A change of the list never touches the running Suricata: it only edits one native file, after a
//! backup and (for the yaml) a check by Suricata itself. The new list takes effect when Suricata is
//! started again, which is a separate verb the person confirms.

use crate::admin::{
    copy_regular, io, log_line, new_backup_dir, plain_file, prune_backups, put, read_regular, read_regular_bytes, say, suricata_running, Paths, Report, Runner,
};
use crate::capture::{self, Place};
use std::fs;
use std::path::{Path, PathBuf};

/// The file in a backup directory that says "this backup belongs to a capture change", and for which
/// place. `undo` only ever goes back to a backup that has it.
const MARK: &str = "capture-place";

fn words(cards: &[String]) -> String {
    cards.join(", ")
}

/// Change the list of capture cards.
///
/// # Errors
/// A sentence: bad names, the file cannot be read, Suricata rejects the new yaml, or the change did
/// not stick (then the backup is put back).
pub fn apply_capture(paths: &Paths, runner: &dyn Runner, place: &Place, want: &[String]) -> Result<Report, String> {
    let mut rep = Report::default();
    // Validate before anything is locked or read.
    capture::rc_value(want)?;
    let _lock = crate::update::begin(paths, runner)?;
    match place {
        Place::Yaml(section) => change_yaml(paths, runner, section, want, &mut rep)?,
        Place::Rc => change_rc(paths, runner, want, &mut rep)?,
    }
    Ok(rep)
}

fn change_yaml(paths: &Paths, runner: &dyn Runner, section: &str, want: &[String], rep: &mut Report) -> Result<(), String> {
    let meta = plain_file(&paths.suricata_yaml)?;
    let old = read_regular(&paths.suricata_yaml).map_err(|e| io("cannot read suricata.yaml", e))?;
    let new = capture::set_yaml(&old, section, want)?;
    if new == old {
        say(rep, format!("the {section} cards are already {}; nothing changed", words(want)));
        return Ok(());
    }
    check_yaml(paths, runner, &new, &meta)?;
    let (backup, stamp) = new_backup_dir(paths)?;
    copy_regular(&paths.suricata_yaml, backup.join("suricata.yaml")).map_err(|e| io("backup of suricata.yaml", e))?;
    fs::write(backup.join(MARK), "yaml\n").map_err(|e| io("backup marker", e))?;
    put(&paths.suricata_yaml, new.as_bytes(), &meta)?;
    fs::write(backup.join("suricata.yaml.after"), &new).map_err(|e| io("backup of the new file", e))?;
    prune_backups(&paths.backup_root);
    log_line(paths, runner, &format!("capture cards ({section}) set to {} (backup {stamp})", words(want)));
    say(rep, format!("backup: {}", backup.display()));
    say(rep, format!("the {section} capture cards in suricata.yaml are now {}", words(want)));
    say(rep, "Suricata keeps capturing on the old cards until it is restarted");
    Ok(())
}

/// Have Suricata itself check a candidate `suricata.yaml` before anything is replaced. The candidate sits
/// beside the real file so that its relative `include:` lines resolve.
///
/// # Errors
/// A sentence: the candidate could not be written, took too long, or was rejected (with Suricata's words).
pub(crate) fn check_yaml(paths: &Paths, runner: &dyn Runner, new: &str, meta: &fs::Metadata) -> Result<(), String> {
    let mut cand_name = paths.suricata_yaml.as_os_str().to_os_string();
    cand_name.push(".vbsd-ids-cand");
    let cand = PathBuf::from(cand_name);
    let _ = fs::remove_file(&cand);
    let checked = write_new(&cand, new.as_bytes(), meta).and_then(|()| {
        let c = cand.to_string_lossy().into_owned();
        runner.run("/usr/bin/timeout", &["300", &paths.suricata_bin, "-T", "-c", &c])
    });
    let _ = fs::remove_file(&cand);
    let o = checked?;
    if o.code == Some(124) {
        return Err("checking the new suricata.yaml took longer than 5 minutes; nothing was changed".into());
    }
    if o.code != Some(0) {
        let why: Vec<&str> = o.stdout.lines().chain(o.stderr.lines()).filter(|l| l.contains("rror") || l.contains("Critical") || l.trim_start().starts_with("E:")).take(3).collect();
        return Err(format!("Suricata rejected the new suricata.yaml: {}", why.join(" | ")));
    }
    Ok(())
}

/// `check_yaml` for a candidate that is already a file on disk (a profile's), checked where it lies.
///
/// # Errors
/// As `check_yaml`.
pub(crate) fn check_yaml_at(paths: &Paths, runner: &dyn Runner, cand: &Path) -> Result<(), String> {
    let c = cand.to_string_lossy().into_owned();
    let o = runner.run("/usr/bin/timeout", &["300", &paths.suricata_bin, "-T", "-c", &c])?;
    if o.code == Some(124) {
        return Err("checking the profile took longer than 5 minutes; nothing was changed".into());
    }
    if o.code != Some(0) {
        let why: Vec<&str> = o.stdout.lines().chain(o.stderr.lines()).filter(|l| l.contains("rror") || l.contains("Critical") || l.trim_start().starts_with("E:")).take(3).collect();
        return Err(format!("Suricata rejected the profile: {}", why.join(" | ")));
    }
    Ok(())
}

/// A new file, never through a link: O_EXCL, same mode as the file it is a candidate for.
fn write_new(path: &Path, data: &[u8], like: &fs::Metadata) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(like.permissions().mode() & 0o777)
        .open(path)
        .map_err(|e| io("cannot write the candidate", e))?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| io("cannot write the candidate", e))
}

fn change_rc(paths: &Paths, runner: &dyn Runner, want: &[String], rep: &mut Report) -> Result<(), String> {
    plain_file(&paths.rc_conf)?;
    let old = read_regular(&paths.rc_conf).map_err(|e| io("cannot read rc.conf", e))?;
    if capture::rc_interfaces(&old).as_deref() == Some(want) {
        say(rep, format!("suricata_interface is already {}; nothing changed", words(want)));
        return Ok(());
    }
    let value = capture::rc_value(want)?;
    let (backup, stamp) = new_backup_dir(paths)?;
    copy_regular(&paths.rc_conf, backup.join("rc.conf")).map_err(|e| io("backup of rc.conf", e))?;
    fs::write(backup.join(MARK), "rc\n").map_err(|e| io("backup marker", e))?;
    let rc = paths.rc_conf.to_string_lossy().into_owned();
    let assignment = format!("suricata_interface={value}");
    let o = runner.run(&paths.sysrc, &["-f", &rc, &assignment])?;
    let now = read_regular(&paths.rc_conf).unwrap_or_default();
    if o.code != Some(0) || capture::rc_interfaces(&now).as_deref() != Some(want) {
        let meta = plain_file(&paths.rc_conf)?;
        let restored = fs::read(backup.join("rc.conf")).map_err(|e| io("backup of rc.conf", e)).and_then(|b| put(&paths.rc_conf, &b, &meta));
        let tail = if restored.is_ok() { "rc.conf is as it was".to_string() } else { format!("restoring rc.conf failed: the backup is {}", backup.display()) };
        return Err(format!("sysrc did not set suricata_interface ({}); {tail}", o.stderr.trim()));
    }
    fs::write(backup.join("rc.conf.after"), &now).map_err(|e| io("backup of the new file", e))?;
    prune_backups(&paths.backup_root);
    log_line(paths, runner, &format!("capture cards (rc.conf) set to {} (backup {stamp})", words(want)));
    say(rep, format!("backup: {}", backup.display()));
    say(rep, format!("suricata_interface in rc.conf is now {}", words(want)));
    say(rep, "Suricata keeps capturing on the old cards until it is restarted");
    Ok(())
}

/// Put back the file the newest capture change replaced. Does not restart anything.
///
/// # Errors
/// A sentence: no capture change to go back to, or the file cannot be put back.
pub fn undo_capture(paths: &Paths, runner: &dyn Runner) -> Result<Report, String> {
    let mut rep = Report::default();
    let _lock = crate::update::begin(paths, runner)?;
    let mut dirs: Vec<PathBuf> = fs::read_dir(&paths.backup_root)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.join(MARK).is_file()).collect())
        .unwrap_or_default();
    dirs.sort();
    let backup = dirs.pop().ok_or("there is no capture change to undo")?;
    let kind = fs::read_to_string(backup.join(MARK)).map_err(|e| io("backup marker", e))?;
    let (file, target) = if kind.trim() == "rc" { ("rc.conf", &paths.rc_conf) } else { ("suricata.yaml", &paths.suricata_yaml) };
    let meta = plain_file(target)?;
    let data = fs::read(backup.join(file)).map_err(|e| io("cannot read the backup", e))?;
    // The file must still be what the card change wrote; otherwise putting the old one back would silently
    // throw away later changes (a HOME_NET change, a hand edit).
    let after = fs::read(backup.join(format!("{file}.after"))).ok();
    let current = read_regular_bytes(target).map_err(|e| io(&format!("cannot read {file}"), e))?;
    if after.as_deref() != Some(current.as_slice()) {
        return Err(format!(
            "{file} was changed after the last card change, so putting the old one back would lose those changes; nothing was changed. The file from before the card change is {}",
            backup.join(file).display()
        ));
    }
    put(target, &data, &meta)?;
    let _ = fs::rename(backup.join(MARK), backup.join(format!("{MARK}.undone")));
    log_line(paths, runner, &format!("capture change undone: {file} restored from {}", backup.display()));
    say(&mut rep, format!("{file} is back as it was before the last card change"));
    say(&mut rep, "Suricata keeps its current cards until it is restarted");
    Ok(rep)
}

/// The text Suricata's log gained since `before` bytes.
fn log_since(log: &Path, before: u64) -> String {
    let all = read_regular(log).unwrap_or_default();
    all.get(before as usize..).unwrap_or("").to_string()
}

/// Start, stop or restart Suricata through its own start script, and wait for the outcome: stopped,
/// or running **and** its own log saying "engine started" (the process exists for a long time before
/// that, while it loads the rules, and a bad card only shows up at the end).
///
/// # Errors
/// A sentence with the last lines of Suricata's own log when it did not come up.
pub fn service(paths: &Paths, runner: &dyn Runner, action: &str) -> Result<Report, String> {
    service_with(paths, runner, "suricata", &paths.suricata_log, &suricata_running, action)
}

/// `service` for any Suricata instance: the rc script's name, its log file and how to tell it is running.
///
/// # Errors
/// As `service`.
pub fn service_with(paths: &Paths, runner: &dyn Runner, svc: &str, log: &Path, is_running: &dyn Fn(&dyn Runner) -> bool, action: &str) -> Result<Report, String> {
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(format!("{action:?} is not start, stop or restart"));
    }
    let mut rep = Report::default();
    let _lock = crate::update::begin(paths, runner)?;
    let before = fs::metadata(log).map(|m| m.len()).unwrap_or(0);
    let o = runner.run(&paths.service, &[svc, action])?;
    let stopping = action == "stop";
    let mut waited = 0;
    let (running, ready) = loop {
        let running = is_running(runner);
        let ready = running && log_since(log, before).to_lowercase().contains("engine started");
        let finished = if stopping { !running } else { ready };
        // A process that went away again while starting is a failure now, not after the full wait.
        let died = !stopping && !running && waited >= 3;
        if finished || died || waited >= paths.start_wait_secs {
            break (running, ready);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
        waited += 1;
    };
    let ok = if stopping { !running } else { running };
    log_line(paths, runner, &format!("suricata {action}: {}", if ok { if stopping || ready { "ok" } else { "running, still loading" } } else { "FAILED" }));
    if ok {
        say(&mut rep, match action {
            "stop" => "Suricata is stopped".to_string(),
            _ if ready => if action == "start" { "Suricata is running" } else { "Suricata was restarted and is running" }.to_string(),
            _ => "Suricata is running but has not finished loading its rules yet; this can take a minute or more. Look at the log (7) to see when it says \"engine started\"".to_string(),
        });
        return Ok(rep);
    }
    let said: Vec<&str> = o.stdout.lines().chain(o.stderr.lines()).filter(|l| !l.trim().is_empty()).take(3).collect();
    let fresh = log_since(log, before);
    let log = if fresh.trim().is_empty() { read_regular(log).unwrap_or_default() } else { fresh };
    let tail: Vec<&str> = log.lines().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    Err(format!(
        "Suricata did not {} ({}); last lines of its log: {}. The previous card list can be put back with the undo key",
        if stopping { "stop" } else { "come up" },
        said.join(" | "),
        if tail.is_empty() { "none".to_string() } else { tail.join(" | ") }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::Out;
    use std::cell::RefCell;

    struct Fake {
        calls: RefCell<Vec<String>>,
        /// What `-T` returns.
        check: i32,
        /// Whether sysrc really edits the file (it does not in the "sysrc fails" test).
        sysrc_works: bool,
        running: RefCell<bool>,
        /// What a start or restart leaves behind.
        comes_up: bool,
        rc_path: PathBuf,
        /// Where the fake Suricata writes its log (next to rc.conf).
        log_path: PathBuf,
        /// A start also writes "engine started" (false: it is still loading).
        says_started: bool,
    }

    impl Fake {
        fn new(rc_path: &Path) -> Fake {
            Fake {
                calls: RefCell::new(vec![]),
                check: 0,
                sysrc_works: true,
                running: RefCell::new(true),
                comes_up: true,
                rc_path: rc_path.to_path_buf(),
                log_path: rc_path.with_file_name("suricata.log"),
                says_started: true,
            }
        }
    }

    fn out(code: i32, o: &str, e: &str) -> Result<Out, String> {
        Ok(Out { code: Some(code), stdout: o.into(), stderr: e.into() })
    }

    impl Runner for Fake {
        fn run(&self, prog: &str, args: &[&str]) -> Result<Out, String> {
            self.calls.borrow_mut().push(format!("{prog} {}", args.join(" ")));
            match prog {
                "/usr/bin/id" => out(0, "0\n", ""),
                "/bin/pgrep" if args[0] == "-f" => out(1, "", ""),
                "/bin/pgrep" => out(i32::from(!*self.running.borrow()), "", ""),
                "/bin/ps" => out(1, "", ""),
                "/usr/bin/logger" => out(0, "", ""),
                "/usr/bin/timeout" => out(self.check, "", if self.check == 0 { "" } else { "E: config: bad thing" }),
                "sysrc" => {
                    if self.sysrc_works {
                        let a = args[2];
                        let (k, v) = a.split_once('=').unwrap();
                        let text = fs::read_to_string(&self.rc_path).unwrap_or_default();
                        let mut lines: Vec<String> = text.lines().filter(|l| !l.starts_with(&format!("{k}="))).map(str::to_string).collect();
                        lines.push(format!("{k}=\"{v}\""));
                        fs::write(&self.rc_path, lines.join("\n") + "\n").unwrap();
                        out(0, "", "")
                    } else {
                        out(1, "", "sysrc: no")
                    }
                }
                "svc" => {
                    match args[1] {
                        "stop" => *self.running.borrow_mut() = false,
                        _ => {
                            *self.running.borrow_mut() = self.comes_up;
                            if self.comes_up && self.says_started {
                                use std::io::Write;
                                let mut f = fs::OpenOptions::new().create(true).append(true).open(&self.log_path).unwrap();
                                writeln!(f, "<Notice> -- all 4 packet processing threads, 2 management threads initialized, engine started.").unwrap();
                            }
                        }
                    }
                    out(0, "starting\n", "")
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

    const YAML: &str = "include: more.yaml\npcap:\n  - interface: igb0\n  - interface: default\n";

    fn setup(tag: &str) -> (Tmp, Paths) {
        let d = std::env::temp_dir().join(format!("vbsd-ids-cap-{}-{tag}", std::process::id()));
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
        fs::write(&p.suricata_yaml, YAML).unwrap();
        fs::write(&p.rc_conf, "suricata_enable=\"YES\"\nsuricata_interface=\"igb0\"\n").unwrap();
        (Tmp(d), p)
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn the_yaml_is_checked_by_suricata_then_replaced_after_a_backup_and_nothing_is_restarted() {
        let (_t, p) = setup("yaml");
        let f = Fake::new(&p.rc_conf);
        let rep = apply_capture(&p, &f, &Place::Yaml("pcap"), &s(&["igb0", "igb2.40"])).unwrap();
        assert!(fs::read_to_string(&p.suricata_yaml).unwrap().contains("  - interface: igb2.40\n  - interface: default"));
        let calls = f.calls.borrow().join("\n");
        assert!(calls.contains("/usr/bin/timeout 300 sur -T -c ") && calls.contains("suricata.yaml.vbsd-ids-cand"), "{calls}");
        assert!(!calls.contains("svc") && !calls.contains("sc "), "no restart, no reload: {calls}");
        assert!(rep.lines.iter().any(|l| l.contains("until it is restarted")), "{:?}", rep.lines);
        let backups: Vec<_> = fs::read_dir(&p.backup_root).unwrap().collect();
        assert_eq!(backups.len(), 1);
        let b = backups[0].as_ref().unwrap().path();
        assert_eq!(fs::read_to_string(b.join("suricata.yaml")).unwrap(), YAML);
        assert!(b.join(MARK).is_file());
        assert!(!Path::new(&format!("{}.vbsd-ids-cand", p.suricata_yaml.display())).exists(), "the candidate is removed");
    }

    #[test]
    fn a_yaml_suricata_rejects_is_never_installed() {
        let (_t, p) = setup("reject");
        let mut f = Fake::new(&p.rc_conf);
        f.check = 1;
        let e = apply_capture(&p, &f, &Place::Yaml("pcap"), &s(&["igb0", "igb9"])).unwrap_err();
        assert!(e.contains("Suricata rejected") && e.contains("bad thing"), "{e}");
        assert_eq!(fs::read_to_string(&p.suricata_yaml).unwrap(), YAML);
        assert!(!p.backup_root.exists() || fs::read_dir(&p.backup_root).unwrap().count() == 0, "no backup for a change that never happened");
        assert!(!Path::new(&format!("{}.vbsd-ids-cand", p.suricata_yaml.display())).exists());
    }

    #[test]
    fn the_same_list_changes_nothing_and_makes_no_backup() {
        let (_t, p) = setup("same");
        let f = Fake::new(&p.rc_conf);
        let rep = apply_capture(&p, &f, &Place::Yaml("pcap"), &s(&["igb0"])).unwrap();
        assert!(rep.lines[0].contains("nothing changed"));
        assert!(!f.calls.borrow().iter().any(|c| c.contains("timeout")));
        let rep = apply_capture(&p, &f, &Place::Rc, &s(&["igb0"])).unwrap();
        assert!(rep.lines[0].contains("nothing changed"));
        assert!(!p.backup_root.exists() || fs::read_dir(&p.backup_root).unwrap().count() == 0);
    }

    #[test]
    fn rc_conf_is_changed_through_sysrc_after_a_backup() {
        let (_t, p) = setup("rc");
        let f = Fake::new(&p.rc_conf);
        apply_capture(&p, &f, &Place::Rc, &s(&["igb0", "igb2.40"])).unwrap();
        let rc = fs::read_to_string(&p.rc_conf).unwrap();
        assert!(rc.contains("suricata_interface=\"igb0 igb2.40\"") && rc.contains("suricata_enable"), "{rc}");
        let calls = f.calls.borrow().join("\n");
        assert!(calls.contains("sysrc -f ") && calls.contains("suricata_interface=igb0 igb2.40"), "{calls}");
        let b = fs::read_dir(&p.backup_root).unwrap().next().unwrap().unwrap().path();
        assert!(fs::read_to_string(b.join("rc.conf")).unwrap().contains("suricata_interface=\"igb0\""));
    }

    #[test]
    fn a_sysrc_that_does_not_stick_puts_rc_conf_back() {
        let (_t, p) = setup("rcfail");
        let mut f = Fake::new(&p.rc_conf);
        f.sysrc_works = false;
        let before = fs::read_to_string(&p.rc_conf).unwrap();
        let e = apply_capture(&p, &f, &Place::Rc, &s(&["igb0", "igb2.40"])).unwrap_err();
        assert!(e.contains("sysrc did not set") && e.contains("rc.conf is as it was"), "{e}");
        assert_eq!(fs::read_to_string(&p.rc_conf).unwrap(), before);
    }

    #[test]
    fn bad_names_are_refused_before_anything_is_read_or_locked() {
        let (_t, p) = setup("bad");
        let f = Fake::new(&p.rc_conf);
        for bad in [s(&[]), s(&["a b"]), s(&["igb0", "igb0"]), s(&["default"]), s(&["x;y"])] {
            assert!(apply_capture(&p, &f, &Place::Yaml("pcap"), &bad).is_err(), "{bad:?}");
        }
        assert!(f.calls.borrow().is_empty(), "{:?}", f.calls.borrow());
    }

    #[test]
    fn undo_puts_back_the_file_of_the_newest_capture_change_and_only_once() {
        let (_t, p) = setup("undo");
        let f = Fake::new(&p.rc_conf);
        apply_capture(&p, &f, &Place::Yaml("pcap"), &s(&["igb0", "igb2.40"])).unwrap();
        assert_ne!(fs::read_to_string(&p.suricata_yaml).unwrap(), YAML);
        undo_capture(&p, &f).unwrap();
        assert_eq!(fs::read_to_string(&p.suricata_yaml).unwrap(), YAML);
        assert!(undo_capture(&p, &f).unwrap_err().contains("no capture change to undo"));
    }

    #[test]
    fn undo_refuses_when_the_file_was_changed_after_the_card_change() {
        let (_t, p) = setup("undo-later");
        let f = Fake::new(&p.rc_conf);
        apply_capture(&p, &f, &Place::Yaml("pcap"), &s(&["igb0", "igb2.40"])).unwrap();
        let edited = format!("{}# edited later\n", fs::read_to_string(&p.suricata_yaml).unwrap());
        fs::write(&p.suricata_yaml, &edited).unwrap();
        let e = undo_capture(&p, &f).unwrap_err();
        assert!(e.contains("changed after") && e.contains("nothing was changed"), "{e}");
        assert_eq!(fs::read_to_string(&p.suricata_yaml).unwrap(), edited, "the later change is still there");
    }

    #[test]
    fn undo_ignores_backups_of_other_changes() {
        let (_t, p) = setup("undo-other");
        let f = Fake::new(&p.rc_conf);
        fs::create_dir_all(p.backup_root.join("2099-01-01-9")).unwrap();
        fs::write(p.backup_root.join("2099-01-01-9/disable.conf"), "x").unwrap();
        assert!(undo_capture(&p, &f).unwrap_err().contains("no capture change"));
    }

    #[test]
    fn start_stop_and_restart_go_through_the_start_script_and_say_what_happened() {
        let (_t, p) = setup("svc");
        let f = Fake::new(&p.rc_conf);
        assert!(service(&p, &f, "stop").unwrap().lines[0].contains("stopped"));
        assert!(service(&p, &f, "start").unwrap().lines[0].contains("running"));
        assert!(service(&p, &f, "restart").unwrap().lines[0].contains("restarted"));
        let calls = f.calls.borrow().join("\n");
        assert!(calls.contains("svc suricata stop") && calls.contains("svc suricata start") && calls.contains("svc suricata restart"), "{calls}");
        assert!(service(&p, &f, "reload").is_err() && service(&p, &f, "onestart").is_err());
    }

    #[test]
    fn a_process_that_exists_but_has_not_said_engine_started_is_not_called_started() {
        let (_t, p) = setup("loading");
        let mut f = Fake::new(&p.rc_conf);
        f.says_started = false;
        let rep = service(&p, &f, "restart").unwrap();
        assert!(rep.lines[0].contains("has not finished loading"), "{:?}", rep.lines);
    }

    #[test]
    fn engine_started_lines_from_before_the_restart_do_not_count() {
        let (_t, p) = setup("oldlog");
        let mut f = Fake::new(&p.rc_conf);
        f.says_started = false;
        fs::write(&p.suricata_log, "<Notice> engine started.\n").unwrap();
        let rep = service(&p, &f, "start").unwrap();
        assert!(rep.lines[0].contains("has not finished loading"), "{:?}", rep.lines);
    }

    #[test]
    fn a_suricata_that_does_not_come_up_is_reported_with_its_log_and_the_undo_hint() {
        let (_t, p) = setup("down");
        let mut f = Fake::new(&p.rc_conf);
        f.comes_up = false;
        fs::write(&p.suricata_log, "a\nb\nE: pcap: no such device igb9\n").unwrap();
        let e = service(&p, &f, "restart").unwrap_err();
        assert!(e.contains("did not come up") && e.contains("no such device igb9") && e.contains("undo"), "{e}");
    }
}
