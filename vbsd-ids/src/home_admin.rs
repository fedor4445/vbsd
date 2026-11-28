//! The privileged side of `HOME_NET`: set the list of home networks in `suricata.yaml` (after a backup and
//! a check by Suricata itself), and put the previous file back. Neither touches the running Suricata: the
//! address groups are read when it starts, so the change takes effect at the next restart.

use crate::admin::{copy_regular, io, log_line, new_backup_dir, plain_file, prune_backups, put, read_regular, say, Paths, Report, Runner};
use crate::capture_admin::check_yaml;
use crate::home;
use std::fs;
use std::path::PathBuf;

/// The file in a backup directory that says "this backup belongs to a HOME_NET change".
const MARK: &str = "home-net";

/// Set `HOME_NET` to `want`.
///
/// # Errors
/// A sentence: a bad entry, the file cannot be read or has no `HOME_NET`, or Suricata rejects the result.
pub fn apply_home(paths: &Paths, runner: &dyn Runner, want: &[String]) -> Result<Report, String> {
    let mut rep = Report::default();
    let _lock = crate::update::begin(paths, runner)?;
    let meta = plain_file(&paths.suricata_yaml)?;
    let old = read_regular(&paths.suricata_yaml).map_err(|e| io("cannot read suricata.yaml", e))?;
    let new = home::set(&old, want)?;
    if new == old {
        say(&mut rep, format!("HOME_NET is already {}; nothing changed", want.join(", ")));
        return Ok(rep);
    }
    check_yaml(paths, runner, &new, &meta)?;
    let (backup, stamp) = new_backup_dir(paths)?;
    copy_regular(&paths.suricata_yaml, backup.join("suricata.yaml")).map_err(|e| io("backup of suricata.yaml", e))?;
    fs::write(backup.join(MARK), "yaml\n").map_err(|e| io("backup marker", e))?;
    put(&paths.suricata_yaml, new.as_bytes(), &meta)?;
    // What this change wrote, so an undo can tell whether the file is still exactly that.
    fs::write(backup.join("suricata.yaml.after"), &new).map_err(|e| io("backup of the new file", e))?;
    prune_backups(&paths.backup_root);
    log_line(paths, runner, &format!("HOME_NET set to {} (backup {stamp})", want.join(", ")));
    say(&mut rep, format!("backup: {}", backup.display()));
    say(&mut rep, format!("HOME_NET in suricata.yaml is now {}", want.join(", ")));
    say(&mut rep, "Suricata keeps its current address groups until it is restarted");
    Ok(rep)
}

/// Put back the file the newest HOME_NET change replaced. Does not restart anything.
///
/// # Errors
/// A sentence: no HOME_NET change to go back to, or the file cannot be put back.
pub fn undo_home(paths: &Paths, runner: &dyn Runner) -> Result<Report, String> {
    let mut rep = Report::default();
    let _lock = crate::update::begin(paths, runner)?;
    let mut dirs: Vec<PathBuf> = fs::read_dir(&paths.backup_root)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.join(MARK).is_file()).collect())
        .unwrap_or_default();
    dirs.sort();
    let backup = dirs.pop().ok_or("there is no HOME_NET change to undo")?;
    let meta = plain_file(&paths.suricata_yaml)?;
    let current = read_regular(&paths.suricata_yaml).map_err(|e| io("cannot read suricata.yaml", e))?;
    let old = fs::read_to_string(backup.join("suricata.yaml")).map_err(|e| io("cannot read the backup", e))?;
    let after = fs::read_to_string(backup.join("suricata.yaml.after")).ok();
    // A copy of what is there now, whatever happens next: an undo never destroys a later change unseen.
    fs::write(backup.join("suricata.yaml.before-undo"), &current).map_err(|e| io("cannot save the current file", e))?;
    if after.as_deref() == Some(current.as_str()) {
        put(&paths.suricata_yaml, old.as_bytes(), &meta)?;
        say(&mut rep, "suricata.yaml is back as it was before the last HOME_NET change");
    } else {
        // The file was changed after the HOME_NET change (cards, a hand edit): put back only the HOME_NET line.
        let entries = home::read(&old).ok_or("the saved file has no HOME_NET line")?;
        let new = home::set(&current, &entries).map_err(|e| {
            format!(
                "suricata.yaml was changed after the HOME_NET change, so it is not put back whole, and putting back only the HOME_NET line failed too ({e}); nothing was changed. The file from before the change is {}",
                backup.join("suricata.yaml").display()
            )
        })?;
        check_yaml(paths, runner, &new, &meta)?;
        put(&paths.suricata_yaml, new.as_bytes(), &meta)?;
        say(&mut rep, "suricata.yaml had other changes since; only the HOME_NET line was put back and the rest was kept");
    }
    let _ = fs::rename(backup.join(MARK), backup.join(format!("{MARK}.undone")));
    log_line(paths, runner, &format!("HOME_NET change undone: suricata.yaml restored from {}", backup.display()));
    say(&mut rep, "Suricata keeps its current address groups until it is restarted");
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::Out;

    struct Fake {
        check: i32,
    }

    impl Runner for Fake {
        fn run(&self, prog: &str, _args: &[&str]) -> Result<Out, String> {
            let (code, err) = match prog {
                "/usr/bin/id" | "/usr/bin/logger" => (0, ""),
                "/bin/pgrep" | "/bin/ps" => (1, ""),
                "/usr/bin/timeout" => (self.check, if self.check == 0 { "" } else { "E: bad HOME_NET" }),
                other => panic!("unexpected program {other}"),
            };
            Ok(Out { code: Some(code), stdout: if prog == "/usr/bin/id" { "0\n".into() } else { String::new() }, stderr: err.into() })
        }
    }

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const YAML: &str = "vars:\n  address-groups:\n    HOME_NET: \"[192.168.0.0/16,10.0.0.0/8]\"\n    EXTERNAL_NET: \"!$HOME_NET\"\n";

    fn setup(tag: &str) -> (Tmp, Paths) {
        let d = std::env::temp_dir().join(format!("vbsd-ids-home-{}-{tag}", std::process::id()));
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
        (Tmp(d), p)
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn home_net_is_changed_checked_backed_up_and_undone() {
        let (_t, p) = setup("ok");
        let rep = apply_home(&p, &Fake { check: 0 }, &s(&["198.51.100.0/24"])).unwrap();
        assert!(rep.lines.iter().any(|l| l.contains("until it is restarted")), "{rep:?}");
        let now = fs::read_to_string(&p.suricata_yaml).unwrap();
        assert_eq!(now, YAML.replace("[192.168.0.0/16,10.0.0.0/8]", "198.51.100.0/24"));
        undo_home(&p, &Fake { check: 0 }).unwrap();
        assert_eq!(fs::read_to_string(&p.suricata_yaml).unwrap(), YAML);
        assert!(undo_home(&p, &Fake { check: 0 }).unwrap_err().contains("no HOME_NET change"), "undone only once");
        assert!(!p.lock.exists());
    }

    #[test]
    fn an_undo_keeps_later_changes_to_the_file_and_only_puts_back_the_home_net_line() {
        let (_t, p) = setup("later");
        apply_home(&p, &Fake { check: 0 }, &s(&["198.51.100.0/24"])).unwrap();
        // Something else changes the file afterwards (another screen, a hand edit).
        let edited = format!("{}pcap:\n  - interface: igb9\n", fs::read_to_string(&p.suricata_yaml).unwrap());
        fs::write(&p.suricata_yaml, &edited).unwrap();
        let rep = undo_home(&p, &Fake { check: 0 }).unwrap();
        assert!(rep.lines.iter().any(|l| l.contains("only the HOME_NET line")), "{rep:?}");
        let now = fs::read_to_string(&p.suricata_yaml).unwrap();
        assert!(now.contains("[192.168.0.0/16,10.0.0.0/8]") && now.contains("interface: igb9"), "{now}");
        // The file as it was just before the undo is kept, too.
        let b = fs::read_dir(&p.backup_root).unwrap().next().unwrap().unwrap().path();
        assert_eq!(fs::read_to_string(b.join("suricata.yaml.before-undo")).unwrap(), edited);
    }

    #[test]
    fn an_undo_that_cannot_restore_the_line_changes_nothing_and_says_where_the_old_file_is() {
        let (_t, p) = setup("cannot");
        apply_home(&p, &Fake { check: 0 }, &s(&["198.51.100.0/24"])).unwrap();
        // The HOME_NET line is gone from the current file.
        fs::write(&p.suricata_yaml, "vars:\n  address-groups:\n    EXTERNAL_NET: any\n").unwrap();
        let e = undo_home(&p, &Fake { check: 0 }).unwrap_err();
        assert!(e.contains("nothing was changed") && e.contains("suricata.yaml"), "{e}");
        assert_eq!(fs::read_to_string(&p.suricata_yaml).unwrap(), "vars:\n  address-groups:\n    EXTERNAL_NET: any\n");
    }

    #[test]
    fn suricata_rejecting_the_file_changes_nothing() {
        let (_t, p) = setup("bad");
        let e = apply_home(&p, &Fake { check: 1 }, &s(&["198.51.100.0/24"])).unwrap_err();
        assert!(e.contains("rejected") && e.contains("bad HOME_NET"), "{e}");
        assert_eq!(fs::read_to_string(&p.suricata_yaml).unwrap(), YAML);
        assert!(!p.suricata_yaml.with_extension("yaml.vbsd-ids-cand").exists());
    }

    #[test]
    fn bad_entries_and_no_change_are_refused_before_anything_is_written() {
        let (_t, p) = setup("refuse");
        assert!(apply_home(&p, &Fake { check: 0 }, &s(&["any"])).is_err());
        assert!(apply_home(&p, &Fake { check: 0 }, &[]).is_err());
        let rep = apply_home(&p, &Fake { check: 0 }, &s(&["192.168.0.0/16", "10.0.0.0/8"])).unwrap();
        assert!(rep.lines.iter().any(|l| l.contains("nothing changed")));
        assert!(!p.backup_root.exists() || fs::read_dir(&p.backup_root).unwrap().next().is_none());
    }
}
