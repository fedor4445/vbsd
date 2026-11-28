//! The rollback guard: after a change over the network, a separate process restores the old
//! `rc.conf` unless the person confirms in time.
//!
//! Confirming and restoring race for one decision file (`decision-<id>`, created exclusively):
//! whoever creates it first decides, so a confirmation in the last second and the guard waking up
//! can never both win.

use crate::change::{restore_latest, ChangeError, Paths, Runner};
use std::io::Write;
use std::path::PathBuf;

/// Where the helper is installed (the guard process is the helper's `guard-run` verb).
pub const HELPER: &str = "/usr/local/sbin/vbsd-net-admin";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    pub id: String,
    /// Unix time after which the guard restores.
    pub deadline: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardState {
    /// Waiting for the person to confirm.
    Active(Guard),
    /// The deadline passed long ago and nobody decided: the guard process died (for example the
    /// box restarted during the change).
    Stale(Guard),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmed {
    Kept,
    /// The guard had already restored the old config.
    TooLate,
    /// The guard tried to put the old config back and could not: rc.conf needs a look.
    RestoreFailed,
    /// No guard with that id is waiting (and none decided under it).
    NoGuard,
}

/// Seconds after the deadline when a guard that never decided counts as dead.
const GRACE: u64 = 30;

/// A guard id is the unix time it was started at: digits only, at most twelve.
fn check_id(id: &str) -> Result<(), ChangeError> {
    if !id.is_empty() && id.len() <= 12 && id.chars().all(|c| c.is_ascii_digit()) {
        Ok(())
    } else {
        Err(ChangeError::Invalid("a guard id is digits only".into()))
    }
}

fn pending_file(p: &Paths) -> PathBuf {
    p.state_dir.join("pending")
}

/// The file the guard process writes as its very first act: proof that it is running.
#[must_use]
pub fn armed_file(p: &Paths, id: &str) -> PathBuf {
    p.state_dir.join(format!("armed-{id}"))
}

fn decision_file(p: &Paths, id: &str) -> PathBuf {
    p.state_dir.join(format!("decision-{id}"))
}

fn io_err(what: &str, e: &std::io::Error) -> ChangeError {
    ChangeError::Io(format!("{what}: {e}"))
}

fn read_pending(p: &Paths) -> Option<Guard> {
    let text = std::fs::read_to_string(pending_file(p)).ok()?;
    let mut t = text.split_whitespace();
    let id = t.next()?.to_string();
    let deadline = t.next()?.parse().ok()?;
    check_id(&id).ok()?;
    Some(Guard { id, deadline })
}

/// The guard that is waiting, if any.
#[must_use]
pub fn pending(p: &Paths, now: u64) -> Option<GuardState> {
    let g = read_pending(p)?;
    if decision_file(p, &g.id).exists() {
        return None;
    }
    Some(if now > g.deadline + GRACE { GuardState::Stale(g) } else { GuardState::Active(g) })
}

/// What the helper's `show-guard` prints: `none`, `waiting ID SECONDS_LEFT`, or `overdue ID` (the
/// guard process never decided: check rc.conf, then `guard-clear`).
#[must_use]
pub fn describe(p: &Paths, now: u64) -> String {
    match pending(p, now) {
        None => "none".to_string(),
        Some(GuardState::Active(g)) => format!("waiting {} {}", g.id, g.deadline.saturating_sub(now)),
        Some(GuardState::Stale(g)) => format!("overdue {}", g.id),
    }
}

/// What a reader makes of [`describe`]'s text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Waiting { left: u64 },
    Overdue,
}

/// `None` for "no guard" and for anything that is not the helper's answer (an older helper).
#[must_use]
pub fn parse_view(text: &str) -> Option<View> {
    let mut t = text.split_whitespace();
    match (t.next()?, t.next(), t.next(), t.next()) {
        ("waiting", Some(id), Some(left), None) if check_id(id).is_ok() => Some(View::Waiting { left: left.parse().ok()? }),
        ("overdue", Some(id), None, None) if check_id(id).is_ok() => Some(View::Overdue),
        _ => None,
    }
}

/// Try to decide: true when this call created the decision, false when one already existed.
fn decide(p: &Paths, id: &str, what: &str) -> Result<bool, ChangeError> {
    match std::fs::OpenOptions::new().write(true).create_new(true).open(decision_file(p, id)) {
        Ok(mut f) => {
            f.write_all(what.as_bytes()).map_err(|e| io_err("cannot record the decision", &e))?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(io_err("cannot record the decision", &e)),
    }
}

/// Start the guard: record it and launch `vbsd-net-admin guard-run` detached with `daemon(8)`, so it
/// survives the loss of the ssh session that started it.
///
/// The change must not start unless the guard is really running: after launching it, wait (calling
/// `pause` between looks, at most thirty times) for its `armed` file, and give up if it never appears.
///
/// # Errors
/// [`ChangeError::Invalid`] when a guard is already waiting (or a dead one was left behind) or the
/// new one did not start.
pub fn start(p: &Paths, r: &dyn Runner, seconds: u64, now: u64, pause: &dyn Fn()) -> Result<Guard, ChangeError> {
    match pending(p, now) {
        Some(GuardState::Active(_)) => return Err(ChangeError::Invalid("a rollback guard is already waiting for a confirmation".into())),
        Some(GuardState::Stale(_)) => {
            return Err(ChangeError::Invalid("a previous rollback guard did not finish (the box may have restarted during a change): check rc.conf, then clear it with `vbsd-net-admin guard-clear`".into()))
        }
        None => {}
    }
    crate::change::private_dir(&p.state_dir).map_err(|e| io_err("cannot create the state folder", &e))?;
    let guard = Guard { id: now.to_string(), deadline: now + seconds };
    let _ = std::fs::remove_file(decision_file(p, &guard.id));
    let _ = std::fs::remove_file(armed_file(p, &guard.id));
    std::fs::write(pending_file(p), format!("{} {}\n", guard.id, guard.deadline)).map_err(|e| io_err("cannot record the guard", &e))?;
    // One pid file per guard: an older guard that is still winding down must not block a new one.
    let pid = p.state_dir.join(format!("guard-{}.pid", guard.id)).display().to_string();
    let secs = seconds.to_string();
    let out = r.run("/usr/sbin/daemon", &["-f", "-p", &pid, HELPER, "guard-run", &guard.id, &secs]).map_err(|e| ChangeError::Io(format!("cannot start the guard: {e}")))?;
    if out.code != 0 {
        cancel(p);
        return Err(ChangeError::Io(format!("cannot start the guard: {}", out.text)));
    }
    for _ in 0..30 {
        if armed_file(p, &guard.id).exists() {
            return Ok(guard);
        }
        pause();
    }
    if armed_file(p, &guard.id).exists() {
        return Ok(guard);
    }
    // A slow process may still arm itself later: the cancelled decision makes it do nothing.
    cancel(p);
    Err(ChangeError::Invalid("the rollback guard did not start, so nothing was changed".into()))
}

/// The person confirmed: keep the change.
///
/// # Errors
/// [`ChangeError::Invalid`] for a bad id, [`ChangeError::Io`] if the decision cannot be recorded.
pub fn confirm(p: &Paths, id: &str) -> Result<Confirmed, ChangeError> {
    check_id(id)?;
    // Only the waiting guard's own id can be confirmed: any other id must not disarm it.
    let mine = read_pending(p).is_some_and(|g| g.id == id);
    if mine && decide(p, id, "confirmed")? {
        let _ = std::fs::remove_file(pending_file(p));
        return Ok(Confirmed::Kept);
    }
    let Ok(said) = std::fs::read_to_string(decision_file(p, id)) else { return Ok(Confirmed::NoGuard) };
    Ok(if said == "confirmed" {
        Confirmed::Kept
    } else if said.starts_with("restore-failed") {
        Confirmed::RestoreFailed
    } else {
        Confirmed::TooLate
    })
}

/// The guard process: wait, then restore the old config unless the person confirmed.
pub fn run_guard(p: &Paths, r: &dyn Runner, id: &str, seconds: u64, sleep: &dyn Fn(u64)) {
    if check_id(id).is_err() {
        return;
    }
    // Proof of life first: the helper does not apply anything until this file exists.
    let _ = std::fs::create_dir_all(&p.state_dir);
    let _ = std::fs::write(armed_file(p, id), "");
    // Wait in one-second slices and leave as soon as the person has decided.
    for _ in 0..seconds {
        if decision_file(p, id).exists() {
            break;
        }
        sleep(1);
    }
    // Only a guard that still has its record may act: a cancelled or abandoned one must not
    // restore a backup that now belongs to some other change.
    let mine = read_pending(p).is_some_and(|g| g.id == id);
    if mine && decide(p, id, "restored").unwrap_or(false) {
        if let Err(e) = restore_latest(p, r) {
            let _ = std::fs::write(decision_file(p, id), format!("restore-failed: {e}"));
        }
    }
    if mine {
        let _ = std::fs::remove_file(pending_file(p));
    }
    let _ = std::fs::remove_file(armed_file(p, id));
}

/// Stand the waiting guard down: record a "cancelled" decision (so a guard process that is still
/// running, or only starting, does nothing) and remove its record.
pub fn cancel(p: &Paths) {
    if let Some(g) = read_pending(p) {
        let _ = decide(p, &g.id, "cancelled");
    }
    let _ = std::fs::remove_file(pending_file(p));
}

/// Remove a guard's record so a new one can start (also stands a live guard down).
///
/// # Errors
/// [`ChangeError::Io`] if the file cannot be removed.
pub fn clear(p: &Paths) -> Result<(), ChangeError> {
    cancel(p);
    match std::fs::remove_file(pending_file(p)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("cannot clear the guard", &e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::{apply, restore_latest, sha256_hex};
    use crate::edit::VarChange;
    use crate::testutil::{rc_tree, FakeRunner, RcTree};

    const RC: &str = "hostname=\"h1\"\nifconfig_em1=\"DHCP\"\n";
    const EM1_UP: &str = "em1: flags=8843<UP>\n\tinet 192.0.2.1 netmask 0xffffff00\n\tstatus: active\n";

    /// Pretend the detached guard process started: it writes its `armed` file.
    fn arm(t: &RcTree, now: u64) {
        std::fs::write(armed_file(&t.paths, &now.to_string()), "").unwrap();
    }

    fn begin(t: &RcTree, r: &FakeRunner, now: u64) -> Result<Guard, ChangeError> {
        start(&t.paths, r, 60, now, &|| arm(t, now))
    }

    /// A tree where one change was applied, so there is a backup for the guard to restore.
    fn changed(tag: &str) -> (RcTree, FakeRunner) {
        let t = rc_tree(tag, RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        let change = VarChange { name: "ifconfig_em1".into(), value: Some("inet 192.0.2.1/24".into()) };
        apply(&t.paths, &r, &[change], &sha256_hex(RC.as_bytes())).unwrap();
        r.clear();
        (t, r)
    }

    fn rc(t: &RcTree) -> String {
        std::fs::read_to_string(&t.rc).unwrap()
    }

    #[test]
    fn start_launches_the_guard_detached_and_records_it() {
        let (t, r) = changed("g-start");
        let g = begin(&t, &r, 1000).unwrap();
        assert_eq!(g.deadline, 1060);
        let calls = r.calls();
        let want = format!("daemon -f -p {}/guard-{}.pid {} guard-run {} 60", t.paths.state_dir.display(), g.id, HELPER, g.id);
        assert_eq!(calls, vec![want], "{calls:?}");
        assert_eq!(pending(&t.paths, 1010), Some(GuardState::Active(g)));
    }

    #[test]
    fn a_guard_that_never_arms_stops_the_change_before_it_starts() {
        let (t, r) = changed("g-noarm");
        let e = start(&t.paths, &r, 60, 1_794_749_707, &|| {}).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(ref m) if m.contains("did not start")), "{e:?}");
        assert_eq!(pending(&t.paths, 1_794_749_710), None, "nothing is left waiting");
    }

    #[test]
    fn start_waits_for_the_guard_to_arm_and_a_real_unix_time_id_works() {
        let (t, r) = changed("g-wait");
        let calls = std::cell::Cell::new(0);
        let now = 1_794_749_707;
        let g = start(&t.paths, &r, 60, now, &|| {
            calls.set(calls.get() + 1);
            if calls.get() == 3 {
                arm(&t, now);
            }
        })
        .unwrap();
        assert_eq!(g.id, "1794749707");
        assert_eq!(calls.get(), 3, "it polled until the file appeared");
    }

    #[test]
    fn the_guard_process_arms_itself_before_it_waits() {
        let (t, r) = changed("g-armfirst");
        let g = begin(&t, &r, 1000).unwrap();
        let _ = std::fs::remove_file(armed_file(&t.paths, &g.id));
        run_guard(&t.paths, &r, &g.id, 60, &|_| {
            assert!(armed_file(&t.paths, &g.id).exists(), "armed must exist before the wait starts");
        });
    }

    #[test]
    fn the_guard_process_leaves_as_soon_as_the_decision_is_made_and_cleans_up_its_armed_file() {
        let (t, r) = changed("g-early");
        let g = begin(&t, &r, 1000).unwrap();
        let slept = std::cell::Cell::new(0);
        run_guard(&t.paths, &r, &g.id, 60, &|s| {
            slept.set(slept.get() + s);
            if slept.get() == 3 {
                confirm(&t.paths, &g.id).unwrap();
            }
        });
        assert!(slept.get() <= 4, "it stopped waiting soon after the confirmation: {}", slept.get());
        assert!(!armed_file(&t.paths, &g.id).exists(), "the proof-of-life file is removed when the guard ends");
    }

    #[test]
    fn only_one_guard_at_a_time() {
        let (t, r) = changed("g-one");
        begin(&t, &r, 1000).unwrap();
        let e = begin(&t, &r, 1010).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(ref m) if m.contains("already")), "{e:?}");
    }

    #[test]
    fn guard_restores_when_not_confirmed() {
        let (t, r) = changed("g-restore");
        let g = begin(&t, &r, 1000).unwrap();
        r.clear();
        let slept = std::cell::Cell::new(0);
        run_guard(&t.paths, &r, &g.id, 60, &|s| slept.set(slept.get() + s));
        assert_eq!(slept.get(), 60, "it waited the whole window");
        assert_eq!(rc(&t), RC, "rc.conf is back as it was before the change");
        assert!(r.calls().contains(&"service netif restart em1".to_string()), "{:?}", r.calls());
        assert_eq!(pending(&t.paths, 2000), None, "the guard is done");
    }

    #[test]
    fn guard_does_nothing_when_confirmed() {
        let (t, r) = changed("g-confirmed");
        let g = begin(&t, &r, 1000).unwrap();
        assert_eq!(confirm(&t.paths, &g.id).unwrap(), Confirmed::Kept);
        let after_change = rc(&t);
        r.clear();
        run_guard(&t.paths, &r, &g.id, 60, &|_| {});
        assert_eq!(rc(&t), after_change);
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        assert_eq!(pending(&t.paths, 1010), None);
    }

    #[test]
    fn confirm_in_the_last_second_wins() {
        let (t, r) = changed("g-lastsecond");
        let g = begin(&t, &r, 1000).unwrap();
        let after_change = rc(&t);
        r.clear();
        // The confirmation arrives while the guard is waking up.
        run_guard(&t.paths, &r, &g.id, 60, &|_| {
            assert_eq!(confirm(&t.paths, &g.id).unwrap(), Confirmed::Kept);
        });
        assert_eq!(rc(&t), after_change, "the confirmed change stays");
        assert!(r.calls().is_empty());
    }

    #[test]
    fn confirm_after_the_guard_fired_says_too_late() {
        let (t, r) = changed("g-toolate");
        let g = begin(&t, &r, 1000).unwrap();
        run_guard(&t.paths, &r, &g.id, 60, &|_| {});
        assert_eq!(confirm(&t.paths, &g.id).unwrap(), Confirmed::TooLate);
        assert_eq!(rc(&t), RC, "and the old config stays restored");
    }

    #[test]
    fn a_stale_pending_file_from_a_dead_guard_is_reported_and_blocks_a_new_one_until_cleared() {
        let (t, r) = changed("g-stale");
        begin(&t, &r, 1000).unwrap();
        // The box restarted: the guard never ran. Much later:
        let state = pending(&t.paths, 100_000);
        assert!(matches!(state, Some(GuardState::Stale(_))), "{state:?}");
        let e = begin(&t, &r, 100_000).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(ref m) if m.contains("did not finish")), "{e:?}");
        clear(&t.paths).unwrap();
        assert_eq!(pending(&t.paths, 100_000), None);
        assert!(begin(&t, &r, 100_000).is_ok());
    }


    #[test]
    fn cancelling_stops_the_waiting_guard_from_restoring_later() {
        let (t, r) = changed("g-cancel");
        let g = begin(&t, &r, 1000).unwrap();
        r.clear();
        cancel(&t.paths);
        assert_eq!(pending(&t.paths, 1010), None, "nothing is waiting any more");
        let after = rc(&t);
        run_guard(&t.paths, &r, &g.id, 60, &|_| {});
        assert_eq!(rc(&t), after, "the cancelled guard must not touch rc.conf");
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        assert!(begin(&t, &r, 1100).is_ok(), "a new guard can start straight away");
    }

    #[test]
    fn a_guard_that_arms_after_start_gave_up_does_nothing() {
        let (t, r) = changed("g-late");
        let e = start(&t.paths, &r, 60, 1000, &|| {}).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(_)), "{e:?}");
        r.clear();
        let after = rc(&t);
        // The slow process finally starts.
        run_guard(&t.paths, &r, "1000", 60, &|_| {});
        assert_eq!(rc(&t), after);
        assert!(r.calls().is_empty(), "{:?}", r.calls());
    }

    #[test]
    fn a_guard_with_no_record_does_nothing_and_leaves_a_newer_guard_alone() {
        let (t, r) = changed("g-norecord");
        let newer = begin(&t, &r, 2000).unwrap();
        r.clear();
        let after = rc(&t);
        run_guard(&t.paths, &r, "1000", 60, &|_| {});
        assert_eq!(rc(&t), after);
        assert!(r.calls().is_empty());
        assert_eq!(pending(&t.paths, 2010), Some(GuardState::Active(newer)), "the newer guard's record stays");
    }

    #[test]
    fn a_failed_rollback_is_reported_not_called_restored() {
        let (t, r) = changed("g-failed");
        let g = begin(&t, &r, 1000).unwrap();
        // No backup to restore from: the restore itself fails.
        std::fs::remove_dir_all(&t.paths.backup_dir).unwrap();
        run_guard(&t.paths, &r, &g.id, 60, &|_| {});
        assert_eq!(confirm(&t.paths, &g.id).unwrap(), Confirmed::RestoreFailed);
    }

    #[test]
    fn a_failed_network_restart_during_rollback_is_reported() {
        let (t, r) = changed("g-failed-restart");
        let g = begin(&t, &r, 1000).unwrap();
        r.script("netif restart", &[1]);
        run_guard(&t.paths, &r, &g.id, 60, &|_| {});
        assert_eq!(confirm(&t.paths, &g.id).unwrap(), Confirmed::RestoreFailed);
    }

    #[test]
    fn confirming_an_id_that_is_not_the_waiting_guard_leaves_that_guard_alone() {
        let (t, r) = changed("g-wrongid");
        let g = begin(&t, &r, 1000).unwrap();
        assert_eq!(confirm(&t.paths, "1").unwrap(), Confirmed::NoGuard);
        assert_eq!(confirm(&t.paths, "9999999999").unwrap(), Confirmed::NoGuard);
        assert_eq!(pending(&t.paths, 1010), Some(GuardState::Active(g.clone())), "the real guard is still waiting");
        r.clear();
        run_guard(&t.paths, &r, &g.id, 60, &|_| {});
        assert_eq!(rc(&t), RC, "and it still restores when nobody confirms");
    }

    #[test]
    fn ids_must_be_digits() {
        let (t, _) = changed("g-ids");
        for bad in ["", "1;rm", "../x", "12 34"] {
            assert!(confirm(&t.paths, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn restore_latest_is_what_the_guard_uses() {
        let (t, r) = changed("g-same");
        restore_latest(&t.paths, &r).unwrap();
        assert_eq!(rc(&t), RC);
    }

    #[test]
    fn the_helper_says_whether_a_guard_is_waiting_and_a_reader_understands_it() {
        let (t, r) = changed("g-describe");
        assert_eq!(describe(&t.paths, 1000), "none");
        assert_eq!(parse_view("none\n"), None);
        let g = begin(&t, &r, 1000).unwrap();
        assert_eq!(describe(&t.paths, 1010), format!("waiting {} 50", g.id));
        assert_eq!(parse_view(&describe(&t.paths, 1010)), Some(View::Waiting { left: 50 }));
        assert_eq!(describe(&t.paths, 1060 + 31), format!("overdue {}", g.id));
        assert_eq!(parse_view("overdue 1000"), Some(View::Overdue));
        assert_eq!(parse_view("waiting x 5"), None);
        assert_eq!(parse_view("usage: vbsd-net-admin"), None);
    }
}
