//! The rollback guard: after a change over the network, a separate process restores the old
//! settings unless the person confirms in time.
//!
//! Confirming and restoring race for one decision file (`decision-<id>`, created exclusively):
//! whoever creates it first decides, so a confirmation in the last second and the guard waking up
//! can never both win.

use crate::change::{private_dir, restore_latest, ChangeError, Paths};
use crate::runner::Runner;
use std::io::Write;
use std::path::PathBuf;

/// Where the helper is installed (the guard process is the helper's `guard-run` verb).
pub const HELPER: &str = "/usr/local/sbin/vbsd-vpn-admin";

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
    /// The guard had already restored the old settings.
    TooLate,
    /// The guard tried to put the old config back and could not: the tunnel needs a look.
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

/// Start the guard: record it and launch `vbsd-vpn-admin guard-run` detached with `daemon(8)`, so it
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
            return Err(ChangeError::Invalid("a previous rollback guard did not finish (the box may have restarted during a change): check the tunnel and its config, then clear it with `vbsd-vpn-admin guard-clear`".into()))
        }
        None => {}
    }
    private_dir(&p.state_dir).map_err(|e| io_err("cannot create the state folder", &e))?;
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

/// The guard process: wait, then restore the old settings unless the person confirmed.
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
    use crate::change::{apply, sha256_hex, Paths};
    use crate::edit::{apply_edit, Edit, Live, StartIf, WgState};
    use crate::testutil::{temp_dir, FakeRunner, FakeSystem};
    use crate::wgconf::parse_cidr;

    const K1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    struct T {
        p: Paths,
        sys: FakeSystem,
    }

    fn c(s: &str) -> crate::wgconf::Cidr {
        parse_cidr(s).unwrap()
    }

    fn state_of(t: &T) -> WgState {
        let conf = std::fs::read_to_string(t.p.conf("wg9")).ok();
        let si = if t.p.start_if("wg9").exists() { StartIf::Ours } else { StartIf::Absent };
        let rc = |v: &str| t.sys.rc(v);
        WgState::read("wg9", conf.as_deref(), rc("cloned_interfaces").is_some(), rc("ifconfig_wg9").as_deref(), rc("ifconfig_wg9_ipv6").as_deref(), rc("ifconfig_wg9_descr").as_deref(), si)
    }

    fn change(t: &T, e: &Edit) {
        let (ch, _) = apply_edit(&state_of(t), &Live::default(), None, e).unwrap();
        let sha = sha256_hex(&std::fs::read(t.p.conf("wg9")).unwrap_or_default());
        apply(&t.p, &t.sys, &ch, &sha).unwrap();
    }

    fn create() -> Edit {
        Edit::AddInterface { iface: "wg9".into(), listen_port: 51899, v4: Some(c("10.77.0.1/24")), v6: None, role: None }
    }

    fn add_peer() -> Edit {
        Edit::AddPeer { iface: "wg9".into(), public_key: K1.into(), label: None, allowed: vec![c("10.77.0.2/32")], endpoint: None, keepalive: None, preshared: false }
    }

    fn fresh(tag: &str) -> T {
        let dir = temp_dir(tag);
        let p = Paths { rc_lock: dir.join("rc.lock"), conf_dir: dir.join("conf"), start_if_dir: dir.join("etc"), backup_dir: dir.join("backups"), state_dir: dir.join("state") };
        std::fs::create_dir_all(&p.start_if_dir).unwrap();
        T { p, sys: FakeSystem::new() }
    }

    /// A tree with an interface set up, then one more change applied: the guard has that change to undo.
    fn changed(tag: &str) -> T {
        let t = fresh(tag);
        change(&t, &create());
        change(&t, &add_peer());
        t
    }

    fn peers(t: &T) -> Vec<String> {
        t.sys.iface("wg9").map(|i| i.peers).unwrap_or_default()
    }

    /// Pretend the detached guard process started: it writes its `armed` file.
    fn arm(t: &T, now: u64) {
        std::fs::write(armed_file(&t.p, &now.to_string()), "").unwrap();
    }

    fn begin(t: &T, r: &FakeRunner, now: u64) -> Result<Guard, ChangeError> {
        start(&t.p, r, 60, now, &|| arm(t, now))
    }

    #[test]
    fn start_launches_the_guard_detached_and_records_it() {
        let t = changed("g-start");
        let r = FakeRunner::new();
        let g = begin(&t, &r, 1000).unwrap();
        assert_eq!(g.deadline, 1060);
        let want = format!("daemon -f -p {}/guard-{}.pid {} guard-run {} 60", t.p.state_dir.display(), g.id, HELPER, g.id);
        assert_eq!(r.calls(), vec![want]);
        assert_eq!(pending(&t.p, 1010), Some(GuardState::Active(g)));
    }

    #[test]
    fn a_guard_that_never_arms_stops_the_change_before_it_starts() {
        let t = changed("g-noarm");
        let e = start(&t.p, &FakeRunner::new(), 60, 1_794_749_707, &|| {}).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(ref m) if m.contains("did not start")), "{e:?}");
        assert_eq!(pending(&t.p, 1_794_749_710), None, "nothing is left waiting");
    }

    #[test]
    fn start_waits_for_the_guard_to_arm_and_a_real_unix_time_id_works() {
        let t = changed("g-wait");
        let calls = std::cell::Cell::new(0);
        let now = 1_794_749_707;
        let g = start(&t.p, &FakeRunner::new(), 60, now, &|| {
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
        let t = changed("g-armfirst");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        let _ = std::fs::remove_file(armed_file(&t.p, &g.id));
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {
            assert!(armed_file(&t.p, &g.id).exists(), "armed must exist before the wait starts");
        });
    }

    #[test]
    fn the_guard_process_leaves_as_soon_as_the_decision_is_made_and_cleans_up_its_armed_file() {
        let t = changed("g-early");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        let slept = std::cell::Cell::new(0);
        run_guard(&t.p, &t.sys, &g.id, 60, &|s| {
            slept.set(slept.get() + s);
            if slept.get() == 3 {
                confirm(&t.p, &g.id).unwrap();
            }
        });
        assert!(slept.get() <= 4, "it stopped waiting soon after the confirmation: {}", slept.get());
        assert!(!armed_file(&t.p, &g.id).exists());
    }

    #[test]
    fn only_one_guard_at_a_time() {
        let t = changed("g-one");
        begin(&t, &FakeRunner::new(), 1000).unwrap();
        let e = begin(&t, &FakeRunner::new(), 1010).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(ref m) if m.contains("already")), "{e:?}");
    }

    #[test]
    fn guard_restores_when_not_confirmed() {
        let t = changed("g-restore");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        assert_eq!(peers(&t), vec![K1]);
        let slept = std::cell::Cell::new(0);
        run_guard(&t.p, &t.sys, &g.id, 60, &|s| slept.set(slept.get() + s));
        assert_eq!(slept.get(), 60, "it waited the whole window");
        assert!(peers(&t).is_empty(), "the peer added by the change is gone again");
        assert!(!std::fs::read_to_string(t.p.conf("wg9")).unwrap().contains(K1));
        assert_eq!(pending(&t.p, 2000), None, "the guard is done");
    }

    #[test]
    fn guard_does_nothing_when_confirmed() {
        let t = changed("g-confirmed");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        assert_eq!(confirm(&t.p, &g.id).unwrap(), Confirmed::Kept);
        let before = t.sys.log().len();
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        assert_eq!(peers(&t), vec![K1]);
        assert_eq!(t.sys.log().len(), before, "no command was run");
        assert_eq!(pending(&t.p, 1010), None);
    }

    #[test]
    fn confirm_in_the_last_second_wins() {
        let t = changed("g-lastsecond");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {
            assert_eq!(confirm(&t.p, &g.id).unwrap(), Confirmed::Kept);
        });
        assert_eq!(peers(&t), vec![K1], "the confirmed change stays");
    }

    #[test]
    fn confirm_after_the_guard_fired_says_too_late() {
        let t = changed("g-toolate");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        assert_eq!(confirm(&t.p, &g.id).unwrap(), Confirmed::TooLate);
        assert!(peers(&t).is_empty(), "and the old settings stay restored");
    }

    #[test]
    fn a_stale_pending_file_from_a_dead_guard_is_reported_and_blocks_a_new_one_until_cleared() {
        let t = changed("g-stale");
        begin(&t, &FakeRunner::new(), 1000).unwrap();
        let state = pending(&t.p, 100_000);
        assert!(matches!(state, Some(GuardState::Stale(_))), "{state:?}");
        let e = begin(&t, &FakeRunner::new(), 100_000).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(ref m) if m.contains("did not finish")), "{e:?}");
        clear(&t.p).unwrap();
        assert_eq!(pending(&t.p, 100_000), None);
        assert!(begin(&t, &FakeRunner::new(), 100_000).is_ok());
    }

    #[test]
    fn cancelling_stops_the_waiting_guard_from_restoring_later() {
        let t = changed("g-cancel");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        cancel(&t.p);
        assert_eq!(pending(&t.p, 1010), None);
        let before = t.sys.log().len();
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        assert_eq!(peers(&t), vec![K1], "the cancelled guard must not touch anything");
        assert_eq!(t.sys.log().len(), before);
        assert!(begin(&t, &FakeRunner::new(), 1100).is_ok(), "a new guard can start straight away");
    }

    #[test]
    fn a_guard_that_arms_after_start_gave_up_does_nothing() {
        let t = changed("g-late");
        let e = start(&t.p, &FakeRunner::new(), 60, 1000, &|| {}).unwrap_err();
        assert!(matches!(e, ChangeError::Invalid(_)), "{e:?}");
        let before = t.sys.log().len();
        run_guard(&t.p, &t.sys, "1000", 60, &|_| {});
        assert_eq!(peers(&t), vec![K1]);
        assert_eq!(t.sys.log().len(), before);
    }

    #[test]
    fn a_guard_with_no_record_does_nothing_and_leaves_a_newer_guard_alone() {
        let t = changed("g-norecord");
        let newer = begin(&t, &FakeRunner::new(), 2000).unwrap();
        let before = t.sys.log().len();
        run_guard(&t.p, &t.sys, "1000", 60, &|_| {});
        assert_eq!(peers(&t), vec![K1]);
        assert_eq!(t.sys.log().len(), before);
        assert_eq!(pending(&t.p, 2010), Some(GuardState::Active(newer)));
    }

    #[test]
    fn a_failed_rollback_is_reported_not_called_restored() {
        let t = changed("g-failed");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        std::fs::remove_dir_all(&t.p.backup_dir).unwrap();
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        assert_eq!(confirm(&t.p, &g.id).unwrap(), Confirmed::RestoreFailed);
    }

    #[test]
    fn a_failing_step_during_rollback_is_reported() {
        let t = changed("g-failed-step");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        t.sys.fail_on("wg syncconf");
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        assert_eq!(confirm(&t.p, &g.id).unwrap(), Confirmed::RestoreFailed);
    }

    #[test]
    fn confirming_an_id_that_is_not_the_waiting_guard_leaves_that_guard_alone() {
        let t = changed("g-wrongid");
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        assert_eq!(confirm(&t.p, "1").unwrap(), Confirmed::NoGuard);
        assert_eq!(confirm(&t.p, "9999999999").unwrap(), Confirmed::NoGuard);
        assert_eq!(pending(&t.p, 1010), Some(GuardState::Active(g.clone())));
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        assert!(peers(&t).is_empty(), "and it still restores when nobody confirms");
    }

    #[test]
    fn ids_must_be_digits() {
        let t = changed("g-ids");
        for bad in ["", "1;rm", "../x", "12 34", "1234567890123"] {
            assert!(confirm(&t.p, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_guard_removes_an_interface_the_change_created() {
        let t = fresh("g-created");
        change(&t, &create());
        assert!(t.sys.iface("wg9").is_some());
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        assert!(t.sys.iface("wg9").is_none(), "the interface the change made is destroyed");
        assert!(!t.p.conf("wg9").exists() && !t.p.start_if("wg9").exists());
        assert!(t.sys.rc("cloned_interfaces").is_none() && t.sys.rc("ifconfig_wg9").is_none());
    }

    #[test]
    fn the_guard_brings_back_an_interface_the_change_removed() {
        let t = changed("g-removed");
        change(&t, &Edit::RemoveInterface { iface: "wg9".into() });
        assert!(t.sys.iface("wg9").is_none());
        let g = begin(&t, &FakeRunner::new(), 1000).unwrap();
        run_guard(&t.p, &t.sys, &g.id, 60, &|_| {});
        let i = t.sys.iface("wg9").expect("the interface is back");
        assert_eq!((i.peers, i.addrs), (vec![K1.to_string()], vec!["10.77.0.1/24".to_string()]));
        assert!(t.p.conf("wg9").exists() && t.p.start_if("wg9").exists());
    }

    #[test]
    fn restore_latest_is_what_the_guard_uses() {
        let t = changed("g-same");
        restore_latest(&t.p, &t.sys).unwrap();
        assert!(peers(&t).is_empty());
    }

    #[test]
    fn the_guard_puts_back_a_tailscale_change_that_was_not_confirmed() {
        let t = fresh("g-ts");
        t.sys.ts_install(true, "Running");
        t.sys.ts_set_pref("shields-up", "false");
        let sha = crate::tsadmin::prefs_sha(&crate::tsadmin::prefs(&t.sys).unwrap());
        crate::tsadmin::apply(&t.p, &t.sys, &sha, &[crate::ts::TsEdit::SetShieldsUp { on: true }, crate::ts::TsEdit::Down]).unwrap();
        assert_eq!((t.sys.ts_pref("shields-up").as_str(), t.sys.ts_state().as_str()), ("true", "Stopped"));
        let g = start(&t.p, &t.sys, 30, 1000, &|| arm(&t, 1000))
        .unwrap();
        run_guard(&t.p, &t.sys, &g.id, 2, &|_| {});
        assert_eq!(t.sys.ts_pref("shields-up"), "false", "the old setting is back");
        assert_eq!(t.sys.ts_state(), "Running", "and so is the connection");
    }

    #[test]
    fn a_confirmed_tailscale_change_stays() {
        let t = fresh("g-tsok");
        t.sys.ts_install(true, "Running");
        let sha = crate::tsadmin::prefs_sha(&crate::tsadmin::prefs(&t.sys).unwrap());
        crate::tsadmin::apply(&t.p, &t.sys, &sha, &[crate::ts::TsEdit::SetShieldsUp { on: true }]).unwrap();
        let g = start(&t.p, &t.sys, 30, 1000, &|| arm(&t, 1000))
        .unwrap();
        assert_eq!(confirm(&t.p, &g.id).unwrap(), Confirmed::Kept);
        run_guard(&t.p, &t.sys, &g.id, 2, &|_| {});
        assert_eq!(t.sys.ts_pref("shields-up"), "true");
    }

    #[test]
    fn the_helper_says_whether_a_guard_is_waiting_and_a_reader_understands_it() {
        let t = changed("g-describe");
        let r = FakeRunner::new();
        assert_eq!(describe(&t.p, 1000), "none");
        assert_eq!(parse_view("none\n"), None);
        let g = begin(&t, &r, 1000).unwrap();
        assert_eq!(describe(&t.p, 1010), format!("waiting {} 50", g.id));
        assert_eq!(parse_view(&describe(&t.p, 1010)), Some(View::Waiting { left: 50 }));
        assert_eq!(describe(&t.p, 1060 + 31), format!("overdue {}", g.id));
        assert_eq!(parse_view("overdue 1000"), Some(View::Overdue));
        assert_eq!(parse_view("waiting x 5"), None);
        assert_eq!(parse_view("usage: vbsd-vpn-admin"), None);
    }
}
