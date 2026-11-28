//! The root helper's verbs. Each one validates its own arguments again, whatever sudoers allowed:
//! the person who can run them is not trusted with more than they do.

use crate::change::{apply, restore_latest, ChangeError, Paths, Runner};
use crate::edit::VarChange;
use crate::guard::{cancel, clear, confirm, pending, run_guard, start, Confirmed, GuardState};
use crate::nics;
use crate::sudoers;
use std::fmt;
use std::io::{Read, Write};

/// The most text `apply` reads from its input.
pub const MAX_INPUT: u64 = 64 * 1024;
/// The most any `show-*` verb prints.
pub const MAX_SHOW: u64 = 1024 * 1024;
/// The most variables one `apply` may change.
pub const MAX_CHANGES: usize = 64;
/// The guard window the helper accepts, in seconds.
/// The most jails `print-sudoers` lists.
pub const MAX_JAILS: usize = 16;
/// The guard window the helper accepts, in seconds.
pub const GUARD_SECONDS: std::ops::RangeInclusive<u64> = 10..=600;

pub const USAGE: &str = "usage: vbsd-net-admin apply SHA256 [--guard SECONDS] | confirm ID | restore | guard-clear | guard-run ID SECONDS | show-rcconf | show-rcconf-local | show-ifconfig | show-routes | show-hw | show-guard | show-arp-log | arp-log on|off | print-sudoers USER [JAIL...]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// The request itself is wrong (exit 2).
    Usage(String),
    /// The request was fine but could not be done (exit 1).
    Failed(String),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminError::Usage(m) | AdminError::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AdminError {}

impl From<ChangeError> for AdminError {
    fn from(e: ChangeError) -> Self {
        AdminError::Failed(e.to_string())
    }
}

fn usage() -> AdminError {
    AdminError::Usage(USAGE.to_string())
}

fn failed(m: impl Into<String>) -> AdminError {
    AdminError::Failed(m.into())
}

/// A SHA-256 as 64 lower-case hex digits.
fn check_sha(text: &str) -> Result<&str, AdminError> {
    if text.len() == 64 && text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        Ok(text)
    } else {
        Err(usage())
    }
}

/// A number of seconds: digits only, at most nine of them.
fn digits(text: &str) -> Result<u64, AdminError> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(usage());
    }
    text.parse().map_err(|_| usage())
}

/// A guard id (a unix time): digits only, at most twelve of them.
fn id_digits(text: &str) -> Result<u64, AdminError> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(usage());
    }
    text.parse().map_err(|_| usage())
}

fn read_changes(stdin: &mut dyn Read) -> Result<Vec<VarChange>, AdminError> {
    let mut text = String::new();
    stdin.take(MAX_INPUT + 1).read_to_string(&mut text).map_err(|e| failed(format!("cannot read the changes: {e}")))?;
    if text.len() as u64 > MAX_INPUT {
        return Err(failed("the list of changes is too long"));
    }
    let changes: Vec<VarChange> = serde_json::from_str(&text).map_err(|e| failed(format!("the changes are not a JSON list of {{\"name\", \"value\"}}: {e}")))?;
    if changes.is_empty() {
        return Err(failed("there is nothing to change"));
    }
    if changes.len() > MAX_CHANGES {
        return Err(failed(format!("at most {MAX_CHANGES} changes at a time")));
    }
    Ok(changes)
}

fn say(out: &mut dyn Write, text: &str) -> Result<(), AdminError> {
    out.write_all(text.as_bytes()).map_err(|e| failed(format!("cannot write the answer: {e}")))
}

/// Run one helper command. `clock` reads the current unix time, `sleep` waits some seconds (the guard's
/// wait) and `pause` waits a moment while the guard starts (all injected so the tests need neither a
/// clock nor a real wait).
///
/// # Errors
/// [`AdminError::Usage`] for a request that is wrong, [`AdminError::Failed`] for one that failed.
#[allow(clippy::too_many_arguments)]
pub fn run(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, p: &Paths, r: &dyn Runner, clock: &dyn Fn() -> u64, sleep: &dyn Fn(u64), pause: &dyn Fn()) -> Result<(), AdminError> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["apply", sha] => apply_verb(p, r, check_sha(sha)?, None, stdin, out, clock, pause),
        ["apply", sha, "--guard", secs] => {
            let secs = digits(secs)?;
            if !GUARD_SECONDS.contains(&secs) {
                return Err(usage());
            }
            apply_verb(p, r, check_sha(sha)?, Some(secs), stdin, out, clock, pause)
        }
        ["confirm", id] => {
            id_digits(id)?;
            match confirm(p, id)? {
                Confirmed::Kept => say(out, "ok kept\n"),
                Confirmed::TooLate => Err(failed("too late: the guard already put the old configuration back")),
                Confirmed::NoGuard => Err(failed("no rollback guard with that id is waiting")),
                Confirmed::RestoreFailed => Err(failed("the guard could not put the old configuration back: check /etc/rc.conf and the interfaces by hand")),
            }
        }
        ["restore"] => {
            // Undoing by hand: the waiting guard must not undo (or redo) anything afterwards. It is
            // stood down only once the restore worked: if that fails, the guard is still the net.
            restore_latest(p, r)?;
            cancel(p);
            say(out, "ok restored\n")
        }
        ["guard-clear"] => {
            clear(p)?;
            say(out, "ok\n")
        }
        ["guard-run", id, secs] => {
            id_digits(id)?;
            run_guard(p, r, id, digits(secs)?, sleep);
            Ok(())
        }
        ["show-rcconf"] => {
            let mut text = String::new();
            std::fs::File::open(&p.rc_conf).and_then(|f| f.take(MAX_SHOW).read_to_string(&mut text)).map_err(|e| failed(format!("cannot read {}: {e}", p.rc_conf.display())))?;
            // The hash the next `apply` checks is sent along (of the text with secrets hidden, never of
            // the real file: a plain hash would let a secret be guessed offline).
            let sha = crate::change::rc_guard_sha(text.as_bytes());
            let mut shown = hide_secrets(&text);
            if !shown.is_empty() && !shown.ends_with('\n') {
                shown.push('\n');
            }
            say(out, &format!("{shown}{SHA_MARK}{sha}\n"))
        }
        ["show-rcconf-local"] => {
            let path = std::path::PathBuf::from(format!("{}.local", p.rc_conf.display()));
            let mut text = String::new();
            match std::fs::File::open(&path) {
                Ok(f) => f.take(MAX_SHOW).read_to_string(&mut text).map_err(|e| failed(format!("cannot read {}: {e}", path.display())))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(failed(format!("cannot read {}: {e}", path.display()))),
            };
            say(out, &hide_secrets(&text))
        }
        ["show-ifconfig"] => show_command(r, out, "/sbin/ifconfig", &["-a", "-m"]),
        ["show-routes"] => show_command(r, out, "/usr/bin/netstat", &["-rn"]),
        ["show-hw"] => show_hw(r, out),
        ["show-guard"] => say(out, &format!("{}\n", crate::guard::describe(p, clock()))),
        ["show-arp-log"] => show_command(r, out, "/sbin/sysctl", &crate::arplog::NAMES),
        ["arp-log", state @ ("on" | "off")] => {
            crate::arplog::set(p, r, *state == "on")?;
            say(out, &format!("ok arp-log {state}\n"))
        }
        ["print-sudoers", user, jails @ ..] if jails.len() <= MAX_JAILS => {
            let jails: Vec<String> = jails.iter().map(|j| (*j).to_string()).collect();
            say(out, &sudoers::render(user, &jails).map_err(AdminError::Usage)?)
        }
        _ => Err(usage()),
    }
}

/// The line after the text of `show-rcconf` that carries the real file's hash.
pub const SHA_MARK: &str = "# vbsd-net-sha256 ";

/// The text with the value of every variable whose name says it holds a secret hidden: the helper
/// answers whoever may run it, and that is not the same as whoever may read the file.
#[must_use]
pub fn hide_secrets(text: &str) -> String {
    const WORDS: [&str; 7] = ["pass", "psk", "secret", "token", "key", "auth", "cred"];
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        let name = line.trim_start().split_once('=').map(|(n, _)| n.trim().to_ascii_lowercase());
        match name {
            Some(n) if !n.starts_with('#') && WORDS.iter().any(|w| n.contains(w)) => out.push_str(&format!("{}=\"(hidden)\"\n", line.split_once('=').map_or("", |(a, _)| a.trim_end()))),
            _ => out.push_str(line),
        }
    }
    out
}

/// Split the hash line off the text of `show-rcconf`: `(text, Some(hash))`, or the text unchanged
/// from an older helper that sends none.
#[must_use]
pub fn split_sha(text: &str) -> (&str, Option<&str>) {
    let body = text.trim_end_matches('\n');
    match body.rsplit_once('\n') {
        Some((rest, last)) if last.starts_with(SHA_MARK) => (&text[..=rest.len()], Some(last[SHA_MARK.len()..].trim())),
        None if body.starts_with(SHA_MARK) => ("", Some(body[SHA_MARK.len()..].trim())),
        _ => (text, None),
    }
}

/// After a failed apply the guard is stood down, unless the new file is still in place because
/// putting the old one back failed: then the guard is the only thing left that can restore it.
fn keeps_guard(e: &ChangeError) -> bool {
    matches!(e, ChangeError::WriteFailed { restored: false, .. } | ChangeError::RestartFailed { restored: false, .. } | ChangeError::VerifyFailed { restored: false, .. })
}

/// The network cards: for every name in `ifconfig -l` that has the shape of a card's, ask the driver
/// for its description and parent (`sysctl dev.<driver>.<unit>.%desc`). Only such names reach `sysctl`,
/// so nothing a caller wrote is ever passed on. A name with no description is not a card.
fn show_hw(r: &dyn Runner, out: &mut dyn Write) -> Result<(), AdminError> {
    let list = r.run("/sbin/ifconfig", &["-l"]).map_err(|e| failed(format!("cannot run ifconfig: {e}")))?;
    let mut text = String::new();
    for name in list.text.split_whitespace().filter(|n| nics::valid_name(n)).take(64) {
        let at = name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let (driver, unit) = name.split_at(at);
        let ask = |what: &str| r.run("/sbin/sysctl", &["-n", &format!("dev.{driver}.{unit}.{what}")]).ok().filter(|o| o.code == 0).map(|o| o.text.trim().to_string()).filter(|t| !t.is_empty());
        let Some(desc) = ask("%desc") else { continue };
        text.push_str(&nics::hw_line(name, &ask("%parent").unwrap_or_default(), &desc));
    }
    say(out, &text)
}

/// Print what a read-only system command says (capped), for the remote reads.
fn show_command(r: &dyn Runner, out: &mut dyn Write, program: &str, args: &[&str]) -> Result<(), AdminError> {
    let res = r.run(program, args).map_err(|e| failed(format!("cannot run {program}: {e}")))?;
    if res.code != 0 {
        return Err(failed(format!("{program} failed: {}", res.text.lines().next().unwrap_or(""))));
    }
    let text: String = res.text.chars().take(usize::try_from(MAX_SHOW).unwrap_or(usize::MAX)).collect();
    say(out, &format!("{}\n", text.trim_end()))
}

/// A change with no guard of its own must not be made while another change's guard is waiting: the
/// guard would put back the newest backup, which would then be this change's, not the one it watches.
fn refuse_while_guarded(p: &Paths, guard: Option<u64>, clock: &dyn Fn() -> u64) -> Result<(), AdminError> {
    if guard.is_none() && matches!(pending(p, clock()), Some(GuardState::Active(_))) {
        return Err(failed("a rollback guard is waiting for a confirmation: confirm it (or let it finish) before making another change"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_verb(p: &Paths, r: &dyn Runner, sha: &str, guard: Option<u64>, stdin: &mut dyn Read, out: &mut dyn Write, clock: &dyn Fn() -> u64, pause: &dyn Fn()) -> Result<(), AdminError> {
    refuse_while_guarded(p, guard, clock)?;
    let changes = read_changes(stdin)?;
    for c in &changes {
        crate::change::validate(c)?;
    }
    // The guard is armed before anything is restarted: the restart is what can cut the connection.
    let armed = match guard {
        Some(secs) => Some(start(p, r, secs, clock(), pause)?),
        None => None,
    };
    match apply(p, r, &changes, sha) {
        Ok(applied) => match armed {
            // The seconds left on the helper's own clock: the apply itself can take a while after the guard started.
            Some(g) => say(out, &format!("ok {} guard {} {} {}\n", applied.new_sha, g.id, g.deadline, g.deadline.saturating_sub(clock()))),
            None => say(out, &format!("ok {}\n", applied.new_sha)),
        },
        Err(e) => {
            if let Some(g) = armed {
                // Nothing (or nothing that stays) changed: the guard must not restore an older backup.
                if !keeps_guard(&e) {
                    let _ = confirm(p, &g.id);
                }
            }
            Err(e.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::sha256_hex;
    use crate::guard::{pending, GuardState};
    use crate::testutil::{rc_tree, FakeRunner, RcTree};

    const RC: &str = "hostname=\"h1\"\nzfs_enable=\"YES\"\nifconfig_em1=\"DHCP\"\n";
    const EM1_UP: &str = "em1: flags=8843<UP>\n\tinet 192.0.2.1 netmask 0xffffff00\n\tstatus: active\n";
    /// A real unix time: guard ids have ten digits.
    const NOW: u64 = 1_794_749_707;
    const ID: &str = "1794749707";
    const GOOD: &str = r#"[{"name":"ifconfig_em1","value":"inet 192.0.2.1/24"}]"#;

    fn go(t: &RcTree, r: &FakeRunner, args: &[&str], stdin: &str) -> (Result<(), AdminError>, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let slept = |_: u64| {};
        // The detached guard is not really started in these tests: pretend it armed itself.
        let pause = || {
            let _ = std::fs::create_dir_all(&t.paths.state_dir);
            let _ = std::fs::write(crate::guard::armed_file(&t.paths, &NOW.to_string()), "");
        };
        let res = run(&args, &mut stdin.as_bytes(), &mut out, &t.paths, r, &|| NOW, &slept, &pause);
        (res, String::from_utf8(out).unwrap())
    }

    fn sha(t: &RcTree) -> String {
        sha256_hex(&std::fs::read(&t.rc).unwrap())
    }

    fn setup(tag: &str) -> (RcTree, FakeRunner) {
        let t = rc_tree(tag, RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        (t, r)
    }

    #[test]
    fn helper_refuses_unknown_verbs_and_bad_arguments_before_doing_anything() {
        let (t, r) = setup("a-refuse");
        let good_sha = sha(&t);
        let upper = good_sha.to_uppercase();
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (vec![], ""),
            (vec!["frobnicate"], ""),
            (vec!["apply"], GOOD),
            (vec!["apply", "abc"], GOOD),
            (vec!["apply", &good_sha[..63]], GOOD),
            (vec!["apply", &upper], GOOD),
            (vec!["apply", &good_sha, "--guard"], GOOD),
            (vec!["apply", &good_sha, "--guard", "abc"], GOOD),
            (vec!["apply", &good_sha, "--guard", "5"], GOOD),
            (vec!["apply", &good_sha, "--guard", "9999"], GOOD),
            (vec!["apply", &good_sha, "--other", "60"], GOOD),
            (vec!["confirm", "1;rm"], ""),
            (vec!["confirm", ""], ""),
            (vec!["confirm", "1", "2"], ""),
            (vec!["restore", "now"], ""),
            (vec!["print-sudoers"], ""),
            (vec!["guard-run", "1"], ""),
        ];
        for (args, stdin) in cases {
            let (res, _) = go(&t, &r, &args, stdin);
            assert!(matches!(res, Err(AdminError::Usage(_))), "{args:?}: {res:?}");
        }
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
    }

    #[test]
    fn bad_input_text_is_refused_in_words_and_changes_nothing() {
        let (t, r) = setup("a-badin");
        let s = sha(&t);
        let bad = [
            "not json",
            "{}",
            r#"[{"name":"zfs_enable","value":"NO"}]"#,
            r#"[{"name":"ifconfig_em1","value":"inet 192.0.2.1/24\"; reboot; \""}]"#,
            r#"[{"name":"ifconfig_em1","value":"x\ny=z"}]"#,
            r#"[{"name":"ifconfig_em1","value":"inet 192.0.2.1/24","extra":1}]"#,
            "[]",
        ];
        for text in bad {
            let (res, _) = go(&t, &r, &["apply", &s], text);
            assert!(matches!(res, Err(AdminError::Failed(_) | AdminError::Usage(_))), "{text}: {res:?}");
        }
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
    }

    #[test]
    fn oversize_and_too_many_changes_are_refused() {
        let (t, r) = setup("a-big");
        let s = sha(&t);
        let huge = format!("[{}]", "x".repeat(70 * 1024));
        let (res, _) = go(&t, &r, &["apply", &s], &huge);
        assert!(res.is_err());
        let many = format!("[{}]", vec![r#"{"name":"gateway_enable","value":"YES"}"#; 65].join(","));
        let (res, _) = go(&t, &r, &["apply", &s], &many);
        assert!(res.is_err());
        assert!(r.calls().is_empty());
    }

    #[test]
    fn show_rcconf_hides_secrets_and_sends_the_real_hash() {
        let t = rc_tree("a-secrets", "hostname=\"h1\"\nwpa_psk=\"hunter2\"\nifconfig_em1=\"DHCP\"\n# vpn_key=\"x\"\n");
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        let (res, out) = go(&t, &r, &["show-rcconf"], "");
        res.unwrap();
        assert!(!out.contains("hunter2") && out.contains("wpa_psk=\"(hidden)\"") && out.contains("ifconfig_em1=\"DHCP\""), "{out}");
        let (body, sent) = split_sha(&out);
        let guard = crate::change::rc_guard_sha(&std::fs::read(&t.rc).unwrap());
        assert_eq!(sent, Some(guard.as_str()));
        assert_ne!(guard, sha(&t), "not the plain hash of the secret-bearing file");
        // An apply made from that hash is accepted.
        go(&t, &r, &["apply", &guard], GOOD).0.unwrap();
        assert!(body.ends_with("# vpn_key=\"x\"\n") && !body.contains(SHA_MARK));
        // The hash is of the text with the secret hidden: two different secrets give the same hash.
        std::fs::write(&t.rc, "hostname=\"h1\"\nwpa_psk=\"other\"\nifconfig_em1=\"DHCP\"\n# vpn_key=\"x\"\n").unwrap();
        assert_eq!(split_sha(&go(&t, &r, &["show-rcconf"], "").1).1, sent);
        assert_eq!(split_sha("a=\"b\"\n"), ("a=\"b\"\n", None), "an older helper sends no hash");
    }

    #[test]
    fn apply_without_a_guard_changes_the_file_and_starts_no_guard() {
        let (t, r) = setup("a-noguard");
        let (res, out) = go(&t, &r, &["apply", &sha(&t)], GOOD);
        res.unwrap();
        assert!(out.starts_with("ok "), "{out}");
        assert!(std::fs::read_to_string(&t.rc).unwrap().contains("inet 192.0.2.1/24"));
        assert!(!r.calls().iter().any(|c| c.starts_with("daemon")), "{:?}", r.calls());
    }

    #[test]
    fn apply_with_a_guard_arms_it_before_restarting_anything() {
        let (t, r) = setup("a-guard");
        let (res, out) = go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD);
        res.unwrap();
        let calls = r.calls();
        let daemon = calls.iter().position(|c| c.starts_with("daemon -f -p")).expect("a guard was started");
        let restart = calls.iter().position(|c| c == "service netif restart em1").expect("the interface was restarted");
        assert!(daemon < restart, "the guard must be armed first: {calls:?}");
        assert!(out.contains("guard 1794749707 1794749767"), "the caller learns the guard id and deadline: {out}");
        assert!(matches!(pending(&t.paths, NOW + 10), Some(GuardState::Active(_))));
    }

    #[test]
    fn a_change_without_a_guard_waits_while_another_changes_guard_is_waiting() {
        let (t, r) = setup("a-unguarded-while-guarded");
        go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
        let after = std::fs::read_to_string(&t.rc).unwrap();
        let other = r#"[{"name":"ifconfig_em1","value":"inet 192.0.2.9/24"}]"#;
        let (res, _) = go(&t, &r, &["apply", &sha(&t)], other);
        assert!(res.unwrap_err().to_string().contains("rollback guard is waiting"));
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), after, "the second change was not made");
    }

    #[test]
    fn the_answer_says_how_many_seconds_are_really_left_when_the_apply_is_done() {
        let (t, r) = setup("a-left");
        let ticks = std::cell::Cell::new(0);
        // The first reading starts the guard; the next ones come after the slow part of the apply.
        let clock = || {
            ticks.set(ticks.get() + 1);
            if ticks.get() == 1 {
                NOW
            } else {
                NOW + 25
            }
        };
        let args: Vec<String> = ["apply", &sha(&t), "--guard", "60"].iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let pause = || {
            let _ = std::fs::create_dir_all(&t.paths.state_dir);
            let _ = std::fs::write(crate::guard::armed_file(&t.paths, &NOW.to_string()), "");
        };
        run(&args, &mut GOOD.as_bytes(), &mut out, &t.paths, &r, &clock, &|_| {}, &pause).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.trim_end().ends_with(&format!("guard {ID} {} 35", NOW + 60)), "60 s window, 25 s used up: {out}");
    }

    #[test]
    fn a_failed_apply_disarms_the_guard_so_it_cannot_restore_an_older_backup() {
        let (t, r) = setup("a-disarm");
        let (res, _) = go(&t, &r, &["apply", &sha256_hex(b"stale"), "--guard", "60"], GOOD);
        assert!(res.is_err());
        assert_eq!(pending(&t.paths, NOW + 10), None, "nothing is waiting");
        // The guard process wakes up later and finds the decision already made: it restores nothing.
        let before = std::fs::read_to_string(&t.rc).unwrap();
        let (res, _) = go(&t, &r, &["guard-run", ID, "60"], "");
        res.unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), before);
    }

    #[test]
    fn a_guard_that_does_not_start_stops_the_change_and_nothing_is_written() {
        let (t, r) = setup("a-noarm");
        let args: Vec<String> = ["apply", &sha(&t), "--guard", "60"].iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let res = run(&args, &mut GOOD.as_bytes(), &mut out, &t.paths, &r, &|| NOW, &|_: u64| {}, &|| {});
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("did not start")), "{res:?}");
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
        assert!(!r.calls().iter().any(|c| c.starts_with("sysrc") || c.starts_with("service")), "{:?}", r.calls());
    }

    #[test]
    fn confirm_keeps_the_change_and_too_late_is_an_error() {
        let (t, r) = setup("a-confirm");
        go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
        let changed = std::fs::read_to_string(&t.rc).unwrap();
        let (res, out) = go(&t, &r, &["confirm", ID], "");
        res.unwrap();
        assert!(out.starts_with("ok"), "{out}");
        go(&t, &r, &["guard-run", ID, "60"], "").0.unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), changed, "confirmed, so the guard did nothing");

        let (t2, r2) = setup("a-toolate");
        go(&t2, &r2, &["apply", &sha(&t2), "--guard", "60"], GOOD).0.unwrap();
        go(&t2, &r2, &["guard-run", ID, "60"], "").0.unwrap();
        let (res, _) = go(&t2, &r2, &["confirm", ID], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("too late")), "{res:?}");
        assert_eq!(std::fs::read_to_string(&t2.rc).unwrap(), RC, "the guard restored the old config");
    }

    #[test]
    fn the_guard_stays_armed_only_when_the_file_could_not_be_put_back() {
        use crate::change::ChangeError as E;
        let d = || "x".to_string();
        assert!(keeps_guard(&E::WriteFailed { detail: d(), restored: false }));
        assert!(keeps_guard(&E::RestartFailed { detail: d(), restored: false }));
        assert!(keeps_guard(&E::VerifyFailed { detail: d(), restored: false }));
        for e in [E::WriteFailed { detail: d(), restored: true }, E::RestartFailed { detail: d(), restored: true }, E::VerifyFailed { detail: d(), restored: true }, E::Stale, E::Invalid(d()), E::Io(d())] {
            assert!(!keeps_guard(&e), "{e:?}");
        }
    }

    #[test]
    fn a_wrong_guard_id_is_answered_in_words() {
        let (t, r) = setup("a-noguard-id");
        go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
        let (res, _) = go(&t, &r, &["confirm", "123"], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("no rollback guard")), "{res:?}");
        assert!(matches!(pending(&t.paths, NOW + 1), Some(GuardState::Active(_))));
    }

    #[test]
    fn restore_and_guard_clear_cancel_a_waiting_guard() {
        for verb in ["restore", "guard-clear"] {
            let (t, r) = setup(&format!("a-cancel-{verb}"));
            go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
            go(&t, &r, &[verb], "").0.unwrap();
            assert_eq!(pending(&t.paths, NOW + 1), None, "{verb}: nothing waits");
            let after = std::fs::read_to_string(&t.rc).unwrap();
            r.clear();
            go(&t, &r, &["guard-run", ID, "60"], "").0.unwrap();
            assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), after, "{verb}: the old guard must not touch rc.conf");
            assert!(r.calls().is_empty(), "{verb}: {:?}", r.calls());
        }
    }

    #[test]
    fn a_restore_that_fails_leaves_the_guard_waiting() {
        let (t, r) = setup("a-restore-fails");
        go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
        // Take the backup away so the restore cannot work.
        for e in std::fs::read_dir(&t.paths.backup_dir).unwrap().flatten() {
            let _ = std::fs::remove_file(e.path());
        }
        assert!(go(&t, &r, &["restore"], "").0.is_err());
        assert!(pending(&t.paths, NOW + 1).is_some(), "the guard is still the safety net");
    }

    #[test]
    fn a_failed_guard_rollback_makes_confirm_say_so() {
        let (t, r) = setup("a-restorefailed");
        go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
        std::fs::remove_dir_all(&t.paths.backup_dir).unwrap();
        go(&t, &r, &["guard-run", ID, "60"], "").0.unwrap();
        let (res, _) = go(&t, &r, &["confirm", ID], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("could not") && !m.contains("too late")), "{res:?}");
    }

    #[test]
    fn restore_and_guard_clear_work() {
        let (t, r) = setup("a-restore");
        go(&t, &r, &["apply", &sha(&t)], GOOD).0.unwrap();
        go(&t, &r, &["restore"], "").0.unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
        go(&t, &r, &["guard-clear"], "").0.unwrap();
    }

    #[test]
    fn the_read_verbs_print_the_raw_file_and_the_command_output() {
        let (t, r) = setup("a-show");
        r.answer("ifconfig -a -m", "em0: flags=1<UP>\n");
        r.answer("netstat -rn", "Internet:\n");
        let (res, out) = go(&t, &r, &["show-rcconf"], "");
        res.unwrap();
        assert_eq!(out, format!("{RC}{SHA_MARK}{}\n", sha(&t)));
        let (res, out) = go(&t, &r, &["show-ifconfig"], "");
        res.unwrap();
        assert_eq!(out, "em0: flags=1<UP>\n");
        let (res, out) = go(&t, &r, &["show-routes"], "");
        res.unwrap();
        assert_eq!(out, "Internet:\n");
        assert!(r.calls().contains(&"ifconfig -a -m".to_string()) && r.calls().contains(&"netstat -rn".to_string()), "{:?}", r.calls());
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC, "reading changes nothing");
    }

    #[test]
    fn the_arp_log_verbs_read_the_three_values_and_write_only_the_marked_block() {
        let (t, r) = setup("a-arp");
        r.answer(
            "sysctl net.link.ether",
            "net.link.ether.inet.log_arp_movements: 1\n",
        );
        let (res, out) = go(&t, &r, &["show-arp-log"], "");
        res.unwrap();
        assert!(out.contains("log_arp_movements"));
        assert!(r.calls().iter().any(|c| c.starts_with("sysctl net.link.ether.inet.log_arp_movements net.link.ether.inet.log_arp_permanent_modify net.link.ether.inet.log_arp_wrong_iface")), "{:?}", r.calls());
        let (res, out) = go(&t, &r, &["arp-log", "off"], "");
        res.unwrap();
        assert_eq!(out.trim(), "ok arp-log off");
        assert!(std::fs::read_to_string(&t.paths.sysctl_conf)
            .unwrap()
            .contains("# vbsd-net begin arp-log"));
        assert_eq!(
            std::fs::read_to_string(&t.rc).unwrap(),
            RC,
            "rc.conf is not touched"
        );
        let (res, _) = go(&t, &r, &["arp-log", "on"], "");
        res.unwrap();
        assert!(!std::fs::read_to_string(&t.paths.sysctl_conf)
            .unwrap()
            .contains("vbsd-net"));
        for bad in [
            vec!["arp-log"],
            vec!["arp-log", "maybe"],
            vec!["arp-log", "on", "off"],
            vec!["show-arp-log", "x"],
        ] {
            let (res, _) = go(&t, &r, &bad, "");
            assert!(matches!(res, Err(AdminError::Usage(_))), "{bad:?}: {res:?}");
        }
    }

    #[test]
    fn rc_conf_local_is_read_when_it_exists_and_empty_when_it_does_not() {
        let (t, r) = setup("a-local");
        let (res, out) = go(&t, &r, &["show-rcconf-local"], "");
        res.unwrap();
        assert_eq!(out, "", "no rc.conf.local is not an error");
        std::fs::write(format!("{}.local", t.rc.display()), "ifconfig_em1=\"inet 192.0.2.9/24\"\n").unwrap();
        let (res, out) = go(&t, &r, &["show-rcconf-local"], "");
        res.unwrap();
        assert_eq!(out, "ifconfig_em1=\"inet 192.0.2.9/24\"\n");
    }

    #[test]
    fn the_read_verbs_take_no_arguments_and_are_capped() {
        let (t, r) = setup("a-showcap");
        for v in ["show-rcconf", "show-rcconf-local", "show-ifconfig", "show-routes"] {
            let (res, _) = go(&t, &r, &[v, "x"], "");
            assert!(matches!(res, Err(AdminError::Usage(_))), "{v}");
        }
        std::fs::write(&t.rc, "x".repeat(2 * 1024 * 1024)).unwrap();
        let (res, out) = go(&t, &r, &["show-rcconf"], "");
        res.unwrap();
        assert!(split_sha(&out).0.len() as u64 <= MAX_SHOW + 1, "{}", out.len());
    }

    #[test]
    fn print_sudoers_prints_the_file() {
        let (t, r) = setup("a-sudo");
        let (res, out) = go(&t, &r, &["print-sudoers", "alice"], "");
        res.unwrap();
        assert!(out.contains("alice ALL=(root) NOPASSWD: VBSD_NET"));
        let (res, _) = go(&t, &r, &["print-sudoers", "root"], "");
        assert!(matches!(res, Err(AdminError::Usage(_))));
    }

    #[test]
    fn show_hw_lists_only_real_cards_and_never_runs_a_hostile_name() {
        let (t, r) = setup("a-showhw");
        r.answer("ifconfig -l", "em0 em1 lo0 wg0 em0.20 evil;rm bad$name tailscale0\n");
        r.answer("sysctl -n dev.em.0.%desc", "Intel(R) PRO/1000 Network Connection\n");
        r.answer("sysctl -n dev.em.0.%parent", "pci1\n");
        r.script("sysctl -n dev.lo.0.%desc", &[1]);
        r.script("sysctl -n dev.wg.0.%desc", &[1]);
        r.script("sysctl -n dev.tailscale.0.%desc", &[1]);
        let (res, out) = go(&t, &r, &["show-hw"], "");
        res.unwrap();
        assert_eq!(out, "hw em0 pci1 Intel(R) PRO/1000 Network Connection\n", "em1 answered nothing, so it is not listed either");
        let calls = r.calls().join("\n");
        for never in ["em0.20", "evil", "rm", "bad$name"] {
            assert!(!calls.contains(&format!("dev.{never}")) && !calls.contains(&format!("sysctl -n {never}")), "{never} reached sysctl: {calls}");
        }
        let (res, _) = go(&t, &r, &["show-hw", "x"], "");
        assert!(matches!(res, Err(AdminError::Usage(_))), "no arguments");
    }
}
