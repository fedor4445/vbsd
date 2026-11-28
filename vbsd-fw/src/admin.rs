//! The root helper's verbs. Each one validates its own arguments again, whatever sudoers allowed:
//! the person who can run them is not trusted with more than they do.

use crate::change::{apply, restore_latest, ChangeError, Op, Paths, Runner};
use crate::edit::{apply_edit, Live, Request};
use crate::guard::{cancel, clear, confirm, run_guard, start, Confirmed};
use crate::pffile::parse;
use crate::rules::canonical;
use crate::nics;
use crate::sudoers;
use std::fmt;
use std::io::{Read, Write};

/// The most text `apply` reads from its input.
pub const MAX_INPUT: u64 = 64 * 1024;
/// The most any `show-*` verb prints.
pub const MAX_SHOW: u64 = 1024 * 1024;
/// The most requests one `apply` may carry.
pub const MAX_REQUESTS: usize = 64;
/// The guard window the helper accepts, in seconds.
/// The most jails `print-sudoers` lists.
pub const MAX_JAILS: usize = 16;
/// The guard window the helper accepts, in seconds.
pub const GUARD_SECONDS: std::ops::RangeInclusive<u64> = 10..=600;

pub const USAGE: &str = "usage: vbsd-fw-admin apply SHA256 [--guard SECONDS] | confirm ID | restore | guard-clear | reset-states | guard-run ID SECONDS | show-pfconf | show-pf-rules | show-pf-info | show-pf-enable | show-ifconfig | show-hw | show-guard | show-routes | print-sudoers USER [JAIL...]";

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

fn read_requests(stdin: &mut dyn Read) -> Result<Vec<Request>, AdminError> {
    let mut text = String::new();
    stdin.take(MAX_INPUT + 1).read_to_string(&mut text).map_err(|e| failed(format!("cannot read the request: {e}")))?;
    if text.len() as u64 > MAX_INPUT {
        return Err(failed("the request is too long"));
    }
    let reqs: Vec<Request> = serde_json::from_str(&text).map_err(|e| failed(format!("the request is not a JSON list of place/edit steps: {e}")))?;
    if reqs.is_empty() {
        return Err(failed("there is nothing to change"));
    }
    if reqs.len() > MAX_REQUESTS {
        return Err(failed(format!("at most {MAX_REQUESTS} steps at a time")));
    }
    Ok(reqs)
}

fn say(out: &mut dyn Write, text: &str) -> Result<(), AdminError> {
    out.write_all(text.as_bytes()).map_err(|e| failed(format!("cannot write the answer: {e}")))
}

/// Turn the requests into operations by playing them on the file as it is now.
fn build_ops(old: &str, reqs: &[Request]) -> Result<Vec<Op>, AdminError> {
    // The helper only needs the structural checks of an edit; the warnings are the screen's job.
    let live = Live { pf_boot_enabled: true, ..Live::default() };
    let mut text = old.to_string();
    let mut file = parse(&text, &canonical);
    let mut ops = Vec::new();
    for req in reqs {
        match req {
            Request::Place { block, before_line } => {
                text = file.place(*block, *before_line).map_err(failed)?;
                ops.push(Op::Place(*block, *before_line));
            }
            Request::Edit(edit) => {
                let (changes, _) = apply_edit(&file, &live, None, edit).map_err(|e| failed(e.to_string()))?;
                if changes.is_empty() {
                    continue;
                }
                text = file.render(&changes).map_err(failed)?;
                ops.push(Op::Set(changes));
            }
        }
        file = parse(&text, &canonical);
    }
    if ops.is_empty() {
        return Err(failed("there is nothing to change"));
    }
    Ok(ops)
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
                Confirmed::RestoreFailed => Err(failed("the guard could not put the old configuration back: check /etc/pf.conf and the loaded rules by hand")),
            }
        }
        ["restore"] => {
            // Undoing by hand: the waiting guard must not undo (or redo) anything afterwards.
            // Stood down only once the restore worked: if it fails, the guard is still the net.
            restore_latest(p, r)?;
            cancel(p);
            say(out, "ok restored\n")
        }
        ["reset-states"] => {
            crate::change::reset_states(p, r)?;
            say(out, "ok states cleared\n")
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
        ["show-pfconf"] => {
            let mut text = String::new();
            match std::fs::File::open(&p.pf_conf) {
                Ok(f) => f.take(MAX_SHOW).read_to_string(&mut text).map_err(|e| failed(format!("cannot read {}: {e}", p.pf_conf.display())))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(failed(format!("cannot read {}: {e}", p.pf_conf.display()))),
            };
            say(out, &text)
        }
        ["show-pf-rules"] => show_command(r, out, "/sbin/pfctl", &["-sr"]),
        ["show-pf-info"] => show_command(r, out, "/sbin/pfctl", &["-si"]),
        ["show-pf-enable"] => show_command(r, out, "/usr/sbin/sysrc", &["-n", "pf_enable"]),
        ["show-ifconfig"] => show_command(r, out, "/sbin/ifconfig", &["-a"]),
        ["show-routes"] => show_command(r, out, "/usr/bin/netstat", &["-rn"]),
        ["show-hw"] => show_hw(r, out),
        ["show-guard"] => say(out, &format!("{}\n", crate::guard::describe(p, clock()))),
        ["print-sudoers", user, jails @ ..] if jails.len() <= MAX_JAILS => {
            let jails: Vec<String> = jails.iter().map(|j| (*j).to_string()).collect();
            say(out, &sudoers::render(user, &jails).map_err(AdminError::Usage)?)
        }
        _ => Err(usage()),
    }
}

/// After a failed apply the guard is stood down, unless the new file is still in place because
/// putting the old one back failed: then the guard is the only thing left that can restore it.
fn keeps_guard(e: &ChangeError) -> bool {
    matches!(e, ChangeError::LoadFailed { restored: false, .. } | ChangeError::VerifyFailed { restored: false, .. })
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

#[allow(clippy::too_many_arguments)]
fn apply_verb(p: &Paths, r: &dyn Runner, sha: &str, guard: Option<u64>, stdin: &mut dyn Read, out: &mut dyn Write, clock: &dyn Fn() -> u64, pause: &dyn Fn()) -> Result<(), AdminError> {
    let reqs = read_requests(stdin)?;
    let old = match std::fs::read(&p.pf_conf) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(failed(format!("cannot read {}: {e}", p.pf_conf.display()))),
    };
    if crate::change::sha256_hex(&old) != sha {
        return Err(ChangeError::Stale.into());
    }
    let old_text = String::from_utf8(old).map_err(|_| failed("pf.conf is not plain UTF-8 text: this tool will not edit it"))?;
    let ops = build_ops(&old_text, &reqs)?;
    // The guard is armed before anything is loaded: a bad rule is what can cut the connection.
    let armed = match guard {
        Some(secs) => Some(start(p, r, secs, clock(), pause)?),
        None => None,
    };
    match apply(p, r, &ops, sha) {
        Ok(applied) => match armed {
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
    use crate::testutil::{pf_tree, FakeRunner, PfTree};

    const PF: &str = "set skip on lo0\n# vbsd-fw begin nat\n# vbsd-fw end nat\nblock in all\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\n# vbsd-fw end filter\n";
    /// A real unix time: guard ids have ten digits.
    const NOW: u64 = 1_794_749_707;
    const ID: &str = "1794749707";
    const GOOD: &str = r#"[{"edit":{"add_rule":{"nat":{"ext":"em0","source":"192.0.2.0/24","note":null}}}}]"#;

    fn setup(tag: &str) -> (PfTree, FakeRunner) {
        (pf_tree(tag, Some(PF)), FakeRunner::new())
    }

    fn sha(t: &PfTree) -> String {
        sha256_hex(&std::fs::read(&t.pf).unwrap())
    }

    fn go(t: &PfTree, r: &FakeRunner, args: &[&str], stdin: &str) -> (Result<(), AdminError>, String) {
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

    fn text(t: &PfTree) -> String {
        std::fs::read_to_string(&t.pf).unwrap()
    }

    #[test]
    fn helper_refuses_unknown_verbs_and_bad_arguments_before_doing_anything() {
        let (t, r) = setup("a-refuse");
        let good = sha(&t);
        let upper = good.to_uppercase();
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (vec![], ""),
            (vec!["frobnicate"], ""),
            (vec!["apply"], GOOD),
            (vec!["apply", "abc"], GOOD),
            (vec!["apply", &good[..63]], GOOD),
            (vec!["apply", &upper], GOOD),
            (vec!["apply", &good, "--guard"], GOOD),
            (vec!["apply", &good, "--guard", "abc"], GOOD),
            (vec!["apply", &good, "--guard", "5"], GOOD),
            (vec!["apply", &good, "--guard", "9999"], GOOD),
            (vec!["apply", &good, "--other", "60"], GOOD),
            (vec!["confirm", "1;rm"], ""),
            (vec!["confirm", ""], ""),
            (vec!["confirm", "1", "2"], ""),
            (vec!["restore", "now"], ""),
            (vec!["show-pfconf", "x"], ""),
            (vec!["print-sudoers"], ""),
            (vec!["guard-run", "1"], ""),
        ];
        for (args, stdin) in cases {
            let (res, _) = go(&t, &r, &args, stdin);
            assert!(matches!(res, Err(AdminError::Usage(_))), "{args:?}: {res:?}");
        }
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        assert_eq!(text(&t), PF);
    }

    #[test]
    fn bad_input_text_is_refused_in_words_and_changes_nothing() {
        let (t, r) = setup("a-badin");
        let s = sha(&t);
        let bad = [
            "not json",
            "{}",
            "[]",
            r#"[{"edit":{"add_rule":{"nat":{"ext":"em0;reboot","source":"192.0.2.0/24","note":null}}}}]"#,
            r#"[{"edit":{"add_rule":{"nat":{"ext":"em0","source":"192.0.2.0/24","note":"a\nb"}}}}]"#,
            r#"[{"edit":{"add_rule":{"nat":{"ext":"em0","source":"192.0.2.0/24","note":"x\"y"}}}}]"#,
            r#"[{"edit":{"add_rule":{"nat":{"ext":"-em0","source":"192.0.2.0/24","note":null}}}}]"#,
            r#"[{"edit":{"add_rule":{"nat":{"ext":"em0","source":"192.0.2.0/24","note":null,"extra":1}}}}]"#,
            r#"[{"place":{"block":"nat","before_line":99}}]"#,
            r#"[{"edit":{"remove_rule":{"block":"nat","index":0}}}]"#,
        ];
        for text in bad {
            let (res, _) = go(&t, &r, &["apply", &s], text);
            assert!(matches!(res, Err(AdminError::Failed(_) | AdminError::Usage(_))), "{text}: {res:?}");
        }
        assert!(r.calls().is_empty(), "{:?}", r.calls());
        assert_eq!(text(&t), PF);
    }

    #[test]
    fn oversize_and_too_many_requests_are_refused() {
        let (t, r) = setup("a-big");
        let s = sha(&t);
        let huge = format!("[{}]", "x".repeat(70 * 1024));
        assert!(go(&t, &r, &["apply", &s], &huge).0.is_err());
        let one = r#"{"edit":{"add_rule":{"nat":{"ext":"em0","source":"192.0.2.0/24","note":null}}}}"#;
        let many = format!("[{}]", vec![one; 65].join(","));
        assert!(go(&t, &r, &["apply", &s], &many).0.is_err());
        assert!(r.calls().is_empty());
    }

    #[test]
    fn apply_without_a_guard_changes_the_file_and_starts_no_guard() {
        let (t, r) = setup("a-noguard");
        let (res, out) = go(&t, &r, &["apply", &sha(&t)], GOOD);
        res.unwrap();
        assert!(out.starts_with("ok "), "{out}");
        assert!(text(&t).contains("match out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\n"), "{}", text(&t));
        assert!(!r.calls().iter().any(|c| c.starts_with("daemon")), "{:?}", r.calls());
    }

    #[test]
    fn requests_run_in_order_so_a_block_can_be_placed_then_used() {
        let t = pf_tree("a-place", Some("pass all\n"));
        let r = FakeRunner::new();
        let reqs = r#"[{"place":{"block":"nat","before_line":0}},{"edit":{"add_rule":{"nat":{"ext":"em0","source":"192.0.2.0/24","note":"LAN"}}}}]"#;
        let (applied, _) = go(&t, &r, &["apply", &sha(&t)], reqs);
        applied.unwrap();
        assert_eq!(text(&t), "# vbsd-fw begin nat\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0) # LAN\n# vbsd-fw end nat\npass all\n");
    }

    #[test]
    fn a_forward_adds_its_pass_rule_too() {
        let (t, r) = setup("a-fwd");
        let reqs = r#"[{"edit":{"add_forward":{"forward":{"ext":"em0","proto":"tcp","port":"8080","to":"192.0.2.10","to_port":80,"note":null}}}}]"#;
        go(&t, &r, &["apply", &sha(&t)], reqs).0.unwrap();
        let after = text(&t);
        assert!(after.contains("rdr-to 192.0.2.10 port 80\n") && after.contains("pass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80\n"), "{after}");
    }

    #[test]
    fn apply_with_a_guard_arms_it_before_loading_anything() {
        let (t, r) = setup("a-guard");
        let (res, out) = go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD);
        res.unwrap();
        let calls = r.calls();
        let daemon = calls.iter().position(|c| c.starts_with("daemon -f -p")).expect("a guard was started");
        let load = calls.iter().position(|c| c.starts_with("pfctl -f ")).expect("the rules were loaded");
        assert!(daemon < load, "the guard must be armed first: {calls:?}");
        assert_eq!(out.trim_end().rsplit_once(" guard ").map(|x| x.1), Some("1794749707 1794749767 60"), "{out}");
        assert!(matches!(pending(&t.paths, NOW + 10), Some(GuardState::Active(_))));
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
        assert!(out.trim_end().ends_with("guard 1794749707 1794749767 35"), "60 s window, 25 s used up: {out}");
    }

    #[test]
    fn a_failed_apply_disarms_the_guard_so_it_cannot_restore_an_older_backup() {
        let (t, r) = setup("a-disarm");
        let (res, _) = go(&t, &r, &["apply", &sha256_hex(b"stale"), "--guard", "60"], GOOD);
        assert!(res.is_err());
        assert_eq!(pending(&t.paths, NOW + 10), None, "nothing is waiting");
        let before = text(&t);
        go(&t, &r, &["guard-run", ID, "60"], "").0.unwrap();
        assert_eq!(text(&t), before);
    }

    #[test]
    fn a_guard_that_does_not_start_stops_the_change_and_nothing_is_written() {
        let (t, r) = setup("a-noarm");
        let args: Vec<String> = ["apply", &sha(&t), "--guard", "60"].iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let res = run(&args, &mut GOOD.as_bytes(), &mut out, &t.paths, &r, &|| NOW, &|_| {}, &|| {});
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("did not start")), "{res:?}");
        assert_eq!(text(&t), PF);
        assert!(!r.calls().iter().any(|c| c.starts_with("pfctl -f ")), "{:?}", r.calls());
    }

    #[test]
    fn confirm_keeps_the_change_and_too_late_is_an_error() {
        let (t, r) = setup("a-confirm");
        go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
        let (res, out) = go(&t, &r, &["confirm", ID], "");
        res.unwrap();
        assert_eq!(out, "ok kept\n");
        let changed = text(&t);
        go(&t, &r, &["guard-run", ID, "60"], "").0.unwrap();
        assert_eq!(text(&t), changed, "confirmed, so the guard did nothing");

        let (t2, r2) = setup("a-toolate");
        go(&t2, &r2, &["apply", &sha(&t2), "--guard", "60"], GOOD).0.unwrap();
        go(&t2, &r2, &["guard-run", ID, "60"], "").0.unwrap();
        let (res, _) = go(&t2, &r2, &["confirm", ID], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("too late")), "{res:?}");
        assert_eq!(text(&t2), PF, "the guard restored the old file");
    }

    #[test]
    fn reset_states_is_a_verb_with_no_arguments() {
        let (t, r) = setup("a-reset");
        let (res, out) = go(&t, &r, &["reset-states"], "");
        res.unwrap();
        assert_eq!(out.trim(), "ok states cleared");
        assert!(r.calls().contains(&"pfctl -F states".to_string()));
        let (res, _) = go(&t, &r, &["reset-states", "extra"], "");
        assert!(matches!(res, Err(AdminError::Usage(_))), "{res:?}");
        assert_eq!(text(&t), PF);
    }

    #[test]
    fn restore_and_guard_clear_cancel_a_waiting_guard() {
        for verb in ["restore", "guard-clear"] {
            let (t, r) = setup(&format!("a-cancel-{verb}"));
            go(&t, &r, &["apply", &sha(&t), "--guard", "60"], GOOD).0.unwrap();
            go(&t, &r, &[verb], "").0.unwrap();
            assert_eq!(pending(&t.paths, NOW + 1), None, "{verb}: nothing waits");
            let after = text(&t);
            r.clear();
            go(&t, &r, &["guard-run", ID, "60"], "").0.unwrap();
            assert_eq!(text(&t), after, "{verb}: the old guard must not touch pf.conf");
            assert!(r.calls().is_empty(), "{verb}: {:?}", r.calls());
        }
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
    fn the_guard_stays_armed_only_when_the_file_could_not_be_put_back() {
        use crate::change::ChangeError as E;
        assert!(keeps_guard(&E::LoadFailed { detail: "x".into(), restored: false }));
        assert!(keeps_guard(&E::VerifyFailed { detail: "x".into(), restored: false }));
        for e in [E::LoadFailed { detail: "x".into(), restored: true }, E::VerifyFailed { detail: "x".into(), restored: true }, E::Stale, E::Invalid("x".into()), E::Io("x".into())] {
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
    fn restore_puts_the_old_file_back() {
        let (t, r) = setup("a-restore");
        go(&t, &r, &["apply", &sha(&t)], GOOD).0.unwrap();
        let (res, out) = go(&t, &r, &["restore"], "");
        res.unwrap();
        assert_eq!(out, "ok restored\n");
        assert_eq!(text(&t), PF);
    }

    #[test]
    fn the_read_verbs_print_the_file_and_the_command_output() {
        let (t, r) = setup("a-show");
        r.answer("pfctl -sr", "block drop in all\n");
        r.answer("pfctl -si", "Status: Enabled\n");
        r.answer("sysrc -n pf_enable", "YES\n");
        r.answer("ifconfig -a", "em0: flags=1<UP>\n");
        assert_eq!(go(&t, &r, &["show-pfconf"], "").1, PF);
        assert_eq!(go(&t, &r, &["show-pf-rules"], "").1, "block drop in all\n");
        assert_eq!(go(&t, &r, &["show-pf-info"], "").1, "Status: Enabled\n");
        assert_eq!(go(&t, &r, &["show-pf-enable"], "").1, "YES\n");
        assert_eq!(go(&t, &r, &["show-ifconfig"], "").1, "em0: flags=1<UP>\n");
        let none = pf_tree("a-show-none", None);
        assert_eq!(go(&none, &r, &["show-pfconf"], "").1, "", "a missing pf.conf shows as empty");
        assert_eq!(text(&t), PF);
    }

    #[test]
    fn print_sudoers_prints_the_drop_in_and_refuses_a_bad_user() {
        let (t, r) = setup("a-sudoers");
        let (res, out) = go(&t, &r, &["print-sudoers", "alice"], "");
        res.unwrap();
        assert!(out.contains("alice ALL=(root) NOPASSWD: VBSD_FW"), "{out}");
        assert!(matches!(go(&t, &r, &["print-sudoers", "root"], "").0, Err(AdminError::Usage(_))));
    }

    #[test]
    fn show_hw_lists_only_real_cards_and_show_routes_prints_the_routes() {
        let (t, r) = setup("a-showhw");
        r.answer("ifconfig -l", "em0 lo0 em0.20 evil;rm\n");
        r.answer("sysctl -n dev.em.0.%desc", "Intel(R) PRO/1000\n");
        r.answer("sysctl -n dev.em.0.%parent", "pci1\n");
        r.script("sysctl -n dev.lo.0.%desc", &[1]);
        assert_eq!(go(&t, &r, &["show-hw"], "").1, "hw em0 pci1 Intel(R) PRO/1000\n");
        let calls = r.calls().join("\n");
        assert!(!calls.contains("em0.20") && !calls.contains("evil"), "{calls}");
        r.answer("netstat -rn", "default 198.51.100.1 UGS em0\n");
        assert_eq!(go(&t, &r, &["show-routes"], "").1, "default 198.51.100.1 UGS em0\n");
        for v in ["show-hw", "show-routes"] {
            assert!(matches!(go(&t, &r, &[v, "x"], "").0, Err(AdminError::Usage(_))), "{v} takes no arguments");
        }
    }
}
