//! The root helper's verbs. Each one validates its own arguments again, whatever sudoers allowed:
//! the person who can run them is not trusted with more than they do.
//!
//! No verb prints a key. Config text goes out only through `wgconf::redact`, status only through
//! the read forms that never show keys, and everything else is passed through `hide_keys`.

use crate::change::{apply, read_rc, restore_latest, sha256_hex, ChangeError, Paths, START_IF_MARK};
use crate::edit::{apply_edit, Changes, Edit, Live, LiveIface, StartIf, WgState};
use crate::guard::{cancel, clear, confirm, pending, run_guard, start, Confirmed, GuardState};
use crate::keys::{public_of, read_status};
use crate::runner::{Runner, IFCONFIG, WG};
use crate::sudoers;
use crate::ts::TsEdit;
use crate::tsadmin;
use crate::wgconf::{redact, valid_iface, valid_key, IfaceConf, WgFile};
use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};

/// The most text `apply` reads from its input.
pub const MAX_INPUT: u64 = 64 * 1024;
/// The most any `show-*` verb prints.
pub const MAX_SHOW: u64 = 1024 * 1024;
/// The most edits one `apply` may carry.
pub const MAX_REQUESTS: usize = 64;
/// The guard window the helper accepts, in seconds.
/// The most jails `print-sudoers` lists.
pub const MAX_JAILS: usize = 16;
/// The guard window the helper accepts, in seconds.
pub const GUARD_SECONDS: std::ops::RangeInclusive<u64> = 10..=600;

pub const USAGE: &str = "usage: vbsd-vpn-admin apply SHA256 [--guard SECONDS] | confirm ID | restore | guard-clear | guard-run ID SECONDS | show-vpn-conf | show-wg | show-rcconf | show-ifconfig | show-guard | print-sudoers USER [JAIL...]";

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

fn read_requests(stdin: &mut dyn Read) -> Result<Vec<Edit>, AdminError> {
    let mut text = String::new();
    stdin.take(MAX_INPUT + 1).read_to_string(&mut text).map_err(|e| failed(format!("cannot read the request: {e}")))?;
    if text.len() as u64 > MAX_INPUT {
        return Err(failed("the request is too long"));
    }
    let reqs: Vec<Edit> = serde_json::from_str(&text).map_err(|e| failed(format!("the request is not a JSON list of edits: {e}")))?;
    if reqs.is_empty() {
        return Err(failed("there is nothing to change"));
    }
    if reqs.len() > MAX_REQUESTS {
        return Err(failed(format!("at most {MAX_REQUESTS} edits at a time")));
    }
    Ok(reqs)
}

/// The Tailscale edits of a `ts-apply` request.
fn read_ts_edits(stdin: &mut dyn Read) -> Result<Vec<TsEdit>, AdminError> {
    let mut text = String::new();
    stdin.take(MAX_INPUT + 1).read_to_string(&mut text).map_err(|e| failed(format!("cannot read the request: {e}")))?;
    if text.len() as u64 > MAX_INPUT {
        return Err(failed("the request is too long"));
    }
    let edits: Vec<TsEdit> = serde_json::from_str(&text).map_err(|e| failed(format!("the request is not a JSON list of Tailscale edits: {e}")))?;
    if edits.is_empty() {
        return Err(failed("there is nothing to change"));
    }
    if edits.len() > MAX_REQUESTS {
        return Err(failed(format!("at most {MAX_REQUESTS} edits at a time")));
    }
    Ok(edits)
}

/// One short secret line from standard input (an auth key): never echoed, never kept in an error.
fn read_secret_line(stdin: &mut dyn Read) -> Result<String, AdminError> {
    let mut text = String::new();
    stdin.take(1025).read_to_string(&mut text).map_err(|_| failed("cannot read the key"))?;
    let line = text.lines().next().unwrap_or("").trim().to_string();
    if line.is_empty() || text.len() > 1024 {
        return Err(failed("no usable key was given on standard input"));
    }
    Ok(line)
}

fn say(out: &mut dyn Write, text: &str) -> Result<(), AdminError> {
    out.write_all(text.as_bytes()).map_err(|e| failed(format!("cannot write the answer: {e}")))
}

fn looks_like_key(w: &str) -> bool {
    valid_key(w) || ((43..=64).contains(&w.len()) && w.ends_with('=') && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
}

/// Replace anything that looks like a key with `(key hidden)`, keeping the spacing around it. A
/// last layer: nothing the helper prints should need it.
#[must_use]
pub fn hide_keys(text: &str) -> String {
    let sep = |c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | '"' | '\'' | '(' | ')' | '[' | ']');
    let mut out = String::new();
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if let Some((a, _)) = word.split_once('=').filter(|(_, b)| looks_like_key(b)) {
            out.push_str(a);
            out.push_str("=(key hidden)");
        } else if looks_like_key(word) {
            out.push_str("(key hidden)");
        } else {
            out.push_str(word);
        }
        word.clear();
    };
    for ch in text.chars() {
        if sep(ch) {
            flush(&mut word, &mut out);
            out.push(ch);
        } else {
            word.push(ch);
        }
    }
    flush(&mut word, &mut out);
    out
}

fn start_if_state(p: &Paths, iface: &str) -> StartIf {
    match std::fs::read_to_string(p.start_if(iface)) {
        Ok(t) if t.lines().next() == Some(START_IF_MARK) => StartIf::Ours,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StartIf::Absent,
        // Another's text, or unreadable: treated as someone else's, so it is never overwritten.
        Ok(_) | Err(_) => StartIf::Foreign,
    }
}

/// The names of the interfaces that exist now.
fn live_names(r: &dyn Runner) -> Vec<String> {
    match r.run(IFCONFIG, &["-l"]) {
        Ok(o) if o.code == 0 => o.text.split_whitespace().map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

fn live_wg_names(r: &dyn Runner) -> Vec<String> {
    let mut v: Vec<String> = live_names(r).into_iter().filter(|n| valid_iface(n)).collect();
    v.sort();
    v
}

/// What the helper needs to know about the router to refuse a clash: which `wg` interfaces exist
/// and which ports they listen on. The warnings are the screen's job.
fn live_for_helper(r: &dyn Runner) -> Live {
    let ifaces = live_wg_names(r)
        .into_iter()
        .map(|name| {
            let port = r.run(WG, &["show", &name, "listen-port"]).ok().filter(|o| o.code == 0).and_then(|o| o.text.trim().parse().ok());
            LiveIface { name, addrs: Vec::new(), listen_port: port }
        })
        .collect();
    Live { ifaces, ..Live::default() }
}

fn read_state(p: &Paths, r: &dyn Runner, iface: &str) -> Result<(WgState, String), AdminError> {
    let conf = p.conf(iface);
    let bytes = match std::fs::read(&conf) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(failed(format!("cannot read {}: {e}", conf.display()))),
    };
    let sha = sha256_hex(bytes.as_deref().unwrap_or_default());
    let text = match bytes {
        Some(b) => Some(String::from_utf8(b).map_err(|_| failed("the config is not plain text: this tool will not edit it"))?),
        None => None,
    };
    let rc = |v: &str| read_rc(r, v);
    let cloned = rc("cloned_interfaces").is_some_and(|v| v.split_whitespace().any(|w| w == iface));
    let state = WgState::read(iface, text.as_deref(), cloned, rc(&format!("ifconfig_{iface}")).as_deref(), rc(&format!("ifconfig_{iface}_ipv6")).as_deref(), rc(&format!("ifconfig_{iface}_descr")).as_deref(), start_if_state(p, iface));
    Ok((state, sha))
}

/// The router's own public key, when its private key is in the file.
fn own_public_key(r: &dyn Runner, file: &WgFile) -> Option<String> {
    match &file.interface {
        Some(IfaceConf { private_key: Some(k), .. }) if !k.is_hidden() => public_of(r, k).ok(),
        _ => None,
    }
}

/// Play the edits one after the other on the state as it is now and merge them into one change.
fn build_changes(p: &Paths, r: &dyn Runner, reqs: &[Edit], sha: &str) -> Result<Changes, AdminError> {
    let iface = reqs.first().map(Edit::iface).unwrap_or_default().to_string();
    if !valid_iface(&iface) || reqs.iter().any(|e| e.iface() != iface) {
        return Err(failed("every edit in a request must name the same interface (wg0 to wg99)"));
    }
    let (mut state, now_sha) = read_state(p, r, &iface)?;
    if now_sha != sha {
        return Err(ChangeError::Stale.into());
    }
    let live = live_for_helper(r);
    let mut all: Option<Changes> = None;
    for e in reqs {
        if let Edit::AddPeer { public_key, .. } = e {
            if own_public_key(r, &state.file).as_deref() == Some(public_key.as_str()) {
                return Err(failed("that is this router's own public key, not a peer's"));
            }
        }
        let (ch, _warnings) = apply_edit(&state, &live, None, e).map_err(|x| failed(x.to_string()))?;
        state = state.after(&ch);
        all = Some(match all {
            None => ch,
            Some(prev) => prev.then(ch).map_err(|x| failed(x.to_string()))?,
        });
    }
    all.ok_or_else(|| failed("there is nothing to change"))
}

/// `ts-apply`, with the rollback guard armed first when asked: a Tailscale change can cut the
/// session that makes it, and the guard puts the old settings (and the connection) back.
#[allow(clippy::too_many_arguments)]
fn ts_apply_verb(p: &Paths, r: &dyn Runner, sha: &str, guard: Option<u64>, stdin: &mut dyn Read, out: &mut dyn Write, clock: &dyn Fn() -> u64, pause: &dyn Fn()) -> Result<(), AdminError> {
    refuse_while_guarded(p, guard, clock)?;
    let edits = read_ts_edits(stdin)?;
    let armed = match guard {
        Some(secs) => Some(start(p, r, secs, clock(), pause)?),
        None => None,
    };
    match tsadmin::apply(p, r, sha, &edits) {
        Ok(new_sha) => match armed {
            Some(g) => say(out, &format!("ok {new_sha} guard {} {} {}\n", g.id, g.deadline, g.deadline.saturating_sub(clock()))),
            None => say(out, &format!("ok {new_sha}\n")),
        },
        Err(e) => {
            if let Some(g) = armed {
                // Only a change that could not be put back needs the guard to try again.
                if !matches!(e, tsadmin::TsChangeError::Failed { restored: false, .. }) {
                    let _ = confirm(p, &g.id);
                }
            }
            Err(failed(e.to_string()))
        }
    }
}

/// Run one helper command. `clock` reads the current unix time, `sleep` waits some seconds (the
/// guard's wait) and `pause` waits a moment while the guard starts (all injected so the tests
/// need neither a clock nor a real wait).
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
                Confirmed::TooLate => Err(failed("too late: the guard already put the old settings back")),
                Confirmed::NoGuard => Err(failed("no rollback guard with that id is waiting")),
                Confirmed::RestoreFailed => Err(failed("the guard could not put the old settings back: check the tunnel, its config and rc.conf by hand")),
            }
        }
        ["restore"] => {
            // Undoing by hand: the waiting guard must not undo (or redo) anything afterwards.
            // Stood down only once the restore worked: if it fails, the guard is still the net.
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
        ["show-ts"] => say(out, &tsadmin::show_ts(r).map_err(failed)?),
        ["show-ts-prefs"] => say(out, &tsadmin::show_prefs(r).map_err(failed)?),
        ["ts-enable"] => {
            // `sysrc` writes rc.conf: the same lock as every other writer of it.
            let _rc = crate::change::rc_lock(p)?;
            tsadmin::enable(r).map_err(failed)?;
            say(out, "ok\n")
        }
        ["ts-disable"] => {
            let _rc = crate::change::rc_lock(p)?;
            tsadmin::disable(r).map_err(failed)?;
            say(out, "ok\n")
        }
        ["ts-login-url"] => {
            let url = tsadmin::login_url(p, r, pause).map_err(failed)?;
            say(out, &format!("url {url}\n"))
        }
        ["ts-login-key"] => {
            let key = read_secret_line(stdin)?;
            tsadmin::login_key(p, r, &key).map_err(failed)?;
            say(out, "ok\n")
        }
        ["ts-apply", sha] => ts_apply_verb(p, r, check_sha(sha)?, None, stdin, out, clock, pause),
        ["ts-apply", sha, "--guard", secs] => {
            let secs = digits(secs)?;
            if !GUARD_SECONDS.contains(&secs) {
                return Err(usage());
            }
            ts_apply_verb(p, r, check_sha(sha)?, Some(secs), stdin, out, clock, pause)
        }
        ["show-vpn-conf"] => show_vpn_conf(p, out),
        ["show-wg"] => show_wg(p, r, out),
        ["show-rcconf"] => show_rcconf(p, r, out),
        ["show-ifconfig"] => show_command(r, out, IFCONFIG, &["-a"]),
        ["show-guard"] => say(out, &format!("{}\n", crate::guard::describe(p, clock()))),
        ["print-sudoers", user, jails @ ..] if jails.len() <= MAX_JAILS => {
            let jails: Vec<String> = jails.iter().map(|j| (*j).to_string()).collect();
            say(out, &sudoers::render(user, &jails).map_err(AdminError::Usage)?)
        }
        _ => Err(usage()),
    }
}

/// After a failed apply the guard is stood down, unless the new settings are still in place
/// because putting the old ones back failed: then the guard is the only thing left that can.
fn keeps_guard(e: &ChangeError) -> bool {
    matches!(e, ChangeError::Failed { restored: false, .. })
}

/// Print what a read-only system command says (capped, keys hidden), for the remote reads.
fn show_command(r: &dyn Runner, out: &mut dyn Write, program: &str, args: &[&str]) -> Result<(), AdminError> {
    let res = r.run(program, args).map_err(|e| failed(format!("cannot run {program}: {e}")))?;
    if res.code != 0 {
        return Err(failed(format!("{program} failed")));
    }
    let text: String = hide_keys(&res.text).chars().take(usize::try_from(MAX_SHOW).unwrap_or(usize::MAX)).collect();
    say(out, &format!("{}\n", text.trim_end()))
}

/// One block per config file: `@@ wgN sha256=HEX start_if=ours|foreign|absent`, then the file with
/// every key hidden. The hash is of the real file, for the hash guard of `apply`. A `start_if` file
/// with no config next to it is reported as a block with `conf=absent` and no text, so a new
/// interface of that name is refused instead of overwriting it.
fn show_vpn_conf(p: &Paths, out: &mut dyn Write) -> Result<(), AdminError> {
    let names_in = |dir: &std::path::Path, prefix: &str, suffix: &str| -> Vec<String> {
        match std::fs::read_dir(dir) {
            Ok(d) => d
                .filter_map(Result::ok)
                .filter_map(|e| e.file_name().to_string_lossy().strip_prefix(prefix).and_then(|n| n.strip_suffix(suffix)).map(str::to_string))
                .filter(|n| valid_iface(n))
                .collect(),
            Err(_) => Vec::new(),
        }
    };
    let mut confs = names_in(&p.conf_dir, "", ".conf");
    confs.sort();
    let mut orphans: Vec<String> = names_in(&p.start_if_dir, "start_if.", "").into_iter().filter(|n| !confs.contains(n)).collect();
    orphans.sort();
    let si_word = |n: &str| match start_if_state(p, n) {
        StartIf::Ours => "ours",
        StartIf::Foreign => "foreign",
        StartIf::Absent => "absent",
    };
    let mut text = String::new();
    for n in confs {
        let bytes = std::fs::read(p.conf(&n)).map_err(|e| failed(format!("cannot read {}: {e}", p.conf(&n).display())))?;
        text.push_str(&format!("@@ {n} sha256={} start_if={}\n", sha256_hex(&bytes), si_word(&n)));
        text.push_str(&redact(&String::from_utf8_lossy(&bytes)));
    }
    for n in orphans {
        text.push_str(&format!("@@ {n} sha256={} start_if={} conf=absent\n", sha256_hex(b""), si_word(&n)));
    }
    let capped: String = text.chars().take(usize::try_from(MAX_SHOW).unwrap_or(usize::MAX)).collect();
    say(out, &capped)
}

/// Every private and preshared key in the config files: what no output may ever contain.
fn known_secrets(p: &Paths) -> Vec<String> {
    let Ok(d) = std::fs::read_dir(&p.conf_dir) else { return Vec::new() };
    let mut v = Vec::new();
    for e in d.filter_map(Result::ok) {
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        let f = crate::wgconf::parse(&text);
        v.extend(f.interface.iter().filter_map(|i| i.private_key.as_ref()).chain(f.peers.iter().filter_map(|q| q.preshared.as_ref())).filter(|k| !k.is_hidden()).map(|k| k.expose().to_string()));
    }
    v
}

/// The status of every `wg` interface that is up (read forms that never print keys). As a last
/// layer, a line holding a key from the config files is dropped, whatever `wg` printed.
fn show_wg(p: &Paths, r: &dyn Runner, out: &mut dyn Write) -> Result<(), AdminError> {
    let secrets = known_secrets(p);
    let mut text = String::new();
    for n in live_wg_names(r) {
        if let Ok(t) = read_status(r, &n) {
            text.extend(t.lines().filter(|l| !secrets.iter().any(|s| l.contains(s.as_str()))).map(|l| format!("{l}\n")));
        }
    }
    say(out, &text)
}

/// The rc.conf variables the tool owns, for every interface it may know of, as `VAR=value` lines.
fn show_rcconf(p: &Paths, r: &dyn Runner, out: &mut dyn Write) -> Result<(), AdminError> {
    let cloned = read_rc(r, "cloned_interfaces");
    let mut names: BTreeSet<String> = live_wg_names(r).into_iter().collect();
    names.extend(cloned.iter().flat_map(|c| c.split_whitespace()).filter(|w| valid_iface(w)).map(str::to_string));
    if let Ok(d) = std::fs::read_dir(&p.conf_dir) {
        names.extend(d.filter_map(Result::ok).filter_map(|e| e.file_name().to_string_lossy().strip_suffix(".conf").map(str::to_string)).filter(|n| valid_iface(n)));
    }
    // The router-wide settings that decide which warnings make sense are read along.
    let mut vars: Vec<String> = ["cloned_interfaces", "gateway_enable", "ipv6_gateway_enable", "pf_enable"].map(String::from).to_vec();
    for n in &names {
        vars.extend([format!("ifconfig_{n}"), format!("ifconfig_{n}_ipv6"), format!("ifconfig_{n}_descr")]);
    }
    let mut text = String::new();
    for v in vars {
        if let Some(val) = read_rc(r, &v) {
            text.push_str(&format!("{v}={}\n", val.replace('\n', " ")));
        }
    }
    say(out, &hide_keys(&text))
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
    let reqs = read_requests(stdin)?;
    let changes = build_changes(p, r, &reqs, sha)?;
    // The guard is armed before anything changes: a bad change is what can cut the connection.
    let armed = match guard {
        Some(secs) => Some(start(p, r, secs, clock(), pause)?),
        None => None,
    };
    match apply(p, r, &changes, sha) {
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
    use crate::guard::{armed_file, pending, GuardState};
    use crate::runner::RunOut;
    use crate::testutil::{temp_dir, FakeSystem};
    use std::io;

    /// A real unix time: guard ids have ten digits.
    const NOW: u64 = 1_794_749_707;
    const ID: &str = "1794749707";
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const CREATE: &str = r#"[{"op":"add_interface","iface":"wg9","listen_port":51899,"v4":"10.77.0.1/24","v6":null,"role":"Road"}]"#;
    const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    struct T {
        p: Paths,
        sys: FakeSystem,
    }

    fn fresh(tag: &str) -> T {
        let dir = temp_dir(tag);
        let p = Paths { rc_lock: dir.join("rc.lock"), conf_dir: dir.join("conf"), start_if_dir: dir.join("etc"), backup_dir: dir.join("backups"), state_dir: dir.join("state") };
        std::fs::create_dir_all(&p.start_if_dir).unwrap();
        T { p, sys: FakeSystem::new() }
    }

    fn sha(t: &T) -> String {
        sha256_hex(&std::fs::read(t.p.conf("wg9")).unwrap_or_default())
    }

    fn peer_json(key: &str) -> String {
        format!(r#"[{{"op":"add_peer","iface":"wg9","public_key":"{key}","label":"Phone","allowed":["10.77.0.2/32"],"endpoint":null,"keepalive":25,"preshared":true}}]"#)
    }

    fn go_with(t: &T, r: &dyn Runner, args: &[&str], stdin: &str) -> (Result<(), AdminError>, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let pause = || {
            let _ = std::fs::create_dir_all(&t.p.state_dir);
            let _ = std::fs::write(armed_file(&t.p, &NOW.to_string()), "");
        };
        let res = run(&args, &mut stdin.as_bytes(), &mut out, &t.p, r, &|| NOW, &|_| {}, &pause);
        (res, String::from_utf8(out).unwrap())
    }

    fn go(t: &T, args: &[&str], stdin: &str) -> (Result<(), AdminError>, String) {
        go_with(t, &t.sys, args, stdin)
    }

    fn created(tag: &str) -> T {
        let t = fresh(tag);
        go(&t, &["apply", &sha(&t)], CREATE).0.unwrap();
        t
    }

    fn conf(t: &T) -> String {
        std::fs::read_to_string(t.p.conf("wg9")).unwrap()
    }

    fn peers(t: &T) -> Vec<String> {
        t.sys.iface("wg9").map(|i| i.peers).unwrap_or_default()
    }

    #[test]
    fn helper_refuses_unknown_verbs_and_bad_arguments_before_doing_anything() {
        let t = fresh("a-refuse");
        let good = sha(&t);
        let upper = good.to_uppercase();
        let cases: Vec<Vec<&str>> = vec![
            vec![],
            vec!["frobnicate"],
            vec!["apply"],
            vec!["apply", "abc"],
            vec!["apply", &good[..63]],
            vec!["apply", &upper],
            vec!["apply", &good, "--guard"],
            vec!["apply", &good, "--guard", "abc"],
            vec!["apply", &good, "--guard", "5"],
            vec!["apply", &good, "--guard", "9999"],
            vec!["apply", &good, "--other", "60"],
            vec!["confirm", "1;rm"],
            vec!["confirm", ""],
            vec!["confirm", "1", "2"],
            vec!["restore", "now"],
            vec!["show-wg", "x"],
            vec!["show-vpn-conf", "wg0"],
            vec!["print-sudoers"],
            vec!["guard-run", "1"],
        ];
        for args in cases {
            let (res, _) = go(&t, &args, CREATE);
            assert!(matches!(res, Err(AdminError::Usage(_))), "{args:?}: {res:?}");
        }
        assert!(t.sys.log().is_empty(), "{:?}", t.sys.log());
    }

    #[test]
    fn bad_input_text_is_refused_in_words_and_changes_nothing() {
        let t = created("a-badin");
        let s = sha(&t);
        let before = conf(&t);
        let long = "x".repeat(100);
        let bad = vec![
            "not json".to_string(),
            "{}".to_string(),
            "[]".to_string(),
            r#"[{"op":"raw","text":"[Peer]"}]"#.to_string(),
            r#"[{"op":"remove_peer","iface":"wg9","public_key":"x","extra":1}]"#.to_string(),
            r#"[{"op":"remove_peer","iface":"wg9;reboot","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]"#.to_string(),
            r#"[{"op":"remove_peer","iface":"-wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]"#.to_string(),
            r#"[{"op":"add_peer","iface":"wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","label":"a\n[Peer]\nPublicKey = x","allowed":["10.77.0.2/32"],"endpoint":null,"keepalive":null,"preshared":false}]"#.to_string(),
            r#"[{"op":"add_peer","iface":"wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","label":null,"allowed":["10.77.0.2/32"],"endpoint":"a\nb:1","keepalive":null,"preshared":false}]"#.to_string(),
            r#"[{"op":"add_peer","iface":"wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","label":null,"allowed":["10.77.0.2/32\nPostUp = x"],"endpoint":null,"keepalive":null,"preshared":false}]"#.to_string(),
            format!(r#"[{{"op":"add_peer","iface":"wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","label":"{long}","allowed":["10.77.0.2/32"],"endpoint":null,"keepalive":null,"preshared":false}}]"#),
            r#"[{"op":"add_peer","iface":"wg9","public_key":"AAAA\u0000AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","label":null,"allowed":["10.77.0.2/32"],"endpoint":null,"keepalive":null,"preshared":false}]"#.to_string(),
            // two interfaces in one request
            r#"[{"op":"remove_peer","iface":"wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},{"op":"remove_peer","iface":"wg8","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]"#.to_string(),
        ];
        let calls_before = t.sys.log().len();
        for text in &bad {
            let (res, _) = go(&t, &["apply", &s], text);
            assert!(matches!(res, Err(AdminError::Failed(_) | AdminError::Usage(_))), "{text}: {res:?}");
        }
        assert_eq!(conf(&t), before);
        let mutating = t.sys.log().into_iter().skip(calls_before).filter(|c| c.starts_with("wg setconf") || c.starts_with("wg syncconf") || c.starts_with("sysrc") && c.contains('=')).count();
        assert_eq!(mutating, 0, "nothing was changed");
    }

    #[test]
    fn oversize_and_too_many_requests_are_refused() {
        let t = created("a-big");
        let s = sha(&t);
        let huge = format!("[{}]", "x".repeat(70 * 1024));
        assert!(go(&t, &["apply", &s], &huge).0.is_err());
        let one = r#"{"op":"remove_peer","iface":"wg9","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;
        let many = format!("[{}]", vec![one; 65].join(","));
        assert!(go(&t, &["apply", &s], &many).0.is_err());
    }

    #[test]
    fn creating_an_interface_and_adding_a_peer_in_one_request() {
        let t = fresh("a-two");
        let req = format!(
            r#"[{{"op":"add_interface","iface":"wg9","listen_port":51899,"v4":"10.77.0.1/24","v6":null,"role":null}},{}]"#,
            peer_json(KEY).trim_start_matches('[').trim_end_matches(']')
        );
        let (res, out) = go(&t, &["apply", &sha256_hex(b"")], &req);
        res.unwrap();
        assert!(out.starts_with("ok "), "{out}");
        assert_eq!(peers(&t), vec![KEY]);
        let c = conf(&t);
        assert!(c.contains("PrivateKey = priv") && c.contains("PresharedKey = psk") && c.contains("# name: Phone"), "{c}");
    }

    #[test]
    fn a_peer_edit_changes_the_file_and_a_stale_hash_is_refused() {
        let t = created("a-peer");
        let (res, out) = go(&t, &["apply", &sha(&t)], &peer_json(KEY));
        res.unwrap();
        assert_eq!(out.trim_end(), format!("ok {}", sha(&t)));
        assert_eq!(peers(&t), vec![KEY]);
        let before = conf(&t);
        let (res, _) = go(&t, &["apply", &sha256_hex(b"stale")], &peer_json("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="));
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("changed since")), "{res:?}");
        assert_eq!(conf(&t), before);
    }

    #[test]
    fn the_routers_own_public_key_is_not_accepted_as_a_peer() {
        let t = created("a-own");
        let priv_key = crate::wgconf::parse(&conf(&t)).interface.unwrap().private_key.unwrap();
        let own = public_of(&t.sys, &priv_key).unwrap();
        let (res, _) = go(&t, &["apply", &sha(&t)], &peer_json(&own));
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("own public key")), "{res:?}");
        assert!(peers(&t).is_empty());
    }

    #[test]
    fn a_name_that_is_already_up_or_a_port_in_use_is_refused() {
        let t = fresh("a-clash");
        t.sys.add_iface("wg9", crate::testutil::FakeIface::default());
        assert!(go(&t, &["apply", &sha(&t)], CREATE).0.is_err());
        t.sys.add_iface("wg1", crate::testutil::FakeIface { port: Some(51899), ..Default::default() });
        let other = CREATE.replace("wg9", "wg2");
        let (res, _) = go(&t, &["apply", &sha256_hex(b"")], &other);
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("wg1")), "{res:?}");
    }

    #[test]
    fn apply_without_a_guard_starts_no_guard() {
        let t = fresh("a-noguard");
        go(&t, &["apply", &sha(&t)], CREATE).0.unwrap();
        assert!(!t.sys.log().iter().any(|c| c.starts_with("daemon")), "{:?}", t.sys.log());
    }

    #[test]
    fn apply_with_a_guard_arms_it_before_changing_anything() {
        let t = created("a-guard");
        let before = t.sys.log().len();
        let (res, out) = go(&t, &["apply", &sha(&t), "--guard", "60"], &peer_json(KEY));
        res.unwrap();
        let log: Vec<String> = t.sys.log().into_iter().skip(before).collect();
        let daemon = log.iter().position(|c| c.starts_with("daemon -f -p")).expect("a guard was started");
        let sync = log.iter().position(|c| c.starts_with("wg syncconf")).expect("the peers were synced");
        assert!(daemon < sync, "the guard must be armed first: {log:?}");
        assert_eq!(out.trim_end().rsplit_once(" guard ").map(|x| x.1), Some("1794749707 1794749767 60"), "{out}");
        assert!(matches!(pending(&t.p, NOW + 10), Some(GuardState::Active(_))));
    }

    #[test]
    fn a_change_without_a_guard_waits_while_another_changes_guard_is_waiting() {
        let t = created("a-unguarded-while-guarded");
        go(&t, &["apply", &sha(&t), "--guard", "60"], &peer_json(KEY)).0.unwrap();
        let before = conf(&t);
        let (res, _) = go(&t, &["apply", &sha(&t)], &peer_json("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="));
        assert!(res.unwrap_err().to_string().contains("rollback guard is waiting"));
        assert_eq!(conf(&t), before, "the second change was not made");
    }

    #[test]
    fn the_answer_says_how_many_seconds_are_really_left_when_the_apply_is_done() {
        let t = created("a-left");
        let ticks = std::cell::Cell::new(0);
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
            let _ = std::fs::create_dir_all(&t.p.state_dir);
            let _ = std::fs::write(armed_file(&t.p, &NOW.to_string()), "");
        };
        run(&args, &mut peer_json(KEY).as_bytes(), &mut out, &t.p, &t.sys, &clock, &|_| {}, &pause).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.trim_end().ends_with("guard 1794749707 1794749767 35"), "60 s window, 25 s used: {out}");
    }

    #[test]
    fn a_failed_apply_disarms_the_guard_so_it_cannot_restore_an_older_backup() {
        let t = created("a-disarm");
        let (res, _) = go(&t, &["apply", &sha256_hex(b"stale"), "--guard", "60"], &peer_json(KEY));
        assert!(res.is_err());
        assert_eq!(pending(&t.p, NOW + 10), None, "nothing is waiting");
        t.sys.fail_on("wg syncconf");
        let (res, _) = go(&t, &["apply", &sha(&t), "--guard", "60"], &peer_json(KEY));
        assert!(res.is_err());
        assert_eq!(pending(&t.p, NOW + 10), None, "a restored failure leaves no guard");
    }

    #[test]
    fn the_guard_stays_armed_only_when_the_old_settings_could_not_be_put_back() {
        assert!(keeps_guard(&ChangeError::Failed { detail: "x".into(), restored: false }));
        for e in [ChangeError::Failed { detail: "x".into(), restored: true }, ChangeError::Stale, ChangeError::Invalid("x".into()), ChangeError::Io("x".into())] {
            assert!(!keeps_guard(&e), "{e:?}");
        }
        let t = created("a-keep");
        t.sys.fail_on("wg syncconf");
        t.sys.fail_on("wg syncconf");
        let (res, _) = go(&t, &["apply", &sha(&t), "--guard", "60"], &peer_json(KEY));
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("could NOT")), "{res:?}");
        assert!(matches!(pending(&t.p, NOW + 10), Some(GuardState::Active(_))), "the guard is the last line of defence");
    }

    #[test]
    fn a_guard_that_does_not_start_stops_the_change() {
        let t = created("a-noarm");
        let args: Vec<String> = ["apply", &sha(&t), "--guard", "60"].iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let before = conf(&t);
        let res = run(&args, &mut peer_json(KEY).as_bytes(), &mut out, &t.p, &t.sys, &|| NOW, &|_| {}, &|| {});
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("did not start")), "{res:?}");
        assert_eq!(conf(&t), before);
    }

    #[test]
    fn confirm_keeps_the_change_and_too_late_is_an_error() {
        let t = created("a-confirm");
        go(&t, &["apply", &sha(&t), "--guard", "60"], &peer_json(KEY)).0.unwrap();
        let (res, out) = go(&t, &["confirm", ID], "");
        res.unwrap();
        assert_eq!(out, "ok kept\n");
        go(&t, &["guard-run", ID, "60"], "").0.unwrap();
        assert_eq!(peers(&t), vec![KEY], "confirmed, so the guard did nothing");

        let t2 = created("a-toolate");
        go(&t2, &["apply", &sha(&t2), "--guard", "60"], &peer_json(KEY)).0.unwrap();
        go(&t2, &["guard-run", ID, "60"], "").0.unwrap();
        let (res, _) = go(&t2, &["confirm", ID], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("too late")), "{res:?}");
        assert!(peers(&t2).is_empty(), "the guard restored the old settings");
    }

    #[test]
    fn restore_and_guard_clear_cancel_a_waiting_guard() {
        for verb in ["restore", "guard-clear"] {
            let t = created(&format!("a-cancel-{verb}"));
            go(&t, &["apply", &sha(&t), "--guard", "60"], &peer_json(KEY)).0.unwrap();
            go(&t, &[verb], "").0.unwrap();
            assert_eq!(pending(&t.p, NOW + 1), None, "{verb}: nothing waits");
            let log = t.sys.log().len();
            go(&t, &["guard-run", ID, "60"], "").0.unwrap();
            assert_eq!(t.sys.log().len(), log, "{verb}: the old guard must not touch anything");
        }
    }

    #[test]
    fn a_failed_guard_rollback_makes_confirm_say_so_and_a_wrong_id_is_answered_in_words() {
        let t = created("a-restorefailed");
        go(&t, &["apply", &sha(&t), "--guard", "60"], &peer_json(KEY)).0.unwrap();
        let (res, _) = go(&t, &["confirm", "1234567890"], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("no rollback guard")), "{res:?}");
        assert!(matches!(pending(&t.p, NOW + 1), Some(GuardState::Active(_))));
        std::fs::remove_dir_all(&t.p.backup_dir).unwrap();
        go(&t, &["guard-run", ID, "60"], "").0.unwrap();
        let (res, _) = go(&t, &["confirm", ID], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("could not") && !m.contains("too late")), "{res:?}");
    }

    #[test]
    fn restore_puts_the_old_settings_back() {
        let t = created("a-restore");
        go(&t, &["apply", &sha(&t)], &peer_json(KEY)).0.unwrap();
        let (res, out) = go(&t, &["restore"], "");
        res.unwrap();
        assert_eq!(out, "ok restored\n");
        assert!(peers(&t).is_empty());
    }

    #[test]
    fn the_read_verbs_report_files_status_rc_and_interfaces() {
        let t = created("a-show");
        go(&t, &["apply", &sha(&t)], &peer_json(KEY)).0.unwrap();
        let (_, c) = go(&t, &["show-vpn-conf"], "");
        assert!(c.starts_with(&format!("@@ wg9 sha256={} start_if=ours\n", sha(&t))), "{c}");
        assert!(c.contains("PrivateKey = (hidden)") && c.contains(KEY) && c.contains("ListenPort = 51899"), "{c}");
        let (_, w) = go(&t, &["show-wg"], "");
        assert!(w.starts_with("interface wg9 pubx") && w.contains(&format!("peer {KEY} - 0 0 0")), "{w}");
        let (_, rc) = go(&t, &["show-rcconf"], "");
        assert!(rc.contains("cloned_interfaces=wg9\n") && rc.contains("ifconfig_wg9=inet 10.77.0.1/24\n") && rc.contains("ifconfig_wg9_descr=Road\n"), "{rc}");
        t.sys.set_rc("gateway_enable", "YES");
        t.sys.set_rc("pf_enable", "NO");
        t.sys.set_rc("unrelated_setting", "x");
        let (_, rc) = go(&t, &["show-rcconf"], "");
        assert!(rc.contains("gateway_enable=YES\n") && rc.contains("pf_enable=NO\n") && !rc.contains("unrelated"), "{rc}");
        let (_, i) = go(&t, &["show-ifconfig"], "");
        assert!(i.contains("wg9:") && i.contains("vtnet0:"), "{i}");
        let none = fresh("a-show-none");
        assert_eq!(go(&none, &["show-vpn-conf"], "").1, "");
        std::fs::write(none.p.start_if("wg5"), "echo mine\n").unwrap();
        let (_, orphan) = go(&none, &["show-vpn-conf"], "");
        assert_eq!(orphan, format!("@@ wg5 sha256={} start_if=foreign conf=absent\n", sha256_hex(b"")), "a start_if with no config is reported, not hidden");
        assert_eq!(go(&none, &["show-wg"], "").1, "");
    }

    /// A system that appends a private key to everything every program prints.
    struct Leaky<'a>(&'a FakeSystem);

    impl Runner for Leaky<'_> {
        fn run(&self, p: &str, a: &[&str]) -> io::Result<RunOut> {
            let mut o = self.0.run(p, a)?;
            o.text.push_str(&format!(" PrivateKey = {PRIV}\n{PRIV}"));
            Ok(o)
        }

        fn run_stdin(&self, p: &str, a: &[&str], s: &str) -> io::Result<RunOut> {
            self.0.run_stdin(p, a, s)
        }
    }

    #[test]
    fn no_verb_output_can_contain_a_key() {
        let t = created("a-leak");
        go(&t, &["apply", &sha(&t)], &peer_json(KEY)).0.unwrap();
        let real = crate::wgconf::parse(&conf(&t)).interface.unwrap().private_key.unwrap();
        // A hand-made file with keys in places the tool does not model.
        std::fs::write(t.p.conf("wg5"), format!("[Interface]\nPrivateKey = {PRIV}\nPostUp = echo {PRIV}\nListenPort = 51805\n# {PRIV}\n")).unwrap();
        t.sys.set_rc("ifconfig_wg9_descr", &format!("Road {PRIV}"));
        let leaky = Leaky(&t.sys);
        for verb in ["show-vpn-conf", "show-wg", "show-rcconf", "show-ifconfig"] {
            let (res, out) = go_with(&t, &leaky, &[verb], "");
            let _ = res;
            for secret in [PRIV, real.expose()] {
                assert!(!out.contains(secret), "{verb} leaked a key: {out}");
            }
        }
        let (res, out) = go_with(&t, &leaky, &["print-sudoers", "alice"], "");
        res.unwrap();
        assert!(!out.contains(PRIV));
        // Errors too.
        t.sys.fail_on("wg syncconf");
        let (res, _) = go_with(&t, &leaky, &["apply", &sha(&t)], &peer_json("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="));
        let msg = format!("{res:?}");
        assert!(!msg.contains(PRIV), "{msg}");
    }

    #[test]
    fn hide_keys_keeps_spacing_and_hides_keys_in_any_position() {
        let t = format!("a\tb {PRIV} c\nKey={PRIV}\n\"{PRIV}\" x");
        let h = hide_keys(&t);
        assert!(!h.contains("yAnz5"), "{h}");
        assert!(h.starts_with("a\tb (key hidden) c\nKey=(key hidden)\n"), "{h}");
        assert_eq!(hide_keys("plain text 10.0.0.1/24"), "plain text 10.0.0.1/24");
    }

    #[test]
    fn print_sudoers_prints_the_drop_in_and_refuses_a_bad_user() {
        let t = fresh("a-sudoers");
        let (res, out) = go(&t, &["print-sudoers", "alice"], "");
        res.unwrap();
        assert!(out.contains("alice ALL=(root) NOPASSWD: VBSD_VPN"), "{out}");
        assert!(matches!(go(&t, &["print-sudoers", "root"], "").0, Err(AdminError::Usage(_))));
    }

    const TSKEY: &str = "tskey-auth-kABCDEF1234CNTRL-0123456789abcdefghijklmnop";

    #[test]
    fn ts_reads_show_only_whitelisted_fields() {
        let t = fresh("a-tsread");
        t.sys.ts_install(true, "Running");
        t.sys.ts_set_pref("hostname", "gw");
        let (res, out) = go(&t, &["show-ts"], "");
        res.unwrap();
        assert!(out.starts_with("ts Running example.org router 100.64.0.5\n"), "{out}");
        assert!(!out.contains("SECRETNODE") && !out.contains("LEAK"), "{out}");
        let (res, out) = go(&t, &["show-ts-prefs"], "");
        res.unwrap();
        assert!(out.starts_with("sha256=") && out.contains("hostname=gw\n"), "{out}");
        let none = fresh("a-tsnone");
        assert!(go(&none, &["show-ts"], "").1.starts_with("ts NotInstalled"));
        assert!(matches!(go(&none, &["show-ts-prefs"], "").0, Err(AdminError::Failed(_))));
    }

    #[test]
    fn ts_enable_disable_and_logins_take_no_arguments() {
        let t = fresh("a-tsverbs");
        t.sys.ts_install(false, "Stopped");
        go(&t, &["ts-enable"], "").0.unwrap();
        for bad in [vec!["ts-enable", "x"], vec!["ts-disable", "x"], vec!["ts-login-url", "x"], vec!["ts-login-key", KEY_ARG], vec!["show-ts", "x"], vec!["ts-apply"], vec!["ts-apply", "zz"], vec!["ts-apply", "--guard", "30"]] {
            assert!(matches!(go(&t, &bad, "").0, Err(AdminError::Usage(_))), "{bad:?}");
        }
        go(&t, &["ts-disable"], "").0.unwrap();
        assert!(t.sys.log().join("\n").contains("tailscaled_enable=NO"));
    }

    const KEY_ARG: &str = "tskey-auth-in-an-argument";

    #[test]
    fn ts_login_key_reads_the_key_from_stdin_and_never_prints_it() {
        let t = fresh("a-tskeyin");
        t.sys.ts_install(true, "NeedsLogin");
        let (res, out) = go(&t, &["ts-login-key"], &format!("{TSKEY}\n"));
        res.unwrap();
        assert!(out.starts_with("ok"), "{out}");
        assert!(!out.contains(TSKEY) && !t.sys.log().join("\n").contains(TSKEY));
        assert_eq!(t.sys.ts_keys_seen(), vec![TSKEY.to_string()]);
        let bad = fresh("a-tskeybad");
        bad.sys.ts_install(true, "NeedsLogin");
        let (res, out) = go(&bad, &["ts-login-key"], "not a key");
        assert!(matches!(res, Err(AdminError::Failed(_))) && out.is_empty());
        let huge = "tskey-".to_string() + &"a".repeat(70_000);
        assert!(matches!(go(&bad, &["ts-login-key"], &huge).0, Err(AdminError::Failed(_))));
    }

    #[test]
    fn ts_apply_changes_preferences_from_structured_edits_only() {
        let t = fresh("a-tsapply");
        t.sys.ts_install(true, "Running");
        let sha = crate::tsadmin::prefs_sha(&crate::tsadmin::prefs(&t.sys).unwrap());
        let (res, out) = go(&t, &["ts-apply", &sha], r#"[{"op":"set_shields_up","on":true},{"op":"set_hostname","name":"gw"}]"#);
        res.unwrap();
        assert!(out.starts_with("ok "), "{out}");
        assert_eq!((t.sys.ts_pref("shields-up").as_str(), t.sys.ts_pref("hostname").as_str()), ("true", "gw"));
        let sha = out.trim().strip_prefix("ok ").unwrap().to_string();
        for bad in [r#"[{"op":"raw","args":"--accept-risk=all"}]"#, "[]", "nonsense", r#"[{"op":"set_hostname","name":"a b"}]"#] {
            let (res, _) = go(&t, &["ts-apply", &sha], bad);
            assert!(matches!(res, Err(AdminError::Failed(_))), "{bad}");
        }
        assert_eq!(t.sys.ts_pref("hostname"), "gw");
        let (res, _) = go(&t, &["ts-apply", &"0".repeat(64)], r#"[{"op":"set_shields_up","on":false}]"#);
        assert!(res.is_err_and(|e| e.to_string().contains("changed since")));
    }

    #[test]
    fn a_guarded_ts_apply_is_undone_by_the_guard_unless_confirmed() {
        let t = fresh("a-tsguard");
        t.sys.ts_install(true, "Running");
        let sha = crate::tsadmin::prefs_sha(&crate::tsadmin::prefs(&t.sys).unwrap());
        let (res, out) = go(&t, &["ts-apply", &sha, "--guard", "60"], r#"[{"op":"set_shields_up","on":true},{"op":"down"}]"#);
        res.unwrap();
        assert!(out.starts_with("ok ") && out.contains(&format!(" guard {ID} ")), "{out}");
        assert_eq!(t.sys.ts_state(), "Stopped");
        go(&t, &["guard-run", ID, "60"], "").0.unwrap();
        assert_eq!((t.sys.ts_pref("shields-up").as_str(), t.sys.ts_state().as_str()), ("false", "Running"), "the timer put it back");
    }

    #[test]
    fn a_confirmed_ts_apply_stays_and_a_failed_one_leaves_no_guard_waiting() {
        let t = fresh("a-tsguardok");
        t.sys.ts_install(true, "Running");
        let sha = crate::tsadmin::prefs_sha(&crate::tsadmin::prefs(&t.sys).unwrap());
        go(&t, &["ts-apply", &sha, "--guard", "60"], r#"[{"op":"set_shields_up","on":true}]"#).0.unwrap();
        go(&t, &["confirm", ID], "").0.unwrap();
        go(&t, &["guard-run", ID, "60"], "").0.unwrap();
        assert_eq!(t.sys.ts_pref("shields-up"), "true");
        let bad = fresh("a-tsguardbad");
        bad.sys.ts_install(true, "Running");
        let (res, _) = go(&bad, &["ts-apply", &"0".repeat(64), "--guard", "60"], r#"[{"op":"set_shields_up","on":true}]"#);
        assert!(res.is_err());
        assert!(crate::guard::pending(&bad.p, NOW).is_none(), "a refused change leaves no guard behind");
        assert!(matches!(go(&bad, &["ts-apply", &sha, "--guard", "5"], "[]").0, Err(AdminError::Usage(_))), "only the usual windows");
    }

    #[test]
    fn a_second_guarded_change_is_refused_while_one_waits_and_nothing_changes() {
        let t = fresh("a-tsguard2");
        t.sys.ts_install(true, "Running");
        let sha = crate::tsadmin::prefs_sha(&crate::tsadmin::prefs(&t.sys).unwrap());
        go(&t, &["ts-apply", &sha, "--guard", "60"], r#"[{"op":"set_shields_up","on":true}]"#).0.unwrap();
        let sha2 = crate::tsadmin::prefs_sha(&crate::tsadmin::prefs(&t.sys).unwrap());
        let (res, _) = go(&t, &["ts-apply", &sha2, "--guard", "60"], r#"[{"op":"set_accept_routes","on":true}]"#);
        assert!(res.is_err_and(|e| e.to_string().contains("already waiting")));
        assert_eq!(t.sys.ts_pref("accept-routes"), "");
    }
}
