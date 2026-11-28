//! The root helper's verbs. Each one is deterministic and validates its own arguments again,
//! whatever sudoers allowed: the person who can run them is not trusted with more than they do.

use crate::change::{apply_managed_file, latest_backup, restore_latest, sha256_hex, ChangeError, KeaPaths, Runner};
use crate::kea_blocks::{self, KeaFile};
use crate::subnets::{self, SubnetReq};
use crate::{kea_conf, setup, span, sudoers};
use std::cell::RefCell;
use std::fmt;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The most text any verb reads from its input.
pub const MAX_INPUT: u64 = 1024 * 1024;
/// The most of the lease file `leases` will print.
pub const MAX_LEASES: u64 = 16 * 1024 * 1024;
/// The largest Kea config file `show-kea-conf` reads, and the most files it reads.
pub const MAX_CONF_FILE: u64 = 1024 * 1024;
pub const MAX_CONF_FILES: usize = 32;
/// The most of the interface list `show-ifconfig` prints.
pub const MAX_IFCONFIG: usize = 1024 * 1024;
/// The most jails `print-sudoers` lists.
pub const MAX_JAILS: usize = 16;
/// The most interface names one `interfaces-apply` takes.
pub const MAX_INTERFACES: usize = 64;

pub const USAGE: &str = "usage: vbsd-dhcp-admin leases | show-kea-conf | show-ifconfig | subnets-apply SHA256 | subnets-restore | interfaces-apply SHA256 | setup-apply SHA256 | setup-revert SHA256 | setup-restore | print-sudoers USER [JAIL...]";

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

fn failed(message: impl Into<String>) -> AdminError {
    AdminError::Failed(message.into())
}

fn usage() -> AdminError {
    AdminError::Usage(USAGE.to_string())
}

/// A SHA-256 as 64 lower-case hex digits.
fn check_sha(text: &str) -> Result<&str, AdminError> {
    if text.len() == 64 && text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        Ok(text)
    } else {
        Err(usage())
    }
}

fn conf_dir(p: &KeaPaths) -> PathBuf {
    p.conf.parent().map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

fn read_all(input: &mut dyn Read, cap: u64, what: &str) -> Result<String, AdminError> {
    let mut text = String::new();
    input.take(cap + 1).read_to_string(&mut text).map_err(|e| failed(format!("cannot read {what}: {e}")))?;
    if text.len() as u64 > cap {
        return Err(failed(format!("{what} is too big")));
    }
    Ok(text)
}

/// Reads an included file for the screens. A relative path is read from the config's folder so a hand
/// written config still shows; Kea itself looks in its working directory (`/` under `service`), so
/// the change check (run from `/`) refuses such a config and says so.
fn include_reader(p: &KeaPaths) -> impl Fn(&Path) -> std::io::Result<String> {
    let dir = conf_dir(p);
    move |path: &Path| std::fs::read_to_string(if path.is_absolute() { path.to_path_buf() } else { dir.join(path) })
}

fn read_conf(p: &KeaPaths) -> Result<String, AdminError> {
    std::fs::read_to_string(&p.conf).map_err(|e| failed(format!("cannot read {}: {e}", p.conf.display())))
}

fn say(out: &mut dyn Write, text: &str) -> Result<(), AdminError> {
    out.write_all(text.as_bytes()).map_err(|e| failed(format!("cannot write the answer: {e}")))
}

/// Run one verb. `args` are the arguments after the program name.
///
/// # Errors
/// [`AdminError::Usage`] for a request that is not one of the verbs or has bad arguments,
/// [`AdminError::Failed`] with a plain sentence when it cannot be done.
pub fn run(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, p: &KeaPaths, r: &dyn Runner) -> Result<(), AdminError> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["leases"] => leases(p, out),
        ["show-kea-conf"] => show_kea_conf(p, out),
        ["show-ifconfig"] => show_ifconfig(r, out),
        ["subnets-apply", sha] => subnets_apply(p, r, check_sha(sha)?, stdin, out),
        ["subnets-restore"] => {
            restore_latest(p, r, &setup::file_path(&conf_dir(p)))?;
            say(out, "ok\n")
        }
        ["interfaces-apply", sha] => interfaces_apply(p, r, check_sha(sha)?, stdin, out),
        ["setup-apply", sha] => setup_apply(p, r, check_sha(sha)?, out),
        ["setup-revert", sha] => setup_revert(p, r, check_sha(sha)?, out),
        ["setup-restore"] => {
            main_restore_allowed(p)?;
            restore_latest(p, r, &p.conf)?;
            say(out, "ok\n")
        }
        ["print-sudoers", user, jails @ ..] if jails.len() <= MAX_JAILS => {
            let jails: Vec<String> = jails.iter().map(|j| (*j).to_string()).collect();
            say(out, &sudoers::render(user, &jails).map_err(AdminError::Usage)?)
        }
        _ => Err(usage()),
    }
}

/// The main Kea config and every file it includes, for a TUI that cannot read them itself. Only
/// files under the Kea config folder are read (a path that leaves it, by `..`, an absolute path or a
/// link, is refused), at most [`MAX_CONF_FILES`] files of at most [`MAX_CONF_FILE`] bytes each.
fn show_kea_conf(p: &KeaPaths, out: &mut dyn Write) -> Result<(), AdminError> {
    let main = read_capped(&p.conf)?;
    let dir = std::fs::canonicalize(conf_dir(p)).map_err(|e| failed(format!("cannot open the Kea config folder: {e}")))?;
    let seen: RefCell<Vec<KeaFile>> = RefCell::new(Vec::new());
    let read = |path: &Path| -> std::io::Result<String> {
        let denied = |why: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why.to_string());
        let shown = path.to_string_lossy().to_string();
        if shown.contains(['\n', '\r']) {
            return Err(denied("its name has a line break in it"));
        }
        if let Some(done) = seen.borrow().iter().find(|f| f.path == shown) {
            return Ok(done.text.clone());
        }
        if seen.borrow().len() >= MAX_CONF_FILES {
            return Err(denied(&format!("the config includes more than {MAX_CONF_FILES} files")));
        }
        let resolved = if path.is_absolute() { path.to_path_buf() } else { dir.join(path) };
        let real = std::fs::canonicalize(&resolved)?;
        if !real.starts_with(&dir) {
            return Err(denied("it is outside the Kea config folder, so vbsd-dhcp will not read it"));
        }
        let text = read_capped(&real).map_err(|e| std::io::Error::other(e.to_string()))?;
        seen.borrow_mut().push(KeaFile { path: shown, text: text.clone() });
        Ok(text)
    };
    kea_conf::parse(&main, &read).map_err(|e| failed(e.to_string()))?;
    let mut files = vec![KeaFile { path: p.conf.display().to_string(), text: main }];
    files.extend(seen.into_inner());
    say(out, &kea_blocks::render(&files))
}

/// A text file of at most [`MAX_CONF_FILE`] bytes.
fn read_capped(path: &Path) -> Result<String, AdminError> {
    let handle = std::fs::File::open(path).map_err(|e| failed(format!("cannot read {}: {e}", path.display())))?;
    let mut text = String::new();
    handle.take(MAX_CONF_FILE + 1).read_to_string(&mut text).map_err(|e| failed(format!("cannot read {} as text: {e}", path.display())))?;
    if text.len() as u64 > MAX_CONF_FILE {
        return Err(failed(format!("{} is larger than {MAX_CONF_FILE} bytes; vbsd-dhcp will not read it", path.display())));
    }
    Ok(text)
}

fn show_ifconfig(r: &dyn Runner, out: &mut dyn Write) -> Result<(), AdminError> {
    let res = r.run("/sbin/ifconfig", &["-a"], &[]).map_err(|e| failed(format!("cannot run ifconfig: {e}")))?;
    if res.code != 0 {
        return Err(failed("ifconfig failed"));
    }
    let text: String = res.text.chars().take(MAX_IFCONFIG).collect();
    say(out, &format!("{}\n", text.trim_end()))
}

/// The lease file as text, at most `cap` bytes: the header line and, for a bigger file, the END of it
/// (Kea appends, and the newest row of an address wins, so the end is the part that matters).
fn read_lease_file(mut f: std::fs::File, cap: u64) -> std::io::Result<String> {
    use std::io::{BufRead, Seek, SeekFrom};
    let len = f.metadata()?.len();
    if len <= cap {
        let mut s = String::new();
        f.take(cap).read_to_string(&mut s)?;
        return Ok(s);
    }
    let mut header = String::new();
    std::io::BufReader::new((&f).take(4096)).read_line(&mut header)?;
    f.seek(SeekFrom::Start(len - cap))?;
    let mut rest = Vec::new();
    f.take(cap).read_to_end(&mut rest)?;
    // Drop the row the cut went through.
    let from = rest.iter().position(|b| *b == b'\n').map_or(rest.len(), |i| i + 1);
    Ok(format!("{}{}", header, String::from_utf8_lossy(rest.get(from..).unwrap_or_default())))
}

fn leases(p: &KeaPaths, out: &mut dyn Write) -> Result<(), AdminError> {
    let text = read_conf(p)?;
    let conf = kea_conf::parse(&text, &include_reader(p)).map_err(|e| failed(e.to_string()))?;
    let file = conf.lease_file.ok_or_else(|| failed("the Kea config names no lease file"))?;
    let handle = match std::fs::File::open(&file) {
        Ok(h) => h,
        // Kea has not written its lease file yet: there are no leases, which is an answer.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return say(out, ""),
        Err(e) => return Err(failed(format!("cannot read {}: {e}", file.display()))),
    };
    let text = read_lease_file(handle, MAX_LEASES).map_err(|e| failed(format!("cannot read {}: {e}", file.display())))?;
    say(out, &text)
}

/// The subnets arrive as JSON (only the keys the tool manages), are merged into the current file,
/// checked and written by this program. The caller never supplies file text or an include path.
fn subnets_apply(p: &KeaPaths, r: &dyn Runner, sha: &str, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<(), AdminError> {
    let dir = conf_dir(p);
    let target = setup::file_path(&dir);
    let main = read_conf(p)?;
    if setup::state(&main, &dir) != setup::SetupState::Done {
        return Err(failed("the subnets are not set up for vbsd-dhcp yet: run the setup first"));
    }
    let json = read_all(stdin, MAX_INPUT, "the new subnets")?;
    let reqs: Vec<SubnetReq> = serde_json::from_str(&json).map_err(|e| failed(format!("the request is not a valid subnet list: {e}")))?;
    let current_text = std::fs::read_to_string(&target).map_err(|e| failed(format!("cannot read {}: {e}", target.display())))?;
    if sha256_hex(current_text.as_bytes()) != sha {
        return Err(ChangeError::Stale.into());
    }
    let current = subnets::parse(&current_text).map_err(|e| failed(format!("{} is not a list vbsd-dhcp understands: {e}", target.display())))?;
    let merged = subnets::merge(&current, &reqs);
    let problems = subnets::problems(&merged);
    if !problems.is_empty() {
        return Err(failed(format!("{}; nothing was changed", problems.join("; "))));
    }
    let applied = apply_managed_file(p, r, &target, &subnets::render(&merged), sha)?;
    say(out, &ok_line(&applied))
}

fn interfaces_apply(p: &KeaPaths, r: &dyn Runner, sha: &str, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<(), AdminError> {
    let main = read_conf(p)?;
    if sha256_hex(main.as_bytes()) != sha {
        return Err(ChangeError::Stale.into());
    }
    let json = read_all(stdin, MAX_INPUT, "the interface list")?;
    let names: Vec<String> = serde_json::from_str(&json).map_err(|e| failed(format!("the request is not a list of interface names: {e}")))?;
    if names.len() > MAX_INTERFACES {
        return Err(failed("too many interfaces"));
    }
    if let Some(bad) = names.iter().find(|n| !valid_interface(n)) {
        return Err(failed(format!("{bad:?} is not an interface name")));
    }
    let list = span::interface_list(&names);
    let at = span::find(&main, &["Dhcp4", "interfaces-config", "interfaces"]).map_err(failed)?;
    let applied = apply_managed_file(p, r, &p.conf, &span::replace(&main, at, &list), sha)?;
    say(out, &ok_line(&applied))
}

/// `ok SHA`, with ` stopped` after it when Kea was not running (so nothing was loaded).
fn ok_line(a: &crate::change::Applied) -> String {
    format!("ok {}{}\n", a.new_sha, if a.kea_running { "" } else { " stopped" })
}

/// An interface name: letters, digits, `_` and `.`, at most 16.
#[must_use]
pub fn valid_interface(n: &str) -> bool {
    // Kea also takes `name/address` to listen on one address of a card.
    let (name, addr) = n.split_once('/').map_or((n, None), |(a, b)| (a, Some(b)));
    !name.is_empty() && name.len() <= 16 && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.') && addr.is_none_or(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
}

fn setup_apply(p: &KeaPaths, r: &dyn Runner, sha: &str, out: &mut dyn Write) -> Result<(), AdminError> {
    // The plan is computed here from the config as it is now, never taken from the caller: the
    // sha only says "this is the config the preview was made from".
    // Held for the whole setup: it creates files first, and the other Kea tool must not change the
    // config between the check and the install.
    let _lock = crate::change::lock(p)?;
    let current = read_conf(p)?;
    if sha256_hex(current.as_bytes()) != sha {
        return Err(ChangeError::Stale.into());
    }
    let plan = setup::plan(&current, &conf_dir(p)).map_err(AdminError::Failed)?;
    let mut created: Vec<PathBuf> = Vec::new();
    // Files of the tool's own that an eject left behind: replaced, and put back if the setup fails.
    let mut replaced: Vec<(PathBuf, String)> = Vec::new();
    for (path, text) in &plan.files {
        let ours_left_behind = match std::fs::read_to_string(path) {
            Ok(existing) if existing == *text => continue,
            Ok(existing) if existing.starts_with(subnets::MARK) => Some(existing),
            Ok(_) => return Err(failed(format!("{} already exists and vbsd-dhcp did not write it; setup will not overwrite it", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(failed(format!("{} exists but cannot be read ({e}); setup will not touch it", path.display()))),
        };
        let undo = |created: &[PathBuf], replaced: &[(PathBuf, String)]| {
            remove_all(created);
            for (p, old) in replaced {
                let _ = std::fs::write(p, old);
            }
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).mode(0o644);
        if ours_left_behind.is_some() {
            options.truncate(true);
        } else {
            options.create_new(true);
        }
        let mut file = options.open(path).map_err(|e| {
            undo(&created, &replaced);
            failed(format!("cannot create {}: {e}", path.display()))
        })?;
        match ours_left_behind {
            Some(old) => replaced.push((path.clone(), old)),
            None => created.push(path.clone()),
        }
        if let Err(e) = file.write_all(text.as_bytes()) {
            undo(&created, &replaced);
            return Err(failed(format!("cannot write {}: {e}", path.display())));
        }
    }
    match crate::change::apply_managed_file_locked(p, r, &p.conf, &plan.new_main, sha) {
        Ok(applied) => say(out, &ok_line(&applied)),
        Err(e) => {
            // The file the config includes must not go while the config may still include it.
            if may_still_include(&e) {
                return Err(failed(format!("{e}; subnets.json was left in place because the old config may not be back")));
            }
            remove_all(&created);
            for (path, old) in &replaced {
                let _ = std::fs::write(path, old);
            }
            Err(e.into())
        }
    }
}

/// Undoing a change of the main config must not undo the setup (or the eject) as a side effect:
/// the newest backup has to be in the same state as the config now.
fn main_restore_allowed(p: &KeaPaths) -> Result<(), AdminError> {
    let Some(backup) = latest_backup(p, &p.conf) else { return Ok(()) };
    let dir = conf_dir(p);
    let now = setup::state(&read_conf(p)?, &dir);
    let then = setup::state(&std::fs::read_to_string(&backup).map_err(|e| failed(format!("cannot read {}: {e}", backup.display())))?, &dir);
    if (now == setup::SetupState::Done) != (then == setup::SetupState::Done) {
        return Err(failed("the newest backup of the Kea config is from before the setup or the eject, so putting it back would undo that; use S or E in vbsd-dhcp for that, not undo"));
    }
    Ok(())
}

/// After this failure, can the live main config still be the new one (the one that includes the file)?
fn may_still_include(e: &ChangeError) -> bool {
    matches!(e, ChangeError::ReloadFailed { restored: false, .. } | ChangeError::VerifyFailed { restored: false, .. })
}

fn remove_all(paths: &[PathBuf]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

fn setup_revert(p: &KeaPaths, r: &dyn Runner, sha: &str, out: &mut dyn Write) -> Result<(), AdminError> {
    let current = read_conf(p)?;
    if sha256_hex(current.as_bytes()) != sha {
        return Err(ChangeError::Stale.into());
    }
    let new_main = setup::revert_plan(&current, &include_reader(p), &conf_dir(p)).map_err(AdminError::Failed)?;
    let applied = apply_managed_file(p, r, &p.conf, &new_main, sha)?;
    say(out, &ok_line(&applied))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{inline_kea_tree, FakeRunner, KeaTree};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    fn go(t: &KeaTree, r: &FakeRunner, list: &[&str], stdin: &str) -> (Result<(), AdminError>, String) {
        let mut out = Vec::new();
        let res = run(&args(list), &mut stdin.as_bytes(), &mut out, &t.paths, r);
        (res, String::from_utf8_lossy(&out).to_string())
    }

    fn sha_of(p: &std::path::Path) -> String {
        sha256_hex(&std::fs::read(p).unwrap())
    }

    /// A tree whose subnet list is already moved to the tool's file; the subnet keeps a reservations
    /// include and some keys the tool does not know.
    fn done_tree(tag: &str) -> KeaTree {
        let t = inline_kea_tree(tag);
        let reservations = t.dir.join("reservations-1.json");
        std::fs::write(&reservations, "[]\n").unwrap();
        std::fs::write(
            &t.conf,
            format!(
                "// hand-written\n{{ \"Dhcp4\": {{\n  \"interfaces-config\": {{ \"interfaces\": [ \"em1\" ] }},\n  \"subnet4\": <?include \"{}\"?>\n}} }}\n",
                t.dir.join("subnets.json").display()
            ),
        )
        .unwrap();
        std::fs::write(
            t.dir.join("subnets.json"),
            format!(
                "{}\n[\n  {{ \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"user-context\": {{ \"a\": 1 }},\n    \"option-data\": [ {{ \"name\": \"tftp-server-name\", \"data\": \"x\" }} ],\n    \"reservations\": <?include \"{}\"?> }}\n]\n",
                crate::subnets::MARK,
                reservations.display()
            ),
        )
        .unwrap();
        t
    }

    fn req(id: u32, subnet: &str, routers: &str) -> String {
        format!("{{\"id\":{id},\"subnet\":\"{subnet}\",\"interface\":null,\"lifetime\":null,\"pools\":[],\"routers\":{routers},\"dns\":[],\"domain\":null,\"ntp\":[]}}")
    }

    #[test]
    fn bad_arguments_are_usage_errors_and_nothing_runs() {
        let t = done_tree("adm-bad");
        let r = FakeRunner::new();
        let sha = sha_of(&t.conf);
        for bad in [
            vec![],
            vec!["frobnicate"],
            vec!["subnets-apply"],
            vec!["subnets-apply", "abc"],
            vec!["subnets-apply", sha.to_uppercase().as_str()],
            vec!["interfaces-apply", "zz"],
            vec!["setup-apply"],
            vec!["setup-revert", "1"],
            vec!["leases", "extra"],
            vec!["show-kea-conf", "extra"],
            vec!["show-ifconfig", "-a"],
            vec!["subnets-restore", "now"],
            vec!["print-sudoers"],
        ] {
            let (res, _) = go(&t, &r, &bad, "[]");
            assert!(matches!(res, Err(AdminError::Usage(_))), "{bad:?} -> {res:?}");
        }
        assert!(r.calls().is_empty());
    }

    #[test]
    fn setup_moves_the_subnets_and_eject_puts_them_back() {
        let t = inline_kea_tree("adm-setup");
        let r = FakeRunner::new();
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, out) = go(&t, &r, &["setup-apply", &sha_of(&t.conf)], "");
        res.unwrap();
        assert!(out.starts_with("ok "), "{out}");
        let main = std::fs::read_to_string(&t.conf).unwrap();
        assert!(main.contains("subnets.json") && main.contains("// hand-written") && !main.contains("printer"));
        assert!(std::fs::read_to_string(t.dir.join("subnets.json")).unwrap().contains("\"printer\""), "the inline reservations went with the subnet");
        let calls = r.calls();
        assert!(calls[0].starts_with("kea-dhcp4 -t ") && calls.iter().any(|c| c.starts_with("keactrl reload")), "{calls:?}");
        let (res, _) = go(&t, &r, &["setup-revert", &sha_of(&t.conf)], "");
        res.unwrap();
        let back = std::fs::read_to_string(&t.conf).unwrap();
        assert!(!back.contains("subnets.json") && back.contains("\"printer\"") && back.contains("// hand-written"));
        assert!(crate::subnets::parse(&back[crate::span::find(&back, &["Dhcp4", "subnet4"]).unwrap().0..crate::span::find(&back, &["Dhcp4", "subnet4"]).unwrap().1]).is_ok());
        assert_ne!(back, before, "the layout of the list is the tool's, the content is the same");
    }

    #[test]
    fn setup_with_a_stale_hash_or_an_existing_other_file_changes_nothing() {
        let t = inline_kea_tree("adm-setup-stale");
        let r = FakeRunner::new();
        let (res, _) = go(&t, &r, &["setup-apply", &sha256_hex(b"other")], "");
        assert!(res.unwrap_err().to_string().contains("changed since the preview"));
        std::fs::write(t.dir.join("subnets.json"), "someone else's file").unwrap();
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, _) = go(&t, &r, &["setup-apply", &sha_of(&t.conf)], "");
        assert!(res.unwrap_err().to_string().contains("will not overwrite"), "a file that is not the tool's is never replaced");
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), before);
        assert_eq!(std::fs::read_to_string(t.dir.join("subnets.json")).unwrap(), "someone else's file");
        assert!(r.calls().is_empty());
    }

    #[test]
    fn a_setup_after_an_eject_replaces_the_tools_own_left_over_file() {
        let t = inline_kea_tree("adm-resetup");
        let r = FakeRunner::new();
        go(&t, &r, &["setup-apply", &sha_of(&t.conf)], "").0.unwrap();
        go(&t, &r, &["setup-revert", &sha_of(&t.conf)], "").0.unwrap();
        let left = t.dir.join("subnets.json");
        assert!(left.exists(), "an eject leaves the file");
        // The config changed in the meantime: the old file is stale and must not stop a new setup.
        std::fs::write(&left, format!("{}\n[ ]\n", crate::subnets::MARK)).unwrap();
        let (res, _) = go(&t, &r, &["setup-apply", &sha_of(&t.conf)], "");
        res.unwrap();
        assert!(std::fs::read_to_string(&left).unwrap().contains("\"subnet\""), "the file was regenerated from the config");
    }

    #[test]
    fn a_failed_resetup_puts_the_left_over_file_back() {
        let t = inline_kea_tree("adm-resetup-fail");
        let r = FakeRunner::new();
        let left = t.dir.join("subnets.json");
        let old = format!("{}\n[ ]\n", crate::subnets::MARK);
        std::fs::write(&left, &old).unwrap();
        r.script("kea-dhcp4", &[1]);
        assert!(go(&t, &r, &["setup-apply", &sha_of(&t.conf)], "").0.is_err());
        assert_eq!(std::fs::read_to_string(&left).unwrap(), old);
    }

    #[test]
    fn a_failed_setup_check_removes_the_file_it_made() {
        let t = inline_kea_tree("adm-setup-fail");
        let r = FakeRunner::new();
        r.script("kea-dhcp4", &[1]);
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, _) = go(&t, &r, &["setup-apply", &sha_of(&t.conf)], "");
        assert!(res.is_err());
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), before);
        assert!(!t.dir.join("subnets.json").exists());
    }

    #[test]
    fn a_subnet_change_keeps_everything_the_tool_does_not_manage() {
        let t = done_tree("adm-subnets");
        let r = FakeRunner::new();
        let file = t.dir.join("subnets.json");
        let body = format!("[{}]", req(1, "192.0.2.0/24", "[\"192.0.2.1\"]"));
        let (res, out) = go(&t, &r, &["subnets-apply", &sha_of(&file)], &body);
        res.unwrap();
        assert!(out.starts_with("ok "));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\"routers\", \"data\": \"192.0.2.1\""), "{text}");
        assert!(text.contains("tftp-server-name") && text.contains("\"user-context\"") && text.contains("reservations-1.json"), "{text}");
        assert!(text.contains("<?include"), "the reservations include is still an include line: {text}");
        let calls = r.calls();
        assert!(calls[0].starts_with("kea-dhcp4 -t ") && calls.iter().any(|c| c.starts_with("keactrl reload")), "{calls:?}");
    }

    #[test]
    fn a_new_subnet_is_added_and_one_left_out_is_removed() {
        let t = done_tree("adm-subnets-add");
        let r = FakeRunner::new();
        let file = t.dir.join("subnets.json");
        let body = format!("[{},{}]", req(1, "192.0.2.0/24", "[]"), req(2, "198.51.100.0/24", "[\"198.51.100.1\"]"));
        go(&t, &r, &["subnets-apply", &sha_of(&file)], &body).0.unwrap();
        assert_eq!(crate::subnets::parse(&std::fs::read_to_string(&file).unwrap()).unwrap().len(), 2);
        let body = format!("[{}]", req(2, "198.51.100.0/24", "[]"));
        go(&t, &r, &["subnets-apply", &sha_of(&file)], &body).0.unwrap();
        let left = crate::subnets::parse(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(left.iter().map(|s| s.id).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn a_subnet_request_cannot_carry_an_include_path_unknown_keys_or_bad_values() {
        let t = done_tree("adm-subnets-bad");
        let r = FakeRunner::new();
        let file = t.dir.join("subnets.json");
        let before = std::fs::read_to_string(&file).unwrap();
        let sha = sha_of(&file);
        let evil = "[{\"id\":1,\"subnet\":\"192.0.2.0/24\",\"interface\":null,\"lifetime\":null,\"pools\":[],\"routers\":[],\"dns\":[],\"domain\":null,\"ntp\":[],\"reservations\":\"/etc/master.passwd\"}]";
        assert!(go(&t, &r, &["subnets-apply", &sha], evil).0.is_err());
        let overlap = format!("[{},{}]", req(1, "192.0.2.0/24", "[]"), req(2, "192.0.2.128/25", "[]"));
        assert!(go(&t, &r, &["subnets-apply", &sha], &overlap).0.unwrap_err().to_string().contains("overlap"));
        assert!(go(&t, &r, &["subnets-apply", &sha], "{}").0.is_err());
        assert!(go(&t, &r, &["subnets-apply", &sha256_hex(b"other")], "[]").0.unwrap_err().to_string().contains("changed since the preview"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        assert!(r.calls().is_empty(), "{:?}", r.calls());
    }

    #[test]
    fn subnets_cannot_be_changed_before_the_setup() {
        let t = inline_kea_tree("adm-subnets-nosetup");
        let r = FakeRunner::new();
        let (res, _) = go(&t, &r, &["subnets-apply", &sha256_hex(b"")], "[]");
        assert!(res.unwrap_err().to_string().contains("run the setup first"));
        assert!(r.calls().is_empty());
    }

    #[test]
    fn a_failed_check_leaves_the_subnet_file_as_it_was() {
        let t = done_tree("adm-subnets-checkfail");
        let r = FakeRunner::new();
        r.script("kea-dhcp4", &[1]);
        let file = t.dir.join("subnets.json");
        let before = std::fs::read_to_string(&file).unwrap();
        let (res, _) = go(&t, &r, &["subnets-apply", &sha_of(&file)], &format!("[{}]", req(1, "192.0.2.0/24", "[\"192.0.2.1\"]")));
        assert!(res.unwrap_err().to_string().contains("Kea's own check refused"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }

    #[test]
    fn restore_puts_the_previous_subnet_file_back() {
        let t = done_tree("adm-restore");
        let r = FakeRunner::new();
        let file = t.dir.join("subnets.json");
        let before = std::fs::read_to_string(&file).unwrap();
        go(&t, &r, &["subnets-apply", &sha_of(&file)], &format!("[{}]", req(1, "192.0.2.0/24", "[\"192.0.2.1\"]"))).0.unwrap();
        assert_ne!(std::fs::read_to_string(&file).unwrap(), before);
        go(&t, &r, &["subnets-restore"], "").0.unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }

    #[test]
    fn the_interface_list_changes_and_nothing_else_in_the_main_config_does() {
        let t = done_tree("adm-ifaces");
        let r = FakeRunner::new();
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, _) = go(&t, &r, &["interfaces-apply", &sha_of(&t.conf)], "[\"em1\",\"em2\"]");
        res.unwrap();
        let after = std::fs::read_to_string(&t.conf).unwrap();
        assert_eq!(after, before.replace("[ \"em1\" ]", "[ \"em1\", \"em2\" ]"));
        go(&t, &r, &["setup-restore"], "").0.unwrap();
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), before);
    }

    #[test]
    fn bad_interface_names_and_stale_hashes_change_nothing() {
        let t = done_tree("adm-ifaces-bad");
        let r = FakeRunner::new();
        let before = std::fs::read_to_string(&t.conf).unwrap();
        for body in ["[\"em1; rm\"]", "[\"\"]", "[\"a b\"]", "{}", "[1]", "[\"em1\\\" ] }, \\\"x\\\": [\"]"] {
            assert!(go(&t, &r, &["interfaces-apply", &sha_of(&t.conf)], body).0.is_err(), "{body}");
        }
        assert!(go(&t, &r, &["interfaces-apply", &sha256_hex(b"x")], "[\"em1\"]").0.unwrap_err().to_string().contains("changed since the preview"));
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), before);
        assert!(r.calls().is_empty());
    }

    #[test]
    fn show_kea_conf_prints_the_main_file_and_what_it_includes_and_refuses_outside_files() {
        let t = done_tree("adm-show");
        let r = FakeRunner::new();
        let (res, out) = go(&t, &r, &["show-kea-conf"], "");
        res.unwrap();
        let files = crate::kea_blocks::parse(&out).unwrap();
        let names: Vec<String> = files.iter().map(|f| f.path.rsplit('/').next().unwrap().to_string()).collect();
        assert_eq!(names, ["kea-dhcp4.conf", "subnets.json", "reservations-1.json"], "{names:?}");
        std::fs::write(&t.conf, "{ \"Dhcp4\": { \"subnet4\": <?include \"/etc/passwd\"?> } }").unwrap();
        let (res, _) = go(&t, &r, &["show-kea-conf"], "");
        assert!(res.unwrap_err().to_string().contains("outside the Kea config folder"));
    }

    #[test]
    fn undo_of_the_main_config_will_not_undo_the_setup_or_the_eject() {
        let t = inline_kea_tree("adm-undo-setup");
        let r = FakeRunner::new();
        let main = std::fs::read_to_string(&t.conf).unwrap().replace("\"Dhcp4\": {", "\"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ ] },");
        std::fs::write(&t.conf, main).unwrap();
        go(&t, &r, &["setup-apply", &sha_of(&t.conf)], "").0.unwrap();
        let after_setup = std::fs::read_to_string(&t.conf).unwrap();
        let (res, _) = go(&t, &r, &["setup-restore"], "");
        assert!(res.unwrap_err().to_string().contains("before the setup"), "the backup is the inline config");
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), after_setup);
        // A later change of the main config (the interface list) can be undone.
        go(&t, &r, &["interfaces-apply", &sha_of(&t.conf)], "[\"em1\"]").0.unwrap();
        go(&t, &r, &["setup-restore"], "").0.unwrap();
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), after_setup);
    }

    #[test]
    fn the_subnet_file_stays_when_the_old_config_may_not_be_back() {
        assert!(may_still_include(&ChangeError::ReloadFailed { detail: String::new(), restored: false }));
        assert!(may_still_include(&ChangeError::VerifyFailed { detail: String::new(), restored: false }));
        assert!(!may_still_include(&ChangeError::ReloadFailed { detail: String::new(), restored: true }));
        assert!(!may_still_include(&ChangeError::CheckFailed(String::new())));
        assert!(!may_still_include(&ChangeError::Stale));
    }

    #[test]
    fn leases_are_found_through_a_relative_include_in_the_configs_folder() {
        let t = inline_kea_tree("adm-relative");
        let r = FakeRunner::new();
        let leases = t.dir.join("kea-leases4.csv");
        std::fs::write(t.dir.join("lease-db.json"), format!("{{ \"type\": \"memfile\", \"name\": \"{}\" }}", leases.display())).unwrap();
        std::fs::write(&t.conf, "{ \"Dhcp4\": { \"lease-database\": <?include \"lease-db.json\"?>, \"subnet4\": [ ] } }").unwrap();
        let (res, out) = go(&t, &r, &["leases"], "");
        res.unwrap();
        assert!(out.contains("192.0.2.150"), "{out}");
    }

    #[test]
    fn a_big_lease_file_gives_its_header_and_its_end_not_its_start() {
        let path = std::env::temp_dir().join(format!("vbsd-dhcp-leasetail-{}", std::process::id()));
        let mut text = String::from("address,hwaddr\n");
        for i in 0..200 {
            text.push_str(&format!("192.0.2.{i},aa:bb:cc:00:00:{i:02x}\n"));
        }
        std::fs::write(&path, &text).unwrap();
        let got = read_lease_file(std::fs::File::open(&path).unwrap(), 300).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(got.starts_with("address,hwaddr\n"), "{got}");
        assert!(got.contains("192.0.2.199,") && !got.contains("192.0.2.1,"), "{got}");
        assert!(got.lines().skip(1).all(|l| l.split(',').count() == 2), "no half row: {got}");
    }

    #[test]
    fn leases_and_the_interface_list_are_read_only_verbs() {
        let t = inline_kea_tree("adm-leases");
        let r = FakeRunner::new();
        r.answer("ifconfig", "em0: flags=1\n\tinet 192.0.2.1 netmask 0xffffff00");
        let (res, out) = go(&t, &r, &["leases"], "");
        res.unwrap();
        assert!(out.contains("192.0.2.150"));
        let (res, out) = go(&t, &r, &["show-ifconfig"], "");
        res.unwrap();
        assert!(out.contains("em0") && r.calls().iter().any(|c| c.starts_with("/sbin/ifconfig -a")), "{:?}", r.calls());
    }

    #[test]
    fn print_sudoers_works_and_refuses_bad_names() {
        let t = done_tree("adm-sudoers");
        let r = FakeRunner::new();
        assert!(go(&t, &r, &["print-sudoers", "alice"], "").1.contains("alice ALL=(root)"));
        assert!(matches!(go(&t, &r, &["print-sudoers", "root"], "").0, Err(AdminError::Usage(_))));
    }
}
