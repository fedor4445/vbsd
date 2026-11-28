//! The root helper's verbs. Each one is deterministic and validates its own arguments again,
//! whatever sudoers allowed: the person who can run them is not trusted with more than they do.

use crate::change::{apply_managed_file, restore_latest, sha256_hex, ChangeError, KeaPaths, Runner};
use crate::kea_blocks::{self, KeaFile};
use crate::{kea_conf, setup, sudoers};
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
/// The most of the neighbour table `show-arp` prints.
pub const MAX_ARP: usize = 1024 * 1024;
/// The most jails `print-sudoers` lists.
pub const MAX_JAILS: usize = 16;

pub const USAGE: &str = "usage: vbsd-devices-admin leases | reservations-apply ID SHA256 | reservations-restore ID | setup-apply SHA256 | setup-restore | setup-revert SHA256 | show-kea-conf | show-arp | wake SUBNET_ID MAC | print-sudoers USER [JAIL...]";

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

/// A subnet id: digits only, at most nine of them.
fn parse_id(text: &str) -> Result<u32, AdminError> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(usage());
    }
    text.parse().map_err(|_| usage())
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
    run_with(args, stdin, out, p, r, &crate::wake::UdpSender)
}

/// [`run`] with the way a wake-up packet is sent chosen by the caller (tests record it).
///
/// # Errors
/// As [`run`].
pub fn run_with(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, p: &KeaPaths, r: &dyn Runner, sender: &dyn crate::wake::Sender) -> Result<(), AdminError> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["leases"] => leases(p, out),
        ["show-kea-conf"] => show_kea_conf(p, out),
        ["show-arp"] => show_arp(r, out),
        ["wake", id, mac] => wake(p, r, sender, parse_id(id)?, mac, out),
        ["reservations-apply", id, sha] => reservations_apply(p, r, parse_id(id)?, check_sha(sha)?, stdin, out),
        ["reservations-restore", id] => {
            let id = parse_id(id)?;
            restore_latest(p, r, &managed_path(p, id))?;
            say(out, "ok\n")
        }
        ["setup-apply", sha] => setup_apply(p, r, check_sha(sha)?, out),
        ["setup-restore"] => {
            restore_latest(p, r, &p.conf)?;
            say(out, "ok\n")
        }
        ["setup-revert", sha] => setup_revert(p, r, check_sha(sha)?, out),
        ["print-sudoers", user, jails @ ..] if jails.len() <= MAX_JAILS => {
            let jails: Vec<String> = jails.iter().map(|j| (*j).to_string()).collect();
            say(out, &sudoers::render(user, &jails).map_err(AdminError::Usage)?)
        }
        _ => Err(usage()),
    }
}

/// `ok SHA`, with ` stopped` after it when Kea was not running (so nothing was loaded).
fn ok_line(a: &crate::change::Applied) -> String {
    format!("ok {}{}\n", a.new_sha, if a.kea_running { "" } else { " stopped" })
}

fn managed_path(p: &KeaPaths, id: u32) -> PathBuf {
    conf_dir(p).join(format!("reservations-{id}.json"))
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
            return Err(denied("it is outside the Kea config folder, so vbsd-devices will not read it"));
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
        return Err(failed(format!("{} is larger than {MAX_CONF_FILE} bytes; vbsd-devices will not read it", path.display())));
    }
    Ok(text)
}

fn show_arp(r: &dyn Runner, out: &mut dyn Write) -> Result<(), AdminError> {
    let res = r.run("/usr/sbin/arp", &["-an"], &[]).map_err(|e| failed(format!("cannot run arp: {e}")))?;
    if res.code != 0 {
        return Err(failed("arp failed"));
    }
    let text: String = res.text.chars().take(MAX_ARP).collect();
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
    let conf = kea_conf::parse(&text, &|path: &Path| std::fs::read_to_string(path)).map_err(|e| failed(e.to_string()))?;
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

fn reservations_apply(p: &KeaPaths, r: &dyn Runner, id: u32, sha: &str, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<(), AdminError> {
    let target = managed_path(p, id);
    // The include line may be in the main config or in a file it includes (vbsd-dhcp keeps the subnet
    // list in its own file), so ask the reader that follows includes.
    let main = read_conf(p)?;
    let conf = kea_conf::parse(&main, &|path: &Path| std::fs::read_to_string(path)).map_err(|e| failed(e.to_string()))?;
    if !conf.subnets.iter().any(|s| s.reservations_include.as_deref() == Some(target.as_path())) {
        return Err(failed(format!("subnet {id} is not set up for vbsd-devices yet: run the setup wizard first")));
    }
    let text = read_all(stdin, MAX_INPUT, "the new reservations")?;
    match serde_json::from_str::<serde_json::Value>(&kea_conf::strip_comments(&text)) {
        Ok(serde_json::Value::Array(_)) => {}
        _ => return Err(failed("the new reservations are not a JSON list")),
    }
    let applied = apply_managed_file(p, r, &target, &text, sha)?;
    say(out, &ok_line(&applied))
}

/// Send one wake-up packet for `mac` on the network of Kea subnet `id`. The subnet and the router's own
/// address in it decide where the packet goes; nothing is changed on disk.
fn wake(p: &KeaPaths, r: &dyn Runner, sender: &dyn crate::wake::Sender, id: u32, mac: &str, out: &mut dyn Write) -> Result<(), AdminError> {
    let mac = crate::wake::parse_target(mac).map_err(AdminError::Usage)?;
    let main = read_conf(p)?;
    let conf = kea_conf::parse(&main, &|path: &Path| std::fs::read_to_string(path)).map_err(|e| failed(e.to_string()))?;
    let ifconfig = r.run("/sbin/ifconfig", &["-a"], &[]).map_err(|e| failed(format!("cannot run ifconfig: {e}")))?;
    let plan = crate::wake::plan(&conf, id, &ifconfig.text).map_err(AdminError::Failed)?;
    sender
        .send(plan.source, std::net::SocketAddrV4::new(plan.dest, crate::wake::WAKE_PORT), &crate::wake::magic_packet(mac))
        .map_err(|e| failed(format!("could not send the wake-up packet from {}: {e}", plan.source)))?;
    say(out, &format!("ok sent {mac} subnet {id} from {} on {} to {}\n", plan.source, plan.iface, plan.dest))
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
    if plan.files.is_empty() {
        return Err(failed("nothing to do: every subnet is already set up"));
    }
    let mut created: Vec<PathBuf> = Vec::new();
    for (path, text) in &plan.files {
        match std::fs::read_to_string(path) {
            Ok(existing) if existing == *text => continue,
            Ok(_) => {
                remove_all(&created);
                return Err(failed(format!("{} already exists with other content; setup will not overwrite it", path.display())));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                // It is there but unreadable: it is someone's file, so leave it and stop.
                remove_all(&created);
                return Err(failed(format!("{} exists but cannot be read ({e}); setup will not touch it", path.display())));
            }
        }
        let mut file = match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(path) {
            Ok(f) => f,
            Err(e) => {
                // Nothing was created here, so nothing of ours is removed for this path.
                remove_all(&created);
                return Err(failed(format!("cannot create {}: {e}", path.display())));
            }
        };
        created.push(path.clone());
        if let Err(e) = file.write_all(text.as_bytes()) {
            remove_all(&created);
            return Err(failed(format!("cannot write {}: {e}", path.display())));
        }
    }
    match crate::change::apply_managed_file_locked(p, r, &p.conf, &plan.new_main, sha) {
        Ok(applied) => say(out, &ok_line(&applied)),
        Err(e) => {
            remove_all(&created);
            Err(e.into())
        }
    }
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
    let plan = setup::revert_plan(&current, &|path: &Path| std::fs::read_to_string(path)).map_err(AdminError::Failed)?;
    if plan.new_main == current {
        return Err(failed("nothing to revert: no reservations file of vbsd-devices is included"));
    }
    let applied = apply_managed_file(p, r, &p.conf, &plan.new_main, sha)?;
    say(out, &ok_line(&applied))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::sha256_hex;
    use crate::testutil::{inline_kea_tree, sample_kea_tree, FakeRunner, KeaTree};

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

    /// Records what would have been put on the wire.
    #[derive(Default)]
    struct Wire(RefCell<Vec<(std::net::Ipv4Addr, std::net::SocketAddrV4, Vec<u8>)>>);

    impl crate::wake::Sender for Wire {
        fn send(&self, from: std::net::Ipv4Addr, to: std::net::SocketAddrV4, data: &[u8]) -> std::io::Result<()> {
            self.0.borrow_mut().push((from, to, data.to_vec()));
            Ok(())
        }
    }

    const IFCONFIG: &str = "em0: flags=1<UP>\n\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255\nlo0: flags=8049<UP>\n\tinet 127.0.0.1 netmask 0xff000000\n";

    fn wake_go(t: &KeaTree, r: &FakeRunner, w: &Wire, list: &[&str]) -> (Result<(), AdminError>, String) {
        let mut out = Vec::new();
        let res = run_with(&args(list), &mut "".as_bytes(), &mut out, &t.paths, r, w);
        (res, String::from_utf8_lossy(&out).to_string())
    }

    #[test]
    fn wake_sends_one_magic_packet_to_the_subnets_broadcast_from_the_routers_address() {
        let t = sample_kea_tree("adm-wake");
        let r = FakeRunner::new();
        r.answer("ifconfig", IFCONFIG);
        let w = Wire::default();
        let (res, out) = wake_go(&t, &r, &w, &["wake", "1", "aa:bb:cc:01:02:03"]);
        res.unwrap();
        assert_eq!(out.trim(), "ok sent aa:bb:cc:01:02:03 subnet 1 from 192.0.2.1 on em0 to 192.0.2.255");
        let sent = w.0.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].0.to_string(), sent[0].1.to_string()), ("192.0.2.1".into(), "192.0.2.255:9".into()));
        assert_eq!(sent[0].2, crate::wake::magic_packet("aa:bb:cc:01:02:03".parse().unwrap()).to_vec());
        assert!(r.calls().iter().all(|c| !c.contains("keactrl") && !c.contains("sysrc")), "nothing is changed: {:?}", r.calls());
    }

    #[test]
    fn wake_refuses_a_bad_mac_an_unknown_subnet_a_subnet_the_router_is_not_in_and_extra_words() {
        let t = sample_kea_tree("adm-wake2");
        let r = FakeRunner::new();
        r.answer("ifconfig", IFCONFIG);
        let w = Wire::default();
        for bad in [vec!["wake", "1", "AA:BB:CC:01:02:03"], vec!["wake", "1", "ff:ff:ff:ff:ff:ff"], vec!["wake", "1", "aa:bb:cc:01:02"], vec!["wake", "x", "aa:bb:cc:01:02:03"], vec!["wake", "1234567890", "aa:bb:cc:01:02:03"], vec!["wake", "1"], vec!["wake"], vec!["wake", "1", "aa:bb:cc:01:02:03", "extra"]] {
            let (res, _) = wake_go(&t, &r, &w, &bad);
            assert!(matches!(res, Err(AdminError::Usage(_))), "{bad:?}: {res:?}");
        }
        let (res, _) = wake_go(&t, &r, &w, &["wake", "7", "aa:bb:cc:01:02:03"]);
        assert!(matches!(&res, Err(AdminError::Failed(m)) if m.contains("no subnet 7")), "{res:?}");
        let r2 = FakeRunner::new();
        r2.answer("ifconfig", "lo0: flags=8049<UP>\n\tinet 127.0.0.1 netmask 0xff000000\n");
        let (res, _) = wake_go(&t, &r2, &w, &["wake", "1", "aa:bb:cc:01:02:03"]);
        assert!(matches!(&res, Err(AdminError::Failed(m)) if m.contains("no address in 192.0.2.0/24")), "{res:?}");
        assert!(w.0.borrow().is_empty(), "nothing was sent for any of them");
    }

    const LIST: &str = "[ {\"hw-address\": \"aa:bb:cc:00:00:01\", \"ip-address\": \"192.0.2.20\"} ]\n";

    #[test]
    fn helper_refuses_unknown_verbs_and_bad_arguments() {
        let t = sample_kea_tree("adm-bad");
        let r = FakeRunner::new();
        let good_sha = sha_of(&t.managed);
        for bad in [
            vec![],
            vec!["frobnicate"],
            vec!["reservations-apply", "1;rm", good_sha.as_str()],
            vec!["reservations-apply", "1", "abc"],
            vec!["reservations-apply", "1", &good_sha.to_uppercase()],
            vec!["reservations-apply", "1"],
            vec!["reservations-restore", "x"],
            vec!["reservations-restore", "99999999999"],
            vec!["setup-apply", "zz"],
            vec!["leases", "extra"],
            vec!["show-kea-conf", "extra"],
            vec!["show-arp", "-a"],
            vec!["print-sudoers"],
        ] {
            let (res, _) = go(&t, &r, &bad, LIST);
            assert!(matches!(res, Err(AdminError::Usage(_))), "{bad:?} -> {res:?}");
        }
        assert!(r.calls().is_empty(), "nothing may run for a refused request");
    }

    #[test]
    fn oversize_input_is_refused() {
        let t = sample_kea_tree("adm-big");
        let r = FakeRunner::new();
        let big = "[ ".to_string() + &" ".repeat(1_100_000) + "]";
        let (res, _) = go(&t, &r, &["reservations-apply", "1", &sha_of(&t.managed)], &big);
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("too big")), "{res:?}");
    }

    #[test]
    fn reservations_apply_installs_a_valid_list_and_says_ok() {
        let t = sample_kea_tree("adm-apply");
        let r = FakeRunner::new();
        let (res, out) = go(&t, &r, &["reservations-apply", "1", &sha_of(&t.managed)], LIST);
        res.unwrap();
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), LIST);
        assert_eq!(out.trim(), format!("ok {}", sha256_hex(LIST.as_bytes())));
    }

    #[test]
    fn reservations_apply_works_when_the_subnet_list_itself_is_in_an_included_file() {
        // vbsd-dhcp moves the subnet list into its own file; the reservations include moves with it.
        let t = sample_kea_tree("adm-nested");
        let r = FakeRunner::new();
        let subnets = t.dir.join("subnets.json");
        std::fs::write(&subnets, format!("[ {{ \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"reservations\": <?include \"{}\"?> }} ]\n", t.managed.display())).unwrap();
        std::fs::write(&t.conf, format!("{{ \"Dhcp4\": {{ \"subnet4\": <?include \"{}\"?> }} }}\n", subnets.display())).unwrap();
        let (res, out) = go(&t, &r, &["reservations-apply", "1", &sha_of(&t.managed)], LIST);
        res.unwrap();
        assert!(out.starts_with("ok "), "{out}");
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), LIST);
    }

    #[test]
    fn a_stopped_kea_still_gets_the_checked_file_and_the_answer_says_so() {
        let t = sample_kea_tree("adm-stopped");
        let r = FakeRunner::new();
        r.answer("kea-status", "DHCPv4 server: inactive");
        let (res, out) = go(&t, &r, &["reservations-apply", "1", &sha_of(&t.managed)], LIST);
        res.unwrap();
        assert_eq!(out.trim(), format!("ok {} stopped", sha256_hex(LIST.as_bytes())));
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), LIST);
        assert!(!r.calls().iter().any(|c| c.starts_with("keactrl")), "{:?}", r.calls());
    }

    #[test]
    fn reservations_apply_refuses_when_setup_was_not_done_for_that_subnet() {
        let t = sample_kea_tree("adm-nosetup");
        let r = FakeRunner::new();
        let (res, _) = go(&t, &r, &["reservations-apply", "9", &sha256_hex(b"")], LIST);
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("setup")), "{res:?}");
    }

    #[test]
    fn reservations_apply_refuses_anything_but_a_json_list() {
        let t = sample_kea_tree("adm-notlist");
        let r = FakeRunner::new();
        let sha = sha_of(&t.managed);
        for bad in ["{ \"a\": 1 }", "not json", "[ {oops"] {
            let (res, _) = go(&t, &r, &["reservations-apply", "1", &sha], bad);
            assert!(matches!(res, Err(AdminError::Failed(_))), "{bad}: {res:?}");
        }
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), "[]\n");
        assert!(r.calls().is_empty());
    }

    #[test]
    fn reservations_restore_puts_the_previous_file_back() {
        let t = sample_kea_tree("adm-restore");
        let r = FakeRunner::new();
        go(&t, &r, &["reservations-apply", "1", &sha_of(&t.managed)], LIST).0.unwrap();
        go(&t, &r, &["reservations-restore", "1"], "").0.unwrap();
        assert_eq!(std::fs::read_to_string(&t.managed).unwrap(), "[]\n");
    }

    #[test]
    fn leases_prints_the_lease_file_named_in_the_config() {
        let t = inline_kea_tree("adm-leases");
        let r = FakeRunner::new();
        let (res, out) = go(&t, &r, &["leases"], "");
        res.unwrap();
        assert!(out.starts_with("address,hwaddr") && out.contains("192.0.2.150"), "{out}");
    }

    fn blocks(out: &str) -> Vec<KeaFile> {
        kea_blocks::parse(out).unwrap()
    }

    #[test]
    fn show_kea_conf_prints_the_main_config_and_every_file_it_includes() {
        let t = sample_kea_tree("adm-showconf");
        let (res, out) = go(&t, &FakeRunner::new(), &["show-kea-conf"], "");
        res.unwrap();
        let b = blocks(&out);
        assert_eq!(b.len(), 2, "{out}");
        assert_eq!(b[0].path, t.conf.display().to_string());
        assert_eq!(b[0].text, std::fs::read_to_string(&t.conf).unwrap());
        assert_eq!((b[1].path.as_str(), b[1].text.as_str()), (t.managed.display().to_string().as_str(), "[]\n"));
        // The answer is enough to parse the config on another machine.
        let by_path = |p: &Path| b.iter().find(|f| Path::new(&f.path) == p).map(|f| f.text.clone()).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(kea_conf::parse(&b[0].text, &by_path).is_ok());
    }

    #[test]
    fn a_relative_include_is_read_from_the_config_folder() {
        let t = sample_kea_tree("adm-showconf-rel");
        let text = std::fs::read_to_string(&t.conf).unwrap().replace(&t.managed.display().to_string(), "reservations-1.json");
        std::fs::write(&t.conf, text).unwrap();
        let (res, out) = go(&t, &FakeRunner::new(), &["show-kea-conf"], "");
        res.unwrap();
        assert_eq!(blocks(&out)[1].path, "reservations-1.json", "reported as the config writes it");
    }

    #[test]
    fn an_include_that_leaves_the_config_folder_is_refused_however_it_is_written() {
        let t = sample_kea_tree("adm-showconf-escape");
        let outside = t.dir.parent().unwrap().join(format!("outside-{}.json", std::process::id()));
        std::fs::write(&outside, "[]\n").unwrap();
        std::os::unix::fs::symlink(&outside, t.dir.join("link.json")).unwrap();
        let inside = t.managed.display().to_string();
        for target in [outside.display().to_string(), "/etc/passwd".to_string(), "../outside.json".to_string(), "link.json".to_string(), format!("{}/../{}", t.dir.display(), outside.file_name().unwrap().to_string_lossy())] {
            let text = std::fs::read_to_string(&t.conf).unwrap().replace(&inside, &target);
            let conf = t.dir.join("escape.conf");
            std::fs::write(&conf, &text).unwrap();
            let mut paths = t.paths.clone();
            paths.conf = conf;
            let mut out = Vec::new();
            let res = run(&args(&["show-kea-conf"]), &mut "".as_bytes(), &mut out, &paths, &FakeRunner::new());
            assert!(matches!(&res, Err(AdminError::Failed(m)) if m.contains("outside the Kea config folder") || m.contains("cannot read")), "{target}: {res:?}");
            assert!(out.is_empty(), "nothing of an outside file is printed: {target}");
        }
        let _ = std::fs::remove_file(&outside);
    }

    #[test]
    fn too_many_too_big_binary_or_missing_includes_are_refused_in_words() {
        let t = sample_kea_tree("adm-showconf-caps");
        let try_conf = |body: String| {
            let conf = t.dir.join("caps.conf");
            std::fs::write(&conf, body).unwrap();
            let mut paths = t.paths.clone();
            paths.conf = conf;
            let mut out = Vec::new();
            run(&args(&["show-kea-conf"]), &mut "".as_bytes(), &mut out, &paths, &FakeRunner::new())
        };
        let mut many = String::new();
        for i in 0..=MAX_CONF_FILES {
            std::fs::write(t.dir.join(format!("f{i}.json")), "1").unwrap();
            many.push_str(&format!("\"a{i}\": <?include \"f{i}.json\"?>,"));
        }
        let e = try_conf(format!("{{ \"Dhcp4\": {{ {many} \"subnet4\": [] }} }}")).unwrap_err().to_string();
        assert!(e.contains("more than 32 files"), "{e}");
        std::fs::write(t.dir.join("big.json"), "x".repeat(usize::try_from(MAX_CONF_FILE).unwrap() + 1)).unwrap();
        let e = try_conf("{ \"Dhcp4\": { \"a\": <?include \"big.json\"?>, \"subnet4\": [] } }".into()).unwrap_err().to_string();
        assert!(e.contains("larger than"), "{e}");
        std::fs::write(t.dir.join("bin.json"), [0xff_u8, 0xfe, 0x00]).unwrap();
        let e = try_conf("{ \"Dhcp4\": { \"a\": <?include \"bin.json\"?>, \"subnet4\": [] } }".into()).unwrap_err().to_string();
        assert!(e.contains("as text") || e.contains("cannot read"), "{e}");
        let e = try_conf("{ \"Dhcp4\": { \"a\": <?include \"gone.json\"?>, \"subnet4\": [] } }".into()).unwrap_err().to_string();
        assert!(e.contains("gone.json"), "{e}");
    }

    #[test]
    fn show_arp_prints_the_neighbour_table_and_reports_a_failure() {
        let t = sample_kea_tree("adm-showarp");
        let r = FakeRunner::new();
        r.answer("arp", "? (192.0.2.7) at aa:bb:cc:00:00:07 on em1 expires in 1000 seconds [ethernet]\n");
        let (res, out) = go(&t, &r, &["show-arp"], "");
        res.unwrap();
        assert!(out.contains("192.0.2.7") && out.ends_with('\n'), "{out}");
        assert_eq!(r.calls(), vec!["/usr/sbin/arp -an".to_string()]);
        let bad = FakeRunner::new();
        bad.script("arp", &[1]);
        assert!(matches!(go(&t, &bad, &["show-arp"], "").0, Err(AdminError::Failed(_))));
    }

    #[test]
    fn a_lease_file_that_does_not_exist_yet_is_no_leases_not_an_error() {
        let t = inline_kea_tree("adm-leases-none");
        let conf = std::fs::read_to_string(&t.conf).unwrap();
        let named: String = conf.lines().find(|l| l.contains("memfile")).unwrap().to_string();
        let fixed = conf.replace(&named, "  \"lease-database\": { \"type\": \"memfile\", \"name\": \"/nonexistent-dir/leases.csv\" },");
        std::fs::write(&t.conf, fixed).unwrap();
        let r = FakeRunner::new();
        let (res, out) = go(&t, &r, &["leases"], "");
        res.unwrap();
        assert!(out.trim().is_empty() || out.starts_with("address,"), "{out}");
    }

    #[test]
    fn setup_apply_recomputes_the_plan_itself_and_ignores_stdin() {
        let t = inline_kea_tree("adm-setup");
        let r = FakeRunner::new();
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, out) = go(&t, &r, &["setup-apply", &sha256_hex(before.as_bytes())], "{ \"Dhcp4\": { \"hooks-libraries\": [ { \"library\": \"/tmp/evil.so\" } ] } }");
        res.unwrap();
        let after = std::fs::read_to_string(&t.conf).unwrap();
        assert!(after.contains("reservations-1.json") && after.contains("// hand-written") && !after.contains("evil"), "{after}");
        assert!(std::fs::read_to_string(&t.managed).unwrap().contains("printer"));
        assert!(out.starts_with("ok "));
    }

    #[test]
    fn setup_apply_with_a_stale_sha_changes_nothing_and_creates_no_file() {
        let t = inline_kea_tree("adm-setup-stale");
        let r = FakeRunner::new();
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, _) = go(&t, &r, &["setup-apply", &sha256_hex(b"something else")], "");
        assert!(matches!(res, Err(AdminError::Failed(ref m)) if m.contains("changed")), "{res:?}");
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), before);
        assert!(!t.managed.exists());
    }

    #[test]
    fn setup_never_deletes_a_reservations_file_it_could_not_read() {
        let t = inline_kea_tree("adm-setup-unreadable");
        let r = FakeRunner::new();
        // The managed file exists but is not valid text, so it cannot be read back.
        std::fs::write(&t.managed, [0xff, 0xfe, 0x00, 0x41]).unwrap();
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, _) = go(&t, &r, &["setup-apply", &sha256_hex(before.as_bytes())], "");
        assert!(matches!(res, Err(AdminError::Failed(_))), "{res:?}");
        assert_eq!(std::fs::read(&t.managed).unwrap(), vec![0xff, 0xfe, 0x00, 0x41], "someone else's file must stay");
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), before);
    }

    #[test]
    fn a_failed_setup_removes_the_files_it_made() {
        let t = inline_kea_tree("adm-setup-fail");
        let r = FakeRunner::new();
        r.script("kea-dhcp4", &[1]);
        let before = std::fs::read_to_string(&t.conf).unwrap();
        let (res, _) = go(&t, &r, &["setup-apply", &sha256_hex(before.as_bytes())], "");
        assert!(matches!(res, Err(AdminError::Failed(_))), "{res:?}");
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), before);
        assert!(!t.managed.exists(), "the half-made managed file must not stay behind");
    }

    #[test]
    fn setup_revert_inlines_the_reservations_again_and_setup_restore_undoes_a_setup() {
        let t = inline_kea_tree("adm-revert");
        let r = FakeRunner::new();
        let original = std::fs::read_to_string(&t.conf).unwrap();
        go(&t, &r, &["setup-apply", &sha256_hex(original.as_bytes())], "").0.unwrap();
        let migrated = std::fs::read_to_string(&t.conf).unwrap();
        go(&t, &r, &["setup-revert", &sha256_hex(migrated.as_bytes())], "").0.unwrap();
        let reverted = std::fs::read_to_string(&t.conf).unwrap();
        assert!(!reverted.contains("<?include") && reverted.contains("printer") && reverted.contains("// hand-written"), "{reverted}");
        assert!(t.managed.exists(), "the managed file stays on disk");
        go(&t, &r, &["setup-restore"], "").0.unwrap();
        assert_eq!(std::fs::read_to_string(&t.conf).unwrap(), migrated, "restore returns the config as it was before the last change");
    }

    #[test]
    fn a_big_lease_file_gives_its_header_and_its_end_not_its_start() {
        let path = std::env::temp_dir().join(format!("vbsd-devices-leasetail-{}", std::process::id()));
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
    fn print_sudoers_prints_a_checked_file_or_refuses() {
        let t = sample_kea_tree("adm-sudoers");
        let r = FakeRunner::new();
        let (res, out) = go(&t, &r, &["print-sudoers", "alice"], "");
        res.unwrap();
        assert!(out.contains("alice ALL=(root) NOPASSWD: VBSD_DEVICES"));
        assert!(matches!(go(&t, &r, &["print-sudoers", "root"], "").0, Err(AdminError::Usage(_))));
        let (res, out) = go(&t, &r, &["print-sudoers", "alice", "kea", "dns"], "");
        res.unwrap();
        assert!(out.contains("vbsd-devices-jail kea leases") && out.contains("vbsd-devices-jail dns show-arp"), "{out}");
        for bad in [vec!["print-sudoers", "alice", "../x"], vec!["print-sudoers", "alice", "-x"], vec!["print-sudoers", "alice", "a;b"]] {
            assert!(matches!(go(&t, &r, &bad, "").0, Err(AdminError::Usage(_))), "{bad:?}");
        }
        let many: Vec<String> = ["print-sudoers", "alice"].iter().map(|s| (*s).to_string()).chain((0..17).map(|i| format!("j{i}"))).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(matches!(go(&t, &r, &many, "").0, Err(AdminError::Usage(_))), "at most {MAX_JAILS} jails");
    }
}
