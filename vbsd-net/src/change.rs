//! The safe apply flow: hash guard, backup, write with sysrc, restart only what changed, verify,
//! restore on any failure.

use crate::edit::{valid_label, VarChange};
use crate::ifmodel::{parse_v4, parse_v4_full, parse_v6, Offload, V4, V6};
use crate::rcconf::{iface_of_var, is_owned, parse};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// What a finished command said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOut {
    pub code: i32,
    /// Standard output and error together.
    pub text: String,
}

/// Starts programs (real ones, or fakes in tests).
pub trait Runner {
    /// # Errors
    /// An I/O error if the program cannot be started.
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut>;
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        let out = std::process::Command::new(program).args(args).stdin(std::process::Stdio::null()).output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).to_string();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok(RunOut { code: out.status.code().unwrap_or(-1), text: text.trim().to_string() })
    }
}

/// Where the files are.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The lock shared with vbsd-vpn for every change to rc.conf ([`SHARED_RC_LOCK`]).
    pub rc_lock: PathBuf,
    pub rc_conf: PathBuf,
    /// Backups of `rc.conf` (root only).
    pub backup_dir: PathBuf,
    /// The rollback guard's flag files.
    pub state_dir: PathBuf,
    /// `/etc/sysctl.conf`, where the ARP log switch keeps its marked block.
    pub sysctl_conf: PathBuf,
}

impl Paths {
    #[must_use]
    pub fn freebsd_default() -> Self {
        Paths {
            rc_lock: PathBuf::from(SHARED_RC_LOCK),
            rc_conf: PathBuf::from("/etc/rc.conf"),
            backup_dir: PathBuf::from("/var/db/vbsd-net/backups"),
            state_dir: PathBuf::from("/var/db/vbsd-net"),
            sysctl_conf: PathBuf::from("/etc/sysctl.conf"),
        }
    }
}

/// What `apply` checks the file against: the hash of the text with its secret values hidden, so the
/// hash the helper hands out is no oracle for guessing a secret (a change of only a secret goes unseen,
/// and this tool never changes one).
#[must_use]
pub fn rc_guard_sha(bytes: &[u8]) -> String {
    sha256_hex(crate::admin::hide_secrets(&String::from_utf8_lossy(bytes)).as_bytes())
}

/// The SHA-256 of some bytes as lower-case hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// `rc.conf` is not the file the preview was made from.
    Stale,
    /// A variable or value this tool refuses to write.
    Invalid(String),
    WriteFailed { detail: String, restored: bool },
    RestartFailed { detail: String, restored: bool },
    VerifyFailed { detail: String, restored: bool },
    Io(String),
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let said = |restored: bool| if restored { "rc.conf was put back as it was" } else { "WARNING: rc.conf could NOT be put back, check it by hand" };
        match self {
            ChangeError::Stale => f.write_str("rc.conf changed since the preview was made; nothing was changed"),
            ChangeError::Invalid(m) | ChangeError::Io(m) => f.write_str(m),
            ChangeError::WriteFailed { detail, restored } => write!(f, "could not write rc.conf ({detail}); {}", said(*restored)),
            ChangeError::RestartFailed { detail, restored } => write!(f, "restarting the network failed ({detail}); {}", said(*restored)),
            ChangeError::VerifyFailed { detail, restored } => write!(f, "the change did not take effect ({detail}); {}", said(*restored)),
        }
    }
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> ChangeError {
    ChangeError::Io(format!("{what} {}: {e}", path.display()))
}

/// The one lock for changes to `/etc/rc.conf`. vbsd-net and vbsd-vpn must use exactly this path, so
/// their `sysrc` writes and restores never interleave (`sysrc` itself does not lock).
pub const SHARED_RC_LOCK: &str = "/var/db/vbsd-rcconf.lock";

/// Take an exclusive lock, waiting at most `limit`: a stuck helper must make this one say so, not
/// hang the screen for ever.
fn lock_within(f: &std::fs::File, limit: std::time::Duration) -> io::Result<()> {
    let start = std::time::Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < limit => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(std::fs::TryLockError::WouldBlock) => return Err(io::Error::new(io::ErrorKind::TimedOut, "another change is still running (waited 30 s)")),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// Take the rc.conf lock; held until the returned file is dropped.
pub(crate) fn rc_lock(p: &Paths) -> Result<std::fs::File, ChangeError> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&p.rc_lock)
        .map_err(|e| io_err("cannot open", &p.rc_lock, &e))?;
    lock_within(&f, std::time::Duration::from_secs(30))
        .map_err(|e| io_err("cannot lock", &p.rc_lock, &e))?;
    Ok(f)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub backup: PathBuf,
    pub new_sha: String,
    /// The commands that were run to apply it, for the log.
    pub steps: Vec<String>,
}

/// One command to run after `rc.conf` changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub program: String,
    pub args: Vec<String>,
    /// A failure is fine (deleting a route or an interface that is not there).
    pub tolerate_failure: bool,
}

fn step(program: &str, args: &[&str], tolerate_failure: bool) -> Step {
    Step { program: program.to_string(), args: args.iter().map(|a| (*a).to_string()).collect(), tolerate_failure }
}

/// Is this change something the helper may write? Deletes of owned variables are always fine.
///
/// # Errors
/// [`ChangeError::Invalid`] saying what is wrong.
pub fn validate(c: &VarChange) -> Result<(), ChangeError> {
    let bad = |m: String| Err(ChangeError::Invalid(m));
    if !is_owned(&c.name) {
        return bad(format!("{} is not a variable this tool manages", c.name));
    }
    let Some(v) = &c.value else { return Ok(()) };
    if v.chars().any(|ch| matches!(ch, '"' | '$' | '`' | '\\') || ch.is_control()) {
        return bad(format!("the value for {} contains a character that cannot be written safely", c.name));
    }
    let n = c.name.as_str();
    let ok = if n.starts_with("vlans_") {
        !v.trim().is_empty() && v.split_whitespace().all(|t| t.parse::<u16>().is_ok_and(|id| (1..=4094).contains(&id)))
    } else if n == "rtadvd_interfaces" {
        !v.trim().is_empty() && v.split_whitespace().all(crate::rcconf::is_ifname_or_vlan)
    } else if n == "ip6addrctl_policy" {
        matches!(v.as_str(), "ipv4_prefer" | "ipv6_prefer" | "AUTO")
    } else if matches!(
        n,
        "rtadvd_enable" | "gateway_enable" | "ipv6_gateway_enable"
    ) {
        v == "YES" || v == "NO"
    } else if n == "defaultrouter" {
        v.parse::<Ipv4Addr>().is_ok()
    } else if n == "ipv6_defaultrouter" {
        crate::net::Gw6::parse_new(v).is_ok()
    } else if n.starts_with("ifconfig_") && n.ends_with("_descr") {
        valid_label(v)
    } else if n.starts_with("ifconfig_") && n.ends_with("_ipv6") {
        matches!(parse_v6(v), V6::Slaac | V6::Static(_))
    } else if n.starts_with("ifconfig_") && !n.contains("_alias") {
        let (base, off) = parse_v4_full(v);
        matches!(base, V4::Dhcp | V4::SyncDhcp | V4::Static(_)) || (base == V4::None && !off.is_empty())
    } else {
        false
    };
    if ok {
        Ok(())
    } else {
        bad(format!("{v:?} is not an acceptable value for {n}"))
    }
}

type Vals = BTreeMap<String, String>;

fn ids(vals: &Vals, name: &str) -> Vec<String> {
    vals.get(name).map(|v| v.split_whitespace().map(str::to_string).collect()).unwrap_or_default()
}

/// What a restart does not take away by itself: a static IPv6 address that is replaced or removed,
/// and a role label that is removed.
fn stale_live_state(name: &str, iface: &str, old: &Vals, new: &Vals) -> Vec<Step> {
    let mut out = Vec::new();
    if name.ends_with("_ipv6") {
        if let V6::Static(a) = parse_v6(old.get(name).map_or("", String::as_str)) {
            let stays = matches!(parse_v6(new.get(name).map_or("", String::as_str)), V6::Static(b) if b == a);
            if !stays {
                out.push(step("/sbin/ifconfig", &[iface, "inet6", &a.addr.to_string(), "delete"], true));
            }
        }
    } else if name.ends_with("_descr") && old.contains_key(name) && !new.contains_key(name) {
        out.push(step("/sbin/ifconfig", &[iface, "-description"], true));
    }
    out
}

fn is_dhcp(vals: &Vals, name: &str) -> bool {
    vals.get(name).is_some_and(|v| v.to_ascii_uppercase().contains("DHCP"))
}

/// `service netif restart` leaves a DHCP card with no IPv4 address on FreeBSD 15.1 (found live: the
/// client is only started again by a link-up event, which a restart of a virtual card never causes), so
/// after it the client of every restarted card that uses DHCP, and of its VLANs, is started by hand.
/// A client that is already running answers with an error, which is fine.
fn dhclient_steps(restarted: &[String], new: &Vals) -> Vec<Step> {
    let mut out = Vec::new();
    for i in restarted {
        if is_dhcp(new, &format!("ifconfig_{i}")) {
            out.push(step("/usr/sbin/service", &["dhclient", "start", i], true));
        }
        for id in ids(new, &format!("vlans_{i}")) {
            let vlan = format!("{i}.{id}");
            if is_dhcp(new, &format!("ifconfig_{i}_{id}")) || is_dhcp(new, &format!("ifconfig_{vlan}")) {
                out.push(step("/usr/sbin/service", &["dhclient", "start", &vlan], true));
            }
        }
    }
    out
}

/// What `ifconfig` must be told when the switched-off offloads of a card change: a newly off flag is
/// switched off. A flag that is no longer off is NOT switched on: "left to the driver" has no
/// `ifconfig` word, and enabling it would also turn on what the driver keeps off on purpose (large
/// receive offload on a router, for one). It keeps its present state until the card is next brought
/// up by the system. Only an undo switches flags on again, and only those that were on before
/// ([`enable_steps`]).
fn offload_steps(iface: &str, old: Offload, new: Offload) -> Vec<Step> {
    let mut out = Vec::new();
    for f in Offload::FLAGS {
        if new.get(f) && !old.get(f) {
            let words: Vec<String> = Offload::words_of(f).iter().map(|w| format!("-{w}")).collect();
            let mut args: Vec<&str> = vec![iface];
            args.extend(words.iter().map(String::as_str));
            out.push(step("/sbin/ifconfig", &args, false));
        }
    }
    out
}

/// Switch these flags on again (an undo of a change that switched them off while they were on).
fn enable_steps(iface: &str, flags: Offload) -> Vec<Step> {
    let mut out = Vec::new();
    for f in Offload::FLAGS {
        if flags.get(f) {
            let mut args: Vec<&str> = vec![iface];
            args.extend_from_slice(Offload::words_of(f));
            out.push(step("/sbin/ifconfig", &args, true));
        }
    }
    out
}

/// Which flags of which cards this change switches off that are on right now: the undo must put
/// exactly those back. A card that cannot be read is treated as having nothing on.
fn was_on(r: &dyn Runner, changes: &[VarChange], old: &Vals) -> Vec<(String, Offload)> {
    let mut out = Vec::new();
    for c in changes {
        let Some((iface, new_off)) = offload_expectation(c) else { continue };
        let (_, old_off) = parse_v4_full(old.get(&c.name).map_or("", String::as_str));
        let newly = Offload::FLAGS.iter().fold(Offload::default(), |o, f| o.with(f, new_off.get(f) && !old_off.get(f)));
        if newly.is_empty() {
            continue;
        }
        let live = r.run("/sbin/ifconfig", &["-m", &iface]).ok().and_then(|o| crate::live::parse_ifconfig(&o.text).into_iter().find(|n| n.name == iface)).map(|n| n.on).unwrap_or_default();
        let both = Offload::FLAGS.iter().fold(Offload::default(), |o, f| o.with(f, newly.get(f) && live.get(f)));
        if !both.is_empty() {
            out.push((iface, both));
        }
    }
    out
}

/// The `#on=` lines of a backup's `-names` file: `#on=em0:tso,lro`.
fn on_lines(list: &[(String, Offload)]) -> String {
    let mut out = String::new();
    for (i, o) in list {
        out.push_str(&format!("#on={i}:{}\n", Offload::FLAGS.iter().filter(|f| o.get(f)).copied().collect::<Vec<_>>().join(",")));
    }
    out
}

fn parse_on(meta: &str) -> Vec<(String, Offload)> {
    meta.lines()
        .filter_map(|l| l.strip_prefix("#on="))
        .filter_map(|l| {
            let (iface, flags) = l.split_once(':')?;
            crate::rcconf::is_ifname_or_vlan(iface).then(|| (iface.to_string(), flags.split(',').fold(Offload::default(), |o, f| o.with(f, true))))
        })
        .collect()
}

/// The commands that make the running system follow a change of these variables. Only what
/// changed is touched: `service netif restart <if>` per interface, `route` for default routes
/// (`service routing restart` would drop a DHCP-learned default route), `sysctl` for forwarding.
#[must_use]
pub fn restart_steps(names: &[String], old: &Vals, new: &Vals) -> Vec<Step> {
    const SERVICE: &str = "/usr/sbin/service";
    let mut destroys: Vec<Step> = Vec::new();
    let mut removals: Vec<Step> = Vec::new();
    let mut netif: Vec<String> = Vec::new();
    let mut routes: Vec<Step> = Vec::new();
    let mut sysctls: Vec<Step> = Vec::new();
    let mut rtadvd: Option<Step> = None;
    let mut offloads: Vec<Step> = Vec::new();
    let mut policy: Option<Step> = None;
    for name in names {
        if let Some(parent) = name.strip_prefix("vlans_") {
            let (was, now) = (ids(old, name), ids(new, name));
            for id in was.iter().filter(|i| !now.contains(i)) {
                destroys.push(step("/sbin/ifconfig", &[&format!("{parent}.{id}"), "destroy"], true));
            }
            if now.iter().any(|i| !was.contains(i)) && !netif.contains(&parent.to_string()) {
                netif.push(parent.to_string());
            }
        }
    }
    for name in names {
        if let Some(iface) = iface_of_var(name) {
            if *name == format!("ifconfig_{}", iface.replace('.', "_")) {
                let (ob, oo) = parse_v4_full(old.get(name).map_or("", String::as_str));
                let (nb, no) = parse_v4_full(new.get(name).map_or("", String::as_str));
                if oo != no {
                    offloads.extend(offload_steps(&iface, oo, no));
                    if ob == nb {
                        // Only the offloads changed: the address and the link are left alone.
                        continue;
                    }
                }
            }
            let removed = iface.split_once('.').is_some_and(|(p, id)| !ids(new, &format!("vlans_{p}")).contains(&id.to_string()) && ids(old, &format!("vlans_{p}")).contains(&id.to_string()));
            if !removed {
                removals.extend(stale_live_state(name, &iface, old, new));
            }
            // A VLAN's own settings are applied by restarting its parent: restarting the VLAN
            // itself did not apply them in the live check.
            let target = iface.split_once('.').map_or_else(|| iface.clone(), |(p, _)| p.to_string());
            if removed || netif.contains(&target) {
                continue;
            }
            netif.push(target);
        } else if name == "defaultrouter" || name == "ipv6_defaultrouter" {
            let six = name == "ipv6_defaultrouter";
            let family: &[&str] = if six { &["-n", "-6"] } else { &["-n"] };
            let with = |verb: &str, rest: &[&str]| {
                let mut a: Vec<&str> = family.to_vec();
                a.push(verb);
                a.push("default");
                a.extend_from_slice(rest);
                a.iter().map(|x| (*x).to_string()).collect::<Vec<_>>()
            };
            routes.push(Step { program: "/sbin/route".into(), args: with("delete", &[]), tolerate_failure: true });
            if let Some(gw) = new.get(name) {
                routes.push(Step { program: "/sbin/route".into(), args: with("add", &[gw.as_str()]), tolerate_failure: false });
            }
        } else if name == "gateway_enable" || name == "ipv6_gateway_enable" {
            let key = if name == "gateway_enable" { "net.inet.ip.forwarding" } else { "net.inet6.ip6.forwarding" };
            let on = new.get(name).is_some_and(|v| v == "YES");
            sysctls.push(step(
                "/sbin/sysctl",
                &[&format!("{key}={}", u8::from(on))],
                false,
            ));
        } else if name == "ip6addrctl_policy" {
            policy = Some(step(SERVICE, &["ip6addrctl", "restart"], false));
        } else if name == "rtadvd_enable" || name == "rtadvd_interfaces" {
            let on = new.get("rtadvd_enable").is_some_and(|v| v == "YES");
            rtadvd = Some(step(SERVICE, &["rtadvd", if on { "onerestart" } else { "onestop" }], !on));
        }
    }
    let mut out = destroys;
    out.extend(removals);
    out.extend(netif.iter().map(|i| step(SERVICE, &["netif", "restart", i], false)));
    out.extend(dhclient_steps(&netif, new));
    out.extend(offloads);
    out.extend(routes);
    out.extend(sysctls);
    out.extend(rtadvd);
    out.extend(policy);
    out
}

/// Create a folder only its owner can enter (the backups and the guard's state).
pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Replace `target` atomically, keeping its mode, owner and group.
pub(crate) fn install_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".vbsd-net-new");
    let tmp = target.with_file_name(name);
    let meta = std::fs::metadata(target).ok();
    let mode = meta.as_ref().map_or(0o644, |m| m.permissions().mode() & 0o777);
    let result = (|| {
        // A link left at the temporary name (by an account that can write this folder) is removed,
        // never followed, and the file is then created exclusively: nothing is written through a link.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        if let Some(m) = &meta {
            std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn vals_of(text: &str) -> Vals {
    parse(text).vars.into_iter().map(|v| (v.name, v.value)).collect()
}

fn run_steps(r: &dyn Runner, steps: &[Step]) -> Result<(), String> {
    for s in steps {
        let args: Vec<&str> = s.args.iter().map(String::as_str).collect();
        match r.run(&s.program, &args) {
            Ok(out) if out.code == 0 || s.tolerate_failure => {}
            Ok(out) => return Err(format!("{} {}: {}", s.program.rsplit('/').next().unwrap_or(&s.program), s.args.join(" "), tail(&out.text))),
            Err(_) if s.tolerate_failure => {}
            Err(e) => return Err(format!("cannot run {}: {e}", s.program)),
        }
    }
    Ok(())
}

fn tail(text: &str) -> String {
    let n = text.chars().count();
    if n <= 400 {
        text.to_string()
    } else {
        text.chars().skip(n - 400).collect()
    }
}

fn describe(s: &Step) -> String {
    format!("{} {}", s.program.rsplit('/').next().unwrap_or(&s.program), s.args.join(" "))
}

/// What a static address must look like in `ifconfig <if>` after the change.
fn expectation(c: &VarChange) -> Option<(String, String)> {
    let v = c.value.as_deref()?;
    let iface = iface_of_var(&c.name)?;
    if c.name.ends_with("_ipv6") {
        if let V6::Static(a) = parse_v6(v) {
            return Some((iface, format!("inet6 {} ", a.addr)));
        }
    } else if !c.name.ends_with("_descr") {
        if let V4::Static(a) = parse_v4(v) {
            return Some((iface, format!("inet {} ", a.addr)));
        }
    }
    None
}

/// After an offload change: the card must not still show a flag that was switched off.
fn offload_expectation(c: &VarChange) -> Option<(String, Offload)> {
    let iface = iface_of_var(&c.name)?;
    if c.name != format!("ifconfig_{}", iface.replace('.', "_")) {
        return None;
    }
    let (_, off) = parse_v4_full(c.value.as_deref()?);
    (!off.is_empty()).then_some((iface, off))
}

fn verify(r: &dyn Runner, changes: &[VarChange]) -> Result<(), String> {
    for c in changes {
        if let Some((iface, off)) = offload_expectation(c) {
            let out = r.run("/sbin/ifconfig", &["-m", &iface]).map_err(|e| format!("cannot run ifconfig: {e}"))?;
            let on = crate::live::parse_ifconfig(&out.text).into_iter().find(|n| n.name == iface).map(|n| n.on);
            if let Some(on) = on {
                if let Some(f) = Offload::FLAGS.iter().find(|f| off.get(f) && on.get(f)) {
                    return Err(format!("{iface} still has {f} on"));
                }
            }
        }
        let Some((iface, needle)) = expectation(c) else { continue };
        let out = r.run("/sbin/ifconfig", &[&iface]).map_err(|e| format!("cannot run ifconfig: {e}"))?;
        let text = format!("{} ", out.text.replace(['\n', '\t'], " "));
        if out.code != 0 || !text.contains(&needle) {
            return Err(format!("{iface} does not show {}", needle.trim()));
        }
    }
    Ok(())
}

/// The line in a backup's `-names` file that records the sha of rc.conf right after the apply.
const AFTER: &str = "#after=";

/// A name that sorts after every earlier one (the second, then the nanoseconds in it), whatever has
/// been pruned since.
fn backup_name() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("rc.conf.{:012}-{:09}", now.as_secs(), now.subsec_nanos())
}
/// Is this one of the tool's own backup files (`rc.conf.` and the two numbers of [`backup_name`])? A
/// stranger in the folder is never pruned and never taken for the newest backup.
pub(crate) fn is_backup_name(n: &str) -> bool {
    let Some(rest) = n.strip_prefix("rc.conf.") else { return false };
    let Some((secs, nanos)) = rest.split_once('-') else { return false };
    secs.len() == 12 && nanos.len() == 9 && secs.bytes().all(|c| c.is_ascii_digit()) && nanos.bytes().all(|c| c.is_ascii_digit())
}

/// How many backups are kept; older ones are removed after a successful change.
pub const KEEP_BACKUPS: usize = 50;

/// Remove the oldest backups (and their `-names` files) beyond [`KEEP_BACKUPS`]. Only files named
/// like the tool's own are ever touched.
fn prune_backups(dir: &Path) {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .map(|d| d.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| is_backup_name(n)).collect())
        .unwrap_or_default();
    found.sort();
    let cut = found.len().saturating_sub(KEEP_BACKUPS);
    for name in found.iter().take(cut) {
        drop_backup(&dir.join(name));
    }
}

/// One variable written (or removed) with `sysrc`; the error is the tail of what it said.
fn run_sysrc(r: &dyn Runner, rc: &str, c: &VarChange) -> Result<(), String> {
    let assignment;
    let args: Vec<&str> = match &c.value {
        Some(v) => {
            assignment = format!("{}={v}", c.name);
            vec!["-f", rc, &assignment]
        }
        None => vec!["-f", rc, "-x", &c.name],
    };
    match r.run("/usr/sbin/sysrc", &args) {
        Ok(out) if out.code == 0 => Ok(()),
        Ok(out) => Err(tail(&out.text)),
        Err(e) => Err(format!("cannot run sysrc: {e}")),
    }
}

/// Replace a private file's contents (created owner-only when new).
fn overwrite_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn restore_bytes(p: &Paths, old: &[u8]) -> bool {
    install_atomic(&p.rc_conf, old).is_ok()
}

/// Forget a backup (and its names file) once the apply that made it has been undone: it holds the
/// file as it still is, so left behind it would be the "newest backup" and make a later `restore`
/// a no-op that hides the real previous change.
fn drop_backup(backup: &Path) {
    let _ = std::fs::remove_file(backup);
    let _ = std::fs::remove_file(format!("{}-names", backup.display()));
}

/// Apply changes to `rc.conf`: refuse if the file is not the one the preview was made from, back it
/// up, write with `sysrc`, restart only what changed, check the result; on any failure put the
/// old file back and restart again.
///
/// # Errors
/// A [`ChangeError`] saying which step failed and whether `rc.conf` was restored.
pub fn apply(p: &Paths, r: &dyn Runner, changes: &[VarChange], expect_sha: &str) -> Result<Applied, ChangeError> {
    let _rc_lock = rc_lock(p)?;
    let old_bytes = std::fs::read(&p.rc_conf).map_err(|e| io_err("cannot read", &p.rc_conf, &e))?;
    if rc_guard_sha(&old_bytes) != expect_sha {
        return Err(ChangeError::Stale);
    }
    for c in changes {
        validate(c)?;
    }
    private_dir(&p.backup_dir).map_err(|e| io_err("cannot create", &p.backup_dir, &e))?;
    let backup = p.backup_dir.join(backup_name());
    write_private(&backup, &old_bytes).map_err(|e| io_err("cannot write", &backup, &e))?;
    let names: Vec<String> = changes.iter().map(|c| c.name.clone()).collect();
    let _ = write_private(&PathBuf::from(format!("{}-names", backup.display())), names.join("\n").as_bytes());
    let old_vals = vals_of(&String::from_utf8_lossy(&old_bytes));
    let on_before = was_on(r, changes, &old_vals);
    let on_meta = on_lines(&on_before);

    let rc = p.rc_conf.display().to_string();
    for c in changes {
        if let Err(detail) = run_sysrc(r, &rc, c) {
            let restored = restore_bytes(p, &old_bytes);
            if restored {
                drop_backup(&backup);
            }
            return Err(ChangeError::WriteFailed { detail, restored });
        }
    }
    let new_bytes = std::fs::read(&p.rc_conf).map_err(|e| io_err("cannot read", &p.rc_conf, &e))?;
    let new_vals = vals_of(&String::from_utf8_lossy(&new_bytes));
    let steps = restart_steps(&names, &old_vals, &new_vals);
    let undo = |restored_ok: bool| {
        if restored_ok {
            let _ = run_steps(r, &restart_steps(&names, &new_vals, &old_vals));
            let _ = run_steps(r, &on_before.iter().flat_map(|(i, o)| enable_steps(i, *o)).collect::<Vec<_>>());
        }
        restored_ok
    };
    if let Err(detail) = run_steps(r, &steps) {
        let restored = undo(restore_bytes(p, &old_bytes));
        if restored {
            drop_backup(&backup);
        }
        return Err(ChangeError::RestartFailed { detail, restored });
    }
    if let Err(detail) = verify(r, changes) {
        let restored = undo(restore_bytes(p, &old_bytes));
        if restored {
            drop_backup(&backup);
        }
        return Err(ChangeError::VerifyFailed { detail, restored });
    }
    // What rc.conf looked like right after this apply: a later restore only puts the whole old file
    // back if rc.conf is still exactly this (see `restore_latest`).
    let new_sha = rc_guard_sha(&new_bytes);
    let _ = overwrite_private(&PathBuf::from(format!("{}-names", backup.display())), format!("{}\n{on_meta}{AFTER}{new_sha}\n", names.join("\n")).as_bytes());
    prune_backups(&p.backup_dir);
    Ok(Applied { backup, new_sha, steps: steps.iter().map(describe).collect() })
}

/// Put the newest backup back as `rc.conf` and restart what the apply that made it had changed.
///
/// # Errors
/// [`ChangeError::Io`] when there is no backup or it cannot be installed.
pub fn restore_latest(p: &Paths, r: &dyn Runner) -> Result<(), ChangeError> {
    let _rc_lock = rc_lock(p)?;
    let mut found: Vec<String> = std::fs::read_dir(&p.backup_dir)
        .map_err(|_| ChangeError::Io(format!("no backup in {}", p.backup_dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| is_backup_name(n))
        .collect();
    found.sort();
    let Some(newest) = found.last() else { return Err(ChangeError::Io(format!("no backup in {}", p.backup_dir.display()))) };
    let path = p.backup_dir.join(newest);
    let bytes = std::fs::read(&path).map_err(|e| io_err("cannot read", &path, &e))?;
    let meta = std::fs::read_to_string(format!("{}-names", path.display())).unwrap_or_default();
    let names: Vec<String> = meta.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect();
    let after = meta.lines().find_map(|l| l.strip_prefix(AFTER)).map(str::to_string);
    let was_on = parse_on(&meta);
    let switch_on = |r: &dyn Runner| run_steps(r, &was_on.iter().flat_map(|(i, o)| enable_steps(i, *o)).collect::<Vec<_>>());
    let current_bytes = std::fs::read(&p.rc_conf).unwrap_or_default();
    let current = vals_of(&String::from_utf8_lossy(&current_bytes));
    let restored = vals_of(&String::from_utf8_lossy(&bytes));
    // If something else changed rc.conf after that apply (another vbsd tool, a hand edit), putting the
    // whole old file back would silently undo it. Then only the variables the apply changed go back.
    // A backup from before this was recorded (no `#after=`) keeps the old whole-file behaviour.
    let others_changed = after.is_some_and(|a| rc_guard_sha(&current_bytes) != a);
    if others_changed {
        let rc = p.rc_conf.display().to_string();
        let reverts: Vec<VarChange> = names.iter().map(|n| VarChange { name: n.clone(), value: restored.get(n).cloned() }).collect();
        for c in &reverts {
            validate(c).map_err(|e| ChangeError::Io(format!("rc.conf was changed by something else since, so the old file was NOT put back, and {} cannot be put back safely ({e}): fix it by hand", c.name)))?;
        }
        for c in &reverts {
            run_sysrc(r, &rc, c).map_err(|d| ChangeError::Io(format!("rc.conf was changed by something else since; putting back {} failed: {d}", c.name)))?;
        }
        let now = vals_of(&std::fs::read_to_string(&p.rc_conf).unwrap_or_default());
        return run_steps(r, &restart_steps(&names, &current, &now)).and_then(|()| switch_on(r)).map_err(|e| ChangeError::Io(format!("the changed variables were put back, but applying them failed: {e}")));
    }
    install_atomic(&p.rc_conf, &bytes).map_err(|e| io_err("cannot restore", &p.rc_conf, &e))?;
    run_steps(r, &restart_steps(&names, &current, &restored)).and_then(|()| switch_on(r)).map_err(|e| ChangeError::Io(format!("rc.conf was put back, but applying it failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_lock_makes_the_next_taker_give_up_instead_of_hanging() {
        let path = std::env::temp_dir().join(format!("vbsd-locktest-{}-{}", std::process::id(), line!()));
        let a = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path).unwrap();
        lock_within(&a, std::time::Duration::from_secs(1)).unwrap();
        let b = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let e = lock_within(&b, std::time::Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        drop(a);
        lock_within(&b, std::time::Duration::from_millis(300)).unwrap();
        let _ = std::fs::remove_file(&path);
    }

    use crate::edit::VarChange;
    use crate::testutil::{rc_tree, FakeRunner};
    use std::os::unix::fs::PermissionsExt;

    const RC: &str = "# keep me\nhostname=\"h1\"\nzfs_enable=\"YES\"\nifconfig_em0=\"DHCP\"\nifconfig_em1=\"DHCP\"\nsuricata_interface=\"em0\"\n";

    fn vc(name: &str, value: Option<&str>) -> VarChange {
        VarChange { name: name.into(), value: value.map(str::to_string) }
    }

    fn sha_of(p: &std::path::Path) -> String {
        sha256_hex(&std::fs::read(p).unwrap())
    }

    fn backups(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).map(|d| d.map(|e| e.unwrap().file_name().to_string_lossy().to_string()).filter(|n| !n.ends_with("-names")).collect()).unwrap_or_default();
        v.sort();
        v
    }

    const EM1_UP: &str = "em1: flags=8843<UP> metric 0 mtu 1500\n\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255\n\tstatus: active\n";

    #[test]
    fn a_zoned_link_local_gateway_is_acceptable_and_a_bare_one_is_not() {
        assert!(validate(&vc("ipv6_defaultrouter", Some("fe80::1%em0"))).is_ok());
        assert!(validate(&vc("ipv6_defaultrouter", Some("2001:db8::fe"))).is_ok());
        assert!(validate(&vc("ipv6_defaultrouter", Some("fe80::1"))).is_err());
        assert!(validate(&vc("ipv6_defaultrouter", Some("fe80::1%em0 x"))).is_err());
    }

    #[test]
    fn sha256_hex_matches_the_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn good_change_backs_up_writes_restarts_only_what_changed_and_verifies() {
        let t = rc_tree("good", RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        let a = apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24"))], &sha_of(&t.rc)).unwrap();
        let after = std::fs::read_to_string(&t.rc).unwrap();
        assert!(after.contains("ifconfig_em1=\"inet 192.0.2.1/24\"") && after.contains("ifconfig_em0=\"DHCP\""), "{after}");
        assert_eq!(a.new_sha, sha_of(&t.rc));
        assert_eq!(backups(&t.backups).len(), 1);
        let calls = r.calls();
        assert!(calls.iter().any(|c| c.starts_with("sysrc -f ") && c.ends_with("ifconfig_em1=inet 192.0.2.1/24")), "{calls:?}");
        assert!(calls.contains(&"service netif restart em1".to_string()), "{calls:?}");
        assert!(!calls.iter().any(|c| c == "service netif restart" || c.contains("restart em0") || c.contains("routing")), "only em1: {calls:?}");
        assert!(calls.contains(&"ifconfig em1".to_string()), "verified: {calls:?}");
    }

    #[test]
    fn other_variables_in_rc_conf_are_byte_identical_after_a_change() {
        let t = rc_tree("bytes", RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24"))], &sha_of(&t.rc)).unwrap();
        let after = std::fs::read_to_string(&t.rc).unwrap();
        for line in ["# keep me", "hostname=\"h1\"", "zfs_enable=\"YES\"", "ifconfig_em0=\"DHCP\"", "suricata_interface=\"em0\""] {
            assert!(after.lines().any(|l| l == line), "{line} in {after}");
        }
    }

    #[test]
    fn stale_file_is_refused_and_not_backed_up() {
        let t = rc_tree("stale", RC);
        let r = FakeRunner::new();
        let e = apply(&t.paths, &r, &[vc("ifconfig_em1", Some("DHCP"))], &sha256_hex(b"something else")).unwrap_err();
        assert_eq!(e, ChangeError::Stale);
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
        assert!(backups(&t.backups).is_empty() && r.calls().is_empty());
    }

    #[test]
    fn an_unowned_variable_is_refused_before_anything_happens() {
        let t = rc_tree("unowned", RC);
        let r = FakeRunner::new();
        for name in ["zfs_enable", "hostname", "sshd_enable", "ifconfig_DEFAULT", "rtsold_flags"] {
            let e = apply(&t.paths, &r, &[vc(name, Some("x"))], &sha_of(&t.rc)).unwrap_err();
            assert!(matches!(e, ChangeError::Invalid(_)), "{name}: {e:?}");
        }
        assert!(r.calls().is_empty() && backups(&t.backups).is_empty());
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
    }

    #[test]
    fn a_bad_value_is_refused() {
        let t = rc_tree("badval", RC);
        let r = FakeRunner::new();
        let cases = [
            ("ifconfig_em1", "inet 192.0.2.1/24\"; rm -rf /; \""),
            ("ifconfig_em1", "inet $(id)/24"),
            ("ifconfig_em1", "inet 192.0.2.1/24\nzfs_enable=NO"),
            ("ifconfig_em1", "inet 192.0.2.999/24"),
            ("ifconfig_em1", "laggproto lacp"),
            ("ifconfig_em1_ipv6", "inet6 fe80::1 prefixlen 64"),
            ("ifconfig_em1_descr", "a\"b"),
            ("vlans_em1", "0 10"),
            ("vlans_em1", "ten"),
            ("defaultrouter", "not-an-address"),
            ("ipv6_defaultrouter", "192.0.2.1"),
            ("gateway_enable", "MAYBE"),
            ("rtadvd_interfaces", "em1;reboot"),
        ];
        for (name, value) in cases {
            let e = apply(&t.paths, &r, &[vc(name, Some(value))], &sha_of(&t.rc)).unwrap_err();
            assert!(matches!(e, ChangeError::Invalid(_)), "{name}={value:?}: {e:?}");
        }
        assert!(r.calls().is_empty());
    }

    #[test]
    fn verify_failure_restores_the_backup_and_restarts_again() {
        let t = rc_tree("verify", RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", "em1: flags=8843<UP>\n\tstatus: active\n");
        let e = apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24"))], &sha_of(&t.rc)).unwrap_err();
        assert!(matches!(e, ChangeError::VerifyFailed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC, "rc.conf is back as it was");
        let restarts = r.calls().iter().filter(|c| c.as_str() == "service netif restart em1").count();
        assert_eq!(restarts, 2, "restarted once for the change and once after the restore: {:?}", r.calls());
    }

    #[test]
    fn a_failing_sysrc_restores_and_never_restarts() {
        let t = rc_tree("sysrcfail", RC);
        let r = FakeRunner::new();
        r.script("sysrc", &[0, 1]);
        let e = apply(&t.paths, &r, &[vc("ifconfig_em1", Some("DHCP")), vc("gateway_enable", Some("YES"))], &sha_of(&t.rc)).unwrap_err();
        assert!(matches!(e, ChangeError::WriteFailed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
        assert!(!r.calls().iter().any(|c| c.starts_with("service")), "{:?}", r.calls());
    }

    #[test]
    fn an_undone_apply_leaves_no_backup_behind_to_hide_an_older_one() {
        let t = rc_tree("nobackupleft", RC);
        let r = FakeRunner::new();
        apply(&t.paths, &r, &[vc("gateway_enable", Some("YES"))], &sha_of(&t.rc)).unwrap();
        let changed = std::fs::read_to_string(&t.rc).unwrap();
        let before = backups(&t.paths.backup_dir);
        // A second apply fails and is undone: it must not become the "newest backup".
        r.script("sysrc", &[1]);
        let e = apply(&t.paths, &r, &[vc("gateway_enable", Some("NO"))], &sha_of(&t.rc)).unwrap_err();
        assert!(matches!(e, ChangeError::WriteFailed { restored: true, .. }), "{e:?}");
        assert_eq!(backups(&t.paths.backup_dir), before, "the failed apply's backup is gone");
        // A manual restore then undoes the first apply, not nothing.
        restore_latest(&t.paths, &r).unwrap();
        assert_ne!(std::fs::read_to_string(&t.rc).unwrap(), changed);
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
    }

    #[test]
    fn a_failing_restart_restores() {
        let t = rc_tree("restartfail", RC);
        let r = FakeRunner::new();
        r.script("service netif restart em1", &[1, 0]);
        let e = apply(&t.paths, &r, &[vc("ifconfig_em1", Some("DHCP"))], &sha_of(&t.rc)).unwrap_err();
        assert!(matches!(e, ChangeError::RestartFailed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
    }

    #[test]
    fn a_link_left_at_the_temporary_name_is_never_written_through() {
        let t = rc_tree("linkguard", RC);
        let victim = t.rc.with_file_name("victim");
        std::fs::write(&victim, "precious").unwrap();
        std::os::unix::fs::symlink(&victim, t.rc.with_file_name("rc.conf.vbsd-net-new")).unwrap();
        // The file is put back by a rollback (sysrc does the forward change), so make one happen.
        let r = FakeRunner::new();
        r.script("service netif restart em1", &[1, 0]);
        let e = apply(&t.paths, &r, &[vc("ifconfig_em1", Some("DHCP"))], &sha_of(&t.rc)).unwrap_err();
        assert!(matches!(e, ChangeError::RestartFailed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious", "the file the link pointed to is untouched");
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
    }

    #[test]
    fn backups_are_private() {
        let t = rc_tree("private", RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24"))], &sha_of(&t.rc)).unwrap();
        assert_eq!(std::fs::metadata(&t.backups).unwrap().permissions().mode() & 0o777, 0o700);
        for e in std::fs::read_dir(&t.backups).unwrap() {
            assert_eq!(e.unwrap().metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn restarts_for_one_interface_never_restarts_all_of_netif() {
        let old = vals(&[("ifconfig_em1", "DHCP")]);
        let new = vals(&[("ifconfig_em1", "inet 192.0.2.1/24")]);
        let steps = restart_steps(&["ifconfig_em1".to_string()], &old, &new);
        assert_eq!(cmds(&steps), vec!["service netif restart em1"]);
        let steps = restart_steps(&["ifconfig_em1_ipv6".to_string(), "ifconfig_em1_descr".to_string(), "ifconfig_em1".to_string()], &old, &new);
        assert_eq!(cmds(&steps), vec!["service netif restart em1"], "one restart, whatever the variables of that interface");
    }

    #[test]
    fn default_routes_use_route_commands_never_a_routing_restart() {
        let old = vals(&[]);
        let new = vals(&[("defaultrouter", "192.0.2.254"), ("ipv6_defaultrouter", "2001:db8::fe")]);
        let steps = restart_steps(&["defaultrouter".to_string(), "ipv6_defaultrouter".to_string()], &old, &new);
        assert_eq!(
            cmds(&steps),
            vec!["route -n delete default", "route -n add default 192.0.2.254", "route -n -6 delete default", "route -n -6 add default 2001:db8::fe"]
        );
        assert!(steps.iter().filter(|s| s.args.get(2).is_some_and(|a| a == "delete")).all(|s| s.tolerate_failure), "a delete of a route that is not there is fine");
        let gone = restart_steps(&["defaultrouter".to_string()], &new, &vals(&[]));
        assert_eq!(cmds(&gone), vec!["route -n delete default"]);
        assert!(!cmds(&steps).iter().any(|c| c.contains("routing")));
    }

    #[test]
    fn forwarding_uses_sysctl() {
        let steps = restart_steps(&["gateway_enable".to_string(), "ipv6_gateway_enable".to_string()], &vals(&[]), &vals(&[("gateway_enable", "YES"), ("ipv6_gateway_enable", "NO")]));
        assert_eq!(cmds(&steps), vec!["sysctl net.inet.ip.forwarding=1", "sysctl net.inet6.ip6.forwarding=0"]);
    }

    #[test]
    fn vlans_added_restart_the_parent_and_removed_ones_are_destroyed() {
        let old = vals(&[("vlans_em1", "10 20"), ("ifconfig_em1_10", "DHCP")]);
        let new = vals(&[("vlans_em1", "20 30"), ("ifconfig_em1_30", "DHCP")]);
        let steps = restart_steps(&["vlans_em1".to_string(), "ifconfig_em1_10".to_string(), "ifconfig_em1_30".to_string()], &old, &new);
        assert_eq!(cmds(&steps), vec!["ifconfig em1.10 destroy", "service netif restart em1", "service dhclient start em1.30"], "{steps:?}");
        assert!(steps[0].tolerate_failure);
    }

    #[test]
    fn a_replaced_or_removed_static_ipv6_address_is_deleted_from_the_interface_first() {
        let old = vals(&[("ifconfig_em1_ipv6", "inet6 2001:db8:1::1 prefixlen 64")]);
        let new = vals(&[("ifconfig_em1_ipv6", "inet6 2001:db8:1::9 prefixlen 64")]);
        let steps = restart_steps(&["ifconfig_em1_ipv6".to_string()], &old, &new);
        assert_eq!(cmds(&steps), vec!["ifconfig em1 inet6 2001:db8:1::1 delete", "service netif restart em1"]);
        assert!(steps[0].tolerate_failure);
        let gone = restart_steps(&["ifconfig_em1_ipv6".to_string()], &old, &vals(&[]));
        assert_eq!(cmds(&gone), vec!["ifconfig em1 inet6 2001:db8:1::1 delete", "service netif restart em1"], "also when a rollback removes it");
        let same = restart_steps(&["ifconfig_em1_ipv6".to_string()], &old, &old);
        assert_eq!(cmds(&same), vec!["service netif restart em1"], "an address that stays is not deleted");
        let from_slaac = restart_steps(&["ifconfig_em1_ipv6".to_string()], &vals(&[("ifconfig_em1_ipv6", "inet6 accept_rtadv")]), &new);
        assert_eq!(cmds(&from_slaac), vec!["service netif restart em1"]);
    }

    #[test]
    fn a_removed_role_label_is_cleared_on_the_interface() {
        let old = vals(&[("ifconfig_em1_descr", "LAN")]);
        let steps = restart_steps(&["ifconfig_em1_descr".to_string()], &old, &vals(&[]));
        assert_eq!(cmds(&steps), vec!["ifconfig em1 -description", "service netif restart em1"]);
        assert!(steps[0].tolerate_failure);
        let changed = restart_steps(&["ifconfig_em1_descr".to_string()], &old, &vals(&[("ifconfig_em1_descr", "Trusted")]));
        assert_eq!(cmds(&changed), vec!["service netif restart em1"], "a new label replaces the old one by itself");
    }

    #[test]
    fn a_vlans_own_settings_are_applied_by_restarting_its_parent() {
        let old = vals(&[("vlans_em1", "10"), ("ifconfig_em1_10", "inet 198.51.100.1/24")]);
        let new = vals(&[("vlans_em1", "10"), ("ifconfig_em1_10", "inet 198.51.100.2/24")]);
        let steps = restart_steps(&["ifconfig_em1_10".to_string()], &old, &new);
        assert_eq!(cmds(&steps), vec!["service netif restart em1"], "a restart of the VLAN itself is not reliable (seen live)");
        let both = restart_steps(&["ifconfig_em1_10".to_string(), "ifconfig_em1".to_string(), "ifconfig_em1_20_ipv6".to_string()], &old, &new);
        assert_eq!(cmds(&both), vec!["service netif restart em1"], "one restart of the parent covers all of it");
    }

    #[test]
    fn rtadvd_is_started_or_stopped_to_match_the_enable_variable() {
        let on = restart_steps(&["rtadvd_enable".to_string(), "rtadvd_interfaces".to_string()], &vals(&[]), &vals(&[("rtadvd_enable", "YES"), ("rtadvd_interfaces", "em1")]));
        assert_eq!(cmds(&on), vec!["service rtadvd onerestart"]);
        let off = restart_steps(&["rtadvd_enable".to_string()], &vals(&[("rtadvd_enable", "YES")]), &vals(&[("rtadvd_enable", "NO")]));
        assert_eq!(cmds(&off), vec!["service rtadvd onestop"]);
    }

    #[test]
    fn restore_latest_picks_the_newest_backup_and_restarts_what_that_apply_changed() {
        let t = rc_tree("restore", RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24"))], &sha_of(&t.rc)).unwrap();
        let second = std::fs::read_to_string(&t.rc).unwrap();
        r.answer("ifconfig em0", "em0: flags=8843<UP>\n\tstatus: active\n");
        apply(&t.paths, &r, &[vc("ifconfig_em0", Some("SYNCDHCP"))], &sha_of(&t.rc)).unwrap();
        assert_eq!(backups(&t.backups).len(), 2);
        r.clear();
        restore_latest(&t.paths, &r).unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), second, "the newest backup is the state before the last apply");
        assert_eq!(r.calls(), vec!["service netif restart em0".to_string(), "service dhclient start em0".to_string()], "only what the last apply had changed (em0 is DHCP again, so its client is started)");
    }

    #[test]
    fn restore_with_no_backup_says_so() {
        let t = rc_tree("norestore", RC);
        let e = restore_latest(&t.paths, &FakeRunner::new()).unwrap_err();
        assert!(matches!(e, ChangeError::Io(ref m) if m.contains("no backup")), "{e:?}");
    }

    fn vals(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
    }

    fn cmds(steps: &[Step]) -> Vec<String> {
        steps.iter().map(|s| format!("{} {}", s.program.rsplit('/').next().unwrap(), s.args.join(" "))).collect()
    }

    #[test]
    fn the_address_preference_is_validated_and_applied_by_restarting_ip6addrctl_only() {
        for v in ["ipv4_prefer", "ipv6_prefer", "AUTO"] {
            assert!(validate(&vc("ip6addrctl_policy", Some(v))).is_ok(), "{v}");
        }
        for v in ["", "ipv4", "ipv4_prefer x", "auto", "/etc/passwd"] {
            assert!(validate(&vc("ip6addrctl_policy", Some(v))).is_err(), "{v}");
        }
        assert!(validate(&vc("ip6addrctl_policy", None)).is_ok());
        let steps = restart_steps(
            &["ip6addrctl_policy".to_string()],
            &vals(&[]),
            &vals(&[("ip6addrctl_policy", "ipv4_prefer")]),
        );
        assert_eq!(cmds(&steps), vec!["service ip6addrctl restart"]);
        let steps = restart_steps(
            &["ip6addrctl_policy".to_string()],
            &vals(&[("ip6addrctl_policy", "ipv4_prefer")]),
            &vals(&[]),
        );
        assert_eq!(
            cmds(&steps),
            vec!["service ip6addrctl restart"],
            "removing it goes back to the default the same way"
        );
    }

    #[test]
    fn offload_words_are_valid_values_alone_or_after_an_address_and_nothing_else_is() {
        for v in ["-tso", "-rxcsum -txcsum -tso -lro", "-rxcsum -rxcsum6 -txcsum6", "DHCP -tso", "inet 192.0.2.1/24 -lro"] {
            assert!(validate(&vc("ifconfig_em1", Some(v))).is_ok(), "{v}");
        }
        for v in ["up", "-tso4", "tso", "mtu 9000 -tso", "inet 192.0.2.1/24 up -tso"] {
            assert!(validate(&vc("ifconfig_em1", Some(v))).is_err(), "{v}");
        }
    }

    #[test]
    fn an_offload_only_change_runs_ifconfig_on_the_card_and_never_restarts_it() {
        let old = vals(&[("ifconfig_em1", "inet 192.0.2.1/24")]);
        let new = vals(&[("ifconfig_em1", "inet 192.0.2.1/24 -tso -lro")]);
        let n = ["ifconfig_em1".to_string()];
        assert_eq!(cmds(&restart_steps(&n, &old, &new)), vec!["ifconfig em1 -tso", "ifconfig em1 -lro"]);
        // Setting them back to "the driver decides" switches nothing on: a driver keeps some off on purpose.
        assert!(restart_steps(&n, &new, &old).is_empty());
        assert!(restart_steps(&n, &old, &new).iter().all(|s| !s.tolerate_failure), "switching off must really work");
    }

    #[test]
    fn a_checksum_flag_is_switched_with_its_ipv6_twin_because_rxcsum_alone_leaves_ipv6_on() {
        let old = vals(&[("ifconfig_em1", "inet 192.0.2.1/24")]);
        let new = vals(&[("ifconfig_em1", "inet 192.0.2.1/24 -rxcsum -rxcsum6 -txcsum -txcsum6")]);
        let n = ["ifconfig_em1".to_string()];
        assert_eq!(cmds(&restart_steps(&n, &old, &new)), vec!["ifconfig em1 -rxcsum -rxcsum6", "ifconfig em1 -txcsum -txcsum6"]);
        assert!(restart_steps(&n, &new, &old).is_empty(), "back to the driver's choice: nothing is switched on by guesswork");
        assert_eq!(cmds(&enable_steps("em1", Offload { rxcsum: true, txcsum: true, ..Offload::default() })), vec!["ifconfig em1 rxcsum rxcsum6", "ifconfig em1 txcsum txcsum6"]);
    }

    #[test]
    fn an_address_and_offload_change_together_restart_once_then_set_the_flags() {
        let old = vals(&[("ifconfig_em1", "inet 192.0.2.1/24 -tso")]);
        let new = vals(&[("ifconfig_em1", "inet 192.0.2.5/24 -lro")]);
        let steps = restart_steps(&["ifconfig_em1".to_string()], &old, &new);
        assert_eq!(cmds(&steps), vec!["service netif restart em1", "ifconfig em1 -lro"]);
    }

    #[test]
    fn an_offload_apply_switches_the_flag_off_verifies_it_and_restore_puts_it_back() {
        let rc = "ifconfig_em1=\"inet 192.0.2.1/24\"\n";
        let t = rc_tree("offload", rc);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        // read before the change: tso and lro are on; read after it: they are off
        r.answer_seq("ifconfig -m em1", &["em1: flags=8843<UP> metric 0 mtu 1500\n\toptions=108<TSO4,LRO>\n", "em1: flags=8843<UP> metric 0 mtu 1500\n\toptions=8<RXCSUM>\n"]);
        apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24 -tso -lro"))], &sha_of(&t.rc)).unwrap();
        let calls = r.calls();
        assert!(calls.contains(&"ifconfig em1 -tso".to_string()) && calls.contains(&"ifconfig em1 -lro".to_string()), "{calls:?}");
        assert!(!calls.iter().any(|c| c.contains("netif restart")), "the card is not restarted: {calls:?}");
        r.clear();
        restore_latest(&t.paths, &r).unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), rc);
        let calls = r.calls();
        assert!(calls.contains(&"ifconfig em1 tso".to_string()) && calls.contains(&"ifconfig em1 lro".to_string()), "{calls:?}");
    }

    #[test]
    fn a_restore_never_switches_on_a_flag_that_was_already_off_before_the_change() {
        let rc = "ifconfig_em1=\"inet 192.0.2.1/24\"\n";
        let t = rc_tree("offloadwasoff", rc);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        // before and after: tso is off and lro is on; the change switches both off
        r.answer_seq("ifconfig -m em1", &["em1: flags=8843<UP> metric 0 mtu 1500\n\toptions=100<LRO>\n", "em1: flags=8843<UP> metric 0 mtu 1500\n\toptions=8<RXCSUM>\n"]);
        apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24 -tso -lro"))], &sha_of(&t.rc)).unwrap();
        r.clear();
        restore_latest(&t.paths, &r).unwrap();
        let calls = r.calls();
        assert!(calls.contains(&"ifconfig em1 lro".to_string()), "{calls:?}");
        assert!(!calls.iter().any(|c| c == "ifconfig em1 tso"), "tso was off before, so it stays off: {calls:?}");
    }

    #[test]
    fn a_flag_that_is_still_on_after_the_apply_fails_it_and_puts_the_file_back() {
        let rc = "ifconfig_em1=\"inet 192.0.2.1/24\"\n";
        let t = rc_tree("offloadstuck", rc);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        r.answer("ifconfig -m em1", "em1: flags=8843<UP> metric 0 mtu 1500\n\toptions=100<TSO4>\n");
        let e = apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24 -tso"))], &sha_of(&t.rc)).unwrap_err();
        assert!(matches!(e, ChangeError::VerifyFailed { restored: true, .. }), "{e:?}");
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), rc);
    }

    #[test]
    fn a_restarted_dhcp_interface_gets_its_client_started_again() {
        // Found live: on FreeBSD 15.1 `service netif restart` brings a DHCP card back with no IPv4 address;
        // nothing starts dhclient again until the link goes down and up (a virtual card never does).
        let old = vals(&[("ifconfig_em0", "DHCP")]);
        let new = vals(&[("ifconfig_em0", "SYNCDHCP"), ("ifconfig_em0_descr", "WAN")]);
        let c = cmds(&restart_steps(&["ifconfig_em0_descr".to_string()], &old, &new));
        assert_eq!(c, ["service netif restart em0", "service dhclient start em0"]);
        // a VLAN added on a DHCP parent restarts the parent: the parent needs its client, the static VLAN does not
        let new = vals(&[("ifconfig_vtnet0", "DHCP"), ("vlans_vtnet0", "40"), ("ifconfig_vtnet0_40", "inet 192.0.2.1/24")]);
        let c = cmds(&restart_steps(&["vlans_vtnet0".to_string(), "ifconfig_vtnet0_40_descr".to_string()], &vals(&[("ifconfig_vtnet0", "DHCP")]), &new));
        assert_eq!(c, ["service netif restart vtnet0", "service dhclient start vtnet0"]);
        // a DHCP VLAN gets its own client too
        let new = vals(&[("ifconfig_vtnet0", "inet 192.0.2.5/24"), ("vlans_vtnet0", "40"), ("ifconfig_vtnet0_40", "DHCP")]);
        let c = cmds(&restart_steps(&["vlans_vtnet0".to_string()], &vals(&[("ifconfig_vtnet0", "inet 192.0.2.5/24")]), &new));
        assert_eq!(c, ["service netif restart vtnet0", "service dhclient start vtnet0.40"]);
    }

    #[test]
    fn a_static_interface_gets_no_client_and_a_missing_one_never_fails_the_change() {
        let new = vals(&[("ifconfig_em1", "inet 192.0.2.1/24")]);
        let c = cmds(&restart_steps(&["ifconfig_em1".to_string()], &vals(&[]), &new));
        assert_eq!(c, ["service netif restart em1"]);
        let s = restart_steps(&["ifconfig_em0".to_string()], &vals(&[]), &vals(&[("ifconfig_em0", "DHCP")]));
        assert!(s.last().is_some_and(|x| x.tolerate_failure), "a client that is already running answers with an error: that is fine");
        // routes and the like still come after the interface is fully back
        let c = cmds(&restart_steps(&["ifconfig_em0".to_string(), "defaultrouter".to_string()], &vals(&[]), &vals(&[("ifconfig_em0", "DHCP"), ("defaultrouter", "192.0.2.254")])));
        assert_eq!(c[..2], ["service netif restart em0".to_string(), "service dhclient start em0".to_string()]);
    }

    #[test]
    fn the_rollback_restarts_the_client_too() {
        let t = rc_tree("dhcp-undo", RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        let a = apply(&t.paths, &r, &[vc("ifconfig_em1_descr", Some("LAN"))], &sha_of(&t.rc)).unwrap();
        let _ = a;
        let calls = r.calls();
        assert!(calls.contains(&"service dhclient start em1".to_string()), "{calls:?}");
        restore_latest(&t.paths, &r).unwrap();
        let n = r.calls().iter().filter(|c| c.as_str() == "service dhclient start em1").count();
        assert_eq!(n, 2, "once for the change and once after the undo: {:?}", r.calls());
    }

    fn applied_tree(tag: &str) -> (crate::testutil::RcTree, FakeRunner) {
        let t = rc_tree(tag, RC);
        let r = FakeRunner::new();
        r.answer("ifconfig em1", EM1_UP);
        apply(&t.paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24"))], &sha_of(&t.rc)).unwrap();
        r.clear();
        (t, r)
    }

    #[test]
    fn the_default_rc_lock_is_the_one_shared_with_vbsd_vpn() {
        assert_eq!(Paths::freebsd_default().rc_lock, PathBuf::from("/var/db/vbsd-rcconf.lock"));
    }

    #[test]
    fn a_change_waits_while_another_tool_holds_the_rc_conf_lock() {
        let t = rc_tree("rc-lock", RC);
        let held = rc_lock(&t.paths).unwrap();
        let paths = t.paths.clone();
        let sha = sha_of(&t.rc);
        let start = std::time::Instant::now();
        let worker = std::thread::spawn(move || {
            let r = FakeRunner::new();
            r.answer("ifconfig em1", EM1_UP);
            apply(&paths, &r, &[vc("ifconfig_em1", Some("inet 192.0.2.1/24"))], &sha).map(|_| start.elapsed())
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!worker.is_finished(), "must wait for the other tool");
        drop(held);
        assert!(worker.join().unwrap().unwrap() >= std::time::Duration::from_millis(250));
    }

    #[test]
    fn restore_puts_the_whole_old_file_back_when_nothing_else_touched_rc_conf() {
        let (t, r) = applied_tree("restore-whole");
        restore_latest(&t.paths, &r).unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC);
    }

    #[test]
    fn restore_does_not_undo_a_change_somebody_else_made_after_the_apply() {
        let (t, r) = applied_tree("restore-others");
        // Another tool (or a hand edit) adds a line after the apply.
        let mut now = std::fs::read_to_string(&t.rc).unwrap();
        now.push_str("wireguard_enable=\"YES\"\n");
        std::fs::write(&t.rc, &now).unwrap();
        restore_latest(&t.paths, &r).unwrap();
        let after = std::fs::read_to_string(&t.rc).unwrap();
        assert!(after.contains("wireguard_enable=\"YES\""), "the other change must survive: {after}");
        assert!(after.contains("ifconfig_em1=\"DHCP\""), "the variable the apply changed is back: {after}");
        assert!(!after.contains("192.0.2.1/24"), "{after}");
    }

    #[test]
    fn a_backup_from_before_the_after_sha_was_recorded_keeps_the_whole_file_behaviour() {
        let (t, r) = applied_tree("restore-legacy");
        let names = std::fs::read_dir(&t.backups).unwrap().map(|e| e.unwrap().path()).find(|p| p.to_string_lossy().ends_with("-names")).unwrap();
        std::fs::write(&names, "ifconfig_em1\n").unwrap();
        std::fs::write(&t.rc, format!("{}wireguard_enable=\"YES\"\n", std::fs::read_to_string(&t.rc).unwrap())).unwrap();
        restore_latest(&t.paths, &r).unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC, "no record of the post-apply state: old behaviour");
    }

    #[test]
    fn a_variable_that_cannot_be_put_back_safely_stops_the_restore_and_leaves_rc_conf_alone() {
        let (t, r) = applied_tree("restore-unsafe");
        let backup = std::fs::read_dir(&t.backups).unwrap().map(|e| e.unwrap().path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("rc.conf.") && !p.to_string_lossy().ends_with("-names")).unwrap();
        std::fs::write(&backup, RC.replace("ifconfig_em1=\"DHCP\"", "ifconfig_em1=\"a$b\"")).unwrap();
        std::fs::write(&t.rc, format!("{}wireguard_enable=\"YES\"\n", std::fs::read_to_string(&t.rc).unwrap())).unwrap();
        let before = std::fs::read_to_string(&t.rc).unwrap();
        assert!(restore_latest(&t.paths, &r).is_err());
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), before);
    }

    #[test]
    fn a_stranger_in_the_backup_folder_is_never_the_newest_and_never_pruned() {
        let (t, r) = applied_tree("restore-stranger");
        let stranger = t.backups.join("rc.conf.keep");
        std::fs::write(&stranger, "hostname=\"stranger\"\n").unwrap();
        assert!(!is_backup_name("rc.conf.keep") && !is_backup_name("rc.conf.1-2") && is_backup_name("rc.conf.001794749707-000000001"));
        restore_latest(&t.paths, &r).unwrap();
        assert_eq!(std::fs::read_to_string(&t.rc).unwrap(), RC, "the stranger was not restored");
        for i in 0..KEEP_BACKUPS + 3 {
            std::fs::write(t.backups.join(format!("rc.conf.{:012}-{:09}", i + 1, 0)), "x").unwrap();
        }
        prune_backups(&t.backups);
        assert!(stranger.exists());
        assert_eq!(std::fs::read_dir(&t.backups).unwrap().filter(|e| is_backup_name(&e.as_ref().unwrap().file_name().to_string_lossy())).count(), KEEP_BACKUPS);
    }
}
