//! Fakes and temporary trees for tests.
#![allow(clippy::missing_panics_doc, clippy::must_use_candidate, clippy::too_many_lines)]

use crate::runner::{RunOut, Runner};

use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

/// Records commands; answers by substring; can be told to fail.
#[derive(Default)]
pub struct FakeRunner {
    calls: Mutex<Vec<String>>,
    answers: Mutex<Vec<(String, String)>>,
    fail: Mutex<HashMap<String, VecDeque<i32>>>,
}

impl FakeRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Commands (`program args`) containing `needle` print `text` and succeed.
    pub fn answer(&self, needle: &str, text: &str) {
        self.answers.lock().unwrap().push((needle.to_string(), text.to_string()));
    }

    /// The next runs of a command containing `needle` exit with these codes in turn.
    pub fn script(&self, needle: &str, codes: &[i32]) {
        self.fail.lock().unwrap().insert(needle.to_string(), codes.iter().copied().collect());
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn go(&self, program: &str, args: &[&str], tag: &str) -> RunOut {
        let base = program.rsplit('/').next().unwrap_or(program);
        let line = format!("{base} {}{tag}", args.join(" "));
        self.calls.lock().unwrap().push(line.clone());
        let scripted = self.fail.lock().unwrap().iter_mut().find(|(k, _)| line.contains(k.as_str())).and_then(|(_, q)| q.pop_front());
        if let Some(code) = scripted.filter(|c| *c != 0) {
            return RunOut { code, text: format!("{line} failed (scripted {code})") };
        }
        let text = self.answers.lock().unwrap().iter().rev().find(|(k, _)| line.contains(k.as_str())).map(|(_, t)| t.clone()).unwrap_or_default();
        RunOut { code: 0, text }
    }
}

impl Runner for FakeRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        Ok(self.go(program, args, ""))
    }

    /// The input is never recorded (it may be a key); only that there was some.
    fn run_stdin(&self, program: &str, args: &[&str], _stdin: &str) -> io::Result<RunOut> {
        Ok(self.go(program, args, " <stdin>"))
    }
}

/// A fresh temporary directory (a counter keeps parallel tests apart).
pub fn temp_dir(tag: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("vbsd-vpn-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ---- a small pretend system: ifconfig, wg and sysrc with state ----

use crate::wgconf::{parse, Cidr, HIDDEN};
use std::collections::{BTreeMap, HashMap, VecDeque};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeIface {
    pub addrs: Vec<String>,
    pub peers: Vec<String>,
    pub port: Option<u16>,
    pub description: Option<String>,
}

/// A pretend Tailscale: not installed until told.
#[derive(Default)]
struct TsWorld {
    installed: bool,
    running: bool,
    state: String,
    prefs: BTreeMap<String, String>,
    auth_url: Option<String>,
    /// What the files given to `--auth-key=file:` held at the time of `up`.
    keys_seen: Vec<String>,
    /// An `--auth-key=` with the key itself on the command line (must never happen).
    key_in_args: bool,
}

#[derive(Default)]
struct World {
    ifaces: BTreeMap<String, FakeIface>,
    rc: BTreeMap<String, String>,
    log: Vec<String>,
    /// Needle and how many more times it fails (`None` = every time).
    fail: Vec<(String, Option<usize>)>,
    counter: usize,
    ts: TsWorld,
}

/// Plays `ifconfig`, `wg` and `sysrc` with state, so apply and undo can be checked end to end.
/// Any command whose text contains a string given to `fail_on` exits 1 with a message.
#[derive(Default)]
pub struct FakeSystem {
    w: Mutex<World>,
}

fn key_text(prefix: &str, n: usize) -> String {
    let body = format!("{prefix}{n:0>8}");
    format!("{body:x<42}A=")
}

impl FakeSystem {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next command containing `needle` fails, once.
    pub fn fail_on(&self, needle: &str) {
        self.w.lock().unwrap().fail.push((needle.to_string(), Some(1)));
    }

    pub fn ts_install(&self, running: bool, state: &str) {
        let mut w = self.w.lock().unwrap();
        w.ts.installed = true;
        w.ts.running = running;
        w.ts.state = state.to_string();
    }

    pub fn ts_pref(&self, flag: &str) -> String {
        self.w.lock().unwrap().ts.prefs.get(flag).cloned().unwrap_or_default()
    }

    pub fn ts_set_pref(&self, flag: &str, value: &str) {
        self.w.lock().unwrap().ts.prefs.insert(flag.to_string(), value.to_string());
    }

    pub fn ts_state(&self) -> String {
        self.w.lock().unwrap().ts.state.clone()
    }

    pub fn ts_keys_seen(&self) -> Vec<String> {
        self.w.lock().unwrap().ts.keys_seen.clone()
    }

    pub fn ts_key_in_args(&self) -> bool {
        self.w.lock().unwrap().ts.key_in_args
    }

    /// Every command containing `needle` fails.
    pub fn fail_always(&self, needle: &str) {
        self.w.lock().unwrap().fail.push((needle.to_string(), None));
    }

    pub fn clear_failures(&self) {
        self.w.lock().unwrap().fail.clear();
    }

    pub fn set_rc(&self, var: &str, value: &str) {
        self.w.lock().unwrap().rc.insert(var.to_string(), value.to_string());
    }

    pub fn rc(&self, var: &str) -> Option<String> {
        self.w.lock().unwrap().rc.get(var).cloned()
    }

    pub fn add_iface(&self, name: &str, iface: FakeIface) {
        self.w.lock().unwrap().ifaces.insert(name.to_string(), iface);
    }

    pub fn iface(&self, name: &str) -> Option<FakeIface> {
        self.w.lock().unwrap().ifaces.get(name).cloned()
    }

    pub fn log(&self) -> Vec<String> {
        self.w.lock().unwrap().log.clone()
    }

    fn handle(&self, program: &str, args: &[&str], stdin: Option<&str>) -> RunOut {
        let mut w = self.w.lock().unwrap();
        let base = program.rsplit('/').next().unwrap_or(program);
        let line = format!("{base} {}{}", args.join(" "), if stdin.is_some() { " <stdin>" } else { "" });
        w.log.push(line.clone());
        let ok = |text: &str| RunOut { code: 0, text: text.to_string() };
        let bad = |text: &str| RunOut { code: 1, text: text.to_string() };
        let mut hit = false;
        for (needle, left) in &mut w.fail {
            if line.contains(needle.as_str()) && *left != Some(0) {
                hit = true;
                if let Some(n) = left {
                    *n -= 1;
                }
                break;
            }
        }
        if hit {
            return bad(&format!("{base}: scripted failure"));
        }
        match (base, args) {
            ("ifconfig", [name, "create"]) => {
                if w.ifaces.contains_key(*name) {
                    return bad("ifconfig: already exists");
                }
                w.ifaces.insert((*name).to_string(), FakeIface::default());
                ok(name)
            }
            ("ifconfig", [name, "destroy"]) => {
                if w.ifaces.remove(*name).is_some() {
                    ok("")
                } else {
                    bad("ifconfig: interface does not exist")
                }
            }
            ("ifconfig", [name]) if !name.starts_with('-') => match w.ifaces.get(*name) {
                None => bad("ifconfig: interface does not exist"),
                Some(i) => {
                    let mut t = format!("{name}: flags=10080c1<UP,RUNNING> metric 0 mtu 1420\n");
                    for a in &i.addrs {
                        let c: Cidr = a.parse::<String>().ok().and_then(|s| crate::wgconf::parse_cidr(&s).ok()).unwrap();
                        if c.is_v4() {
                            let mask = if c.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(c.prefix)) };
                            t.push_str(&format!("\tinet {} netmask 0x{mask:08x}\n", c.addr));
                        } else {
                            t.push_str(&format!("\tinet6 {} prefixlen {}\n", c.addr, c.prefix));
                        }
                    }
                    t.push_str("\tinet6 fe80::1%wg0 prefixlen 64 scopeid 0x9\n");
                    ok(&t)
                }
            },
            ("ifconfig", [name, fam @ ("inet" | "inet6"), addr, "-alias"]) => {
                let Some(i) = w.ifaces.get_mut(*name) else { return bad("no such interface") };
                let host = addr.split('/').next().unwrap_or(addr);
                let _ = fam;
                let before = i.addrs.len();
                i.addrs.retain(|a| a.split('/').next() != Some(host));
                if i.addrs.len() == before {
                    bad("ifconfig: can't delete: address not found")
                } else {
                    ok("")
                }
            }
            ("ifconfig", [name, "inet" | "inet6", addr, ..]) => {
                let Some(i) = w.ifaces.get_mut(*name) else { return bad("no such interface") };
                i.addrs.push((*addr).to_string());
                ok("")
            }
            ("ifconfig", [name, "description", d]) => {
                let Some(i) = w.ifaces.get_mut(*name) else { return bad("no such interface") };
                i.description = Some((*d).to_string());
                ok("")
            }
            ("wg", [cmd @ ("setconf" | "syncconf"), name, file]) => {
                if !w.ifaces.contains_key(*name) {
                    return bad("wg: no such device");
                }
                let Ok(text) = std::fs::read_to_string(file) else { return bad("wg: cannot open file") };
                if text.contains(HIDDEN) {
                    return bad("wg: key is not valid");
                }
                let f = parse(&text);
                if f.problem.is_some() || f.interface.is_none() {
                    return bad("Configuration parsing error");
                }
                let _ = cmd;
                let peers: Vec<String> = f.peers.iter().filter(|p| !p.disabled).map(|p| p.public_key.clone()).collect();
                let port = f.interface.as_ref().and_then(|i| i.listen_port);
                let i = w.ifaces.get_mut(*name).unwrap();
                i.peers = peers;
                i.port = port;
                ok("")
            }
            ("wg", ["show", name, "peers"]) => match w.ifaces.get(*name) {
                Some(i) => ok(&i.peers.join("\n")),
                None => bad("wg: no such device"),
            },
            ("wg", ["genkey"]) => {
                w.counter += 1;
                ok(&key_text("priv", w.counter))
            }
            ("wg", ["genpsk"]) => {
                w.counter += 1;
                ok(&key_text("psk", w.counter))
            }
            ("wg", ["pubkey"]) => match stdin.map(str::trim) {
                // A fixed mapping, so the router's own public key can be recognised.
                Some(k) if k.len() == 44 => ok(&format!("pubx{}", &k[4..])),
                _ => bad("wg: Key is not the correct length or format"),
            },
            ("wg", ["show", name, "public-key"]) => match w.ifaces.get(*name) {
                Some(_) => ok(&format!("pubx{}", &key_text("priv", name.len() + 90)[4..])),
                None => bad("wg: no such device"),
            },
            ("wg", ["show", name, "listen-port"]) => match w.ifaces.get(*name) {
                Some(i) => ok(&i.port.map(|p| p.to_string()).unwrap_or_default()),
                None => bad("wg: no such device"),
            },
            ("wg", ["show", name, "latest-handshakes" | "transfer" | "endpoints"]) => {
                if w.ifaces.contains_key(*name) {
                    ok("")
                } else {
                    bad("wg: no such device")
                }
            }
            ("ifconfig", ["-l"]) => ok(&w.ifaces.keys().cloned().chain(["vtnet0".to_string(), "lo0".to_string()]).collect::<Vec<_>>().join(" ")),
            ("ifconfig", ["-a"]) => {
                let mut t = String::from("vtnet0: flags=8843<UP> metric 0 mtu 1500\n\tinet 192.0.2.5 netmask 0xffffff00\n");
                for (n, i) in &w.ifaces {
                    t.push_str(&format!("{n}: flags=10080c1<UP,RUNNING> metric 0 mtu 1420\n"));
                    for a in &i.addrs {
                        t.push_str(&format!("\tinet {a}\n"));
                    }
                }
                ok(&t)
            }
            ("tailscale", _) | ("service", ["tailscaled", ..]) if !w.ts.installed => RunOut { code: 127, text: format!("{base}: not found") },
            ("service", ["tailscaled", "onestatus" | "status"]) => {
                if w.ts.running {
                    ok("tailscaled is running as pid 1.")
                } else {
                    bad("tailscaled is not running.")
                }
            }
            ("service", ["tailscaled", cmd]) => {
                w.ts.running = matches!(*cmd, "start" | "onestart" | "restart");
                ok("")
            }
            ("tailscale", ["status", "--json"]) => {
                if !w.ts.running {
                    return bad("failed to connect to local tailscaled; it doesn't appear to be running");
                }
                let url = w.ts.auth_url.clone().unwrap_or_default();
                ok(&format!(
                    "{{\"BackendState\":\"{}\",\"AuthURL\":\"{url}\",\"CurrentTailnet\":{{\"Name\":\"example.org\"}},\"Self\":{{\"HostName\":\"router\",\"PublicKey\":\"nodekey:SECRETNODE\",\"TailscaleIPs\":[\"100.64.0.5\"]}},\"Peer\":{{\"nodekey:p\":{{\"HostName\":\"phone\",\"TailscaleIPs\":[\"100.64.0.9\"],\"Online\":true}}}},\"AuthKey\":\"tskey-auth-LEAK\"}}",
                    w.ts.state
                ))
            }
            ("tailscale", ["get", "all"]) => {
                if !w.ts.running {
                    return bad("failed to connect to local tailscaled");
                }
                let mut t = String::from("NAME                           VALUE\n");
                for (k, v) in &w.ts.prefs {
                    t.push_str(&format!("{k:<30} {v}\n"));
                }
                ok(&t)
            }
            ("tailscale", ["get", name]) => ok(w.ts.prefs.get(*name).map_or("", String::as_str)),
            ("tailscale", ["set", flags @ ..]) => {
                for f in flags {
                    let Some((k, v)) = f.strip_prefix("--").and_then(|x| x.split_once('=')) else { return bad("tailscale set: bad flag") };
                    if !["advertise-routes", "advertise-exit-node", "accept-routes", "hostname", "shields-up"].contains(&k) {
                        return bad("tailscale set: unknown flag");
                    }
                    if k == "advertise-routes" && !v.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/' | ',')) {
                        return bad(&format!("\"{v}\" is not a valid IP address or CIDR prefix"));
                    }
                    w.ts.prefs.insert(k.to_string(), v.to_string());
                }
                ok("")
            }
            ("tailscale", ["up"]) if w.ts.state == "Stopped" => {
                w.ts.state = "Running".to_string();
                ok("")
            }
            ("tailscale", ["up", flags @ ..]) => {
                for f in flags {
                    if let Some(rest) = f.strip_prefix("--auth-key=") {
                        match rest.strip_prefix("file:") {
                            Some(path) => match std::fs::read_to_string(path) {
                                Ok(t) => w.ts.keys_seen.push(t.trim().to_string()),
                                Err(_) => return bad("tailscale up: cannot read the auth key file"),
                            },
                            None => w.ts.key_in_args = true,
                        }
                        w.ts.state = "Running".to_string();
                        w.ts.auth_url = None;
                    }
                }
                ok("")
            }
            ("tailscale", ["down"]) => {
                w.ts.state = "Stopped".to_string();
                ok("")
            }
            ("daemon", a) if a.iter().any(|x| x.ends_with("tailscale")) && a.contains(&"up") => {
                w.ts.state = "NeedsLogin".to_string();
                w.ts.auth_url = Some("https://login.example.com/a/0123456789abcdef".to_string());
                ok("")
            }
            ("daemon", _) => ok(""),
            ("sysrc", ["-n", "-i", var]) => match w.rc.get(*var) {
                Some(v) => ok(v),
                None => bad(""),
            },
            ("sysrc", ["-x", var]) => {
                if w.rc.remove(*var).is_some() {
                    ok("")
                } else {
                    bad("sysrc: unknown variable")
                }
            }
            ("sysrc", [assign]) => {
                if let Some((var, word)) = assign.split_once("+=") {
                    let cur = w.rc.entry(var.to_string()).or_default();
                    if !cur.split_whitespace().any(|x| x == word) {
                        if !cur.is_empty() {
                            cur.push(' ');
                        }
                        cur.push_str(word);
                    }
                    ok("")
                } else if let Some((var, word)) = assign.split_once("-=") {
                    let cur = w.rc.entry(var.to_string()).or_default();
                    *cur = cur.split_whitespace().filter(|x| *x != word).collect::<Vec<_>>().join(" ");
                    ok("")
                } else if let Some((var, val)) = assign.split_once('=') {
                    w.rc.insert(var.to_string(), val.to_string());
                    ok("")
                } else {
                    bad("sysrc: bad argument")
                }
            }
            _ => bad(&format!("fake system does not know: {line}")),
        }
    }
}

impl Runner for FakeSystem {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        Ok(self.handle(program, args, None))
    }

    fn run_stdin(&self, program: &str, args: &[&str], stdin: &str) -> io::Result<RunOut> {
        Ok(self.handle(program, args, Some(stdin)))
    }
}

// ---- a fake transport for the model and the screens ----

use crate::transport::{ApplyAnswer, Read, Transport, TransportError};

pub const K1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
pub const K2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";
pub const K3: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";
pub const ROUTER_PUB: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

/// What `show-vpn-conf` says on the sample router: a managed `wg9`, and a hand-edited `wg1`.
pub const SAMPLE_CONF: &str = "@@ wg1 sha256=1111111111111111111111111111111111111111111111111111111111111111 start_if=foreign
# vbsd-vpn: managed by vbsd-vpn; edit it with that tool, hand edits make it read-only there
[Interface]
PrivateKey = (hidden)
PostUp = (hidden)
ListenPort = 51821
@@ wg9 sha256=9999999999999999999999999999999999999999999999999999999999999999 start_if=ours
# vbsd-vpn: managed by vbsd-vpn; edit it with that tool, hand edits make it read-only there
[Interface]
PrivateKey = (hidden)
ListenPort = 51820

# name: Phone
[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.77.0.2/32, fd00:77::2/128
PersistentKeepalive = 25

# name: Laptop
# disabled
#~ [Peer]
#~ PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=
#~ AllowedIPs = 10.77.0.3/32
";

pub const SAMPLE_WG: &str = "interface wg9 xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg= 51820
peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= 198.51.100.7:40000 995 124 392
interface wg7 - 51907
";

pub const SAMPLE_RC: &str = "cloned_interfaces=wg9 wg1
ifconfig_wg9=inet 10.77.0.1/24
ifconfig_wg9_ipv6=inet6 fd00:77::1/64
ifconfig_wg9_descr=Road
pf_enable=YES
";

pub const SAMPLE_IFCONFIG: &str = "\
vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 203.0.113.10 netmask 0xffffff00 broadcast 203.0.113.255
vtnet1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
wg9: flags=10080c1<UP,RUNNING,NOARP,MULTICAST,LOWER_UP> metric 0 mtu 1420
\tinet 10.77.0.1 netmask 0xffffff00
\tinet6 fd00:77::1 prefixlen 64
";

/// Answers reads from a table, records every apply, confirm and restore.
pub struct FakeTransport {
    reads: Mutex<HashMap<Read, Result<String, String>>>,
    applies: Mutex<Vec<(String, String, Option<u64>)>>,
    confirms: Mutex<Vec<String>>,
    restores: Mutex<u32>,
    apply_error: Mutex<Option<String>>,
    confirm_error: Mutex<Option<String>>,
    guard_left: Mutex<Option<u64>>,
    ts_calls: Mutex<Vec<(Vec<String>, Option<String>)>>,
    ts_error: Mutex<Option<String>>,
    remote: bool,
}

impl FakeTransport {
    pub fn new(remote: bool) -> Self {
        FakeTransport { reads: Mutex::default(), applies: Mutex::default(), confirms: Mutex::default(), restores: Mutex::new(0), apply_error: Mutex::new(None), confirm_error: Mutex::new(None), guard_left: Mutex::new(None), ts_calls: Mutex::default(), ts_error: Mutex::new(None), remote }
    }

    pub fn set(&self, what: Read, text: &str) {
        self.reads.lock().unwrap().insert(what, Ok(text.to_string()));
    }

    pub fn fail(&self, what: Read, message: &str) {
        self.reads.lock().unwrap().insert(what, Err(message.to_string()));
    }

    pub fn fail_apply(&self, message: &str) {
        *self.apply_error.lock().unwrap() = Some(message.to_string());
    }

    /// What the helper will say about the seconds left (default: the whole window).
    pub fn set_guard_left(&self, secs: u64) {
        *self.guard_left.lock().unwrap() = Some(secs);
    }

    pub fn fail_confirm(&self, message: &str) {
        *self.confirm_error.lock().unwrap() = Some(message.to_string());
    }

    pub fn applies(&self) -> Vec<(String, String, Option<u64>)> {
        self.applies.lock().unwrap().clone()
    }

    pub fn confirms(&self) -> Vec<String> {
        self.confirms.lock().unwrap().clone()
    }

    /// Every Tailscale helper call made so far: the words and the standard input.
    pub fn ts_calls(&self) -> Vec<(Vec<String>, Option<String>)> {
        self.ts_calls.lock().unwrap().clone()
    }

    pub fn fail_ts(&self, message: &str) {
        *self.ts_error.lock().unwrap() = Some(message.to_string());
    }

    pub fn restores(&self) -> u32 {
        *self.restores.lock().unwrap()
    }
}

impl Transport for FakeTransport {
    fn read(&self, what: Read) -> Result<String, TransportError> {
        match self.reads.lock().unwrap().get(&what) {
            Some(Ok(t)) => Ok(t.clone()),
            Some(Err(m)) => Err(TransportError::Io(m.clone())),
            None => Ok(String::new()),
        }
    }

    fn apply(&self, sha: &str, requests_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError> {
        if let Some(m) = self.apply_error.lock().unwrap().clone() {
            return Err(TransportError::Helper(m));
        }
        self.applies.lock().unwrap().push((sha.to_string(), requests_json.to_string(), guard));
        let left = (*self.guard_left.lock().unwrap()).or(guard);
        Ok(ApplyAnswer { new_sha: "f".repeat(64), guard: guard.map(|g| ("1000".to_string(), 1000 + g)), left })
    }

    fn confirm(&self, id: &str) -> Result<(), TransportError> {
        if let Some(m) = self.confirm_error.lock().unwrap().clone() {
            return Err(TransportError::Ssh(m));
        }
        self.confirms.lock().unwrap().push(id.to_string());
        Ok(())
    }

    fn restore(&self) -> Result<(), TransportError> {
        *self.restores.lock().unwrap() += 1;
        Ok(())
    }

    fn remote(&self) -> bool {
        self.remote
    }

    fn ts_call(&self, words: &[&str], stdin: Option<&str>) -> Result<String, TransportError> {
        self.ts_calls.lock().unwrap().push((words.iter().map(|w| (*w).to_string()).collect(), stdin.map(str::to_string)));
        if let Some(m) = self.ts_error.lock().unwrap().clone() {
            return Err(TransportError::Helper(m));
        }
        Ok(match words.first().copied() {
            Some("ts-apply") if words.contains(&"--guard") => format!("ok {} guard 1000 1060 60\n", "e".repeat(64)),
            Some("ts-apply") => format!("ok {}\n", "e".repeat(64)),
            Some("ts-login-url") => "url https://login.example.com/a/0123456789abcdef\n".to_string(),
            _ => "ok\n".to_string(),
        })
    }
}

/// A transport that answers like the sample router (the session arrives on `vtnet1`).
pub fn sample_transport(remote: bool) -> FakeTransport {
    let t = FakeTransport::new(remote);
    t.set(Read::VpnConf, SAMPLE_CONF);
    t.set(Read::Wg, SAMPLE_WG);
    t.set(Read::RcConf, SAMPLE_RC);
    t.set(Read::Ifconfig, SAMPLE_IFCONFIG);
    t.set(Read::Session, "192.0.2.77 5555 192.0.2.1 22");
    t
}

// ---- driving the TUI in tests ----

use crate::app::{App, HelperState};
use crate::config::parse as parse_config;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// An app on the sample router with a working helper (the person is on an ssh session on vtnet1).
pub fn sample_app(remote: bool) -> (App, std::sync::Arc<FakeTransport>) {
    let t = std::sync::Arc::new(sample_transport(remote));
    app_on(t, if remote { "router.example" } else { "local" })
}

/// The same on a console (no ssh session).
pub fn console_app() -> (App, std::sync::Arc<FakeTransport>) {
    let t = std::sync::Arc::new(sample_transport(false));
    t.set(Read::Session, "");
    app_on(t, "local")
}

pub fn app_on(t: std::sync::Arc<FakeTransport>, label: &str) -> (App, std::sync::Arc<FakeTransport>) {
    let model = crate::model::load(t.as_ref(), label);
    let cfg = parse_config("").unwrap();
    let mut app = App::new(model, cfg, HelperState::Ready, t.clone());
    app.tick(1000);
    (app, t)
}

/// Press keys written as text: plain characters, and `<Enter>`, `<Esc>`, `<Tab>`, `<Up>`, `<Down>`,
/// `<Home>`, `<End>`, `<C-c>`, `<C-u>`, `<BS>`.
pub fn press(app: &mut App, keys: &str) {
    let mut rest = keys;
    while !rest.is_empty() {
        let named = rest.strip_prefix('<').and_then(|r| r.find('>'));
        let (event, len) = if let Some(end) = named {
            let name = rest.get(1..=end).unwrap_or("");
            let ev = match name {
                "Enter" => KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
                "Esc" => KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
                "Tab" => KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
                "Up" => KeyEvent::new(KeyCode::Up, KeyModifiers::NONE),
                "Down" => KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
                "Home" => KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
                "End" => KeyEvent::new(KeyCode::End, KeyModifiers::NONE),
                "BS" => KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
                "C-c" => KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
                "C-u" => KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
                other => panic!("unknown key {other}"),
            };
            (ev, end + 2)
        } else {
            let c = rest.chars().next().unwrap();
            (KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE), c.len_utf8())
        };
        app.key(event);
        rest = rest.get(len..).unwrap_or("");
    }
}

/// The whole screen as text (110 by 34, no colour).
pub fn screen_text(app: &App) -> String {
    let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(110, 34)).unwrap();
    t.draw(|f| crate::ui::draw(f, app, false)).unwrap();
    let buf = t.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}
