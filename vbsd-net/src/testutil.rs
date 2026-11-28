//! Fakes for the tests: a command runner that also plays `sysrc`, and a temporary `rc.conf` tree.

#![allow(clippy::must_use_candidate, clippy::missing_panics_doc)]

use crate::change::{Paths, RunOut, Runner};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

/// Records every command; plays `sysrc -f FILE ...` against the real temp file; answers other
/// programs from scripted text; fails commands whose text contains a scripted word.
#[derive(Default)]
pub struct FakeRunner {
    calls: Mutex<Vec<String>>,
    answers: Mutex<Vec<(String, String)>>,
    /// Answers handed out one after the other (the last one repeats).
    sequences: Mutex<Vec<(String, VecDeque<String>)>>,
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

    /// Commands containing `needle` print these texts in turn; the last one is repeated.
    pub fn answer_seq(&self, needle: &str, texts: &[&str]) {
        self.sequences.lock().unwrap().push((needle.to_string(), texts.iter().map(|t| (*t).to_string()).collect()));
    }

    /// The next runs of a command containing `needle` exit with these codes in turn.
    pub fn script(&self, needle: &str, codes: &[i32]) {
        self.fail.lock().unwrap().insert(needle.to_string(), codes.iter().copied().collect());
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub fn clear(&self) {
        self.calls.lock().unwrap().clear();
    }
}

fn base(program: &str) -> &str {
    program.rsplit('/').next().unwrap_or(program)
}

/// The same effect as `sysrc -f FILE name=value`: change the last assignment in place, else append.
fn sysrc_set(path: &str, name: &str, value: &str) -> io::Result<()> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let line = format!("{name}=\"{value}\"");
    match lines.iter().rposition(|l| l.trim_start().starts_with(&format!("{name}="))) {
        Some(i) => lines[i] = line,
        None => lines.push(line),
    }
    std::fs::write(path, lines.join("\n") + "\n")
}

fn sysrc_delete(path: &str, name: &str) -> io::Result<bool> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let before = text.lines().count();
    let kept: Vec<&str> = text.lines().filter(|l| !l.trim_start().starts_with(&format!("{name}="))).collect();
    let found = kept.len() != before;
    std::fs::write(path, kept.join("\n") + "\n")?;
    Ok(found)
}

impl Runner for FakeRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        let line = format!("{} {}", base(program), args.join(" "));
        self.calls.lock().unwrap().push(line.clone());
        let scripted = self.fail.lock().unwrap().iter_mut().find(|(k, _)| line.contains(k.as_str())).and_then(|(_, q)| q.pop_front());
        if let Some(code) = scripted.filter(|c| *c != 0) {
            return Ok(RunOut { code, text: format!("{line} failed (scripted {code})") });
        }
        if base(program) == "sysrc" {
            match args {
                ["-f", path, "-x", name] => {
                    let found = sysrc_delete(path, name)?;
                    return Ok(RunOut { code: i32::from(!found), text: String::new() });
                }
                ["-f", path, assignment] => {
                    if let Some((name, value)) = assignment.split_once('=') {
                        sysrc_set(path, name, value)?;
                    }
                    return Ok(RunOut { code: 0, text: String::new() });
                }
                _ => {}
            }
        }
        if let Some((_, q)) = self.sequences.lock().unwrap().iter_mut().find(|(k, _)| line.contains(k.as_str())) {
            let text = if q.len() > 1 { q.pop_front().unwrap_or_default() } else { q.front().cloned().unwrap_or_default() };
            return Ok(RunOut { code: 0, text });
        }
        let text = self.answers.lock().unwrap().iter().find(|(k, _)| line.contains(k.as_str())).map(|(_, t)| t.clone()).unwrap_or_default();
        Ok(RunOut { code: 0, text })
    }
}

/// A temporary directory with an `rc.conf`, a backup folder and a state folder.
pub struct RcTree {
    pub dir: PathBuf,
    pub rc: PathBuf,
    pub backups: PathBuf,
    pub paths: Paths,
}

pub fn rc_tree(tag: &str, text: &str) -> RcTree {
    // A counter keeps two tests that pick the same tag apart (they run in parallel).
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("vbsd-net-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rc = dir.join("rc.conf");
    std::fs::write(&rc, text).unwrap();
    let backups = dir.join("backups");
    let paths = Paths {
        rc_lock: dir.join("rc.lock"),
        rc_conf: rc.clone(),
        backup_dir: backups.clone(),
        state_dir: dir.join("state"),
        sysctl_conf: dir.join("sysctl.conf"),
    };
    RcTree {
        dir,
        rc,
        backups,
        paths,
    }
}


// ---- a fake transport for the model and the screens ----

use crate::transport::{ApplyAnswer, Read, Transport, TransportError};

/// Answers reads from a table, records every apply, confirm and restore.
pub struct FakeTransport {
    reads: Mutex<HashMap<Read, Result<String, String>>>,
    applies: Mutex<Vec<(String, String, Option<u64>)>>,
    confirms: Mutex<Vec<String>>,
    restores: Mutex<u32>,
    arp_logs: Mutex<Vec<bool>>,
    arp_error: Mutex<Option<String>>,
    apply_error: Mutex<Option<String>>,
    confirm_error: Mutex<Option<String>>,
    guard_left: Mutex<Option<u64>>,
    remote: bool,
}

impl FakeTransport {
    pub fn new(remote: bool) -> Self {
        FakeTransport {
            reads: Mutex::default(),
            applies: Mutex::default(),
            confirms: Mutex::default(),
            restores: Mutex::new(0),
            arp_logs: Mutex::default(),
            arp_error: Mutex::new(None),
            apply_error: Mutex::new(None),
            confirm_error: Mutex::new(None),
            guard_left: Mutex::new(None),
            remote,
        }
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

    /// What the helper will say about the seconds left (default: nothing, so the whole window).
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

    pub fn arp_logs(&self) -> Vec<bool> {
        self.arp_logs.lock().unwrap().clone()
    }

    pub fn fail_arp_log(&self, message: &str) {
        *self.arp_error.lock().unwrap() = Some(message.to_string());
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

    fn apply(&self, sha: &str, changes_json: &str, guard: Option<u64>) -> Result<ApplyAnswer, TransportError> {
        if let Some(m) = self.apply_error.lock().unwrap().clone() {
            return Err(TransportError::Helper(m));
        }
        self.applies.lock().unwrap().push((sha.to_string(), changes_json.to_string(), guard));
        Ok(ApplyAnswer { new_sha: "f".repeat(64), guard: guard.map(|g| ("1000".to_string(), 1000 + g)), left: *self.guard_left.lock().unwrap() })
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

    fn arp_log(&self, on: bool) -> Result<(), TransportError> {
        if let Some(m) = self.arp_error.lock().unwrap().clone() {
            return Err(TransportError::Helper(m));
        }
        self.arp_logs.lock().unwrap().push(on);
        Ok(())
    }

    fn remote(&self) -> bool {
        self.remote
    }
}

pub const SAMPLE_RC: &str = "hostname=\"h1\"\nzfs_enable=\"YES\"\nifconfig_em0=\"DHCP\"\nifconfig_em0_descr=\"WAN\"\nifconfig_em0_ipv6=\"inet6 accept_rtadv\"\nifconfig_em1=\"inet 192.0.2.1/24\"\nifconfig_em1_ipv6=\"inet6 2001:db8:1::1 prefixlen 64\"\nifconfig_em1_descr=\"LAN\"\nvlans_em1=\"10\"\nifconfig_em1_10=\"inet 198.51.100.1/24\"\nifconfig_em1_10_descr=\"IoT\"\nifconfig_em3=\"up\"\n";

pub const SAMPLE_IFCONFIG: &str = "\
em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether aa:bb:cc:00:00:01
\tinet 203.0.113.10 netmask 0xffffff00 broadcast 203.0.113.255
\tinet6 2001:db8:ff::10 prefixlen 64
\tstatus: active
em1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether aa:bb:cc:00:00:02
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 2001:db8:1::1 prefixlen 64
\tstatus: active
em1.10: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 198.51.100.1 netmask 0xffffff00 broadcast 198.51.100.255
\tstatus: active
em2: flags=1008802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether aa:bb:cc:00:00:03
\tstatus: no carrier
em3: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether aa:bb:cc:00:00:04
\tstatus: active
";

pub const SAMPLE_ROUTES: &str = "Internet:\nDestination Gateway Flags Netif Expire\ndefault 203.0.113.1 UGS em0\n";

/// A transport that answers like the sample router.
pub fn sample_transport(remote: bool) -> FakeTransport {
    let t = FakeTransport::new(remote);
    t.set(Read::RcConf, SAMPLE_RC);
    t.set(Read::Ifconfig, SAMPLE_IFCONFIG);
    t.set(Read::Routes, SAMPLE_ROUTES);
    t.set(Read::Session, "192.0.2.77 5555 192.0.2.1 22");
    t
}

// ---- driving the TUI in tests ----

use crate::app::{App, HelperState};
use crate::config::parse as parse_config;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// An app on the sample router with a working helper.
pub fn sample_app(remote: bool) -> (App, std::sync::Arc<FakeTransport>) {
    let t = std::sync::Arc::new(sample_transport(remote));
    let model = crate::model::load(t.as_ref(), if remote { "router.example" } else { "local" });
    let cfg = parse_config("").unwrap();
    (App::new(model, cfg, HelperState::Ready, t.clone()), t)
}

/// Press keys written as text: plain characters, and `<Enter>`, `<Esc>`, `<Tab>`, `<Up>`, `<Down>`,
/// `<C-c>`, `<C-u>`, `<BS>`.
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

/// The whole screen as text (110 by 30, no colour).
pub fn screen_text(app: &App) -> String {
    let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(110, 30)).unwrap();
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
