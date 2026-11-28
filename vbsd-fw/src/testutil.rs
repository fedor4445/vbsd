//! Fakes for the tests: a command runner that records and scripts `pfctl`, and a temporary tree.

#![allow(clippy::must_use_candidate, clippy::missing_panics_doc)]

use crate::change::{Paths, RunOut, Runner};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

/// Records every command; answers from scripted text; fails commands whose text contains a
/// scripted word, with the scripted exit codes in turn.
#[derive(Default)]
pub struct FakeRunner {
    calls: Mutex<Vec<String>>,
    answers: Mutex<Vec<(String, String)>>,
    fail: Mutex<HashMap<String, VecDeque<i32>>>,
    fail_texts: Mutex<Vec<(String, String)>>,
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

    /// When a command containing `needle` fails, it prints `text` instead of the scripted line.
    pub fn fail_text(&self, needle: &str, text: &str) {
        self.fail_texts.lock().unwrap().push((needle.to_string(), text.to_string()));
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

impl Runner for FakeRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        let line = format!("{} {}", base(program), args.join(" "));
        self.calls.lock().unwrap().push(line.clone());
        let scripted = self.fail.lock().unwrap().iter_mut().find(|(k, _)| line.contains(k.as_str())).and_then(|(_, q)| q.pop_front());
        if let Some(code) = scripted.filter(|c| *c != 0) {
            let custom = self.fail_texts.lock().unwrap().iter().find(|(k, _)| line.contains(k.as_str())).map(|(_, t)| t.clone());
            return Ok(RunOut { code, text: custom.unwrap_or_else(|| format!("{line} failed (scripted {code})")) });
        }
        let text = self.answers.lock().unwrap().iter().find(|(k, _)| line.contains(k.as_str())).map(|(_, t)| t.clone()).unwrap_or_default();
        Ok(RunOut { code: 0, text })
    }
}

/// A temporary directory with a `pf.conf`, a backup folder and a state folder.
pub struct PfTree {
    pub dir: PathBuf,
    pub pf: PathBuf,
    pub backups: PathBuf,
    pub paths: Paths,
}

/// `text` of `None` leaves no pf.conf at all.
pub fn pf_tree(tag: &str, text: Option<&str>) -> PfTree {
    // A counter keeps two tests that pick the same tag apart (they run in parallel).
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("vbsd-fw-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pf = dir.join("pf.conf");
    if let Some(t) = text {
        std::fs::write(&pf, t).unwrap();
    }
    let backups = dir.join("backups");
    let paths = Paths { pf_conf: pf.clone(), backup_dir: backups.clone(), state_dir: dir.join("state") };
    PfTree { dir, pf, backups, paths }
}

// ---- a fake transport for the model and the screens ----

use crate::transport::{ApplyAnswer, Read, Transport, TransportError};

/// Answers reads from a table, records every apply, confirm and restore.
pub struct FakeTransport {
    reads: Mutex<HashMap<Read, Result<String, String>>>,
    applies: Mutex<Vec<(String, String, Option<u64>)>>,
    confirms: Mutex<Vec<String>>,
    restores: Mutex<u32>,
    resets: Mutex<u32>,
    reset_error: Mutex<Option<String>>,
    apply_error: Mutex<Option<String>>,
    confirm_error: Mutex<Option<String>>,
    guard_left: Mutex<Option<u64>>,
    remote: bool,
}

impl FakeTransport {
    pub fn new(remote: bool) -> Self {
        FakeTransport { reads: Mutex::default(), applies: Mutex::default(), confirms: Mutex::default(), restores: Mutex::new(0), resets: Mutex::new(0), reset_error: Mutex::new(None), apply_error: Mutex::new(None), confirm_error: Mutex::new(None), guard_left: Mutex::new(None), remote }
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

    pub fn resets(&self) -> u32 {
        *self.resets.lock().unwrap()
    }

    pub fn fail_reset(&self, message: &str) {
        *self.reset_error.lock().unwrap() = Some(message.to_string());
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

    fn reset_states(&self) -> Result<(), TransportError> {
        if let Some(m) = self.reset_error.lock().unwrap().clone() {
            return Err(TransportError::Helper(m));
        }
        *self.resets.lock().unwrap() += 1;
        Ok(())
    }

    fn remote(&self) -> bool {
        self.remote
    }
}

pub const SAMPLE_PF: &str = "set skip on lo0\n# vbsd-fw begin nat\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0) # LAN\n# vbsd-fw end nat\n# vbsd-fw begin rdr\nmatch in on em0 inet proto tcp from any to (em0) port 8080 rdr-to 192.0.2.10 port 80\n# vbsd-fw end rdr\nblock in all\n# vbsd-fw begin filter\npass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80\nblock in on em1 inet all\npass in quick on em1 inet proto tcp from any to (em1) port 22\n# vbsd-fw end filter\n";

pub const SAMPLE_IFCONFIG: &str = "\
em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 203.0.113.10 netmask 0xffffff00 broadcast 203.0.113.255
\tinet6 2001:db8:ff::10 prefixlen 64
em1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 2001:db8:1::1 prefixlen 64
em2: flags=1008802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
";

pub const SAMPLE_RULES: &str = "match out on em0 inet from 192.0.2.0/24 to any nat-to (em0) round-robin\nblock drop in all\n";

/// A transport that answers like the sample router.
pub fn sample_transport(remote: bool) -> FakeTransport {
    let t = FakeTransport::new(remote);
    t.set(Read::PfConf, SAMPLE_PF);
    t.set(Read::PfRules, SAMPLE_RULES);
    t.set(Read::PfInfo, "Status: Enabled for 0 days 01:02:03\n");
    t.set(Read::PfEnable, "YES\n");
    t.set(Read::Ifconfig, SAMPLE_IFCONFIG);
    t.set(Read::Session, "192.0.2.77 5555 192.0.2.1 22");
    t
}

// ---- driving the TUI in tests ----

use crate::app::{App, HelperState};
use crate::config::parse as parse_config;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// An app on the sample router with a working helper (the person is on an ssh session on em1).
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
                "Left" => KeyEvent::new(KeyCode::Left, KeyModifiers::NONE),
                "Right" => KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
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
