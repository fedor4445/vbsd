#![allow(clippy::missing_panics_doc, clippy::must_use_candidate, clippy::missing_errors_doc, clippy::new_without_default)]
//! Test helpers: fake servers and runners. Compiled only for tests.

use crate::names::{NameEntry, Names, NamesError};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct AgState {
    rewrites: Vec<(String, String)>,
    requests: Vec<String>,
    fail: Option<(u16, String)>,
}

/// A stand-in for AdGuard Home's rewrite API (Basic login; behaves as the real one did in the spike:
/// exact duplicates are stored, `update` needs PUT, a missing update target is a 400, a missing delete is a no-op).
pub struct FakeAdGuard {
    pub url: String,
    state: Arc<Mutex<AgState>>,
    stop: Arc<AtomicBool>,
    addr: std::net::SocketAddr,
}

impl FakeAdGuard {
    pub fn start(user: &str, pass: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(AgState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let want = format!("Basic {}", crate::adguard::base64(format!("{user}:{pass}").as_bytes()));
        let (st, sp) = (state.clone(), stop.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if sp.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut c) = conn {
                    handle(&mut c, &st, &want);
                }
            }
        });
        FakeAdGuard { url: format!("http://{addr}"), state, stop, addr }
    }

    /// Put a rewrite in place without going through the API (for example a CNAME).
    pub fn preload(&self, domain: &str, answer: &str) {
        self.state.lock().unwrap().rewrites.push((domain.into(), answer.into()));
    }

    pub fn state(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().rewrites.clone()
    }

    /// Every request seen so far as `METHOD /path`.
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }

    /// Answer every authenticated request with this status and text.
    pub fn fail_with(&self, code: u16, text: &str) {
        self.state.lock().unwrap().fail = Some((code, text.into()));
    }
}

impl Drop for FakeAdGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

fn respond(c: &mut TcpStream, code: u16, body: &str) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let _ = write!(c, "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

fn handle(c: &mut TcpStream, state: &Mutex<AgState>, want_auth: &str) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let (head_end, length) = loop {
        let Ok(n) = c.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos]).to_string();
            let length = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                .unwrap_or(0);
            if raw.len() >= pos + 4 + length {
                break (pos + 4, length);
            }
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let body = String::from_utf8_lossy(&raw[head_end..head_end + length]).to_string();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let auth = lines
        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.trim()))
        .unwrap_or("");
    let mut st = state.lock().unwrap();
    if auth != want_auth {
        respond(c, 401, "Unauthorized");
        return;
    }
    st.requests.push(format!("{method} {path}"));
    if let Some((code, text)) = st.fail.clone() {
        respond(c, code, &text);
        return;
    }
    let json: serde_json::Value = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    let pair = |v: &serde_json::Value| (v["domain"].as_str().unwrap_or("").to_string(), v["answer"].as_str().unwrap_or("").to_string());
    match (method, path) {
        ("GET", "/control/rewrite/list") => {
            let items: Vec<serde_json::Value> =
                st.rewrites.iter().map(|(d, a)| serde_json::json!({"domain": d, "answer": a, "enabled": true})).collect();
            respond(c, 200, &serde_json::Value::Array(items).to_string());
        }
        ("POST", "/control/rewrite/add") => {
            st.rewrites.push(pair(&json));
            respond(c, 200, "");
        }
        ("POST", "/control/rewrite/delete") => {
            let p = pair(&json);
            if let Some(i) = st.rewrites.iter().position(|r| *r == p) {
                st.rewrites.remove(i);
            }
            respond(c, 200, "");
        }
        ("PUT", "/control/rewrite/update") => {
            let (target, update) = (pair(&json["target"]), pair(&json["update"]));
            if let Some(i) = st.rewrites.iter().position(|r| *r == target) {
                st.rewrites[i] = update;
                respond(c, 200, "");
            } else {
                respond(c, 400, "target rule not found");
            }
        }
        (_, "/control/rewrite/update") => respond(c, 405, "only method PUT is allowed"),
        _ => respond(c, 404, "not found"),
    }
}

/// An in-memory names backend that records its calls and can be told to fail.
#[derive(Default)]
pub struct FakeNames {
    entries: Mutex<Vec<NameEntry>>,
    calls: Mutex<Vec<String>>,
    fail_on: Mutex<Option<String>>,
}

impl FakeNames {
    pub fn new() -> Self {
        Self::default()
    }

    /// Make the named operation (`add`, `delete`, `replace`, `list`) fail with an `Other` error.
    pub fn fail_on(&self, op: &str) {
        *self.fail_on.lock().unwrap() = Some(op.to_string());
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub fn clear_calls(&self) {
        self.calls.lock().unwrap().clear();
    }

    pub fn entries(&self) -> Vec<NameEntry> {
        self.entries.lock().unwrap().clone()
    }

    fn begin(&self, op: &str) -> Result<(), NamesError> {
        self.calls.lock().unwrap().push(op.to_string());
        if self.fail_on.lock().unwrap().as_deref() == Some(op) {
            return Err(NamesError::Other(format!("the fake backend was told to fail {op}")));
        }
        Ok(())
    }
}

impl Names for FakeNames {
    fn kind(&self) -> &'static str {
        "fake"
    }

    fn list(&self) -> Result<Vec<NameEntry>, NamesError> {
        self.begin("list")?;
        Ok(self.entries())
    }

    fn add(&self, e: &NameEntry) -> Result<(), NamesError> {
        self.begin("add")?;
        self.entries.lock().unwrap().push(e.clone());
        Ok(())
    }

    fn delete(&self, e: &NameEntry) -> Result<(), NamesError> {
        self.begin("delete")?;
        self.entries.lock().unwrap().retain(|x| x != e);
        Ok(())
    }

    fn replace(&self, old: &NameEntry, new: &NameEntry) -> Result<(), NamesError> {
        self.begin("replace")?;
        let mut v = self.entries.lock().unwrap();
        match v.iter().position(|x| x == old) {
            Some(i) => {
                v[i] = new.clone();
                Ok(())
            }
            None => Err(NamesError::Other("target rule not found".into())),
        }
    }
}

// ---- a fake command runner and a sample Kea directory, for the apply flow ----

use crate::change::{KeaPaths, RunOut, Runner};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

type EnvList = Vec<(String, String)>;

/// Records every command, answers 0 unless scripted, and snapshots files for the tests.
#[derive(Default)]
pub struct FakeRunner {
    calls: Mutex<Vec<String>>,
    envs: Mutex<Vec<EnvList>>,
    scripted: Mutex<HashMap<String, VecDeque<i32>>>,
    watch: Mutex<Option<PathBuf>>,
    watched: Mutex<Vec<Option<String>>>,
    checked: Mutex<Vec<(PathBuf, String)>>,
    modes: Mutex<Vec<(u32, u32)>>,
    answers: Mutex<Vec<(String, String)>>,
    inputs: Mutex<Vec<String>>,
    fail_texts: Mutex<Vec<(String, String)>>,
}

impl FakeRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next runs of a program whose name contains `program` answer these exit codes in turn.
    pub fn script(&self, program: &str, codes: &[i32]) {
        self.scripted.lock().unwrap().insert(program.to_string(), codes.iter().copied().collect());
    }

    /// When a command whose program name contains `program` fails, it prints `text`.
    pub fn fail_text(&self, program: &str, text: &str) {
        self.fail_texts.lock().unwrap().push((program.to_string(), text.to_string()));
    }

    /// The text sent to the standard input of each `run_input` call.
    pub fn inputs(&self) -> Vec<String> {
        self.inputs.lock().unwrap().clone()
    }

    /// A command whose program name contains `program` prints `text` and succeeds.
    pub fn answer(&self, program: &str, text: &str) {
        self.answers.lock().unwrap().push((program.to_string(), text.to_string()));
    }

    /// Remember the content of this file at the time of every command.
    pub fn watch(&self, path: &Path) {
        *self.watch.lock().unwrap() = Some(path.to_path_buf());
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub fn envs(&self) -> Vec<EnvList> {
        self.envs.lock().unwrap().clone()
    }

    pub fn watched(&self) -> Vec<Option<String>> {
        self.watched.lock().unwrap().clone()
    }

    /// For every `kea-dhcp4` run: the permission bits of the config file it was given and of its folder.
    pub fn modes(&self) -> Vec<(u32, u32)> {
        self.modes.lock().unwrap().clone()
    }

    /// For every `kea-dhcp4` run: the config path it was given and that file's text at that moment.
    pub fn checked(&self) -> Vec<(PathBuf, String)> {
        self.checked.lock().unwrap().clone()
    }
}

impl Runner for FakeRunner {
    fn run_input(&self, program: &str, args: &[&str], env: &[(&str, &str)], input: &str) -> std::io::Result<RunOut> {
        self.inputs.lock().unwrap().push(input.to_string());
        self.run(program, args, env)
    }

    fn run(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> std::io::Result<RunOut> {
        self.calls.lock().unwrap().push(format!("{program} {}", args.join(" ")));
        self.envs.lock().unwrap().push(env.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        let snapshot = self.watch.lock().unwrap().as_ref().map(|p| std::fs::read_to_string(p).ok());
        if let Some(s) = snapshot {
            self.watched.lock().unwrap().push(s);
        }
        if program.rsplit('/').next() == Some("kea-dhcp4") {
            if let Some(last) = args.last() {
                let text = std::fs::read_to_string(last).unwrap_or_default();
                self.checked.lock().unwrap().push((PathBuf::from(last), text));
                let mode = |p: &Path| std::fs::metadata(p).map_or(0, |m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
                let dir = Path::new(last).parent().map(Path::to_path_buf).unwrap_or_default();
                self.modes.lock().unwrap().push((mode(Path::new(last)), mode(&dir)));
            }
        }
        let code = self
            .scripted
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(k, _)| program.contains(k.as_str()))
            .and_then(|(_, q)| q.pop_front())
            .unwrap_or(0);
        let text = if code == 0 {
            self.answers.lock().unwrap().iter().find(|(k, _)| program.contains(k.as_str())).map(|(_, t)| t.clone()).unwrap_or_default()
        } else {
            let custom = self.fail_texts.lock().unwrap().iter().find(|(k, _)| program.contains(k.as_str())).map(|(_, t)| t.clone());
            custom.unwrap_or_else(|| format!("{program} failed (scripted {code})"))
        };
        Ok(RunOut { code, text })
    }
}

/// A temporary Kea directory: a main config that includes one managed file, plus a backup folder.
pub struct KeaTree {
    pub dir: PathBuf,
    pub conf: PathBuf,
    pub managed: PathBuf,
    pub backups: PathBuf,
    pub paths: KeaPaths,
}

pub fn sample_kea_tree(tag: &str) -> KeaTree {
    let dir = std::env::temp_dir().join(format!("vbsd-devices-kea-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let backups = dir.join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    let managed = dir.join("reservations-1.json");
    std::fs::write(&managed, "[]\n").unwrap();
    let conf = dir.join("kea-dhcp4.conf");
    std::fs::write(
        &conf,
        format!(
            "{{ \"Dhcp4\": {{ \"subnet4\": [ {{ \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"reservations\": <?include \"{}\"?> }} ] }} }}\n",
            managed.display()
        ),
    )
    .unwrap();
    let paths = KeaPaths {
        conf: conf.clone(),
        backup_dir: backups.clone(),
        lock_file: backups.join(".kea-lock"),
        check: vec!["kea-dhcp4".into(), "-t".into()],
        reload: vec!["keactrl".into(), "reload".into(), "-s".into(), "dhcp4".into()],
        status: vec!["kea-status".into()],
    };
    KeaTree { dir, conf, managed, backups, paths }
}

/// Like [`sample_kea_tree`] but with the reservations inline in the main config and a lease file,
/// the way an owner's hand-written config looks before setup.
pub fn inline_kea_tree(tag: &str) -> KeaTree {
    let t = sample_kea_tree(tag);
    let leases = t.dir.join("kea-leases4.csv");
    std::fs::write(
        &leases,
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n192.0.2.150,aa:bb:cc:00:00:07,,600,9999999999,1,0,0,laptop,0,,0\n",
    )
    .unwrap();
    std::fs::write(
        &t.conf,
        format!(
            "// hand-written\n{{ \"Dhcp4\": {{\n  \"lease-database\": {{ \"type\": \"memfile\", \"name\": \"{}\" }},\n  \"subnet4\": [\n    {{ \"id\": 1, \"subnet\": \"192.0.2.0/24\",\n      \"reservations\": [\n        {{ \"hw-address\": \"aa:bb:cc:00:00:01\", \"ip-address\": \"192.0.2.20\", \"hostname\": \"printer\" }}\n      ] }}\n  ] }} }}\n",
            leases.display()
        ),
    )
    .unwrap();
    let _ = std::fs::remove_file(&t.managed);
    t
}

/// An in-memory stand-in for the helper's reservations verbs: it keeps one file's text and its history.
pub struct FakeKea {
    file: Option<PathBuf>,
    setup_fail: AtomicBool,
    current: Mutex<String>,
    history: Mutex<Vec<String>>,
    fail_apply: AtomicBool,
    fail_restore: AtomicBool,
    stopped: AtomicBool,
    wake_fail: AtomicBool,
    calls: Mutex<Vec<String>>,
}

impl FakeKea {
    pub fn new(initial: &str) -> Self {
        FakeKea {
            file: None,
            setup_fail: AtomicBool::new(false),
            current: Mutex::new(initial.to_string()),
            history: Mutex::new(Vec::new()),
            fail_apply: AtomicBool::new(false),
            fail_restore: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            wake_fail: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Pretend Kea is stopped: changes are saved but nothing is reloaded.
    pub fn set_stopped(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Keep the text in this file instead of in memory (so the app, which reads the file, sees changes).
    pub fn on_file(path: &Path) -> Self {
        let mut k = FakeKea::new(&std::fs::read_to_string(path).unwrap_or_default());
        k.file = Some(path.to_path_buf());
        k
    }

    pub fn fail_wake(&self) {
        self.wake_fail.store(true, Ordering::SeqCst);
    }

    pub fn fail_setup(&self) {
        self.setup_fail.store(true, Ordering::SeqCst);
    }

    pub fn fail_apply(&self) {
        self.fail_apply.store(true, Ordering::SeqCst);
    }

    pub fn fail_restore(&self) {
        self.fail_restore.store(true, Ordering::SeqCst);
    }

    pub fn current(&self) -> String {
        match &self.file {
            Some(f) => std::fs::read_to_string(f).unwrap_or_default(),
            None => self.current.lock().unwrap().clone(),
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl crate::job::KeaApplier for FakeKea {
    fn apply(&self, subnet_id: u32, new_text: &str, expect_sha: &str) -> Result<bool, String> {
        self.calls.lock().unwrap().push(format!("apply {subnet_id}"));
        let mut cur = self.current.lock().unwrap();
        if let Some(f) = &self.file {
            *cur = std::fs::read_to_string(f).unwrap_or_default();
        }
        if crate::change::sha256_hex(cur.as_bytes()) != expect_sha {
            return Err("the file changed since the preview was made; nothing was changed".into());
        }
        if self.fail_apply.load(Ordering::SeqCst) {
            return Err("Kea refused the change".into());
        }
        self.history.lock().unwrap().push(cur.clone());
        *cur = new_text.to_string();
        if let Some(f) = &self.file {
            std::fs::write(f, new_text).map_err(|e| e.to_string())?;
        }
        Ok(!self.stopped.load(Ordering::SeqCst))
    }

    fn restore(&self, subnet_id: u32) -> Result<(), String> {
        self.calls.lock().unwrap().push(format!("restore {subnet_id}"));
        if self.fail_restore.load(Ordering::SeqCst) {
            return Err("there is no backup to restore".into());
        }
        let previous = self.history.lock().unwrap().pop().ok_or("there is no backup to restore")?;
        if let Some(f) = &self.file {
            std::fs::write(f, &previous).map_err(|e| e.to_string())?;
        }
        *self.current.lock().unwrap() = previous;
        Ok(())
    }
}

impl crate::job::Waker for FakeKea {
    fn wake(&self, subnet_id: u32, mac: &str) -> Result<String, String> {
        self.calls.lock().unwrap().push(format!("wake {subnet_id} {mac}"));
        if self.wake_fail.load(Ordering::SeqCst) {
            return Err("this router has no address in 192.0.2.0/24, so there is no interface to send on".into());
        }
        Ok(format!("ok sent {mac} subnet {subnet_id} from 192.0.2.1 on em0 to 192.0.2.255"))
    }
}

impl crate::job::SetupApplier for FakeKea {
    fn setup_apply(&self, sha: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(format!("setup-apply {sha}"));
        if self.setup_fail.load(Ordering::SeqCst) {
            return Err("Kea refused the setup".into());
        }
        Ok(())
    }

    fn setup_revert(&self, sha: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(format!("setup-revert {sha}"));
        if self.setup_fail.load(Ordering::SeqCst) {
            return Err("Kea refused the eject".into());
        }
        Ok(())
    }
}

/// A small loaded model: two subnets, a reserved printer on the wire, and two fixed-address
/// devices (one per subnet). Rows sort as: .7 (static), .20 (printer), 198.51.100.9 (static).
pub fn sample_parts(tag: &str) -> (crate::config::Config, crate::model::Model) {
    let dir = std::env::temp_dir().join(format!("vbsd-devices-app-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let kea = dir.join("kea-dhcp4.conf");
    std::fs::write(
        &kea,
        r#"{ "Dhcp4": { "subnet4": [
          { "id": 1, "subnet": "192.0.2.0/24", "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
            "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ] },
          { "id": 2, "subnet": "198.51.100.0/24" } ] } }"#,
    )
    .unwrap();
    let mut cfg = crate::config::parse("[labels]\n2 = \"Guests\"\n", &dir).unwrap();
    cfg.kea_conf = kea;
    cfg.helper = dir.join("no-such-helper");
    cfg.state_dir = dir.join("state");
    let r = FakeRunner::new();
    r.answer(
        "arp",
        "? (192.0.2.7) at aa:bb:cc:00:00:07 on vtnet0 expires in 100 seconds [ethernet]\n\
         ? (192.0.2.20) at aa:bb:cc:00:00:01 on vtnet0 expires in 100 seconds [ethernet]\n\
         ? (198.51.100.9) at aa:bb:cc:00:00:09 on vtnet1 expires in 100 seconds [ethernet]\n",
    );
    let model = crate::model::load(&cfg, &r, 1_000_000);
    (cfg, model)
}

// ---- driving the app and building apps with fakes for the wizards ----

use crate::app::App;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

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

/// An app whose Kea config includes managed reservation files, with fakes behind it.
pub struct Fakes {
    pub app: App,
    pub kea: Arc<FakeKea>,
    pub names: Arc<FakeNames>,
    pub dir: PathBuf,
    pub managed: PathBuf,
    pub conf: PathBuf,
}

/// The router the fake apps read: two devices on the wire and one lease.
fn fake_router() -> FakeRunner {
    let r = FakeRunner::new();
    r.answer(
        "arp",
        "? (192.0.2.7) at aa:bb:cc:00:00:07 on vtnet0 expires in 100 seconds [ethernet]\n\
         ? (192.0.2.20) at aa:bb:cc:00:00:01 on vtnet0 expires in 100 seconds [ethernet]\n",
    );
    r.answer(
        "sudo",
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n192.0.2.150,aa:bb:cc:00:00:08,,600,9999999,1,0,0,laptop,0,,0\n",
    );
    r
}

/// The model read again from the files as they are now.
pub fn reloaded(f: &Fakes) -> crate::model::Model {
    crate::model::load(&f.app.cfg, &fake_router(), 1_000_000)
}

fn fake_app(tag: &str, inline: bool, names_none: bool) -> Fakes {
    let dir = std::env::temp_dir().join(format!("vbsd-devices-wiz-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let managed = dir.join("reservations-1.json");
    let printer = r#"{ "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" }"#;
    let reservations = if inline { format!("[ {printer} ]") } else { format!("<?include \"{}\"?>", managed.display()) };
    if !inline {
        std::fs::write(&managed, crate::reserve::render(&[crate::kea_conf::Reservation {
            mac: "aa:bb:cc:00:00:01".parse().unwrap(),
            ip: "192.0.2.20".parse().unwrap(),
            hostname: Some("printer".into()),
            extra: serde_json::Map::new(),
        }]))
        .unwrap();
    }
    let conf = dir.join("kea-dhcp4.conf");
    let conf_text = r#"// hand-written
{ "Dhcp4": {
  "subnet4": [
    { "id": 1, "subnet": "192.0.2.0/24",
      "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
      "option-data": [ { "name": "routers", "data": "192.0.2.1" } ],
      "reservations": RESERVATIONS }
  ] } }
"#
    .replace("RESERVATIONS", &reservations);
    std::fs::write(&conf, conf_text).unwrap();
    let helper = dir.join("vbsd-devices-admin");
    std::fs::write(&helper, "x").unwrap();
    let mut cfg = crate::config::parse("", &dir).unwrap();
    cfg.kea_conf = conf.clone();
    cfg.helper = helper;
    cfg.state_dir = dir.join("state");
    let model = crate::model::load(&cfg, &fake_router(), 1_000_000);
    let kea = Arc::new(if inline { FakeKea::new("") } else { FakeKea::on_file(&managed) });
    let names = Arc::new(FakeNames::new());
    if !names_none {
        names.add(&NameEntry { name: "printer.lan".into(), ip: "192.0.2.20".parse().unwrap() }).unwrap();
        names.clear_calls();
    }
    let app = if names_none {
        App::new(model, cfg, true).with_backend(Box::new(kea.clone()), Box::new(crate::names::NoNames))
    } else {
        App::new(model, cfg, true).with_backend(Box::new(kea.clone()), Box::new(names.clone()))
    };
    names.clear_calls();
    Fakes { app, kea, names, dir, managed, conf }
}

/// Set up for vbsd-devices (managed files), names backend = a fake that records calls.
pub fn managed_app(tag: &str) -> Fakes {
    fake_app(tag, false, false)
}

/// Like [`managed_app`] but the names backend is `none`.
pub fn managed_app_without_names(tag: &str) -> Fakes {
    fake_app(tag, false, true)
}

/// Reservations still inline in the main config: not set up yet.
pub fn inline_app(tag: &str) -> Fakes {
    fake_app(tag, true, false)
}

// ---- a fake process runner for the ssh transport ----

use crate::transport::{Exec, ExecOut};

pub type Call = (String, Vec<String>, Option<String>);

/// Records every call, answers by a word in the command line.
#[derive(Default)]
pub struct FakeExec {
    calls: Mutex<Vec<Call>>,
    answers: Mutex<Vec<(String, ExecOut)>>,
}

impl FakeExec {
    pub fn answer(&self, needle: &str, code: i32, stdout: &str, stderr: &str) {
        self.answers.lock().unwrap().push((needle.to_string(), ExecOut { code, stdout: stdout.into(), stderr: stderr.into() }));
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl Exec for FakeExec {
    fn exec(&self, program: &str, args: &[String], stdin: Option<&str>) -> std::io::Result<ExecOut> {
        self.calls.lock().unwrap().push((program.to_string(), args.to_vec(), stdin.map(str::to_string)));
        let line = format!("{program} {}", args.join(" "));
        let hit = self.answers.lock().unwrap().iter().rev().find(|(k, _)| line.contains(k.as_str())).map(|(_, o)| o.clone());
        Ok(hit.unwrap_or(ExecOut { code: 0, stdout: String::new(), stderr: String::new() }))
    }
}
