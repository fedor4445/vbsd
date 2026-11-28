//! The Tailscale screen and its wizards: what the router says, and the few things a person can do
//! (switch the service on or off, log in, change preferences), each with a preview first.
//!
//! The auth key is typed into a masked field, goes to the router on standard input and is cleared
//! from here as soon as it is sent; it is never put in the status line, an error or a preview.

use crate::app::{App, Mode};
use crate::input::TextField;
use crate::model::TsView;
use crate::ts::{self, TsEdit, TsOp, TsWarning};
use crate::wgconf::parse_cidr;
use crossterm::event::{KeyCode, KeyEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsKind {
    Enable,
    Disable,
    LoginUrl,
    LoginKey,
    Routes,
    ExitNode,
    AcceptRoutes,
    Hostname,
    Shields,
    Up,
    Down,
}

/// What the Tailscale screen remembers.
#[derive(Default)]
pub struct TsUi {
    /// The Tailscale screen (or one of its popups) is the one showing.
    pub active: bool,
    pub cursor: usize,
    pub wizard: Option<TsWizard>,
}

struct Input {
    label: &'static str,
    help: &'static str,
    text: TextField,
    masked: bool,
}

pub struct TsWizard {
    kind: TsKind,
    /// A menu is showing (the letters of the choices below).
    menu: Option<&'static [(char, &'static str)]>,
    input: Option<Input>,
    edit: Option<TsEdit>,
    lines: Vec<String>,
    warnings: Vec<TsWarning>,
    previewing: bool,
    armed: bool,
    pub error: Option<String>,
}

const LOGIN_MENU: [(char, &str); 2] = [('u', "log in with a web page"), ('k', "log in with an auth key")];
const PREF_MENU: [(char, &str); 5] = [('r', "subnet routes to offer"), ('x', "offer to be an exit node"), ('a', "accept routes from other devices"), ('h', "host name"), ('s', "shields up (refuse incoming connections)")];

impl TsWizard {
    fn blank(kind: TsKind) -> Self {
        TsWizard { kind, menu: None, input: None, edit: None, lines: Vec::new(), warnings: Vec::new(), previewing: false, armed: false, error: None }
    }

    #[must_use]
    pub fn popup_title(&self) -> String {
        match self.kind {
            TsKind::Enable => " Turn Tailscale on ",
            TsKind::Disable => " Turn Tailscale off ",
            TsKind::LoginUrl => " Log in with a web page ",
            TsKind::LoginKey => " Log in with an auth key ",
            TsKind::Routes => " Subnet routes ",
            TsKind::ExitNode => " Exit node ",
            TsKind::AcceptRoutes => " Accept routes ",
            TsKind::Hostname => " Host name ",
            TsKind::Shields => " Shields up ",
            TsKind::Up => " Connect ",
            TsKind::Down => " Disconnect ",
        }
        .to_string()
    }

    #[must_use]
    pub fn screen_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(menu) = self.menu {
            out.push("What do you want to do?".to_string());
            out.push(String::new());
            out.extend(menu.iter().map(|(c, n)| format!("  [{c}] {n}")));
            out.push(String::new());
            out.push("Press the letter. Esc cancels.".to_string());
            return out;
        }
        if self.previewing {
            out.extend(self.lines.iter().cloned());
            if !self.warnings.is_empty() {
                out.push(String::new());
                out.extend(self.warnings.iter().map(|w| format!("! {w}")));
            }
            if let Some(e) = &self.error {
                out.push(String::new());
                out.push(format!("! {e}"));
            }
            out.push(String::new());
            out.push(if self.armed { "! This can cut your connection.  press y again to apply, n to cancel".to_string() } else { "[y] apply     [n] cancel".to_string() });
            return out;
        }
        if let Some(i) = &self.input {
            out.push(format!("{}:", i.label));
            if !i.help.is_empty() {
                out.push(format!("({})", i.help));
            }
            let shown = if i.masked { "*".repeat(i.text.text().chars().count()) } else { i.text.text().to_string() };
            out.push(format!("> {shown}_"));
            if let Some(e) = &self.error {
                out.push(String::new());
                out.push(format!("! {e}"));
            }
            out.push(String::new());
            out.push("Enter accepts, Esc cancels.".to_string());
        }
        out
    }
}

fn state_words(v: &TsView) -> &'static str {
    match v.status.state.as_str() {
        "Running" => "connected",
        "NeedsLogin" => "needs a login",
        "NeedsMachineAuth" => "waiting for approval in the admin console",
        "Stopped" => "stopped",
        "Starting" => "starting",
        "NotInstalled" => "the tailscale package is not installed (pkg install tailscale)",
        "NotRunning" => "the service is not running",
        _ => "unknown",
    }
}

/// The lines under the header: the state and the preferences in plain words.
#[must_use]
pub fn summary_lines(v: &TsView) -> Vec<String> {
    let s = &v.status;
    let mut out = vec![format!(
        "Tailscale: {}{}{}",
        state_words(v),
        s.tailnet.as_ref().map_or(String::new(), |t| format!(", tailnet {t}")),
        s.self_name.as_ref().map_or(String::new(), |n| format!(", this router is {n}{}", if s.addresses.is_empty() { String::new() } else { format!(" ({})", s.addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")) }))
    )];
    if let Some(p) = &v.prefs {
        let yn = |b: bool| if b { "yes" } else { "no" };
        out.push(format!(
            "Routes offered: {}   Exit node: {}   Accept routes: {}   Shields up: {}   Host name: {}",
            if p.advertise_routes.is_empty() { "none".to_string() } else { p.advertise_routes.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") },
            yn(p.advertise_exit_node),
            yn(p.accept_routes),
            yn(p.shields_up),
            if p.hostname.is_empty() { "(the machine's own)" } else { &p.hostname }
        ));
    }
    out
}

impl App {
    /// Switch to the Tailscale screen.
    pub(crate) fn open_ts(&mut self) {
        if self.model.ts.is_none() {
            self.status = "Tailscale: the helper on this router does not know Tailscale yet (install the newer vbsd-vpn there)".into();
            return;
        }
        self.ts_ui.active = true;
        self.ts_ui.cursor = 0;
        self.mode = Mode::Ts;
    }

    pub(crate) fn leave_ts(&mut self) {
        self.ts_ui.active = false;
        self.ts_ui.wizard = None;
        self.mode = Mode::Normal;
    }

    fn peers_len(&self) -> usize {
        self.model.ts.as_ref().map_or(0, |v| v.status.peers.len())
    }

    pub(crate) fn key_ts(&mut self, key: KeyEvent) {
        let last = self.peers_len().saturating_sub(1);
        match key.code {
            KeyCode::Char('q' | 't') | KeyCode::Esc => self.leave_ts(),
            KeyCode::Char('j') | KeyCode::Down => self.ts_ui.cursor = (self.ts_ui.cursor + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => self.ts_ui.cursor = self.ts_ui.cursor.saturating_sub(1),
            KeyCode::Home => self.ts_ui.cursor = 0,
            KeyCode::End => self.ts_ui.cursor = last,
            KeyCode::Char('r') => {
                self.status = "reloading...".into();
                self.reload = true;
            }
            KeyCode::Char('?') => self.open_text(" Keys ", ts_help()),
            KeyCode::Char('e') if self.writable() => self.start_ts(TsKind::Enable),
            KeyCode::Char('x') if self.writable() => self.start_ts(TsKind::Disable),
            KeyCode::Char('l') if self.writable() => self.start_ts(TsKind::LoginUrl),
            KeyCode::Char('p') if self.writable() => {
                if self.view().is_some_and(|v| v.prefs.is_none()) {
                    self.status = "Settings can be changed once Tailscale is running and logged in (a login resets them)".into();
                } else {
                    self.start_ts(TsKind::Routes);
                }
            }
            KeyCode::Char('u') if self.writable() => self.start_ts(TsKind::Up),
            KeyCode::Char('d') if self.writable() => self.start_ts(TsKind::Down),
            _ => {}
        }
    }

    fn view(&self) -> Option<&TsView> {
        self.model.ts.as_ref()
    }

    /// Begin a wizard. `LoginUrl` and `Routes` open their menus ([`LOGIN_MENU`], [`PREF_MENU`]).
    fn start_ts(&mut self, kind: TsKind) {
        let Some(v) = self.view().cloned() else { return };
        self.status.clear();
        let mut w = TsWizard::blank(kind);
        match kind {
            TsKind::LoginUrl => w.menu = Some(&LOGIN_MENU),
            TsKind::Routes => w.menu = Some(&PREF_MENU),
            TsKind::Enable => {
                if v.status.state != "NotInstalled" && v.status.state != "NotRunning" {
                    self.status = "Tailscale is already on".into();
                    return;
                }
                if v.status.state == "NotInstalled" {
                    self.status = "Tailscale is not installed on the router: pkg install tailscale".into();
                    return;
                }
                w.lines = vec!["The Tailscale service is turned on at boot and started now.".into(), "rc.conf: tailscaled_enable=\"YES\"".into(), "now: service tailscaled start".into()];
                w.previewing = true;
            }
            TsKind::Disable => {
                w.lines = vec!["The Tailscale service is stopped now and not started at boot.".into(), "rc.conf: tailscaled_enable=\"NO\"".into(), "Your login stays; turning it on again reconnects.".into()];
                w.previewing = true;
            }
            TsKind::Up | TsKind::Down => {
                if v.prefs.is_none() {
                    self.status = "Tailscale is not running or not logged in: turn it on and log in first".into();
                    return;
                }
                let edit = if kind == TsKind::Up { TsEdit::Up } else { TsEdit::Down };
                self.finish_edit(&mut w, edit);
            }
            _ => {}
        }
        self.ts_ui.wizard = Some(w);
        self.mode = Mode::TsWizard;
    }

    /// Check an edit against the preferences and show what it will do.
    fn finish_edit(&self, w: &mut TsWizard, edit: TsEdit) {
        let Some(v) = self.view() else { return };
        let Some(prefs) = &v.prefs else {
            w.error = Some("the preferences cannot be read: is Tailscale running and logged in?".into());
            w.previewing = true;
            return;
        };
        match ts::plan(&edit, prefs) {
            Ok(op) => {
                w.lines = match &op {
                    TsOp::Set(pairs) => pairs.iter().map(|(k, val)| format!("tailscale set --{k}={}", if val.is_empty() { "(empty: back to the default)" } else { val })).collect(),
                    TsOp::Up => vec!["tailscale up (reconnect to the tailnet)".to_string()],
                    TsOp::Down => vec!["tailscale down (disconnect from the tailnet; the service keeps running)".to_string()],
                };
                w.warnings = ts::warnings(&edit, &self.model.live, self.model.session.as_deref());
                w.edit = Some(edit);
                w.error = None;
            }
            Err(e) => {
                w.error = Some(e.to_string());
                w.edit = None;
            }
        }
        w.input = None;
        w.menu = None;
        w.previewing = true;
    }

    fn ask(w: &mut TsWizard, label: &'static str, help: &'static str, prefill: &str, masked: bool) {
        w.menu = None;
        w.input = Some(Input { label, help, text: TextField::new(prefill), masked });
    }

    pub(crate) fn key_tswizard(&mut self, key: KeyEvent) {
        let Some(mut w) = self.ts_ui.wizard.take() else {
            self.mode = Mode::Ts;
            return;
        };
        if key.code == KeyCode::Esc {
            self.mode = Mode::Ts;
            return;
        }
        if let Some(menu) = w.menu {
            if let KeyCode::Char(c) = key.code {
                if menu.iter().any(|(k, _)| *k == c) {
                    self.pick(&mut w, c);
                }
            }
            self.ts_ui.wizard = Some(w);
            return;
        }
        if w.previewing {
            match key.code {
                KeyCode::Char('y') if w.error.is_none() => {
                    if self.run_ts(&mut w) {
                        return;
                    }
                }
                KeyCode::Char('n') => {
                    self.mode = Mode::Ts;
                    return;
                }
                _ => {}
            }
            self.ts_ui.wizard = Some(w);
            return;
        }
        if let Some(input) = w.input.as_mut() {
            if !input.text.key(key) && key.code == KeyCode::Enter {
                let value = input.text.text().trim().to_string();
                self.accept_input(&mut w, &value);
            }
        }
        self.ts_ui.wizard = Some(w);
    }

    fn pick(&self, w: &mut TsWizard, c: char) {
        let prefs = self.view().and_then(|v| v.prefs.clone()).unwrap_or_default();
        match (w.kind, c) {
            (TsKind::LoginUrl, 'u') => {
                w.menu = None;
                w.lines = vec!["The router starts a login and shows a web page address.".into(), "Open it in any browser and sign in; then press r here.".into(), "Nothing is stored except what Tailscale itself keeps.".into()];
                w.previewing = true;
            }
            (TsKind::LoginUrl, 'k') => {
                w.kind = TsKind::LoginKey;
                Self::ask(w, "Auth key (it is not shown while you type)", "a one-time key from the Tailscale admin console, starting with tskey-", "", true);
            }
            (TsKind::Routes, 'r') => Self::ask(w, "Subnet routes to offer (comma separated, empty for none)", "like 192.0.2.0/24, 2001:db8:1::/64", &prefs.advertise_routes.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "), false),
            (TsKind::Routes, 'x') => {
                w.kind = TsKind::ExitNode;
                let edit = TsEdit::SetExitNode { on: !prefs.advertise_exit_node };
                self.finish_edit(w, edit);
            }
            (TsKind::Routes, 'a') => {
                w.kind = TsKind::AcceptRoutes;
                let edit = TsEdit::SetAcceptRoutes { on: !prefs.accept_routes };
                self.finish_edit(w, edit);
            }
            (TsKind::Routes, 'h') => {
                w.kind = TsKind::Hostname;
                Self::ask(w, "Host name in the tailnet (empty for the machine's own)", "1 to 63 letters, digits or -", &prefs.hostname, false);
            }
            (TsKind::Routes, 's') => {
                w.kind = TsKind::Shields;
                let edit = TsEdit::SetShieldsUp { on: !prefs.shields_up };
                self.finish_edit(w, edit);
            }
            _ => {}
        }
    }

    fn accept_input(&self, w: &mut TsWizard, value: &str) {
        match w.kind {
            TsKind::LoginKey => {
                if !crate::tsadmin::valid_auth_key(value) {
                    w.error = Some("that does not look like a Tailscale auth key (it starts with tskey-)".into());
                    return;
                }
                w.lines = vec!["This router logs in to your tailnet with the key you typed.".into(), "The key goes to the router on standard input, is used once and is not kept.".into()];
                w.previewing = true;
                w.error = None;
            }
            TsKind::Routes => {
                let routes: Result<Vec<_>, String> = value.split(',').map(str::trim).filter(|r| !r.is_empty()).map(parse_cidr).collect();
                match routes {
                    Ok(routes) => self.finish_edit(w, TsEdit::SetRoutes { routes }),
                    Err(e) => w.error = Some(e),
                }
            }
            TsKind::Hostname => self.finish_edit(w, TsEdit::SetHostname { name: Some(value.to_string()).filter(|v| !v.is_empty()) }),
            _ => {}
        }
    }

    /// `y` at a preview. Returns true when the wizard is over.
    fn run_ts(&mut self, w: &mut TsWizard) -> bool {
        if w.warnings.iter().any(TsWarning::lockout) && !w.armed {
            w.armed = true;
            return false;
        }
        let result: Result<String, String> = match w.kind {
            TsKind::Enable => self.transport.ts_enable().map(|()| "Tailscale is on".to_string()).map_err(|e| e.to_string()),
            TsKind::Disable => self.transport.ts_disable().map(|()| "Tailscale is off".to_string()).map_err(|e| e.to_string()),
            TsKind::LoginUrl => match self.transport.ts_login_url() {
                Ok(url) => {
                    self.reload = true;
                    self.leave_to_text(vec!["Open this page in a browser and log in:".into(), String::new(), url, String::new(), "Then press r on the Tailscale screen to see the result.".into()]);
                    return true;
                }
                Err(e) => Err(e.to_string()),
            },
            TsKind::LoginKey => {
                let key = w.input.take().map(|i| i.text.text().trim().to_string()).unwrap_or_default();
                self.transport.ts_login_key(&key).map(|()| "logged in".to_string()).map_err(|e| e.to_string())
            }
            _ => {
                let (Some(edit), Some(sha)) = (w.edit.clone(), self.view().map(|v| v.prefs_sha.clone())) else { return false };
                let guard = self.ts_needs_guard(&edit).then_some(self.cfg.guard_seconds);
                match serde_json::to_string(&[edit]) {
                    Ok(json) => match self.transport.ts_apply(&sha, &json, guard) {
                        Ok(answer) => {
                            if let (Some(secs), Some((id, _))) = (guard, answer.guard) {
                                let deadline = self.now() + answer.left.unwrap_or(secs);
                                self.countdown = Some(crate::app::Countdown { id, deadline });
                                self.mode = Mode::Countdown;
                                self.reload = true;
                                return true;
                            }
                            Ok("changed".to_string())
                        }
                        Err(e) => Err(e.to_string()),
                    },
                    Err(e) => Err(e.to_string()),
                }
            }
        };
        self.mode = Mode::Ts;
        match result {
            Ok(done) => {
                self.status = done;
                self.reload = true;
            }
            Err(e) => self.status = format!("not done: {e}"),
        }
        true
    }

    /// The changes that can cut the session making them get the rollback timer: disconnecting,
    /// accepting routes (they can capture the way back), and anything while the session itself
    /// arrives through the Tailscale interface.
    fn ts_needs_guard(&self, edit: &TsEdit) -> bool {
        let session = self.model.session.as_deref();
        session == Some("tailscale0") || (session.is_some() && matches!(edit, TsEdit::Down | TsEdit::SetAcceptRoutes { on: true }))
    }

    fn leave_to_text(&mut self, lines: Vec<String>) {
        self.open_text(" Log in ", lines);
    }
}

fn ts_help() -> Vec<String> {
    [
        "j/k move through the devices      r read everything again",
        "e turn the service on             x turn it off",
        "l log in (web page or auth key)   p change a setting",
        "u connect                         d disconnect",
        "t or Esc back to the tunnels      q back to the tunnels",
        "",
        "Every change shows exactly what it will do first.",
        "An auth key is typed hidden and sent to the router only once.",
    ]
    .iter()
    .map(ToString::to_string)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{press, sample_transport, screen_text};
    use crate::transport::Read;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const KEY: &str = "tskey-auth-kABCDEF1234CNTRL-0123456789abcdefghijklmnop";

    fn ts_app(state: &str) -> (App, std::sync::Arc<crate::testutil::FakeTransport>) {
        let t = std::sync::Arc::new(sample_transport(false));
        t.set(Read::Ts, &format!("ts {state} example.org router 100.64.0.5\npeer laptop offline exit offers 2026-11-15T10:00:00Z 100.64.0.7\npeer phone online - - - 100.64.0.9\n"));
        t.set(Read::TsPrefs, &format!("sha256={SHA}\nadvertise-routes=\nadvertise-exit-node=false\naccept-routes=false\nhostname=\nshields-up=false\nexit-node=\n"));
        crate::testutil::app_on(t, "local")
    }

    #[test]
    fn t_opens_the_tailscale_screen_with_the_state_the_peers_and_the_settings() {
        let (mut a, _) = ts_app("Running");
        press(&mut a, "t");
        assert_eq!(a.mode, Mode::Ts);
        let s = screen_text(&a);
        assert!(s.contains("Tailscale: connected, tailnet example.org, this router is router (100.64.0.5)"), "{s}");
        assert!(s.contains("laptop") && s.contains("phone") && s.contains("Routes offered: none"), "{s}");
        press(&mut a, "jj");
        assert_eq!(a.ts_ui.cursor, 1, "no wrap below");
        press(&mut a, "t");
        assert_eq!(a.mode, Mode::Normal);
    }

    #[test]
    fn without_tailscale_verbs_on_the_router_t_says_so() {
        let t = std::sync::Arc::new(sample_transport(false));
        let (mut a, _) = crate::testutil::app_on(t, "local");
        press(&mut a, "t");
        assert_eq!(a.mode, Mode::Normal);
        assert!(a.status.contains("does not know Tailscale"), "{}", a.status);
    }

    #[test]
    fn a_missing_package_is_said_in_plain_words_and_enable_refuses() {
        let (mut a, t) = ts_app("NotInstalled");
        press(&mut a, "t");
        assert!(screen_text(&a).contains("pkg install tailscale"));
        press(&mut a, "e");
        assert!(a.mode == Mode::Ts && a.status.contains("pkg install tailscale"), "{}", a.status);
        assert!(t.ts_calls().is_empty());
    }

    #[test]
    fn enabling_previews_then_runs_only_after_y() {
        let (mut a, t) = ts_app("NotRunning");
        press(&mut a, "te");
        let s = screen_text(&a);
        assert!(a.mode == Mode::TsWizard && s.contains("tailscaled_enable=\"YES\""), "{s}");
        assert!(t.ts_calls().is_empty(), "nothing runs before y");
        press(&mut a, "n");
        assert!(a.mode == Mode::Ts && t.ts_calls().is_empty());
        let (mut on, t2) = ts_app("Running");
        press(&mut on, "te");
        assert!(on.mode == Mode::Ts && on.status == "Tailscale is already on" && t2.ts_calls().is_empty(), "{}", on.status);
        a.status = "changed".into();
        press(&mut a, "e");
        assert!(a.status.is_empty(), "an old message does not hang about under a new wizard");
        press(&mut a, "y");
        assert_eq!(t.ts_calls()[0].0, vec!["ts-enable".to_string()]);
        assert!(a.mode == Mode::Ts && a.status == "Tailscale is on" && a.take_reload());
    }

    #[test]
    fn a_key_login_is_masked_sent_on_standard_input_and_never_shown_again() {
        let (mut a, t) = ts_app("NeedsLogin");
        press(&mut a, "tlk");
        for c in KEY.chars() {
            press(&mut a, &c.to_string());
        }
        let s = screen_text(&a);
        assert!(!s.contains(KEY) && !s.contains("tskey-auth") && !s.contains("kABCDEF") && s.contains("****"), "the key must be masked: {s}");
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(a.mode == Mode::TsWizard && s.contains("logs in to your tailnet") && !s.contains("tskey-auth"), "{s}");
        press(&mut a, "y");
        let calls = t.ts_calls();
        assert_eq!((calls[0].0.clone(), calls[0].1.as_deref()), (vec!["ts-login-key".to_string()], Some(KEY)));
        assert!(!a.status.contains("tskey-auth") && !screen_text(&a).contains("tskey-auth"), "{}", a.status);
        assert!(a.ts_ui.wizard.is_none());
    }

    #[test]
    fn a_wrong_key_is_refused_before_anything_is_sent_and_never_echoed() {
        let (mut a, t) = ts_app("NeedsLogin");
        press(&mut a, "tlk");
        press(&mut a, "hunter2<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("does not look like a Tailscale auth key") && !s.contains("hunter2"), "{s}");
        assert!(t.ts_calls().is_empty());
        press(&mut a, "<Esc>");
        assert!(a.ts_ui.wizard.is_none() && a.mode == Mode::Ts);
    }

    #[test]
    fn a_failed_key_login_shows_the_helpers_words_without_the_key() {
        let (mut a, t) = ts_app("NeedsLogin");
        t.fail_ts("tailscale up failed: invalid key (key hidden)");
        press(&mut a, "tlk");
        for c in KEY.chars() {
            press(&mut a, &c.to_string());
        }
        press(&mut a, "<Enter>y");
        assert!(a.status.starts_with("not done: ") && !a.status.contains("tskey-auth"), "{}", a.status);
    }

    #[test]
    fn a_web_login_shows_the_page_to_open() {
        let (mut a, t) = ts_app("NeedsLogin");
        press(&mut a, "tlu");
        assert!(t.ts_calls().is_empty());
        press(&mut a, "y");
        assert_eq!(t.ts_calls()[0].0, vec!["ts-login-url".to_string()]);
        let s = screen_text(&a);
        assert!(a.mode == Mode::Text && s.contains("https://login.example.com/a/0123456789abcdef"), "{s}");
        press(&mut a, "q");
        assert_eq!(a.mode, Mode::Ts, "back on the Tailscale screen");
    }

    #[test]
    fn routes_are_checked_previewed_with_warnings_and_sent_as_a_structured_edit() {
        let (mut a, t) = ts_app("Running");
        press(&mut a, "tpr");
        press(&mut a, "nonsense<Enter>");
        assert!(a.ts_ui.wizard.as_ref().unwrap().error.is_some());
        press(&mut a, "<C-u>198.51.100.0/24<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("tailscale set --advertise-routes=198.51.100.0/24") && s.contains("approved in the Tailscale admin console"), "{s}");
        press(&mut a, "y");
        let calls = t.ts_calls();
        assert_eq!(calls[0].0, vec!["ts-apply".to_string(), SHA.to_string()], "the hash the screen was read with");
        let sent = calls[0].1.clone().unwrap();
        assert_eq!(serde_json::from_str::<Vec<TsEdit>>(&sent).unwrap(), vec![TsEdit::SetRoutes { routes: vec![parse_cidr("198.51.100.0/24").unwrap()] }]);
        assert_eq!(a.status, "changed");
    }

    #[test]
    fn a_change_that_does_nothing_is_said_and_cannot_be_applied() {
        let (mut a, t) = ts_app("Running");
        press(&mut a, "tpr<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("already the routes on offer"), "{s}");
        press(&mut a, "y");
        assert!(t.ts_calls().is_empty(), "y does nothing on an error");
    }

    #[test]
    fn toggles_show_the_new_value_and_the_exit_node_warns_about_forwarding() {
        let (mut a, t) = ts_app("Running");
        press(&mut a, "tpx");
        let s = screen_text(&a);
        assert!(s.contains("tailscale set --advertise-exit-node=true") && s.contains("translated"), "{s}");
        press(&mut a, "n");
        press(&mut a, "pa");
        assert!(screen_text(&a).contains("--accept-routes=true"));
        press(&mut a, "n");
        press(&mut a, "ps");
        assert!(screen_text(&a).contains("--shields-up=true"));
        press(&mut a, "<Esc>");
        press(&mut a, "ph");
        press(&mut a, "--accept-risk=all<Enter>");
        assert!(a.ts_ui.wizard.as_ref().unwrap().error.is_some() && t.ts_calls().is_empty());
    }

    #[test]
    fn disconnecting_over_a_tailscale_session_needs_a_second_y() {
        let (mut a, t) = ts_app("Running");
        a.model.session = Some("tailscale0".into());
        press(&mut a, "td");
        assert!(screen_text(&a).contains("cut you off"));
        press(&mut a, "y");
        assert!(t.ts_calls().is_empty() && screen_text(&a).contains("press y again"));
        press(&mut a, "y");
        assert_eq!(t.ts_calls().len(), 1);
    }

    #[test]
    fn changes_are_blocked_without_the_helper_and_when_not_set_up() {
        let (mut a, t) = ts_app("Running");
        a.helper = crate::app::HelperState::Missing("no helper".into());
        press(&mut a, "t");
        for k in ["e", "x", "l", "p", "u", "d"] {
            press(&mut a, k);
            assert!(a.status.contains("read-only") && a.mode == Mode::Ts, "{k}: {}", a.status);
        }
        assert!(t.ts_calls().is_empty());
        let (mut b, _) = ts_app("NotRunning");
        press(&mut b, "tu");
        assert!(b.status.contains("turn it on and log in first") && b.mode == Mode::Ts, "{}", b.status);
        let (mut c, t) = ts_app("NeedsLogin");
        press(&mut c, "tp");
        assert!(c.status.contains("once Tailscale is running and logged in") && c.mode == Mode::Ts && t.ts_calls().is_empty(), "{}", c.status);
    }

    #[test]
    fn a_change_that_could_cut_the_session_runs_under_the_timer_and_can_be_kept_or_undone() {
        let (mut a, t) = ts_app("Running");
        press(&mut a, "td");
        assert!(!screen_text(&a).contains("cut you off"), "this session arrives on vtnet1, not through Tailscale");
        press(&mut a, "y");
        assert_eq!(t.ts_calls()[0].0, vec!["ts-apply".to_string(), SHA.to_string(), "--guard".into(), a.cfg.guard_seconds.to_string()]);
        assert!(a.mode == Mode::Countdown && a.countdown.is_some(), "the timer screen");
        assert!(screen_text(&a).contains("rolls back by itself"));
        press(&mut a, "y");
        assert_eq!(t.confirms().len(), 1);
        assert_eq!(a.mode, Mode::Ts, "back on the Tailscale screen");
        press(&mut a, "d");
        press(&mut a, "y");
        press(&mut a, "n");
        assert_eq!((t.restores(), a.mode), (1, Mode::Ts));
    }

    #[test]
    fn the_timer_running_out_returns_to_the_tailscale_screen() {
        let (mut a, _) = ts_app("Running");
        press(&mut a, "tdy");
        let deadline = a.countdown.as_ref().unwrap().deadline;
        a.tick(deadline + 1);
        assert_eq!(a.mode, Mode::Ts);
        assert!(a.status.contains("puts the old settings back"));
    }

    #[test]
    fn plain_changes_and_a_console_run_without_the_timer() {
        let (mut app, t) = ts_app("Running");
        press(&mut app, "tpsy");
        assert_eq!(t.ts_calls()[0].0.len(), 2, "shields up cannot cut a session: no timer");
        assert!(app.countdown.is_none() && app.mode == Mode::Ts);
        let (mut console, t) = ts_app("Running");
        console.model.session = None;
        press(&mut console, "tdy");
        assert_eq!(t.ts_calls()[0].0.len(), 2, "no ssh session, nothing to cut");
        let (mut via_ts, t) = ts_app("Running");
        via_ts.model.session = Some("tailscale0".into());
        press(&mut via_ts, "tpsyy");
        assert_eq!(t.ts_calls()[0].0.len(), 4, "a session through Tailscale: even shields up is guarded");
        assert_eq!(via_ts.mode, Mode::Countdown);
        let (mut routes, t) = ts_app("Running");
        press(&mut routes, "tpay");
        assert_eq!(t.ts_calls()[0].0.len(), 4, "accepting routes is guarded over ssh");
    }
}
