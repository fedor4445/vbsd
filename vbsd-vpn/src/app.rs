//! The application state and its keys.

use crate::config::Config;
use crate::model::{Iface, Model, PeerRow};
use crate::transport::Transport;
use crate::wizard::Wizard;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The list of interfaces.
    Normal,
    /// The peers of one interface.
    Peers,
    Detail,
    Help,
    Wizard,
    /// A change was applied and waits for the person to keep or undo it.
    Countdown,
    /// A read-only text: a config, the status, a client config.
    Text,
    /// The Tailscale screen.
    Ts,
    /// A Tailscale wizard on top of it.
    TsWizard,
}

/// A change waiting for its confirmation.
#[derive(Debug, Clone)]
pub struct Countdown {
    pub id: String,
    /// Local clock time when the router rolls back by itself.
    pub deadline: u64,
}

/// A read-only text the person scrolls through.
#[derive(Debug, Clone)]
pub struct TextView {
    pub title: String,
    pub lines: Vec<String>,
    pub scroll: usize,
    /// Mode to go back to.
    pub back: Mode,
}

/// Can the tool change anything? Without the helper it only reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperState {
    Ready,
    Missing(String),
}

pub struct App {
    pub model: Model,
    pub cfg: Config,
    pub helper: HelperState,
    pub transport: Arc<dyn Transport>,
    /// Highlighted interface.
    pub cursor: usize,
    /// Highlighted peer in the peers view.
    pub peer_cursor: usize,
    /// The interface whose peers are shown.
    pub viewing: Option<String>,
    pub mode: Mode,
    pub status: String,
    pub quit: bool,
    pub wizard: Option<Wizard>,
    pub countdown: Option<Countdown>,
    pub text: Option<TextView>,
    pub ts_ui: crate::tsui::TsUi,
    /// The local time of the last `tick`.
    pub clock: u64,
    /// Reads the clock right now (the real program sets it): the countdown must count from the
    /// moment an apply came back, which can be long after the last `tick`.
    pub clock_source: Option<fn() -> u64>,
    pub(crate) reload: bool,
    /// Local time for a second reading after a countdown ran out: the router's own rollback may
    /// still be running at the deadline.
    pub(crate) recheck_at: Option<u64>,
}

/// "never", "5 s ago", "3 min ago", "2 h ago", "4 d ago".
#[must_use]
pub fn age(handshake: Option<u64>, now: u64) -> String {
    let Some(h) = handshake else { return "never".to_string() };
    let d = now.saturating_sub(h);
    match d {
        0..=59 => format!("{d} s ago"),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86399 => format!("{} h ago", d / 3600),
        _ => format!("{} d ago", d / 86400),
    }
}

/// "392 B", "1.5 KiB", "3.2 MiB".
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:.1} {}", UNITS.get(unit).copied().unwrap_or("B"))
}

/// A public key cut for a table.
#[must_use]
pub fn short_key(k: &str) -> String {
    format!("{}...", k.chars().take(8).collect::<String>())
}

impl App {
    #[must_use]
    pub fn new(model: Model, cfg: Config, helper: HelperState, transport: Arc<dyn Transport>) -> Self {
        App {
            model,
            cfg,
            helper,
            transport,
            cursor: 0,
            peer_cursor: 0,
            viewing: None,
            mode: Mode::Normal,
            status: String::new(),
            quit: false,
            wizard: None,
            countdown: None,
            text: None,
            ts_ui: crate::tsui::TsUi::default(),
            clock: 0,
            clock_source: None,
            reload: false,
            recheck_at: None,
        }
    }

    #[must_use]
    pub fn read_only(&self) -> bool {
        matches!(self.helper, HelperState::Missing(_))
    }

    /// The highlighted interface.
    #[must_use]
    pub fn selected(&self) -> Option<&Iface> {
        self.model.ifaces.get(self.cursor)
    }

    /// The interface whose peers are on screen.
    #[must_use]
    pub fn viewed(&self) -> Option<&Iface> {
        self.viewing.as_deref().and_then(|n| self.model.iface(n))
    }

    /// The highlighted peer.
    #[must_use]
    pub fn selected_peer(&self) -> Option<PeerRow> {
        self.viewed()?.peers().get(self.peer_cursor).cloned()
    }

    /// True once after `r` was pressed: the caller reloads the sources and calls [`App::finish_reload`].
    pub fn take_reload(&mut self) -> bool {
        std::mem::take(&mut self.reload)
    }

    /// Swap in freshly loaded data. Says "read everything again" only when the reload was asked
    /// for with `r`; the result of a change keeps its own message.
    pub fn finish_reload(&mut self, fresh: Model) {
        self.model = fresh;
        if self.mode == Mode::Peers && self.viewed().is_none() {
            self.mode = Mode::Normal;
            self.viewing = None;
        }
        self.clamp();
        self.ts_ui.cursor = self.ts_ui.cursor.min(self.model.ts.as_ref().map_or(0, |v| v.status.peers.len()).saturating_sub(1));
        if self.status == "reloading..." {
            self.status = "read everything again".into();
        }
    }

    fn clamp(&mut self) {
        self.cursor = self.cursor.min(self.model.ifaces.len().saturating_sub(1));
        let peers = self.viewed().map_or(0, |i| i.state.file.peers.len());
        self.peer_cursor = self.peer_cursor.min(peers.saturating_sub(1));
    }

    /// The lines of the detail popup for the highlighted interface or peer.
    #[must_use]
    pub fn detail_lines(&self) -> Vec<String> {
        if self.mode_before_detail_is_peers() {
            return self.peer_detail();
        }
        let Some(i) = self.selected() else { return Vec::new() };
        let mut out = vec![format!("{}  {}", i.name, i.role().unwrap_or(""))];
        out.push(format!("Addresses: {}", if i.addresses().is_empty() { "none set".to_string() } else { i.addresses().join(", ") }));
        out.push(format!("Listen port: {}", i.port().map_or("unknown".to_string(), |p| format!("{p}/udp"))));
        out.push(format!("Running: {}", if i.up() { "yes" } else { "no" }));
        if let Some(s) = &i.status {
            if !s.public_key.is_empty() {
                out.push(format!("Public key: {}", s.public_key));
            }
        }
        out.push(format!("Peers: {}", i.state.file.peers.len()));
        out.push(String::new());
        match i.read_only_reason() {
            Some(r) => out.push(format!("Read-only: {r}.")),
            None => out.push("Edited by vbsd-vpn: /usr/local/etc/vbsd-vpn config, /etc/start_if.* and rc.conf settings.".to_string()),
        }
        if let Some(c) = i.caution() {
            out.push(format!("Note: {c}."));
        }
        out
    }

    fn mode_before_detail_is_peers(&self) -> bool {
        self.viewing.is_some()
    }

    fn peer_detail(&self) -> Vec<String> {
        let Some(row) = self.selected_peer() else { return Vec::new() };
        let p = &row.peer;
        let mut out = vec![p.name.clone().unwrap_or_else(|| "(no name)".to_string())];
        out.push(format!("Public key: {}", p.public_key));
        out.push(format!("Allowed addresses: {}", p.allowed.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")));
        out.push(format!("Endpoint (set): {}", p.endpoint.as_ref().map_or("none".to_string(), ToString::to_string)));
        out.push(format!("Keepalive: {}", p.keepalive.map_or("none".to_string(), |k| format!("every {k} s"))));
        out.push(format!("Preshared key: {}", if p.preshared.is_some() { "yes (kept on the router only)" } else { "no" }));
        out.push(format!("State: {}", if p.disabled { "disabled (kept in the config, not loaded)" } else { "enabled" }));
        if let Some(l) = &row.live {
            out.push(String::new());
            out.push(format!("Last handshake: {}", age(l.handshake, self.clock)));
            out.push(format!("Seen at: {}", l.endpoint.clone().unwrap_or_else(|| "not yet".to_string())));
            out.push(format!("Transfer: {} received, {} sent", bytes(l.rx), bytes(l.tx)));
        }
        out
    }

    pub fn key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        match self.mode {
            Mode::Normal => self.key_normal(key),
            Mode::Peers => self.key_peers(key),
            Mode::Detail | Mode::Help => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter) {
                    self.mode = if self.viewing.is_some() { Mode::Peers } else { Mode::Normal };
                }
            }
            Mode::Wizard => self.key_wizard(key),
            Mode::Countdown => self.key_countdown(key),
            Mode::Text => self.key_text(key),
            Mode::Ts => self.key_ts(key),
            Mode::TsWizard => self.key_tswizard(key),
        }
    }

    /// Where a popup returns to: the Tailscale screen, the peers or the interface list.
    pub(crate) fn back_mode(&self) -> Mode {
        if self.ts_ui.active {
            Mode::Ts
        } else if self.viewing.is_some() {
            Mode::Peers
        } else {
            Mode::Normal
        }
    }

    pub(crate) fn open_text(&mut self, title: &str, lines: Vec<String>) {
        let back = self.back_mode();
        self.text = Some(TextView { title: title.to_string(), lines, scroll: 0, back });
        self.mode = Mode::Text;
    }

    fn key_text(&mut self, key: KeyEvent) {
        let Some(t) = self.text.as_mut() else {
            self.mode = Mode::Normal;
            return;
        };
        let last = t.lines.len().saturating_sub(1);
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => {
                self.mode = t.back;
                self.text = None;
            }
            KeyCode::Char('j') | KeyCode::Down => t.scroll = (t.scroll + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => t.scroll = t.scroll.saturating_sub(1),
            KeyCode::Home => t.scroll = 0,
            KeyCode::End => t.scroll = last,
            _ => {}
        }
    }

    /// Change keys need the helper.
    pub(crate) fn writable(&mut self) -> bool {
        if let HelperState::Missing(why) = &self.helper {
            self.status = format!("read-only: {why}");
            return false;
        }
        true
    }

    /// The highlighted interface, if the tool may edit it; otherwise says why not.
    pub(crate) fn editable_selected(&mut self) -> Option<Iface> {
        let name = if self.mode == Mode::Peers { self.viewing.clone() } else { self.selected().map(|i| i.name.clone()) }?;
        let i = self.model.iface(&name)?.clone();
        if let Some(r) = i.read_only_reason() {
            self.status = format!("{} is read-only: {r}", i.name);
            return None;
        }
        Some(i)
    }

    fn key_normal(&mut self, key: KeyEvent) {
        let last = self.model.ifaces.len().saturating_sub(1);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('j') | KeyCode::Down => self.cursor = (self.cursor + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = last,
            KeyCode::Enter => {
                if let Some(i) = self.selected() {
                    self.viewing = Some(i.name.clone());
                    self.peer_cursor = 0;
                    self.mode = Mode::Peers;
                }
            }
            KeyCode::Char('i') if self.selected().is_some() => self.mode = Mode::Detail,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('t') => self.open_ts(),
            KeyCode::Char('r') => {
                self.status = "reloading...".into();
                self.reload = true;
            }
            KeyCode::Char('w') => self.show_config(),
            KeyCode::Char('s') => self.show_status(),
            KeyCode::Char('a') if self.writable() => self.start_add_iface(),
            KeyCode::Char('e') if self.writable() => self.start_set_address(),
            KeyCode::Char('x') if self.writable() => self.start_remove_iface(),
            _ => {}
        }
    }

    fn key_peers(&mut self, key: KeyEvent) {
        let last = self.viewed().map_or(0, |i| i.state.file.peers.len()).saturating_sub(1);
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.mode = Mode::Normal;
                self.viewing = None;
            }
            KeyCode::Char('j') | KeyCode::Down => self.peer_cursor = (self.peer_cursor + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => self.peer_cursor = self.peer_cursor.saturating_sub(1),
            KeyCode::Home => self.peer_cursor = 0,
            KeyCode::End => self.peer_cursor = last,
            KeyCode::Enter if self.selected_peer().is_some() => self.mode = Mode::Detail,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('r') => {
                self.status = "reloading...".into();
                self.reload = true;
            }
            KeyCode::Char('w') => self.show_config(),
            KeyCode::Char('s') => self.show_status(),
            KeyCode::Char('c') => self.show_client_config(),
            KeyCode::Char('a') if self.writable() => self.start_add_peer(),
            KeyCode::Char('e') if self.writable() => self.start_edit_peer(),
            KeyCode::Char('x') if self.writable() => self.start_remove_peer(),
            KeyCode::Char('d') if self.writable() => self.start_toggle_peer(),
            _ => {}
        }
    }

    /// The interface the `w` and `s` keys talk about.
    fn focus(&self) -> Option<&Iface> {
        if self.mode == Mode::Peers {
            self.viewed()
        } else {
            self.selected()
        }
    }

    fn show_config(&mut self) {
        let Some(i) = self.focus() else { return };
        let (title, text) = (format!(" {} config (keys hidden) ", i.name), i.text.clone());
        let mut lines: Vec<String> = text.lines().enumerate().map(|(n, l)| format!("{:>4}  {l}", n + 1)).collect();
        if lines.is_empty() {
            lines.push("(there is no vbsd-vpn config file for this interface)".into());
        }
        self.open_text(&title, lines);
    }

    fn show_status(&mut self) {
        let now = self.clock;
        let Some(i) = self.focus() else { return };
        let mut lines = Vec::new();
        match &i.status {
            None => lines.push(format!("{} is not running (no status to show).", i.name)),
            Some(s) => {
                lines.push(format!("interface {}   public key {}   port {}", s.name, if s.public_key.is_empty() { "unknown" } else { &s.public_key }, s.listen_port.map_or("unknown".to_string(), |p| p.to_string())));
                for p in &s.peers {
                    lines.push(String::new());
                    let name = i.state.file.peers.iter().find(|x| x.public_key == p.public_key).and_then(|x| x.name.clone()).unwrap_or_else(|| "(not in the config)".to_string());
                    lines.push(format!("peer {name}  {}", p.public_key));
                    lines.push(format!("  endpoint        {}", p.endpoint.clone().unwrap_or_else(|| "none yet".to_string())));
                    lines.push(format!("  last handshake  {}", age(p.handshake, now)));
                    lines.push(format!("  transfer        {} received, {} sent", bytes(p.rx), bytes(p.tx)));
                }
            }
        }
        let title = format!(" {} status ", i.name);
        self.open_text(&title, lines);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{press, sample_app, screen_text};

    #[test]
    fn j_k_arrows_home_end_move_and_stay_in_range() {
        let (mut a, _) = sample_app(false);
        assert_eq!(a.cursor, 0);
        press(&mut a, "k<Up>");
        assert_eq!(a.cursor, 0, "no wrap above");
        press(&mut a, "jj");
        assert_eq!(a.cursor, 2);
        press(&mut a, "j<Down>");
        assert_eq!(a.cursor, 2, "no wrap below");
        press(&mut a, "<Home>");
        assert_eq!(a.cursor, 0);
        press(&mut a, "<End>");
        assert_eq!(a.cursor, 2);
    }

    #[test]
    fn enter_opens_the_peers_and_escape_comes_back() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jj<Enter>");
        assert_eq!((a.mode, a.viewing.as_deref()), (Mode::Peers, Some("wg9")));
        let s = screen_text(&a);
        assert!(s.contains("Phone") && s.contains("Laptop") && s.contains("wg9 Road"), "{s}");
        press(&mut a, "j");
        assert_eq!(a.peer_cursor, 1);
        press(&mut a, "jj");
        assert_eq!(a.peer_cursor, 1, "no wrap below");
        press(&mut a, "<Esc>");
        assert_eq!((a.mode, a.viewing.clone()), (Mode::Normal, None));
        press(&mut a, "jj<Enter>q");
        assert!(matches!(a.mode, Mode::Normal) && !a.quit, "q leaves the peers first");
        press(&mut a, "q");
        assert!(a.quit);
    }

    #[test]
    fn i_shows_an_interface_and_enter_shows_a_peer() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jji");
        let s = screen_text(&a);
        assert!(a.mode == Mode::Detail && s.contains("wg9  Road") && s.contains("10.77.0.1/24, fd00:77::1/64") && s.contains("51820/udp") && s.contains("Public key: xTIBA5"), "{s}");
        press(&mut a, "<Esc><Enter><Enter>");
        let s = screen_text(&a);
        assert!(a.mode == Mode::Detail && s.contains("Phone") && s.contains("Last handshake: 5 s ago") && s.contains("124 B received, 392 B sent") && s.contains("Seen at: 198.51.100.7:40000"), "{s}");
        press(&mut a, "<Esc>");
        assert_eq!(a.mode, Mode::Peers);
        press(&mut a, "j<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("disabled (kept in the config, not loaded)"), "{s}");
    }

    #[test]
    fn question_mark_opens_help_and_q_closes_a_popup_before_quitting() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "?");
        assert!(matches!(a.mode, Mode::Help));
        assert!(screen_text(&a).contains("never shown or sent"));
        press(&mut a, "q");
        assert!(matches!(a.mode, Mode::Normal) && !a.quit);
        press(&mut a, "q");
        assert!(a.quit);
    }

    #[test]
    fn r_asks_for_a_reload_and_finish_reload_keeps_the_cursors_in_range() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "<End><Enter><End>");
        assert!(!a.take_reload());
        press(&mut a, "r");
        assert_eq!(a.status, "reloading...");
        assert!(a.take_reload() && !a.take_reload());
        t.set(crate::transport::Read::VpnConf, "");
        t.set(crate::transport::Read::Wg, "");
        t.set(crate::transport::Read::RcConf, "");
        a.finish_reload(crate::model::load(t.as_ref(), "local"));
        assert_eq!((a.cursor, a.mode), (0, Mode::Normal), "the interface is gone, so the peers view closes");
        assert_eq!(a.status, "read everything again");
    }

    #[test]
    fn without_the_helper_change_keys_are_blocked_and_say_why() {
        let (mut a, _) = sample_app(false);
        a.helper = HelperState::Missing("the helper is not installed".into());
        assert!(a.read_only());
        assert!(screen_text(&a).contains("read-only: the helper is not installed"));
        for k in ["a", "e", "x"] {
            press(&mut a, k);
            assert!(a.status.contains("read-only") && a.status.contains("not installed"), "{k}: {}", a.status);
            assert!(matches!(a.mode, Mode::Normal));
            a.status.clear();
        }
        press(&mut a, "jj<Enter>");
        for k in ["a", "e", "x", "d"] {
            press(&mut a, k);
            assert!(a.status.contains("not installed") && a.mode == Mode::Peers, "{k}");
            a.status.clear();
        }
    }

    #[test]
    fn a_read_only_interface_cannot_be_edited_and_the_reason_is_shown() {
        let (mut a, _) = sample_app(false);
        assert_eq!(a.selected().unwrap().name, "wg1");
        assert!(screen_text(&a).contains("wg1 is read-only: its config is read-only here because"));
        for k in ["e", "x"] {
            press(&mut a, k);
            assert!(a.status.contains("wg1 is read-only") && a.mode == Mode::Normal, "{k}: {}", a.status);
        }
        press(&mut a, "j");
        press(&mut a, "x");
        assert!(a.status.contains("not set up here"), "{}", a.status);
        press(&mut a, "<Enter>a");
        assert!(a.status.contains("wg7 is read-only") && a.mode == Mode::Peers, "{}", a.status);
    }

    #[test]
    fn w_shows_the_config_with_line_numbers_and_never_a_key_and_s_shows_the_status() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jjw");
        let s = screen_text(&a);
        assert!(a.mode == Mode::Text && s.contains("wg9 config (keys hidden)") && s.contains("PrivateKey = (hidden)") && s.contains("# name: Phone"), "{s}");
        press(&mut a, "q");
        assert_eq!(a.mode, Mode::Normal);
        press(&mut a, "s");
        let s = screen_text(&a);
        assert!(s.contains("peer Phone") && s.contains("last handshake  5 s ago") && s.contains("124 B received, 392 B sent"), "{s}");
        press(&mut a, "<Esc>k");
        press(&mut a, "s");
        assert!(screen_text(&a).contains("interface wg7   public key unknown   port 51907"), "a running interface with no peers");
        press(&mut a, "<Esc>kk");
        press(&mut a, "<Home>s");
        assert!(screen_text(&a).contains("wg1 is not running"), "{}", screen_text(&a));
    }

    #[test]
    fn the_text_view_scrolls_returns_to_the_peers_and_stays_in_range() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jj<Enter>w");
        press(&mut a, "kjjj");
        assert_eq!(a.text.as_ref().unwrap().scroll, 3);
        press(&mut a, "<End>");
        let last = a.text.as_ref().unwrap().scroll;
        press(&mut a, "jj");
        assert_eq!(a.text.as_ref().unwrap().scroll, last);
        press(&mut a, "<Esc>");
        assert_eq!(a.mode, Mode::Peers, "back where it came from");
    }

    #[test]
    fn age_and_byte_texts() {
        assert_eq!(age(None, 100), "never");
        assert_eq!(age(Some(95), 100), "5 s ago");
        assert_eq!(age(Some(225), 100), "0 s ago", "a handshake from the future is not negative");
        assert_eq!(age(Some(0), 3700), "1 h ago");
        assert_eq!(age(Some(0), 600), "10 min ago");
        assert_eq!(age(Some(0), 3 * 86400 + 5), "3 d ago");
        assert_eq!(bytes(392), "392 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(short_key("AAAAAAAAAAAAAAAA="), "AAAAAAAA...");
    }
}
