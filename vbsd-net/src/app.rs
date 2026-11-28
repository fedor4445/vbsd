//! The application state and its keys.

use crate::config::Config;
use crate::model::{Model, Row};
use crate::rcconf::iface_of_var;
use crate::transport::Transport;
use crate::wizard::Wizard;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Detail,
    Help,
    Wizard,
    /// A change was applied and waits for the person to keep or undo it.
    Countdown,
    /// The first setup is done: what is still missing.
    Done,
}

/// A change waiting for its confirmation.
#[derive(Debug, Clone)]
pub struct Countdown {
    pub id: String,
    /// Local clock time when the router rolls back by itself.
    pub deadline: u64,
    /// The screen to show after the change is kept (first setup).
    pub finish: Option<Vec<String>>,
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
    pub cursor: usize,
    pub mode: Mode,
    pub status: String,
    pub quit: bool,
    pub wizard: Option<Wizard>,
    pub countdown: Option<Countdown>,
    pub done_lines: Vec<String>,
    /// The local time of the last `tick`.
    pub clock: u64,
    /// Reads the clock right now (the real program sets it): the countdown must count from the
    /// moment an apply came back, which can be long after the last `tick`.
    pub clock_source: Option<fn() -> u64>,
    pub(crate) reload: bool,
    /// The list is due to be read again to notice new or removed cards.
    pub(crate) rescan: bool,
    /// The time of the last scheduled look (`None` until the first `tick`).
    pub(crate) last_scan: Option<u64>,
    /// Cards that appeared since the program started and are not set up yet.
    pub new_cards: Vec<String>,
}

impl App {
    #[must_use]
    pub fn new(model: Model, cfg: Config, helper: HelperState, transport: Arc<dyn Transport>) -> Self {
        App { model, cfg, helper, transport, cursor: 0, mode: Mode::Normal, status: String::new(), quit: false, wizard: None, countdown: None, done_lines: Vec::new(), clock: 0, clock_source: None, reload: false, rescan: false, last_scan: None, new_cards: Vec::new() }
    }

    #[must_use]
    pub fn read_only(&self) -> bool {
        matches!(self.helper, HelperState::Missing(_))
    }

    /// The highlighted row.
    #[must_use]
    pub fn selected(&self) -> Option<Row> {
        self.model.rows().get(self.cursor).cloned()
    }

    /// How many seconds between the scheduled looks (0: never).
    pub(crate) fn scan_every(&self) -> u64 {
        self.cfg.autodetect_seconds.unwrap_or(if self.model.remote { 15 } else { 5 })
    }

    /// True once when the list is due to be read again by itself (never while a form is open).
    pub fn take_rescan(&mut self) -> bool {
        std::mem::take(&mut self.rescan)
    }

    /// Swap in a scheduled reading. A card that appeared or went away is announced once; the
    /// result is dropped when something else is on screen, so a form is never changed underneath.
    pub fn finish_rescan(&mut self, fresh: Model) {
        if self.mode != Mode::Normal {
            return;
        }
        let change = crate::nics::diff(&self.model.detected, &fresh.detected);
        self.model = fresh;
        let live_only: Vec<String> = self.model.rows().into_iter().filter(|r| r.live_only).map(|r| r.name).collect();
        self.new_cards.retain(|n| live_only.contains(n));
        for n in &change.appeared {
            if live_only.contains(n) && !self.new_cards.contains(n) {
                self.new_cards.push(n.clone());
            }
        }
        if !change.appeared.is_empty() {
            self.status = format!("new network card: {} (press f to set it up)", change.appeared.join(", "));
        } else if !change.gone.is_empty() {
            self.status = format!("network card {} is gone", change.gone.join(", "));
        }
        self.clamp();
    }

    /// True once after `r` was pressed: the caller reloads the sources and calls [`App::finish_reload`].
    pub fn take_reload(&mut self) -> bool {
        std::mem::take(&mut self.reload)
    }

    /// Swap in freshly loaded data. Says "read everything again" only when the reload was asked
    /// for with `r`; the result of a change keeps its own message.
    pub fn finish_reload(&mut self, fresh: Model) {
        self.model = fresh;
        self.clamp();
        if self.status == "reloading..." {
            self.status = "read everything again".into();
        }
    }

    fn clamp(&mut self) {
        self.cursor = self.cursor.min(self.model.rows().len().saturating_sub(1));
    }

    /// The lines of the detail popup for the highlighted row.
    #[must_use]
    pub fn detail_lines(&self) -> Vec<String> {
        let Some(row) = self.selected() else { return Vec::new() };
        let mut out = vec![format!("{}{}", row.name, if row.role.is_empty() { String::new() } else { format!("  ({})", row.role) })];
        if let Some(mac) = self.model.nics.iter().find(|n| n.name == row.name).and_then(|n| n.mac) {
            out.push(format!("MAC:   {mac}"));
        }
        if let Some(d) = self.model.detected.iter().find(|d| d.name == row.name && d.kind == crate::nics::Kind::Physical) {
            let mut hw = d.hardware.clone().unwrap_or_else(|| "network card".to_string());
            if let Some(b) = &d.bus {
                hw.push_str(&format!(" on {b}"));
            }
            out.push(format!("Card:  {hw}"));
            if let Some(sp) = &d.speed {
                out.push(format!("Speed: {sp}"));
            }
        }
        out.push(format!("IPv4:  {}", row.v4));
        out.push(format!("IPv6:  {}", row.v6));
        out.push(format!("Link:  {}", row.link));
        if let Some(i) = self.model.net.ifaces.iter().find(|i| i.name == row.name).filter(|i| !i.offload.is_empty()) {
            out.push(format!("Offloads switched off: {}", i.offload.words().iter().map(|w| w.trim_start_matches('-')).collect::<Vec<_>>().join(" ")));
        }
        if self.model.session.as_deref() == Some(row.name.as_str()) {
            out.push(String::new());
            out.push("This interface carries your connection.".into());
        }
        out.push(String::new());
        let own: Vec<String> = self
            .model
            .eff
            .iter()
            .filter(|(k, _)| iface_of_var(k).as_deref() == Some(row.name.as_str()) || **k == format!("vlans_{}", row.name))
            .map(|(k, e)| if e.from == "rc.conf" { format!("{k}=\"{}\"", e.value) } else { format!("{k}=\"{}\"   (from {})", e.value, e.from) })
            .collect();
        if own.is_empty() {
            out.push("Not in rc.conf: it exists on this box but has no configuration lines.".into());
        } else {
            out.push("In rc.conf:".into());
            out.extend(own.into_iter().map(|l| format!("  {l}")));
        }
        if row.custom {
            out.push(String::new());
            out.push("This interface has a line that is not edited by this tool: change it by hand in rc.conf.".into());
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
            Mode::Detail | Mode::Help => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter) {
                    self.mode = Mode::Normal;
                }
            }
            Mode::Wizard => self.key_wizard(key),
            Mode::Countdown => self.key_countdown(key),
            Mode::Done => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    self.mode = Mode::Normal;
                }
            }
        }
    }

    fn key_normal(&mut self, key: KeyEvent) {
        let last = self.model.rows().len().saturating_sub(1);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('j') | KeyCode::Down => self.cursor = (self.cursor + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = last,
            KeyCode::Enter if !self.model.rows().is_empty() => self.mode = Mode::Detail,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('r') => {
                self.status = "reloading...".into();
                self.reload = true;
            }
            KeyCode::Char('e') => self.start_edit(),
            KeyCode::Char('a') => self.start_advanced(),
            KeyCode::Char('A') => self.start_global(),
            KeyCode::Char('v') => self.start_vlan(),
            KeyCode::Char('d') => self.start_remove_vlan(),
            KeyCode::Char('g') => self.start_routes(),
            KeyCode::Char('f') => self.start_first_setup(),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{press, sample_app, screen_text};

    fn name_at(a: &App) -> String {
        a.selected().map(|r| r.name).unwrap_or_default()
    }

    #[test]
    fn j_k_arrows_home_end_move_and_stay_in_range() {
        let (mut a, _) = sample_app(false);
        let rows = a.model.rows().len();
        assert_eq!(a.cursor, 0);
        press(&mut a, "k<Up>");
        assert_eq!(a.cursor, 0, "no wrap above");
        press(&mut a, "jj");
        assert_eq!(a.cursor, 2);
        press(&mut a, "<Down>");
        assert_eq!(a.cursor, 3);
        press(&mut a, "<End>");
        assert_eq!(a.cursor, rows - 1);
        press(&mut a, "j<Down>");
        assert_eq!(a.cursor, rows - 1, "no wrap below");
        press(&mut a, "<Home>");
        assert_eq!(a.cursor, 0);
    }

    #[test]
    fn enter_opens_the_detail_and_esc_closes_it() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "j<Enter>");
        assert!(matches!(a.mode, Mode::Detail));
        let s = screen_text(&a);
        assert_eq!(name_at(&a), "em1");
        assert!(s.contains("ifconfig_em1=\"inet 192.0.2.1/24\"") && s.contains("aa:bb:cc:00:00:02"), "{s}");
        assert!(s.contains("your connection"), "the session interface says so:\n{s}");
        press(&mut a, "<Esc>");
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn the_detail_popup_lists_the_offloads_switched_off() {
        let t = std::sync::Arc::new(crate::testutil::sample_transport(false));
        t.set(crate::transport::Read::RcConf, &crate::testutil::SAMPLE_RC.replace("ifconfig_em0=\"DHCP\"", "ifconfig_em0=\"DHCP -tso -lro\""));
        let model = crate::model::load(t.as_ref(), "local");
        let a = App::new(model, crate::config::parse("").unwrap(), HelperState::Ready, t.clone());
        assert!(a.detail_lines().iter().any(|l| l == "Offloads switched off: tso lro"), "{:?}", a.detail_lines());
    }

    #[test]
    fn a_custom_interfaces_detail_shows_the_line_it_will_not_touch() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jjj");
        assert_eq!(name_at(&a), "em3");
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("ifconfig_em3=\"up\"") && s.contains("not edited by this tool"), "{s}");
    }

    #[test]
    fn question_mark_opens_help_and_q_closes_a_popup_before_quitting() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "?");
        assert!(matches!(a.mode, Mode::Help));
        assert!(screen_text(&a).contains("q  quit"));
        press(&mut a, "q");
        assert!(matches!(a.mode, Mode::Normal) && !a.quit, "the first q closes the help");
        press(&mut a, "q");
        assert!(a.quit);
    }

    #[test]
    fn r_asks_for_a_reload_and_finish_reload_keeps_the_cursor_in_range() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "<End>");
        assert!(!a.take_reload());
        press(&mut a, "r");
        assert_eq!(a.status, "reloading...");
        assert!(a.take_reload() && !a.take_reload());
        t.set(crate::transport::Read::Ifconfig, "");
        t.set(crate::transport::Read::RcConf, "ifconfig_em0=\"DHCP\"\n");
        a.finish_reload(crate::model::load(t.as_ref(), "local"));
        assert_eq!(a.cursor, a.model.rows().len() - 1, "clamped to the shorter list");
        assert_eq!(a.status, "read everything again");
    }

    #[test]
    fn read_only_without_the_helper_blocks_change_keys_and_says_why() {
        let (mut a, _) = sample_app(false);
        a.helper = HelperState::Missing("the helper is not installed".into());
        assert!(a.read_only());
        assert!(screen_text(&a).contains("read-only: the helper is not installed"));
        press(&mut a, "e");
        assert!(a.status.contains("read-only") && a.status.contains("not installed"), "{}", a.status);
    }

    const EM9: &str = "em9: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tether aa:bb:cc:00:00:09\n\tstatus: active\n";

    fn with_extra_card(t: &crate::testutil::FakeTransport, extra: bool) {
        let base = crate::testutil::SAMPLE_IFCONFIG;
        t.set(crate::transport::Read::Ifconfig, &if extra { format!("{base}{EM9}") } else { base.to_string() });
    }

    #[test]
    fn the_list_is_read_again_by_itself_on_a_schedule_while_nothing_else_is_open() {
        let (mut a, _) = sample_app(false);
        a.tick(1000);
        assert!(!a.take_rescan(), "not on the first look");
        a.tick(1004);
        assert!(!a.take_rescan());
        a.tick(1005);
        assert!(a.take_rescan(), "every 5 s on the router");
        assert!(!a.take_rescan(), "asked once");
        a.tick(1006);
        assert!(!a.take_rescan());
        let (mut r, _) = sample_app(true);
        r.tick(1000);
        r.tick(1014);
        assert!(!r.take_rescan());
        r.tick(1015);
        assert!(r.take_rescan(), "every 15 s over ssh");
    }

    #[test]
    fn the_schedule_can_be_changed_or_turned_off_and_never_runs_over_a_form() {
        let (mut a, _) = sample_app(false);
        a.cfg.autodetect_seconds = Some(0);
        a.tick(1000);
        a.tick(5000);
        assert!(!a.take_rescan(), "0 is off");
        a.cfg.autodetect_seconds = Some(20);
        a.tick(5001);
        a.tick(5019);
        assert!(!a.take_rescan(), "counted from the last look, 5000");
        a.tick(5020);
        assert!(a.take_rescan());
        a.cfg.autodetect_seconds = None;
        press(&mut a, "f");
        assert_ne!(a.mode, Mode::Normal);
        a.tick(9000);
        a.tick(9100);
        assert!(!a.take_rescan(), "a form is open: the list is not swapped under it");
    }

    #[test]
    fn a_card_that_appears_is_announced_marked_and_one_that_goes_is_announced() {
        let (mut a, t) = sample_app(false);
        a.tick(1000);
        with_extra_card(&t, true);
        a.finish_rescan(crate::model::load(t.as_ref(), "local"));
        assert!(a.status.contains("new network card: em9") && a.status.contains("press f"), "{}", a.status);
        let s = screen_text(&a);
        assert!(s.contains("em9") && s.contains("new card, not set up"), "{s}");
        a.status.clear();
        a.finish_rescan(crate::model::load(t.as_ref(), "local"));
        assert!(a.status.is_empty(), "said once: {}", a.status);
        with_extra_card(&t, false);
        a.finish_rescan(crate::model::load(t.as_ref(), "local"));
        assert!(a.status.contains("network card em9 is gone"), "{}", a.status);
        assert!(a.model.rows().iter().all(|r| r.name != "em9"), "the row is gone");
    }

    #[test]
    fn a_rescan_that_comes_back_while_a_form_is_open_is_dropped_and_changes_nothing_else() {
        let (mut a, t) = sample_app(false);
        a.tick(1000);
        with_extra_card(&t, true);
        press(&mut a, "f");
        let before = a.model.rc_sha.clone();
        a.finish_rescan(crate::model::load(t.as_ref(), "local"));
        assert!(!a.status.contains("em9") && a.model.detected.iter().all(|d| d.name != "em9"), "dropped");
        assert_eq!(a.model.rc_sha, before);
        a.status.clear();
        press(&mut a, "<Esc>");
        a.finish_rescan(crate::model::load(t.as_ref(), "local"));
        assert!(a.status.contains("em9"), "{}", a.status);
    }

    #[test]
    fn the_detail_popup_names_the_card_and_its_speed() {
        let t = std::sync::Arc::new(crate::testutil::sample_transport(false));
        t.set(crate::transport::Read::Hardware, "hw em0 pci1 Intel(R) PRO/1000\n");
        t.set(crate::transport::Read::Ifconfig, &crate::testutil::SAMPLE_IFCONFIG.replacen("\tstatus: active", "\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: active", 1));
        let model = crate::model::load(t.as_ref(), "local");
        let mut a = App::new(model, crate::config::parse("").unwrap(), HelperState::Ready, t);
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("Card:  Intel(R) PRO/1000 on pci1") && s.contains("Speed: 1 Gb/s full-duplex"), "{s}");
    }
}
