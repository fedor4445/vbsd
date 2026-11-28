//! The application state and its keys.

use crate::config::Config;
use crate::model::{Model, Row};
use crate::pffile::BlockState;
use crate::transport::Transport;
use crate::wizard::Wizard;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Detail,
    Help,
    /// What to add: NAT, a forward, a policy, an allow rule.
    Menu,
    Wizard,
    /// A change was applied and waits for the person to keep or undo it.
    Countdown,
    /// A read-only text: pf.conf, or what is loaded.
    Text,
    /// Asking before every pf state is dropped.
    ResetStates,
    /// The packet test: what would pf do with this packet?
    Packet,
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
    pub text: Option<TextView>,
    pub packet: Option<crate::ptest::PacketForm>,
    /// Show only the rules about this card (`Tab` cycles).
    pub filter: Option<String>,
    /// The local time of the last `tick`.
    pub clock: u64,
    /// Reads the clock right now (the real program sets it): the countdown must count from the
    /// moment an apply came back, which can be long after the last `tick`.
    pub clock_source: Option<fn() -> u64>,
    pub(crate) reload: bool,
    /// The first `y` over ssh only arms the reset; the second does it.
    pub(crate) reset_armed: bool,
}

impl App {
    #[must_use]
    pub fn new(model: Model, cfg: Config, helper: HelperState, transport: Arc<dyn Transport>) -> Self {
        App { model, cfg, helper, transport, cursor: 0, mode: Mode::Normal, status: String::new(), quit: false, wizard: None, countdown: None, text: None, packet: None, filter: None, clock: 0, clock_source: None, reload: false, reset_armed: false }
    }

    #[must_use]
    pub fn read_only(&self) -> bool {
        matches!(self.helper, HelperState::Missing(_))
    }

    /// The rules the list shows: all of them, or those about the chosen card.
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        let all = self.model.rows();
        match &self.filter {
            Some(card) => all.into_iter().filter(|r| r.rule.iface() == card).collect(),
            None => all,
        }
    }

    /// The highlighted rule.
    #[must_use]
    pub fn selected(&self) -> Option<Row> {
        self.rows().get(self.cursor).cloned()
    }

    /// The cards the filter cycles through.
    fn filter_cards(&self) -> Vec<String> {
        crate::packet::Facts::from_detected(&self.model.detected).cards.into_iter().map(|(n, _)| n).collect()
    }

    /// `Tab` / `Shift-Tab`: the next card to filter by, or none.
    fn cycle_filter(&mut self, forward: bool) {
        let cards = self.filter_cards();
        // Positions: 0 is "all", then the cards.
        let at = self.filter.as_ref().and_then(|f| cards.iter().position(|c| c == f)).map_or(0, |p| p + 1);
        let n = cards.len() + 1;
        let next = if forward { (at + 1) % n } else { (at + n - 1) % n };
        self.filter = next.checked_sub(1).and_then(|p| cards.get(p).cloned());
        self.cursor = 0;
        self.status = match &self.filter {
            Some(c) => format!("showing the rules about {c} (Tab for the next card)"),
            None => "showing every rule".into(),
        };
    }

    /// What pf does by default with traffic on a card, in words, from the default rules in the file.
    #[must_use]
    pub fn defaults_line(&self, card: &str) -> String {
        use crate::rules::{Action, Dir, Fam, Rule};
        let rows = self.model.rows();
        let one = |dir: Dir| {
            let mut parts: Vec<String> = Vec::new();
            for r in &rows {
                if let Rule::Policy { iface, dir: d, action, family, .. } = &r.rule {
                    if iface == card && *d == dir {
                        parts.push(format!("{} {}", if *action == Action::Block { "block" } else { "pass" }, if *family == Fam::V4 { "IPv4" } else { "IPv6" }));
                    }
                }
            }
            if parts.is_empty() { "nothing set here".to_string() } else { parts.join(", ") }
        };
        format!("{card}: coming in: {}; going out: {}   (a default applies when no rule above it decides)", one(Dir::In), one(Dir::Out))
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
        if self.filter.as_ref().is_some_and(|f| !self.filter_cards().contains(f)) {
            self.filter = None;
        }
        self.cursor = self.cursor.min(self.rows().len().saturating_sub(1));
    }

    /// The lines of the detail popup for the highlighted rule.
    #[must_use]
    pub fn detail_lines(&self) -> Vec<String> {
        let Some(row) = self.selected() else { return Vec::new() };
        let mut out = vec![row.rule.summary()];
        if let Some(note) = row.rule.note() {
            out.push(format!("Note:   {note}"));
        }
        out.push(format!("In the {} block, rule {}.", row.block, row.index + 1));
        out.push(String::new());
        out.push("In pf.conf:".into());
        out.push(format!("  {}", row.rule.to_line().unwrap_or_default()));
        out
    }

    /// One line per block: how many rules, or why it cannot be edited.
    #[must_use]
    pub fn block_lines(&self) -> Vec<String> {
        crate::pffile::BlockName::ALL
            .iter()
            .map(|b| match self.model.file.block(*b) {
                BlockState::Present(l) => format!("{b}: {} rule{}", l.len(), if l.len() == 1 { "" } else { "s" }),
                BlockState::Missing => format!("{b}: not placed in pf.conf yet (press p)"),
                BlockState::Hand(why) => format!("{b}: read-only, {why}"),
            })
            .collect()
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
            Mode::Menu => self.key_menu(key),
            Mode::Wizard => self.key_wizard(key),
            Mode::Countdown => self.key_countdown(key),
            Mode::Text => self.key_text(key),
            Mode::ResetStates => self.key_reset(key),
            Mode::Packet => {
                if self.packet.as_mut().is_none_or(|f| f.key(key)) {
                    self.packet = None;
                    self.mode = Mode::Normal;
                }
            }
        }
    }

    /// `T`: the packet test. It only reads, so it works without the helper.
    fn start_packet(&mut self) {
        let cards: Vec<String> = crate::packet::Facts::from_detected(&self.model.detected).cards.into_iter().map(|(n, _)| n).collect();
        if cards.is_empty() {
            self.status = "no network cards were read, so there is nothing to test".into();
            return;
        }
        self.packet = Some(crate::ptest::PacketForm::new(cards, self.model.session.as_deref()));
        self.mode = Mode::Packet;
    }

    /// `X`: ask before dropping every pf state.
    fn start_reset(&mut self) {
        self.reset_armed = false;
        self.mode = Mode::ResetStates;
    }

    /// The lines of the question.
    #[must_use]
    pub fn reset_lines(&self) -> Vec<String> {
        let mut out = vec![
            "Drop every pf state?".to_string(),
            String::new(),
            "Every open connection through the router ends; clients connect again by themselves.".into(),
            "The rules are not changed, so there is nothing to undo.".into(),
        ];
        if self.model.in_ssh {
            out.push("Your own ssh session will probably end too.".into());
        }
        out.push(String::new());
        out.push(if self.reset_armed { "Press y again to do it, Esc cancels".into() } else if self.model.in_ssh { "y twice drops the states, Esc cancels".into() } else { "y drops the states, Esc cancels".into() });
        out
    }

    fn key_reset(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') => {
                if self.model.in_ssh && !self.reset_armed {
                    self.reset_armed = true;
                    return;
                }
                self.mode = Mode::Normal;
                self.reset_armed = false;
                self.status = match self.transport.reset_states() {
                    Ok(()) => "states dropped: clients reconnect by themselves".into(),
                    Err(e) => format!("states NOT dropped: {e}"),
                };
            }
            KeyCode::Esc | KeyCode::Char('n' | 'q') => {
                self.mode = Mode::Normal;
                self.reset_armed = false;
            }
            _ => {}
        }
    }

    fn open_text(&mut self, title: &str, lines: Vec<String>) {
        self.text = Some(TextView { title: title.to_string(), lines, scroll: 0 });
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
                self.mode = Mode::Normal;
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
    fn writable(&mut self) -> bool {
        if let HelperState::Missing(why) = &self.helper {
            self.status = format!("read-only: {why}");
            return false;
        }
        true
    }

    fn key_normal(&mut self, key: KeyEvent) {
        let last = self.rows().len().saturating_sub(1);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('j') | KeyCode::Down => self.cursor = (self.cursor + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = last,
            KeyCode::Enter if !self.rows().is_empty() => self.mode = Mode::Detail,
            KeyCode::Tab => self.cycle_filter(true),
            KeyCode::BackTab => self.cycle_filter(false),
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('r') => {
                self.status = "reloading...".into();
                self.reload = true;
            }
            KeyCode::Char('w') => {
                let lines: Vec<String> = self.model.pf_text.lines().enumerate().map(|(i, l)| format!("{:>4}  {l}", i + 1)).collect();
                self.open_text(" pf.conf ", if lines.is_empty() { vec!["(there is no pf.conf, or it is empty)".into()] } else { lines });
            }
            KeyCode::Char('s') => {
                let mut lines: Vec<String> = self.model.rules_text.lines().map(str::to_string).collect();
                lines.push(String::new());
                lines.extend(self.model.info_text.lines().map(str::to_string));
                self.open_text(" Loaded rules and status ", lines);
            }
            KeyCode::Char('a') if self.writable() => self.mode = Mode::Menu,
            KeyCode::Char('x') if self.writable() => self.start_remove(),
            KeyCode::Char('K') if self.writable() => self.start_move(true),
            KeyCode::Char('J') if self.writable() => self.start_move(false),
            KeyCode::Char('p') if self.writable() => self.start_place(),
            KeyCode::Char('X') if self.writable() => self.start_reset(),
            KeyCode::Char('T') => self.start_packet(),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{console_app, press, sample_app, screen_text};

    #[test]
    fn x_asks_first_and_one_y_on_a_console_drops_the_states() {
        let (mut a, t) = console_app();
        press(&mut a, "X");
        let s = screen_text(&a);
        assert!(s.contains("Drop every pf state") && s.contains("nothing to undo") && !s.contains("ssh session"), "{s}");
        assert_eq!(t.resets(), 0, "asking does nothing");
        press(&mut a, "y");
        assert_eq!(t.resets(), 1);
        assert!(a.status.contains("states dropped"), "{}", a.status);
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn over_ssh_it_warns_about_the_own_session_and_needs_y_twice() {
        let (mut a, t) = sample_app(false);
        assert!(a.model.in_ssh, "the sample router has an ssh session");
        press(&mut a, "X");
        assert!(screen_text(&a).contains("Your own ssh session will probably end"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert_eq!(t.resets(), 0);
        assert!(screen_text(&a).contains("y again"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert_eq!(t.resets(), 1);
    }

    #[test]
    fn esc_cancels_and_a_failure_is_said_in_words() {
        let (mut a, t) = console_app();
        press(&mut a, "X<Esc>");
        assert!(matches!(a.mode, Mode::Normal) && t.resets() == 0);
        t.fail_reset("pfctl could not clear the states: pf not enabled");
        press(&mut a, "Xy");
        assert!(a.status.contains("NOT dropped") && a.status.contains("pf not enabled"), "{}", a.status);
    }

    #[test]
    fn a_read_only_tool_does_not_offer_it() {
        let (mut a, _t) = console_app();
        a.helper = HelperState::Missing("no helper".into());
        press(&mut a, "X");
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn t_opens_the_packet_test_and_it_answers_from_the_loaded_file() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "T");
        assert!(matches!(a.mode, Mode::Packet));
        press(&mut a, "192.0.2.77<Tab>192.0.2.1<Tab>22");
        let s = screen_text(&a);
        assert!(s.contains("What happens to this packet?") && s.contains("Arrives on") && s.contains("em1"), "{s}");
        assert!(s.contains("PASSES by line 12") && s.contains("port 22"), "{s}");
        press(&mut a, "<Esc>");
        assert!(matches!(a.mode, Mode::Normal) && a.packet.is_none());
    }

    #[test]
    fn the_packet_test_blocks_and_forwards_like_pf_and_works_read_only() {
        let (mut a, _) = sample_app(false);
        a.helper = HelperState::Missing("no helper".into());
        press(&mut a, "T");
        assert!(matches!(a.mode, Mode::Packet), "a read-only tool may test");
        // To the router's own port 80 from the LAN: em1's block applies.
        press(&mut a, "192.0.2.77<Tab>192.0.2.1<Tab>80");
        let s = screen_text(&a);
        assert!(s.contains("BLOCKED by line 11: block in on em1 inet all"), "{s}");
        // From the internet side to the forwarded port: the forward turns it into 192.0.2.10 port 80.
        let mut b = sample_app(false).0;
        press(&mut b, "T<Up><Up><Left>");
        press(&mut b, "<Tab><Tab>198.18.0.5<Tab>203.0.113.10<Tab>8080");
        let s = screen_text(&b);
        assert!(s.contains("a port forward sends it on to 192.0.2.10 port 80") && s.contains("PASSES by line 10"), "{s}");
    }

    #[test]
    fn tab_shows_the_rules_about_one_card_with_its_defaults_and_cycles_back_to_all() {
        let (mut a, _) = sample_app(false);
        let all = a.rows().len();
        press(&mut a, "<Tab>");
        assert_eq!(a.filter.as_deref(), Some("em0"));
        let s = screen_text(&a);
        assert!(s.contains("NAT 192.0.2.0/24 out through em0") && s.contains("forward tcp 8080 on em0") && !s.contains("allow ssh in on em1"), "{s}");
        assert!(s.contains("em0: coming in: nothing set here; going out: nothing set here"), "{s}");
        press(&mut a, "<Tab>");
        assert_eq!(a.filter.as_deref(), Some("em1"));
        let s = screen_text(&a);
        assert!(s.contains("allow ssh in on em1") && s.contains("block in on em1 (IPv4)") && !s.contains("NAT 192.0.2.0/24"), "{s}");
        assert!(s.contains("em1: coming in: block IPv4; going out: nothing set here"), "{s}");
        assert_eq!(a.rows().len(), 2);
        // Enter and the other keys work on the filtered list.
        press(&mut a, "j<Enter>");
        assert!(screen_text(&a).contains("pass in quick on em1 inet proto tcp from any to (em1) port 22"), "{}", screen_text(&a));
        press(&mut a, "<Esc>");
        press(&mut a, "<Tab><Tab>");
        assert_eq!(a.filter, None, "after the last card comes all");
        assert_eq!(a.rows().len(), all);
        assert!(!screen_text(&a).contains("coming in:"));
    }

    #[test]
    fn moving_a_rule_with_a_card_filter_on_swaps_it_with_the_next_rule_shown() {
        let t = std::sync::Arc::new(crate::testutil::sample_transport(false));
        t.set(crate::transport::Read::PfConf, "# vbsd-fw begin nat\n# vbsd-fw end nat\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\nblock in on em1 inet all\nblock in on em0 inet all\npass in quick on em1 inet proto tcp from any to (em1) port 22\n# vbsd-fw end filter\n");
        let (mut a, _) = crate::testutil::app_on(t, "local");
        press(&mut a, "<Tab><Tab>");
        assert_eq!(a.filter.as_deref(), Some("em1"));
        assert_eq!(a.rows().len(), 2);
        press(&mut a, "J");
        let s = screen_text(&a);
        assert!(s.contains("the order of the rules changes") && s.contains("pass in quick on em1") , "{s}");
        press(&mut a, "n<Esc>");
        press(&mut a, "jJ");
        assert!(a.status.contains("already the last rule of the filter block shown"), "{}", a.status);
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
        press(&mut a, "<End>");
        assert_eq!(a.cursor, rows - 1);
        press(&mut a, "j<Down>");
        assert_eq!(a.cursor, rows - 1, "no wrap below");
        press(&mut a, "<Home>");
        assert_eq!(a.cursor, 0);
    }

    #[test]
    fn enter_shows_the_rule_its_exact_line_and_its_block() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "<Enter>");
        assert!(matches!(a.mode, Mode::Detail));
        let s = screen_text(&a);
        assert!(s.contains("NAT 192.0.2.0/24 out through em0") && s.contains("match out on em0 inet from 192.0.2.0/24 to any nat-to (em0)") && s.contains("nat block") && s.contains("LAN"), "{s}");
        press(&mut a, "<Esc>");
        assert!(matches!(a.mode, Mode::Normal));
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
        t.set(crate::transport::Read::PfConf, "pass all\n");
        a.finish_reload(crate::model::load(t.as_ref(), "local"));
        assert_eq!(a.cursor, 0, "clamped to the empty list");
        assert_eq!(a.status, "read everything again");
    }

    #[test]
    fn read_only_without_the_helper_blocks_change_keys_and_says_why() {
        let (mut a, _) = sample_app(false);
        a.helper = HelperState::Missing("the helper is not installed".into());
        assert!(a.read_only());
        assert!(screen_text(&a).contains("read-only: the helper is not installed"));
        for k in ["a", "x", "p", "K", "J"] {
            press(&mut a, k);
            assert!(a.status.contains("read-only") && a.status.contains("not installed"), "{k}: {}", a.status);
            assert!(matches!(a.mode, Mode::Normal));
            a.status.clear();
        }
    }

    #[test]
    fn w_shows_the_file_with_line_numbers_and_s_shows_what_is_loaded() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "w");
        let s = screen_text(&a);
        assert!(matches!(a.mode, Mode::Text) && s.contains("pf.conf") && s.contains("1  set skip on lo0") && s.contains("# vbsd-fw begin nat"), "{s}");
        press(&mut a, "q");
        press(&mut a, "s");
        let s = screen_text(&a);
        assert!(s.contains("block drop in all") && s.contains("Status: Enabled"), "{s}");
        press(&mut a, "<Esc>");
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn the_text_view_scrolls_and_stays_in_range() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "w");
        press(&mut a, "kjjj");
        assert_eq!(a.text.as_ref().unwrap().scroll, 3);
        press(&mut a, "<End>");
        let last = a.text.as_ref().unwrap().scroll;
        press(&mut a, "jj");
        assert_eq!(a.text.as_ref().unwrap().scroll, last);
    }
}
