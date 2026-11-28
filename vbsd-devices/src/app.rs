//! The state of the screen and what each key does.

use crate::config::Config;
use crate::devices::Device;
use crate::input::TextField;
use crate::job::{Backend, KeaApplier, SetupApplier};
use crate::model::Model;
use crate::names::{Names, NoNames};
use crate::wizard::Wizard;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone)]
pub enum Mode {
    Normal,
    /// Typing a filter; `previous` is put back on Esc.
    Filter { field: TextField, previous: String },
    Detail,
    Tidy,
    Help,
    /// A guided job is open; its state is in [`App::wizard`].
    Wizard,
    /// Asking whether to send a wake-up packet; the device is in [`App::wake`].
    Wake,
}

/// The device a wake-up is about to be sent for.
#[derive(Debug, Clone)]
pub struct WakeAsk {
    pub name: String,
    pub mac: crate::net::Mac,
    pub subnet_id: u32,
    pub subnet_label: String,
}

/// Stands in for the helper when none is installed: every change is refused in words.
struct NoHelper;

impl KeaApplier for NoHelper {
    fn apply(&self, _: u32, _: &str, _: &str) -> Result<bool, String> {
        Err("the helper is not installed".into())
    }

    fn restore(&self, _: u32) -> Result<(), String> {
        Err("the helper is not installed".into())
    }
}

impl crate::job::Waker for NoHelper {
    fn wake(&self, _: u32, _: &str) -> Result<String, String> {
        Err("the helper is not installed".into())
    }
}

impl SetupApplier for NoHelper {
    fn setup_apply(&self, _: &str) -> Result<(), String> {
        Err("the helper is not installed".into())
    }

    fn setup_revert(&self, _: &str) -> Result<(), String> {
        Err("the helper is not installed".into())
    }
}

pub struct App {
    pub model: Model,
    pub cfg: Config,
    /// True when the root helper is installed, so changes are possible.
    pub can_write: bool,
    pub cursor: usize,
    pub tidy_cursor: usize,
    pub mode: Mode,
    /// A one-line message for the person (what just happened, or why a key did nothing).
    pub status: String,
    pub quit: bool,
    pub(crate) reload: bool,
    /// How changes reach Kea (the root helper).
    pub(crate) backend: Box<dyn Backend>,
    /// Where local names live.
    pub(crate) names: Box<dyn Names>,
    /// The open guided job, when `mode` is [`Mode::Wizard`].
    pub wizard: Option<Wizard>,
    /// The device the wake-up question is about, when `mode` is [`Mode::Wake`].
    pub wake: Option<WakeAsk>,
}

impl App {
    #[must_use]
    pub fn new(model: Model, cfg: Config, can_write: bool) -> Self {
        App {
            model,
            cfg,
            can_write,
            cursor: 0,
            tidy_cursor: 0,
            mode: Mode::Normal,
            status: String::new(),
            quit: false,
            reload: false,
            backend: Box::new(NoHelper),
            names: Box::new(NoNames),
            wizard: None,
            wake: None,
        }
    }

    /// Use this helper and this names backend (the real ones, or fakes in tests). The names the
    /// backend lists replace what the model had.
    #[must_use]
    pub fn with_backend(mut self, backend: Box<dyn Backend>, names: Box<dyn Names>) -> Self {
        // The model was just loaded with this kind of backend in the real program: do not ask the
        // server a second time (an unreachable one would hold the first screen up twice).
        if self.model.names_kind != names.kind() {
            if let Ok(list) = names.list() {
                self.model.names = crate::names::local(list, &self.cfg.domain);
            }
            self.model.names_kind = names.kind().to_string();
        }
        self.backend = backend;
        self.names = names;
        self
    }

    /// The highlighted device, if any row is visible.
    #[must_use]
    pub fn selected(&self) -> Option<&Device> {
        self.model.visible().get(self.cursor).copied()
    }

    /// True once after `r` was pressed: the caller reloads the sources and calls [`App::replace_model`].
    pub fn take_reload(&mut self) -> bool {
        std::mem::take(&mut self.reload)
    }

    /// Swap in freshly loaded data, keeping the person's filters.
    pub fn replace_model(&mut self, mut fresh: Model) {
        fresh.subnet_filter = self.model.subnet_filter;
        fresh.text_filter = std::mem::take(&mut self.model.text_filter);
        self.model = fresh;
        self.clamp();
    }

    /// Swap in freshly loaded data after a reload. Says "read everything again" only when the
    /// reload was asked for with `r`; the result of a change (for example "added tv") stays.
    pub fn finish_reload(&mut self, fresh: Model) {
        self.replace_model(fresh);
        if self.status == "reloading..." {
            self.status = "read everything again".into();
        }
    }

    fn clamp(&mut self) {
        let rows = self.model.visible().len();
        self.cursor = self.cursor.min(rows.saturating_sub(1));
        self.tidy_cursor = self.tidy_cursor.min(self.model.problems.len().saturating_sub(1));
    }

    pub fn key(&mut self, key: KeyEvent) {
        match self.mode.clone() {
            Mode::Normal => self.key_normal(key),
            Mode::Filter { field, previous } => self.key_filter(key, field, previous),
            Mode::Tidy => self.key_tidy(key),
            Mode::Wizard => self.key_wizard(key),
            Mode::Wake => self.key_wake(key),
            Mode::Detail if key.code == KeyCode::Char('w') => self.start_wake(),
            Mode::Detail | Mode::Help => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter) {
                    self.mode = Mode::Normal;
                }
            }
        }
    }

    fn key_normal(&mut self, key: KeyEvent) {
        let rows = self.model.visible().len();
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => self.quit = true,
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('t') => {
                self.tidy_cursor = 0;
                self.mode = Mode::Tidy;
            }
            KeyCode::Char('r') => {
                self.reload = true;
                self.status = "reloading...".into();
            }
            KeyCode::Char('/') => {
                let previous = self.model.text_filter.clone();
                self.mode = Mode::Filter { field: TextField::new(&previous), previous };
            }
            KeyCode::Tab => self.cycle_subnet(),
            KeyCode::Enter => {
                if self.selected().is_some() {
                    self.mode = Mode::Detail;
                }
            }
            KeyCode::Char('j') | KeyCode::Down => self.cursor = (self.cursor + 1).min(rows.saturating_sub(1)),
            KeyCode::Char('k') | KeyCode::Up => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Char('g') | KeyCode::Home => self.cursor = 0,
            KeyCode::Char('G') | KeyCode::End => self.cursor = rows.saturating_sub(1),
            KeyCode::Char('a') => self.start_job(crate::wizard::Kind::Add),
            KeyCode::Char('p') => self.start_job(crate::wizard::Kind::Pin),
            KeyCode::Char('e') => self.start_job(crate::wizard::Kind::Change),
            KeyCode::Char('d') => self.start_job(crate::wizard::Kind::Remove),
            KeyCode::Char('w') => self.start_wake(),
            KeyCode::Char('S') => self.start_setup(false),
            KeyCode::Char('E') => self.start_setup(true),
            _ => {}
        }
    }

    /// `w`: ask whether to wake the highlighted device.
    pub(crate) fn start_wake(&mut self) {
        if self.read_only() {
            self.mode = Mode::Normal;
            return;
        }
        let Some(d) = self.selected().cloned() else {
            self.status = "no device is highlighted".into();
            self.mode = Mode::Normal;
            return;
        };
        let Some(subnet_id) = d.subnet_id else {
            self.status = "this device is not in one of Kea's subnets, so the tool cannot tell which interface to send the wake-up on".into();
            self.mode = Mode::Normal;
            return;
        };
        self.wake = Some(WakeAsk { name: d.name.clone().unwrap_or_else(|| "(unnamed)".into()), mac: d.mac, subnet_id, subnet_label: self.cfg.label(subnet_id) });
        self.mode = Mode::Wake;
    }

    fn key_wake(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('y') => {
                let Some(ask) = self.wake.take() else {
                    self.mode = Mode::Normal;
                    return;
                };
                self.mode = Mode::Normal;
                self.status = match self.backend.wake(ask.subnet_id, &ask.mac.to_string()) {
                    Ok(answer) => format!("wake-up packet sent to {} ({}). The tool cannot tell whether the device wakes: press r to look again. [{answer}]", ask.name, ask.mac),
                    Err(e) => format!("not sent: {e}"),
                };
            }
            KeyCode::Esc | KeyCode::Char('n' | 'q') => {
                self.wake = None;
                self.mode = Mode::Normal;
            }
            _ => {}
        }
    }

    fn cycle_subnet(&mut self) {
        let ids: Vec<u32> = self.model.conf.as_ref().map(|c| c.subnets.iter().map(|s| s.id).collect()).unwrap_or_default();
        self.model.subnet_filter = match self.model.subnet_filter {
            None => ids.first().copied(),
            Some(id) => ids.iter().position(|x| *x == id).and_then(|i| ids.get(i + 1)).copied(),
        };
        self.cursor = 0;
        self.clamp();
    }

    fn key_filter(&mut self, key: KeyEvent, mut field: TextField, previous: String) {
        match key.code {
            KeyCode::Enter => {
                self.mode = Mode::Normal;
                return;
            }
            KeyCode::Esc => {
                self.model.text_filter = previous;
                self.mode = Mode::Normal;
                self.clamp();
                return;
            }
            _ => {
                field.key(key);
            }
        }
        self.model.text_filter = field.text().to_string();
        self.mode = Mode::Filter { field, previous };
        self.cursor = 0;
        self.clamp();
    }

    fn key_tidy(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => self.mode = Mode::Normal,
            KeyCode::Char('j') | KeyCode::Down => self.tidy_cursor = (self.tidy_cursor + 1).min(self.model.problems.len().saturating_sub(1)),
            KeyCode::Char('k') | KeyCode::Up => self.tidy_cursor = self.tidy_cursor.saturating_sub(1),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{press, sample_parts};

    fn app(tag: &str, can_write: bool) -> App {
        let (cfg, model) = sample_parts(tag);
        App::new(model, cfg, can_write)
    }

    fn name_at(app: &App) -> String {
        app.selected().and_then(|d| d.name.clone()).unwrap_or_else(|| "(unnamed)".into())
    }

    #[test]
    fn a_backend_of_the_kind_already_listed_is_not_asked_again() {
        let mut a = app("nolist", false);
        a.model.names_kind = "fake".into();
        let names = std::sync::Arc::new(crate::testutil::FakeNames::new());
        let a = a.with_backend(Box::new(crate::testutil::FakeKea::new("")), Box::new(names.clone()));
        assert!(!names.calls().contains(&"list".to_string()), "{:?}", names.calls());
        assert_eq!(a.model.names_kind, "fake");
    }

    #[test]
    fn a_backend_swapped_in_lists_only_local_names() {
        let a = app("swap", false);
        let names = crate::testutil::FakeNames::new();
        names.add(&crate::names::NameEntry { name: "printer.lan".into(), ip: "192.0.2.20".parse().unwrap() }).unwrap();
        names.add(&crate::names::NameEntry { name: "ads.example.com".into(), ip: "0.0.0.0".parse().unwrap() }).unwrap();
        let a = a.with_backend(Box::new(crate::testutil::FakeKea::new("")), Box::new(names));
        assert_eq!(a.model.names.len(), 1, "{:?}", a.model.names);
    }

    #[test]
    fn movement_keys_stay_in_range() {
        let mut a = app("move", false);
        assert_eq!(a.cursor, 0);
        press(&mut a, "k");
        assert_eq!(a.cursor, 0, "no moving above the first row");
        press(&mut a, "jj");
        assert_eq!(a.cursor, 2);
        press(&mut a, "j<Down>");
        assert_eq!(a.cursor, 2, "no moving below the last row");
        press(&mut a, "g");
        assert_eq!(a.cursor, 0);
        press(&mut a, "G");
        assert_eq!(a.cursor, 2);
        press(&mut a, "<Up>");
        assert_eq!(a.cursor, 1);
        assert_eq!(name_at(&a), "printer");
    }

    #[test]
    fn slash_filters_live_enter_keeps_it_and_esc_puts_the_old_one_back() {
        let mut a = app("filter", false);
        press(&mut a, "/print");
        assert_eq!(a.model.visible().len(), 1, "the list narrows while typing");
        press(&mut a, "<Enter>");
        assert!(matches!(a.mode, Mode::Normal));
        assert_eq!(a.model.text_filter, "print");
        press(&mut a, "/x");
        assert_eq!(a.model.visible().len(), 0);
        press(&mut a, "<Esc>");
        assert_eq!(a.model.text_filter, "print", "Esc restores what was there");
        assert_eq!(a.model.visible().len(), 1);
        assert_eq!(a.cursor, 0, "the cursor is brought back into range");
    }

    #[test]
    fn w_asks_first_and_y_sends_through_the_helper_with_the_subnet_and_the_mac() {
        let mut f = crate::testutil::managed_app("wake1");
        f.app.cursor = f.app.model.visible().iter().position(|d| d.mac.to_string() == "aa:bb:cc:00:00:01").unwrap();
        crate::testutil::press(&mut f.app, "w");
        let s = crate::testutil::screen_text(&f.app);
        assert!(s.contains("Wake printer?") && s.contains("aa:bb:cc:00:00:01") && s.contains("subnet 1") && s.contains("cannot tell whether the device wakes"), "{s}");
        assert!(f.kea.calls().iter().all(|c| !c.starts_with("wake")), "asking sends nothing");
        crate::testutil::press(&mut f.app, "y");
        assert_eq!(f.kea.calls().last().map(String::as_str), Some("wake 1 aa:bb:cc:00:00:01"));
        assert!(matches!(f.app.mode, Mode::Normal));
        assert!(f.app.status.contains("wake-up packet sent to printer") && f.app.status.contains("press r"), "{}", f.app.status);
    }

    #[test]
    fn esc_cancels_the_wake_and_the_detail_popup_has_the_key_too() {
        let mut f = crate::testutil::managed_app("wake2");
        crate::testutil::press(&mut f.app, "w<Esc>");
        assert!(matches!(f.app.mode, Mode::Normal) && f.kea.calls().iter().all(|c| !c.starts_with("wake")));
        crate::testutil::press(&mut f.app, "<Enter>w");
        assert!(matches!(f.app.mode, Mode::Wake), "from the detail popup");
        crate::testutil::press(&mut f.app, "n");
        assert!(matches!(f.app.mode, Mode::Normal));
    }

    #[test]
    fn a_refusal_from_the_helper_is_said_in_its_words() {
        let mut f = crate::testutil::managed_app("wake3");
        f.kea.fail_wake();
        crate::testutil::press(&mut f.app, "wy");
        assert!(f.app.status.starts_with("not sent: ") && f.app.status.contains("no interface to send on"), "{}", f.app.status);
    }

    #[test]
    fn a_device_outside_every_kea_subnet_and_a_missing_helper_say_why() {
        let mut f = crate::testutil::managed_app("wake4");
        f.app.model.devices[0].subnet_id = None;
        f.app.cursor = 0;
        let first = f.app.selected().unwrap().mac;
        assert_eq!(first, f.app.model.devices[0].mac);
        crate::testutil::press(&mut f.app, "w");
        assert!(matches!(f.app.mode, Mode::Normal) && f.app.status.contains("not in one of Kea's subnets"), "{}", f.app.status);
        let mut ro = crate::testutil::managed_app("wake5");
        ro.app.can_write = false;
        crate::testutil::press(&mut ro.app, "w");
        assert!(matches!(ro.app.mode, Mode::Normal) && ro.app.status.contains("read-only"), "{}", ro.app.status);
    }

    #[test]
    fn tab_cycles_the_subnet_filter_through_the_subnets_and_back_to_all() {
        let mut a = app("tab", false);
        assert_eq!(a.model.subnet_filter, None);
        press(&mut a, "<Tab>");
        assert_eq!(a.model.subnet_filter, Some(1));
        assert_eq!(a.model.visible().len(), 2);
        press(&mut a, "<Tab>");
        assert_eq!(a.model.subnet_filter, Some(2));
        assert_eq!(a.model.visible().len(), 1);
        press(&mut a, "<Tab>");
        assert_eq!(a.model.subnet_filter, None);
    }

    #[test]
    fn enter_opens_the_detail_and_esc_closes_it() {
        let mut a = app("detail", false);
        press(&mut a, "j<Enter>");
        assert!(matches!(a.mode, Mode::Detail));
        press(&mut a, "<Esc>");
        assert!(matches!(a.mode, Mode::Normal));
        a.model.text_filter = "zzz".into();
        press(&mut a, "<Enter>");
        assert!(matches!(a.mode, Mode::Normal), "nothing selected, nothing to show");
    }

    #[test]
    fn t_opens_the_tidy_list_and_question_mark_the_help() {
        let mut a = app("overlays", false);
        press(&mut a, "t");
        assert!(matches!(a.mode, Mode::Tidy));
        press(&mut a, "q");
        assert!(matches!(a.mode, Mode::Normal) && !a.quit, "q closes an overlay and does not quit");
        press(&mut a, "?");
        assert!(matches!(a.mode, Mode::Help));
        press(&mut a, "<Esc>");
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn q_and_ctrl_c_quit() {
        let mut a = app("quit", false);
        press(&mut a, "q");
        assert!(a.quit);
        let mut b = app("quit2", false);
        press(&mut b, "<C-c>");
        assert!(b.quit);
    }

    #[test]
    fn r_asks_for_a_reload_once() {
        let mut a = app("reload", false);
        assert!(!a.take_reload());
        press(&mut a, "r");
        assert!(a.take_reload());
        assert!(!a.take_reload());
    }

    #[test]
    fn change_keys_without_the_helper_say_why_and_change_nothing() {
        let mut a = app("readonly", false);
        for k in ["a", "p", "e", "d"] {
            a.status.clear();
            press(&mut a, k);
            assert!(a.status.contains("read-only") && a.status.contains("helper"), "{k}: {}", a.status);
            assert!(matches!(a.mode, Mode::Normal));
        }
    }

    #[test]
    fn finishing_a_reload_does_not_overwrite_the_result_of_a_job() {
        let mut a = app("reload-status", false);
        press(&mut a, "r");
        assert!(a.take_reload());
        let (_, fresh) = sample_parts("reload-status-fresh");
        a.finish_reload(fresh);
        assert_eq!(a.status, "read everything again", "after r the person is told it was read");
        a.status = "added tv (192.0.2.2)".into();
        let (_, fresh) = sample_parts("reload-status-fresh2");
        a.finish_reload(fresh);
        assert_eq!(a.status, "added tv (192.0.2.2)", "the result of a change stays on the screen");
    }

    #[test]
    fn replace_model_keeps_the_filters_and_clamps_the_cursor() {
        let mut a = app("replace", false);
        press(&mut a, "G<Tab>");
        a.model.text_filter = "print".into();
        let (_, fresh) = sample_parts("replace-fresh");
        a.replace_model(fresh);
        assert_eq!((a.model.subnet_filter, a.model.text_filter.as_str()), (Some(1), "print"));
        assert!(a.cursor < a.model.visible().len().max(1));
    }
}
