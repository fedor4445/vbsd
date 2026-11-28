//! The state of the screen and what each key does. No drawing, no I/O except through the helper,
//! and the slow part (a change) runs from [`App::step`], so the screen can say "working" first.

use crate::dnsconf::{self, DnsConf};
use crate::edit::{self, Field, FormSpec, Item, Kind, Section, SECTIONS};
use crate::input::TextField;
use crate::model::{self, Model};
use crate::transport::Helper;
use crate::warnings::warnings;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// A form being filled in.
#[derive(Debug, Clone)]
pub struct Form {
    pub kind: Kind,
    pub spec: FormSpec,
    pub inputs: Vec<TextField>,
    pub focus: usize,
    /// What was wrong with the last answers.
    pub error: Option<String>,
}

impl Form {
    fn new(kind: Kind, spec: FormSpec) -> Self {
        let inputs = spec.fields.iter().map(|f| TextField::new(&f.value)).collect();
        Form { kind, spec, inputs, focus: 0, error: None }
    }

    #[must_use]
    pub fn values(&self) -> Vec<String> {
        self.inputs.iter().map(|i| i.text().to_string()).collect()
    }

    fn field(&self) -> Option<&Field> {
        self.spec.fields.get(self.focus)
    }

    fn cycle(&mut self, step: isize) {
        let Some(choices) = self.field().and_then(|f| f.choices.clone()) else { return };
        let cur = self.inputs.get(self.focus).map_or("", TextField::text).to_string();
        let at = choices.iter().position(|c| *c == cur).unwrap_or(0);
        let len = isize::try_from(choices.len()).unwrap_or(1).max(1);
        let next = (isize::try_from(at).unwrap_or(0) + step).rem_euclid(len);
        if let (Some(word), Some(slot)) = (choices.get(usize::try_from(next).unwrap_or(0)), self.inputs.get_mut(self.focus)) {
            *slot = TextField::new(word);
        }
    }
}

/// A change waiting for a yes.
#[derive(Debug, Clone)]
pub struct Preview {
    pub conf: DnsConf,
    /// The new file's text.
    pub text: String,
    /// `+`/`-` lines against the file as it is now.
    pub diff: Vec<String>,
    pub warnings: Vec<String>,
    pub scroll: usize,
    /// What the change does, in a few words ("Remove nas.home.example").
    pub what: String,
}

#[derive(Debug, Clone)]
pub enum Mode {
    Browse,
    Form(Form),
    Preview(Preview),
    /// A job is about to run (or running): the screen says so.
    Working(String),
    /// A sentence the person must acknowledge.
    Message(String),
    Help,
    /// Put the newest backup back?
    ConfirmUndo,
}

enum Job {
    Apply(DnsConf),
    Undo,
    Flush,
    Reload,
}

pub struct App {
    pub model: Model,
    pub helper: Box<dyn Helper>,
    pub section: Section,
    pub selected: [usize; 5],
    pub mode: Mode,
    pub quit: bool,
    /// A short line under the list (what the last action did).
    pub note: Option<String>,
    /// Where the settings are: "this router", a host name, or a jail.
    pub place: String,
    job: Option<Job>,
}

fn section_index(s: Section) -> usize {
    SECTIONS.iter().position(|x| *x == s).unwrap_or(0)
}

impl App {
    #[must_use]
    pub fn new(model: Model, helper: Box<dyn Helper>) -> Self {
        App { model, helper, section: Section::Overview, selected: [0; 5], mode: Mode::Browse, quit: false, note: None, place: "this router".to_string(), job: None }
    }

    #[must_use]
    pub fn with_place(mut self, place: &str) -> Self {
        self.place = place.to_string();
        self
    }

    /// Settings can be changed: they were read, and are not hand-edited.
    #[must_use]
    pub fn can_write(&self) -> bool {
        self.model.fatal.is_none() && self.model.conf.is_ok()
    }

    #[must_use]
    pub fn conf(&self) -> Option<&DnsConf> {
        self.model.conf.as_ref().ok()
    }

    #[must_use]
    pub fn rows(&self) -> Vec<(Item, Vec<String>)> {
        self.conf().map(|c| edit::rows(self.section, c)).unwrap_or_default()
    }

    #[must_use]
    pub fn selected_item(&self) -> Option<Item> {
        self.rows().get(self.sel()).map(|r| r.0)
    }

    #[must_use]
    pub fn warnings_now(&self) -> Vec<String> {
        self.conf().map(|c| warnings(c, self.model.system.as_ref().ok(), &self.model.addrs)).unwrap_or_default()
    }

    /// The selected row of the current section.
    #[must_use]
    pub fn sel(&self) -> usize {
        self.selected.get(section_index(self.section)).copied().unwrap_or(0)
    }

    fn set_sel(&mut self, v: usize) {
        if let Some(slot) = self.selected.get_mut(section_index(self.section)) {
            *slot = v;
        }
    }

    fn go(&mut self, to: Section) {
        self.section = to;
        self.note = None;
    }

    fn step_section(&mut self, by: isize) {
        let len = isize::try_from(SECTIONS.len()).unwrap_or(1);
        let at = isize::try_from(section_index(self.section)).unwrap_or(0);
        if let Some(s) = SECTIONS.get(usize::try_from((at + by).rem_euclid(len)).unwrap_or(0)) {
            self.go(*s);
        }
    }

    fn move_sel(&mut self, by: isize) {
        let len = self.rows().len();
        if len == 0 {
            self.set_sel(0);
            return;
        }
        let next = isize::try_from(self.sel()).unwrap_or(0) + by;
        self.set_sel(usize::try_from(next.clamp(0, isize::try_from(len - 1).unwrap_or(0))).unwrap_or(0));
    }

    pub fn key(&mut self, key: KeyEvent) {
        match &self.mode {
            Mode::Browse => self.key_browse(key),
            Mode::Form(_) => self.key_form(key),
            Mode::Preview(_) => self.key_preview(key),
            Mode::Message(_) | Mode::Help => {
                self.mode = Mode::Browse;
            }
            Mode::ConfirmUndo => match key.code {
                KeyCode::Char('y') => {
                    self.mode = Mode::Working("Putting the previous settings back".to_string());
                    self.job = Some(Job::Undo);
                }
                _ => self.mode = Mode::Browse,
            },
            Mode::Working(_) => {}
        }
    }

    fn open_form(&mut self, kind: Kind) {
        if !self.can_write() {
            self.note = Some(self.read_only_reason());
            return;
        }
        let conf = self.conf().cloned().unwrap_or_default();
        let spec = edit::spec(kind, &conf, &self.model.addrs);
        self.mode = Mode::Form(Form::new(kind, spec));
    }

    fn read_only_reason(&self) -> String {
        match (&self.model.fatal, &self.model.conf) {
            (Some(e), _) | (None, Err(e)) => format!("read-only: {e}"),
            _ => "read-only".to_string(),
        }
    }

    fn key_browse(&mut self, key: KeyEvent) {
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Tab => self.step_section(1),
            KeyCode::BackTab => self.step_section(-1),
            KeyCode::Char(c @ '1'..='5') => {
                if let Some(s) = SECTIONS.get(usize::from(c as u8 - b'1')) {
                    self.go(*s);
                }
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_sel(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_sel(-1),
            KeyCode::Char('g') => self.set_sel(0),
            KeyCode::Char('G') => self.set_sel(self.rows().len().saturating_sub(1)),
            KeyCode::Char('r') if !shift => self.start(Job::Reload, "Reading the router again"),
            KeyCode::Char('f') if self.section == Section::Overview => self.start(Job::Flush, "Emptying the cache"),
            KeyCode::Char('u') => {
                if self.can_write() {
                    self.mode = Mode::ConfirmUndo;
                } else {
                    self.note = Some(self.read_only_reason());
                }
            }
            KeyCode::Char('a') => match self.section {
                Section::Names => self.open_form(Kind::Host(None)),
                Section::Upstreams => self.open_form(Kind::Upstream(None)),
                Section::Blocked => self.open_form(Kind::Block(None)),
                Section::Access => self.open_form(Kind::Access(None)),
                Section::Overview => {}
            },
            KeyCode::Char('c') if self.section == Section::Names => self.open_form(Kind::Cname(None)),
            KeyCode::Char('z') if self.section == Section::Names => self.open_form(Kind::Zone(None)),
            KeyCode::Char('l') if self.section == Section::Access => self.open_form(Kind::Listen(None)),
            KeyCode::Char('p') if self.section == Section::Access => self.open_form(Kind::Port),
            KeyCode::Char('e') | KeyCode::Enter => {
                if let (Some(item), Some(conf)) = (self.selected_item(), self.conf().cloned()) {
                    self.open_form(edit::kind_of(item, &conf));
                }
            }
            KeyCode::Char('d') => self.delete_selected(),
            _ => {}
        }
    }

    fn start(&mut self, job: Job, what: &str) {
        self.mode = Mode::Working(what.to_string());
        self.job = Some(job);
    }

    fn delete_selected(&mut self) {
        if !self.can_write() {
            self.note = Some(self.read_only_reason());
            return;
        }
        let (Some(item), Some(conf)) = (self.selected_item(), self.conf().cloned()) else { return };
        let label = self.rows().get(self.sel()).map(|r| r.1.join(" ")).unwrap_or_default();
        self.preview(edit::remove(item, &conf), format!("Remove {label}"));
    }

    fn preview(&mut self, conf: DnsConf, what: String) {
        match dnsconf::render(&conf) {
            Ok(text) => {
                let diff = edit::diff(&self.model.raw, &text);
                let warnings = warnings(&conf, self.model.system.as_ref().ok(), &self.model.addrs);
                self.mode = Mode::Preview(Preview { conf, text, diff, warnings, scroll: 0, what });
            }
            Err(e) => self.mode = Mode::Message(format!("Nothing was changed: {e}")),
        }
    }

    fn key_form(&mut self, key: KeyEvent) {
        let Mode::Form(form) = &mut self.mode else { return };
        let last = form.spec.fields.len().saturating_sub(1);
        let on_choice = form.field().is_some_and(|f| f.choices.is_some());
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Browse;
                return;
            }
            KeyCode::Tab | KeyCode::Down => form.focus = (form.focus + 1).min(last),
            KeyCode::BackTab | KeyCode::Up => form.focus = form.focus.saturating_sub(1),
            KeyCode::Left if on_choice => form.cycle(-1),
            KeyCode::Right | KeyCode::Char(' ') if on_choice => form.cycle(1),
            KeyCode::Enter if form.focus < last => form.focus += 1,
            KeyCode::Enter => {
                let (kind, values) = (form.kind, form.values());
                let conf = self.conf().cloned().unwrap_or_default();
                match edit::build(kind, &values, &conf) {
                    Ok(new) => {
                        let what = match &self.mode {
                            Mode::Form(f) => f.spec.title.clone(),
                            _ => String::new(),
                        };
                        self.preview(new, what);
                    }
                    Err(e) => {
                        if let Mode::Form(f) = &mut self.mode {
                            f.error = Some(e);
                        }
                    }
                }
                return;
            }
            _ => {
                if !on_choice {
                    if let Some(input) = form.inputs.get_mut(form.focus) {
                        input.key(key);
                    }
                }
            }
        }
        if let Mode::Form(f) = &mut self.mode {
            f.error = None;
        }
    }

    fn key_preview(&mut self, key: KeyEvent) {
        let Mode::Preview(p) = &mut self.mode else { return };
        match key.code {
            KeyCode::Char('y') | KeyCode::Enter => {
                let conf = p.conf.clone();
                self.start(Job::Apply(conf), "Checking, saving and reloading the resolver");
            }
            KeyCode::Char('j') | KeyCode::Down => p.scroll = p.scroll.saturating_add(1),
            KeyCode::Char('k') | KeyCode::Up => p.scroll = p.scroll.saturating_sub(1),
            _ => self.mode = Mode::Browse,
        }
    }

    /// Run the job the last key asked for, if any. The caller draws first, so the "working" line is
    /// on screen while it runs.
    pub fn step(&mut self) {
        let Some(job) = self.job.take() else { return };
        let message = match job {
            Job::Apply(conf) => match dnsconf::render(&conf) {
                Ok(_) => match serde_json::to_string(&conf) {
                    Ok(json) => match self.helper.apply(&self.model.sha, &json) {
                        Ok(_) => {
                            self.reload();
                            "Saved. The resolver took the change and answers.".to_string()
                        }
                        Err(e) => {
                            self.reload();
                            format!("Not saved: {e}")
                        }
                    },
                    Err(e) => format!("Not saved: {e}"),
                },
                Err(e) => format!("Not saved: {e}"),
            },
            Job::Undo => match self.helper.restore() {
                Ok(()) => {
                    self.reload();
                    "The previous settings are back and the resolver answers.".to_string()
                }
                Err(e) => format!("Nothing was put back: {e}"),
            },
            Job::Flush => match self.helper.flush() {
                Ok(()) => {
                    self.reload();
                    "The cache is empty.".to_string()
                }
                Err(e) => format!("The cache was not emptied: {e}"),
            },
            Job::Reload => {
                self.reload();
                self.note = Some("Read again.".to_string());
                self.mode = Mode::Browse;
                return;
            }
        };
        self.mode = Mode::Message(message);
    }

    pub fn reload(&mut self) {
        self.model = model::load(self.helper.as_ref());
        let total = self.rows().len();
        self.set_sel(self.sel().min(total.saturating_sub(1)));
    }

    /// Is a job waiting to run (the caller should draw, then call [`App::step`])?
    #[must_use]
    pub fn job_pending(&self) -> bool {
        self.job.is_some()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dnsconf::{render, Record};
    use crate::testutil::FakeExec;
    use crate::transport::HelperClient;
    use crossterm::event::KeyEvent;

    fn k(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }

    fn code(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn type_text(app: &mut App, text: &str) {
        for ch in text.chars() {
            app.key(k(ch));
        }
    }

    pub(crate) fn base() -> DnsConf {
        DnsConf { records: vec![Record::Host { name: "nas.home.example".into(), addr: "192.0.2.5".into(), ptr: false }], blocked: vec!["ads.example".into()], ..DnsConf::default() }
    }

    pub(crate) fn app_with(conf: &DnsConf) -> App {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dnsadmin").unwrap();
        h.exec.answer("show-conf", 0, &render(conf).unwrap(), "");
        h.exec.answer("status", 0, "== status\nversion: 1\n== stats\n", "");
        h.exec.answer("apply", 0, &format!("ok {}\n", "a".repeat(64)), "");
        let m = model::load(&h);
        App::new(m, Box::new(h))
    }

    #[test]
    fn tab_and_numbers_move_between_sections() {
        let mut app = app_with(&base());
        assert_eq!(app.section, Section::Overview);
        app.key(code(KeyCode::Tab));
        assert_eq!(app.section, Section::Names);
        app.key(k('4'));
        assert_eq!(app.section, Section::Blocked);
        app.key(code(KeyCode::BackTab));
        assert_eq!(app.section, Section::Upstreams);
        app.key(k('1'));
        app.key(code(KeyCode::BackTab));
        assert_eq!(app.section, Section::Access, "it wraps");
    }

    #[test]
    fn j_and_k_stay_inside_the_list() {
        let mut conf = base();
        conf.blocked.push("tracker.example".into());
        let mut app = app_with(&conf);
        app.key(k('4'));
        app.key(k('k'));
        assert_eq!(app.sel(), 0);
        app.key(k('j'));
        assert_eq!(app.sel(), 1);
        app.key(k('j'));
        assert_eq!(app.sel(), 1, "it stops at the last row");
        app.key(k('g'));
        assert_eq!(app.sel(), 0);
        app.key(k('G'));
        assert_eq!(app.sel(), 1);
        app.key(k('d'));
        let Mode::Preview(p) = &app.mode else { panic!() };
        assert!(p.what.contains("tracker.example"), "the second row is the one removed: {}", p.what);
    }

    #[test]
    fn adding_a_name_goes_form_then_preview_then_a_saved_message() {
        let mut app = app_with(&base());
        app.key(k('2'));
        app.key(k('a'));
        assert!(matches!(app.mode, Mode::Form(_)));
        type_text(&mut app, "printer.home.example");
        app.key(code(KeyCode::Enter));
        type_text(&mut app, "192.0.2.7");
        app.key(code(KeyCode::Enter));
        app.key(code(KeyCode::Enter));
        let Mode::Preview(p) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(p.diff.iter().any(|l| l.contains("printer.home.example")), "{:?}", p.diff);
        assert!(p.diff.iter().all(|l| l.starts_with('+') || l.starts_with('-')));
        assert!(matches!(p.conf.records[1], Record::Host { ptr: true, .. }), "reverse is the default");
        app.key(k('y'));
        assert!(matches!(app.mode, Mode::Working(_)) && app.job_pending());
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.starts_with("Saved")), "{:?}", app.mode);
        app.key(k(' '));
        assert!(matches!(app.mode, Mode::Browse));
    }

    #[test]
    fn a_wrong_answer_keeps_the_form_open_with_the_reason() {
        let mut app = app_with(&base());
        app.key(k('2'));
        app.key(k('a'));
        type_text(&mut app, "bad name");
        app.key(code(KeyCode::Enter));
        type_text(&mut app, "192.0.2.7");
        app.key(code(KeyCode::Enter));
        app.key(code(KeyCode::Enter));
        let Mode::Form(f) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(f.error.as_deref().unwrap().contains("bad name"));
        app.key(code(KeyCode::Esc));
        assert!(matches!(app.mode, Mode::Browse));
        assert!(!app.job_pending());
    }

    #[test]
    fn choice_fields_cycle_with_space_and_arrows_and_do_not_take_text() {
        let mut app = app_with(&base());
        app.key(k('2'));
        app.key(k('a'));
        app.key(code(KeyCode::Tab));
        app.key(code(KeyCode::Tab));
        let Mode::Form(f) = &app.mode else { panic!() };
        assert_eq!(f.inputs[2].text(), "yes");
        app.key(k(' '));
        let Mode::Form(f) = &app.mode else { panic!() };
        assert_eq!(f.inputs[2].text(), "no");
        app.key(k('x'));
        app.key(code(KeyCode::Left));
        let Mode::Form(f) = &app.mode else { panic!() };
        assert_eq!(f.inputs[2].text(), "yes", "typing did not change a choice; left went back");
    }

    #[test]
    fn deleting_asks_with_a_preview_and_n_changes_nothing() {
        let mut app = app_with(&base());
        app.key(k('4'));
        app.key(k('d'));
        let Mode::Preview(p) = &app.mode else { panic!() };
        assert!(p.what.contains("ads.example"));
        assert!(p.diff.iter().any(|l| l.starts_with("- ") && l.contains("ads.example")), "{:?}", p.diff);
        app.key(k('n'));
        assert!(matches!(app.mode, Mode::Browse) && !app.job_pending());
    }

    #[test]
    fn a_hand_edited_file_makes_everything_read_only_with_the_reason() {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dnsadmin").unwrap();
        h.exec.answer("show-conf", 0, "server:\n\tprefetch: yes\n", "");
        let mut app = App::new(model::load(&h), Box::new(h));
        assert!(!app.can_write());
        app.key(k('2'));
        app.key(k('a'));
        assert!(matches!(app.mode, Mode::Browse));
        assert!(app.note.as_deref().unwrap().contains("read-only") && app.note.as_deref().unwrap().contains("did not write"));
        app.key(k('u'));
        assert!(matches!(app.mode, Mode::Browse));
    }

    #[test]
    fn undo_asks_first() {
        let mut app = app_with(&base());
        app.key(k('u'));
        assert!(matches!(app.mode, Mode::ConfirmUndo));
        app.key(k('n'));
        assert!(matches!(app.mode, Mode::Browse) && !app.job_pending());
        app.key(k('u'));
        app.key(k('y'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.contains("previous settings")));
    }

    #[test]
    fn a_failed_change_shows_the_reason_and_reads_the_router_again() {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dnsadmin").unwrap();
        h.exec.answer("show-conf", 0, &render(&base()).unwrap(), "");
        h.exec.answer("apply", 1, "", "vbsd-dns-admin: the resolver's own check refused the new settings, so nothing was changed: boom\n");
        let mut app = App::new(model::load(&h), Box::new(h));
        app.key(k('4'));
        app.key(k('d'));
        app.key(k('y'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.starts_with("Not saved") && m.contains("boom")), "{:?}", app.mode);
    }

    #[test]
    fn flush_only_on_the_overview_and_reload_reads_again() {
        let mut app = app_with(&base());
        app.key(k('2'));
        app.key(k('f'));
        assert!(matches!(app.mode, Mode::Browse), "f means nothing outside the overview");
        app.key(k('1'));
        app.key(k('f'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.contains("cache is empty")));
        app.key(k(' '));
        app.key(k('r'));
        app.step();
        assert!(matches!(app.mode, Mode::Browse));
        assert_eq!(app.note.as_deref(), Some("Read again."));
    }

    #[test]
    fn q_quits_and_the_help_closes_on_any_key() {
        let mut app = app_with(&base());
        app.key(k('?'));
        assert!(matches!(app.mode, Mode::Help));
        app.key(k('x'));
        assert!(matches!(app.mode, Mode::Browse) && !app.quit);
        app.key(k('q'));
        assert!(app.quit);
    }
}
