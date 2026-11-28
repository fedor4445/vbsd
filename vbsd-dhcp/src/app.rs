//! The state of the screen and what each key does. No drawing, no I/O except through the helper,
//! and the slow part (a change) runs from [`App::step`], so the screen can say "working" first.

use crate::edit::{self, FormSpec, Kind, Section, SECTIONS};
use crate::input::TextField;
use crate::model::{self, Model};
use crate::setup::{self, SetupState};
use crate::subnets::{self, Subnet4};
use crate::textdiff::diff;
use crate::transport::Helper;
use crate::{span, warnings};
use crossterm::event::{KeyCode, KeyEvent};
use std::path::Path;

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
}

/// What a confirmed preview will do.
#[derive(Debug, Clone)]
pub enum Pending {
    Subnets(Vec<Subnet4>),
    Interfaces(Vec<String>),
    Setup,
    Eject,
}

/// A change waiting for a yes.
#[derive(Debug, Clone)]
pub struct Preview {
    pub pending: Pending,
    /// `+`/`-` lines against the file as it is now.
    pub diff: Vec<String>,
    pub warnings: Vec<String>,
    /// Things to know before saying yes.
    pub notes: Vec<String>,
    pub scroll: usize,
    /// What the change does, in a few words.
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
    /// Put the previous version back? (`true`: the subnet file, `false`: the main config)
    ConfirmUndo(bool),
}

enum Job {
    Apply(Pending),
    Undo(bool),
    Reload,
}

pub struct App {
    pub model: Model,
    pub helper: Box<dyn Helper>,
    pub section: Section,
    pub selected: [usize; 3],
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
        App { model, helper, section: Section::Overview, selected: [0; 3], mode: Mode::Browse, quit: false, note: None, place: "this router".to_string(), job: None }
    }

    #[must_use]
    pub fn with_place(mut self, place: &str) -> Self {
        self.place = place.to_string();
        self
    }

    /// The subnets, when they were read.
    #[must_use]
    pub fn subnets(&self) -> &[Subnet4] {
        self.model.subnets.as_deref().unwrap_or(&[])
    }

    /// Subnets can be changed: the setup is done.
    #[must_use]
    pub fn can_edit_subnets(&self) -> bool {
        self.model.fatal.is_none() && self.model.setup == SetupState::Done && self.model.subnets.is_ok()
    }

    /// The interface list can be changed: the main config was read and has one.
    #[must_use]
    pub fn can_edit_interfaces(&self) -> bool {
        self.model.fatal.is_none() && crate::model::read_interfaces(&self.model.main).is_some()
    }

    /// How many rows the current section lists.
    #[must_use]
    pub fn rows(&self) -> usize {
        match self.section {
            Section::Overview => 0,
            Section::Subnets => self.subnets().len(),
            Section::Listening => self.model.interfaces.len(),
        }
    }

    #[must_use]
    pub fn sel(&self) -> usize {
        self.selected.get(section_index(self.section)).copied().unwrap_or(0)
    }

    fn set_sel(&mut self, v: usize) {
        if let Some(slot) = self.selected.get_mut(section_index(self.section)) {
            *slot = v;
        }
    }

    #[must_use]
    pub fn warnings_now(&self) -> Vec<String> {
        warnings::warnings(&self.model)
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
        let len = self.rows();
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
            Mode::Message(_) | Mode::Help => self.mode = Mode::Browse,
            Mode::ConfirmUndo(subnets) => {
                let subnets = *subnets;
                match key.code {
                    KeyCode::Char('y') => self.start(Job::Undo(subnets), "Putting the previous version back"),
                    _ => self.mode = Mode::Browse,
                }
            }
            Mode::Working(_) => {}
        }
    }

    fn why_not_subnets(&self) -> String {
        if let Some(e) = &self.model.fatal {
            return format!("read-only: {e}");
        }
        match &self.model.setup {
            SetupState::Needed => "the subnets are not set up for vbsd-dhcp yet: press S first".to_string(),
            SetupState::Unsupported(w) => format!("read-only: {w}"),
            SetupState::Done => self.model.subnets.as_ref().err().map_or("read-only".to_string(), |e| format!("read-only: {e}")),
        }
    }

    fn open_subnet_form(&mut self, at: Option<usize>) {
        if !self.can_edit_subnets() {
            self.note = Some(self.why_not_subnets());
            return;
        }
        let spec = edit::spec(Kind::Subnet(at), self.subnets(), &self.model.addrs, &self.model.interfaces);
        self.mode = Mode::Form(Form::new(Kind::Subnet(at), spec));
    }

    fn open_interface_form(&mut self) {
        if !self.can_edit_interfaces() {
            self.note = Some(self.model.fatal.as_ref().map_or_else(|| "the Kea config has no interfaces list to edit".to_string(), |e| format!("read-only: {e}")));
            return;
        }
        let spec = edit::spec(Kind::Interface, self.subnets(), &self.model.addrs, &self.model.interfaces);
        self.mode = Mode::Form(Form::new(Kind::Interface, spec));
    }

    fn key_browse(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Tab => self.step_section(1),
            KeyCode::BackTab => self.step_section(-1),
            KeyCode::Char(c @ '1'..='3') => {
                if let Some(s) = SECTIONS.get(usize::from(c as u8 - b'1')) {
                    self.go(*s);
                }
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_sel(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_sel(-1),
            KeyCode::Char('g') => self.set_sel(0),
            KeyCode::Char('G') => self.set_sel(self.rows().saturating_sub(1)),
            KeyCode::Char('r') => self.start(Job::Reload, "Reading the router again"),
            KeyCode::Char('S') => self.preview_setup(),
            KeyCode::Char('E') => self.preview_eject(),
            KeyCode::Char('u') => match self.section {
                Section::Subnets if self.can_edit_subnets() => self.mode = Mode::ConfirmUndo(true),
                Section::Subnets => self.note = Some(self.why_not_subnets()),
                _ if self.model.fatal.is_none() => self.mode = Mode::ConfirmUndo(false),
                _ => self.note = self.model.fatal.clone(),
            },
            KeyCode::Char('a') => match self.section {
                Section::Subnets => self.open_subnet_form(None),
                Section::Listening => self.open_interface_form(),
                Section::Overview => {}
            },
            KeyCode::Char('e') | KeyCode::Enter if self.section == Section::Subnets && self.rows() > 0 => self.open_subnet_form(Some(self.sel())),
            KeyCode::Char('d') => self.preview_delete(),
            _ => {}
        }
    }

    fn start(&mut self, job: Job, what: &str) {
        self.mode = Mode::Working(what.to_string());
        self.job = Some(job);
    }

    fn preview_delete(&mut self) {
        match self.section {
            Section::Subnets => {
                if !self.can_edit_subnets() {
                    self.note = Some(self.why_not_subnets());
                    return;
                }
                let i = self.sel();
                let Some(gone) = self.subnets().get(i).cloned() else { return };
                let mut left = self.subnets().to_vec();
                left.remove(i);
                let mut p = self.preview_subnets(left, format!("Remove subnet {} ({})", gone.id, gone.subnet));
                if let Some(p) = &mut p {
                    p.notes.push("Reservations of this subnet are not deleted: they stay in their file, unused.".to_string());
                }
                self.show(p);
            }
            Section::Listening => {
                if !self.can_edit_interfaces() {
                    self.note = Some("read-only".to_string());
                    return;
                }
                let i = self.sel();
                let Some(name) = self.model.interfaces.get(i).cloned() else { return };
                let mut left = self.model.interfaces.clone();
                left.remove(i);
                let p = self.preview_interfaces(left, format!("Stop listening on {name}"));
                self.show(p);
            }
            Section::Overview => {}
        }
    }

    /// Show a preview, unless the change would not change anything.
    fn enter(&mut self, p: Preview) {
        self.mode = if p.diff.is_empty() { Mode::Message("Nothing to change: it is already like that.".to_string()) } else { Mode::Preview(p) };
    }

    fn show(&mut self, p: Option<Preview>) {
        match p {
            Some(p) => self.enter(p),
            None => self.mode = Mode::Message("Nothing was changed: that change could not be prepared.".to_string()),
        }
    }

    fn preview_subnets(&mut self, new: Vec<Subnet4>, what: String) -> Option<Preview> {
        let problems = subnets::problems(&new);
        if !problems.is_empty() {
            self.mode = Mode::Message(format!("Nothing was changed: {}", problems.join("; ")));
            return None;
        }
        let text = subnets::render(&new);
        let mut m = self.model.clone();
        m.subnets = Ok(new.clone());
        Some(Preview { diff: diff(&self.model.subnets_text, &text), warnings: warnings::warnings(&m), notes: Vec::new(), pending: Pending::Subnets(new), scroll: 0, what })
    }

    fn preview_interfaces(&mut self, names: Vec<String>, what: String) -> Option<Preview> {
        let at = span::find(&self.model.main, &["Dhcp4", "interfaces-config", "interfaces"]).ok()?;
        let text = span::replace(&self.model.main, at, &span::interface_list(&names));
        let mut m = self.model.clone();
        m.interfaces.clone_from(&names);
        Some(Preview { diff: diff(&self.model.main, &text), warnings: warnings::warnings(&m), notes: Vec::new(), pending: Pending::Interfaces(names), scroll: 0, what })
    }

    fn preview_setup(&mut self) {
        match &self.model.setup {
            SetupState::Needed => {}
            SetupState::Done => {
                self.note = Some("The subnets are already set up. Press E to put them back inline.".to_string());
                return;
            }
            SetupState::Unsupported(w) => {
                self.note = Some(format!("cannot set up: {w}"));
                return;
            }
        }
        match setup::plan(&self.model.main, &self.model.dir) {
            Ok(plan) => {
                let count = self.subnets().len();
                let notes = vec![
                    format!("The {count} subnet(s) move into {} (a file vbsd-dhcp owns); the config keeps one include line in their place.", setup::file_path(&self.model.dir).display()),
                    "Comments written inside the subnet list are lost (they are not data); everything outside it stays byte for byte. A backup is kept.".to_string(),
                    "Reservations (inline, or vbsd-devices' files) move with their subnet and are not changed.".to_string(),
                ];
                self.mode = Mode::Preview(Preview { diff: diff(&self.model.main, &plan.new_main), warnings: Vec::new(), notes, pending: Pending::Setup, scroll: 0, what: "Set up vbsd-dhcp".to_string() });
            }
            Err(e) => self.mode = Mode::Message(format!("Nothing was changed: {e}")),
        }
    }

    fn preview_eject(&mut self) {
        if self.model.setup != SetupState::Done {
            self.note = Some("Nothing to eject: the subnets are not set up for vbsd-dhcp.".to_string());
            return;
        }
        let text = self.model.subnets_text.clone();
        let read = move |_: &Path| Ok(text.clone());
        match setup::revert_plan(&self.model.main, &read, &self.model.dir) {
            Ok(new_main) => {
                let notes = vec!["The subnets go back inline in your Kea config and the include line goes away; subnets.json stays on disk, unused. After this you can uninstall vbsd-dhcp and Kea keeps working as it is.".to_string()];
                self.mode = Mode::Preview(Preview { diff: diff(&self.model.main, &new_main), warnings: Vec::new(), notes, pending: Pending::Eject, scroll: 0, what: "Eject: put the subnets back in the Kea config".to_string() });
            }
            Err(e) => self.mode = Mode::Message(format!("Nothing was changed: {e}")),
        }
    }

    fn key_form(&mut self, key: KeyEvent) {
        let Mode::Form(form) = &mut self.mode else { return };
        let last = form.spec.fields.len().saturating_sub(1);
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Browse;
                return;
            }
            KeyCode::Tab | KeyCode::Down => form.focus = (form.focus + 1).min(last),
            KeyCode::BackTab | KeyCode::Up => form.focus = form.focus.saturating_sub(1),
            KeyCode::Enter if form.focus < last => form.focus += 1,
            KeyCode::Enter => {
                let (kind, values) = (form.kind, form.values());
                let result = self.build(kind, &values);
                match result {
                    Ok(p) => self.enter(p),
                    Err(e) => {
                        if let Mode::Form(f) = &mut self.mode {
                            f.error = Some(e);
                        }
                    }
                }
                return;
            }
            _ => {
                if let Some(input) = form.inputs.get_mut(form.focus) {
                    input.key(key);
                }
            }
        }
        if let Mode::Form(f) = &mut self.mode {
            f.error = None;
        }
    }

    fn build(&mut self, kind: Kind, values: &[String]) -> Result<Preview, String> {
        match kind {
            Kind::Subnet(at) => {
                let new = edit::build_subnet(at, values, self.subnets())?;
                let what = match at {
                    Some(_) => "Change a subnet".to_string(),
                    None => "Add a subnet".to_string(),
                };
                let saved = std::mem::replace(&mut self.mode, Mode::Browse);
                let p = self.preview_subnets(new, what);
                self.mode = saved;
                p.ok_or_else(|| "that change could not be prepared".to_string())
            }
            Kind::Interface => {
                let names = edit::add_interface(values.first().map_or("", String::as_str), &self.model.interfaces)?;
                self.preview_interfaces(names, "Listen on an interface".to_string()).ok_or_else(|| "that change could not be prepared".to_string())
            }
        }
    }

    fn key_preview(&mut self, key: KeyEvent) {
        let Mode::Preview(p) = &mut self.mode else { return };
        match key.code {
            KeyCode::Char('y') | KeyCode::Enter => {
                let pending = p.pending.clone();
                self.start(Job::Apply(pending), "Checking, saving and reloading Kea");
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
            Job::Apply(p) => {
                let (res, done) = match p {
                    Pending::Subnets(list) => {
                        let reqs: Vec<_> = list.iter().map(Subnet4::req).collect();
                        (serde_json::to_string(&reqs).map_err(|e| e.to_string()).and_then(|j| self.helper.subnets_apply(&self.model.subnets_sha, &j)), "Saved. Kea took the change and is serving the new subnets.")
                    }
                    Pending::Interfaces(names) => (
                        serde_json::to_string(&names).map_err(|e| e.to_string()).and_then(|j| self.helper.interfaces_apply(&self.model.main_sha, &j)),
                        "Saved. Kea took the new list of interfaces. (An interface that was created after Kea started is only seen after a restart of Kea.)",
                    ),
                    Pending::Setup => (self.helper.setup_apply(&self.model.main_sha), "Done. vbsd-dhcp now manages the subnets; a backup of the old config is kept."),
                    Pending::Eject => (self.helper.setup_revert(&self.model.main_sha), "Done. The subnets are back in your Kea config; you can uninstall vbsd-dhcp."),
                };
                self.reload();
                match res {
                    Ok(d) if !d.kea_was_running => "Saved. Kea is not running, so nothing was loaded; the change takes effect when you start Kea.".to_string(),
                    Ok(_) => done.to_string(),
                    Err(e) => format!("Not saved: {e}"),
                }
            }
            Job::Undo(subnets) => {
                let res = if subnets { self.helper.subnets_restore() } else { self.helper.setup_restore() };
                self.reload();
                match res {
                    Ok(()) => "The previous version is back and Kea took it.".to_string(),
                    Err(e) => format!("Nothing was put back: {e}"),
                }
            }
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
        // The clock is read again each time: leases that ran out since the program started must not count.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.model = model::load(self.helper.as_ref(), now);
        let total = self.rows();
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
    use crate::kea_blocks::{render, KeaFile};
    use crate::testutil::FakeExec;
    use crate::transport::HelperClient;
    use crossterm::event::KeyModifiers;

    pub(crate) const MAIN_DONE: &str = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ \"em0\" ] }, \"subnet4\": <?include \"/usr/local/etc/kea/subnets.json\"?> } }";
    pub(crate) const MAIN_INLINE: &str = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ \"em0\" ] }, \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"pools\": [ { \"pool\": \"192.0.2.100 - 192.0.2.199\" } ], \"option-data\": [ { \"name\": \"routers\", \"data\": \"192.0.2.1\" }, { \"name\": \"domain-name-servers\", \"data\": \"192.0.2.1\" } ] } ] } }";
    pub(crate) const IFCONFIG: &str = "em0: flags=1\n\tinet 192.0.2.1 netmask 0xffffff00\nem1: flags=1\n\tinet 198.51.100.1 netmask 0xffffff00\n";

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

    pub(crate) fn subnet_file() -> String {
        let mut a = Subnet4::new(1, "192.0.2.0/24");
        a.pools.push(subnets::Pool { start: "192.0.2.100".parse().unwrap(), end: "192.0.2.199".parse().unwrap(), extra: serde_json::Map::new() });
        a.routers = vec!["192.0.2.1".parse().unwrap()];
        a.dns = vec!["192.0.2.1".parse().unwrap()];
        subnets::render(&[a])
    }

    pub(crate) fn app_with(main: &str, sub: Option<&str>) -> App {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dhcpadmin").unwrap();
        let mut files = vec![KeaFile { path: "/usr/local/etc/kea/kea-dhcp4.conf".into(), text: main.into() }];
        if let Some(s) = sub {
            files.push(KeaFile { path: "/usr/local/etc/kea/subnets.json".into(), text: s.into() });
        }
        h.exec.answer("show-kea-conf", 0, &render(&files), "");
        h.exec.answer("show-ifconfig", 0, IFCONFIG, "");
        let ok = format!("ok {}\n", "a".repeat(64));
        for verb in ["subnets-apply", "interfaces-apply", "setup-apply", "setup-revert"] {
            h.exec.answer(verb, 0, &ok, "");
        }
        let m = model::load(&h, 0);
        App::new(m, Box::new(h))
    }

    fn done_app() -> App {
        app_with(MAIN_DONE, Some(&subnet_file()))
    }

    #[test]
    fn tab_and_numbers_move_between_sections_and_wrap() {
        let mut app = done_app();
        app.key(code(KeyCode::Tab));
        assert_eq!(app.section, Section::Subnets);
        app.key(k('3'));
        assert_eq!(app.section, Section::Listening);
        app.key(code(KeyCode::Tab));
        assert_eq!(app.section, Section::Overview);
        app.key(code(KeyCode::BackTab));
        assert_eq!(app.section, Section::Listening);
        app.key(k('4'));
        assert_eq!(app.section, Section::Listening, "there is no fourth section");
    }

    #[test]
    fn editing_a_subnet_goes_form_then_preview_then_a_saved_message() {
        let mut app = done_app();
        app.key(k('2'));
        app.key(k('e'));
        let Mode::Form(f) = &app.mode else { panic!("{:?}", app.mode) };
        assert_eq!(f.inputs[2].text(), "192.0.2.1");
        for _ in 0..2 {
            app.key(code(KeyCode::Tab));
        }
        app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        type_text(&mut app, "192.0.2.254");
        for _ in 0..6 {
            app.key(code(KeyCode::Enter));
        }
        let Mode::Preview(p) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(p.diff.iter().any(|l| l.starts_with('+') && l.contains("192.0.2.254")), "{:?}", p.diff);
        assert!(p.diff.iter().any(|l| l.starts_with('-') && l.contains("\"192.0.2.1\"")), "{:?}", p.diff);
        app.key(k('y'));
        assert!(matches!(app.mode, Mode::Working(_)) && app.job_pending());
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.starts_with("Saved")), "{:?}", app.mode);
    }

    #[test]
    fn a_wrong_answer_keeps_the_form_open_with_the_reason() {
        let mut app = done_app();
        app.key(k('2'));
        app.key(k('e'));
        app.key(code(KeyCode::Tab));
        app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        type_text(&mut app, "nonsense");
        for _ in 0..7 {
            app.key(code(KeyCode::Enter));
        }
        let Mode::Form(f) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(f.error.as_deref().unwrap().contains("not a pool"), "{:?}", f.error);
        app.key(code(KeyCode::Esc));
        assert!(matches!(app.mode, Mode::Browse) && !app.job_pending());
    }

    #[test]
    fn adding_a_subnet_is_suggested_from_an_uncovered_interface() {
        let mut app = done_app();
        app.key(k('2'));
        app.key(k('a'));
        let Mode::Form(f) = &app.mode else { panic!() };
        assert_eq!(f.inputs[0].text(), "198.51.100.0/24");
        assert_eq!(f.inputs[1].text(), "198.51.100.100 - 198.51.100.199");
        for _ in 0..8 {
            app.key(code(KeyCode::Enter));
        }
        let Mode::Preview(p) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(p.diff.iter().any(|l| l.contains("198.51.100.0/24")));
        assert!(matches!(&p.pending, Pending::Subnets(l) if l.len() == 2 && l[1].id == 2));
    }

    #[test]
    fn removing_a_subnet_says_the_reservations_stay() {
        let mut app = done_app();
        app.key(k('2'));
        app.key(k('d'));
        let Mode::Preview(p) = &app.mode else { panic!() };
        assert!(p.what.contains("Remove subnet 1") && p.notes.iter().any(|n| n.contains("Reservations")), "{p:?}");
        assert!(p.diff.iter().any(|l| l.starts_with('-') && l.contains("192.0.2.0/24")));
        app.key(k('n'));
        assert!(matches!(app.mode, Mode::Browse) && !app.job_pending());
    }

    #[test]
    fn before_the_setup_the_subnets_are_shown_but_not_editable_and_s_previews_the_setup() {
        let mut app = app_with(MAIN_INLINE, None);
        assert_eq!(app.subnets().len(), 1);
        app.key(k('2'));
        app.key(k('a'));
        assert!(matches!(app.mode, Mode::Browse) && app.note.as_deref().unwrap().contains("press S first"));
        app.key(k('e'));
        assert!(matches!(app.mode, Mode::Browse));
        app.key(k('d'));
        assert!(matches!(app.mode, Mode::Browse));
        app.key(k('E'));
        assert!(app.note.as_deref().unwrap().contains("Nothing to eject"));
        app.key(k('S'));
        let Mode::Preview(p) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(matches!(p.pending, Pending::Setup));
        assert!(p.diff.iter().any(|l| l.starts_with("+ ") && l.contains("<?include")), "{:?}", p.diff);
        assert!(p.notes.iter().any(|n| n.contains("Comments")));
        app.key(k('y'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.starts_with("Done")), "{:?}", app.mode);
    }

    #[test]
    fn eject_previews_putting_the_list_back_and_s_after_the_setup_says_so() {
        let mut app = done_app();
        app.key(k('S'));
        assert!(app.note.as_deref().unwrap().contains("already set up"));
        app.key(k('E'));
        let Mode::Preview(p) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(matches!(p.pending, Pending::Eject));
        assert!(p.diff.iter().any(|l| l.starts_with("- ") && l.contains("subnets.json")) && p.diff.iter().any(|l| l.starts_with("+ ") && l.contains("192.0.2.0/24")), "{:?}", p.diff);
    }

    #[test]
    fn an_unsupported_config_is_read_only_with_the_reason() {
        let shared = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ ] }, \"shared-networks\": [ { \"name\": \"x\" } ], \"subnet4\": [ ] } }";
        let mut app = app_with(shared, None);
        app.key(k('2'));
        app.key(k('a'));
        assert!(app.note.as_deref().unwrap().contains("shared networks"), "{:?}", app.note);
        app.key(k('S'));
        assert!(app.note.as_deref().unwrap().contains("shared networks"));
        assert!(matches!(app.mode, Mode::Browse));
    }

    #[test]
    fn interfaces_are_added_and_removed_with_a_preview_of_the_main_config() {
        let mut app = done_app();
        app.key(k('3'));
        app.key(k('a'));
        let Mode::Form(f) = &app.mode else { panic!() };
        assert_eq!(f.inputs[0].text(), "", "em1 has no subnet, so nothing is suggested");
        type_text(&mut app, "em1");
        app.key(code(KeyCode::Enter));
        let Mode::Preview(p) = &app.mode else { panic!("{:?}", app.mode) };
        assert!(p.diff.iter().any(|l| l.starts_with("+ ") && l.contains("\"em1\"")), "{:?}", p.diff);
        app.key(k('n'));
        app.key(k('d'));
        let Mode::Preview(p) = &app.mode else { panic!() };
        assert!(p.what.contains("em0") && p.warnings.iter().any(|w| w.contains("listens on no interface")), "{p:?}");
        app.key(k('y'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.starts_with("Saved")));
    }

    #[test]
    fn a_failed_change_shows_the_reason_and_reads_again() {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dhcpadmin").unwrap();
        let files = [KeaFile { path: "/usr/local/etc/kea/kea-dhcp4.conf".into(), text: MAIN_DONE.into() }, KeaFile { path: "/usr/local/etc/kea/subnets.json".into(), text: subnet_file() }];
        h.exec.answer("show-kea-conf", 0, &render(&files), "");
        h.exec.answer("subnets-apply", 1, "", "vbsd-dhcp-admin: Kea's own check refused the new file, so nothing was changed: boom\n");
        let mut app = App::new(model::load(&h, 0), Box::new(h));
        app.key(k('2'));
        app.key(k('d'));
        app.key(k('y'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.starts_with("Not saved") && m.contains("boom")), "{:?}", app.mode);
    }

    #[test]
    fn undo_asks_first_and_depends_on_the_section() {
        let mut app = done_app();
        app.key(k('2'));
        app.key(k('u'));
        assert!(matches!(app.mode, Mode::ConfirmUndo(true)));
        app.key(k('n'));
        assert!(matches!(app.mode, Mode::Browse) && !app.job_pending());
        app.key(k('3'));
        app.key(k('u'));
        assert!(matches!(app.mode, Mode::ConfirmUndo(false)));
        app.key(k('y'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.contains("previous version is back")));
    }

    #[test]
    fn a_reload_judges_leases_by_the_clock_now_not_by_the_time_the_program_started() {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dhcpadmin").unwrap();
        let files = [KeaFile { path: "/usr/local/etc/kea/kea-dhcp4.conf".into(), text: MAIN_DONE.into() }, KeaFile { path: "/usr/local/etc/kea/subnets.json".into(), text: subnet_file() }];
        h.exec.answer("show-kea-conf", 0, &render(&files), "");
        h.exec.answer("leases", 0, "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n192.0.2.101,aa:bb:cc:00:00:01,,600,1000,1,0,0,old,0,,0\n", "");
        let mut app = App::new(model::load(&h, 0), Box::new(h));
        assert_eq!(app.model.leases.len(), 1, "at time 0 that lease is still valid");
        app.key(k('r'));
        app.step();
        assert!(app.model.leases.is_empty(), "the real clock is long past that lease");
    }

    #[test]
    fn a_form_that_changes_nothing_says_so_instead_of_offering_to_save() {
        let mut app = done_app();
        app.key(k('2'));
        app.key(k('e'));
        for _ in 0..8 {
            app.key(code(KeyCode::Enter));
        }
        assert!(matches!(&app.mode, Mode::Message(m) if m.contains("Nothing to change")), "{:?}", app.mode);
        assert!(!app.job_pending());
    }

    #[test]
    fn a_stopped_kea_is_said_plainly_after_a_save() {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dhcpadmin").unwrap();
        let files = [KeaFile { path: "/usr/local/etc/kea/kea-dhcp4.conf".into(), text: MAIN_DONE.into() }, KeaFile { path: "/usr/local/etc/kea/subnets.json".into(), text: subnet_file() }];
        h.exec.answer("show-kea-conf", 0, &render(&files), "");
        h.exec.answer("subnets-apply", 0, &format!("ok {} stopped\n", "a".repeat(64)), "");
        let mut app = App::new(model::load(&h, 0), Box::new(h));
        app.key(k('2'));
        app.key(k('d'));
        app.key(k('y'));
        app.step();
        assert!(matches!(&app.mode, Mode::Message(m) if m.starts_with("Saved") && m.contains("Kea is not running")), "{:?}", app.mode);
    }

    #[test]
    fn j_k_g_and_capital_g_stay_inside_the_list_and_q_quits() {
        let mut app = done_app();
        app.key(k('3'));
        app.key(k('j'));
        assert_eq!(app.sel(), 0, "one interface only");
        app.key(k('G'));
        app.key(k('g'));
        assert_eq!(app.sel(), 0);
        app.key(k('?'));
        assert!(matches!(app.mode, Mode::Help));
        app.key(k('x'));
        assert!(!app.quit);
        app.key(k('q'));
        assert!(app.quit);
    }

    #[test]
    fn a_router_that_cannot_be_read_makes_everything_read_only() {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dhcpadmin").unwrap();
        h.exec.answer("show-kea-conf", 255, "", "ssh: connect to host x port 22: Connection refused");
        let mut app = App::new(model::load(&h, 0), Box::new(h));
        app.key(k('2'));
        app.key(k('a'));
        assert!(app.note.as_deref().unwrap().contains("cannot reach"));
        app.key(k('3'));
        app.key(k('a'));
        assert!(matches!(app.mode, Mode::Browse));
        app.key(k('u'));
        assert!(matches!(app.mode, Mode::Browse));
    }
}
