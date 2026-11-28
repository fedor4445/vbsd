//! The chooser screens as a state machine: keys in, a request out. Nothing here draws or runs a
//! process, so tests drive it with key presses and a fake why-source.

use crate::args::{self, Options};
use crate::detect::Detected;
use crate::health::Health;
use crate::host::Host;
use crate::plan::{self, Action, PlanInput};
use crate::run::ToolResult;
use crate::session::{self, Env};
use crate::tools::{Tool, TOOLS};
use crate::why::{Why, WhySource};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

/// Everything fixed when the program starts.
pub struct Setup {
    pub env: Env,
    pub account: String,
    pub jails: Vec<String>,
    pub from: Option<String>,
    pub git_ref: Option<String>,
    pub work: String,
    /// Things that stop an install (a missing compiler, a bad account). Removal does not need them.
    pub install_problems: Vec<String>,
    /// Things worth knowing, that do not stop anything.
    pub install_notes: Vec<String>,
    pub has_git: bool,
}

impl Setup {
    #[must_use]
    pub fn new(opts: &Options, host: &dyn Host, env: Env) -> Self {
        let account = opts.account.clone().unwrap_or_else(|| host.user());
        let mut problems = Vec::new();
        if !args::valid_account(&account) {
            problems.push(format!("not an account name the tools accept: {account} (an ordinary account, not root)"));
        } else if !host.account_exists(&account) {
            problems.push(format!("no such account: {account}"));
        }
        if let Some(j) = opts.jails.iter().find(|j| !args::valid_jail(j)) {
            problems.push(format!("not a jail name: {j}"));
        }
        if !host.has_program("cargo") {
            problems.push("cargo is not installed (pkg install rust)".to_string());
        }
        if opts.from.is_none() && !host.has_program("git") {
            problems.push("git is not installed (pkg install git)".to_string());
        }
        let mut notes = Vec::new();
        let mem = host.physmem();
        if mem > 0 && mem < 1_800_000_000 {
            notes.push("this machine has under 2 GB of memory; building from source may fail or be very slow".to_string());
        }
        Setup { env, account, jails: opts.jails.clone(), from: opts.from.clone(), git_ref: opts.git_ref.clone(), work: session::work_dir(host), install_problems: problems, install_notes: notes, has_git: host.has_program("git") }
    }

    /// Where the sources of a tool are (or will be).
    #[must_use]
    pub fn src_dir(&self, key: &str) -> String {
        crate::plan::tool_dir(self.from.as_deref(), &self.work, key)
    }
}

pub struct Row {
    pub tool: &'static Tool,
    pub selected: bool,
    pub detected: Detected,
    pub why: Option<Why>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    List,
    Detail,
    Confirm,
    Result,
    Health,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Install,
    Remove,
    /// Only fetch the sources (and with them the descriptions); nothing is built or installed.
    Download,
}

pub struct Confirm {
    pub mode: Mode,
    /// The plan as `--dry-run` prints it.
    pub plan_text: String,
    pub actions: Vec<Action>,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    None,
    Quit,
    /// Ask every installed tool for its status line, then call `set_health`.
    CheckHealth,
    /// Hand the terminal to this tool.
    Start(&'static Tool),
    /// Hand the terminal over and run these.
    Run(Vec<Action>),
}

pub struct App {
    pub rows: Vec<Row>,
    pub cursor: usize,
    pub screen: Screen,
    pub notice: Option<String>,
    pub confirm: Option<Confirm>,
    pub results: Vec<ToolResult>,
    /// What the last run was (the result screen says what to do next).
    pub last_mode: Mode,
    /// The health lines; `None` while they are being read.
    pub health: Option<Vec<Health>>,
    pub health_cursor: usize,
    pub setup: Setup,
    why_src: Box<dyn WhySource>,
}

impl App {
    #[must_use]
    pub fn new(setup: Setup, detected: &[Detected], why_src: Box<dyn WhySource>) -> Self {
        let rows = TOOLS
            .iter()
            .map(|t| Row {
                tool: t,
                selected: false,
                detected: detected.iter().find(|d| d.tool == t.key).cloned().unwrap_or(Detected { tool: t.key, installed: false, version: None }),
                why: why_src.why(t.key),
            })
            .collect();
        App { rows, cursor: 0, screen: Screen::List, notice: None, confirm: None, results: Vec::new(), last_mode: Mode::Install, health: None, health_cursor: 0, setup, why_src }
    }

    #[must_use]
    pub fn chosen(&self) -> Vec<&'static Tool> {
        self.rows.iter().filter(|r| r.selected).map(|r| r.tool).collect()
    }

    /// Read the why texts again and take the new installed state (after a run).
    pub fn refresh(&mut self, detected: &[Detected]) {
        for r in &mut self.rows {
            if let Some(d) = detected.iter().find(|d| d.tool == r.tool.key) {
                r.detected = d.clone();
            }
            r.why = self.why_src.why(r.tool.key);
        }
    }

    /// Show what a run did.
    pub fn finish(&mut self, results: Vec<ToolResult>, detected: &[Detected]) {
        self.results = results;
        self.refresh(detected);
        for r in &mut self.rows {
            r.selected = false;
        }
        self.screen = Screen::Result;
    }

    pub fn key(&mut self, key: KeyEvent) -> Request {
        if key.kind != KeyEventKind::Press {
            return Request::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Request::Quit;
        }
        match self.screen {
            Screen::List => self.key_list(key.code),
            Screen::Detail => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    self.screen = Screen::List;
                }
                Request::None
            }
            Screen::Confirm => self.key_confirm(key.code),
            Screen::Health => self.key_health(key.code),
            Screen::Result => {
                if matches!(key.code, KeyCode::Char('q')) {
                    return Request::Quit;
                }
                self.screen = Screen::List;
                Request::None
            }
        }
    }

    fn key_list(&mut self, code: KeyCode) -> Request {
        self.notice = None;
        let last = self.rows.len().saturating_sub(1);
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.cursor = (self.cursor + 1).min(last),
            KeyCode::Home | KeyCode::Char('g') => self.cursor = 0,
            KeyCode::End | KeyCode::Char('G') => self.cursor = last,
            KeyCode::Char(' ') => {
                if let Some(r) = self.rows.get_mut(self.cursor) {
                    r.selected = !r.selected;
                }
            }
            KeyCode::Enter => self.screen = Screen::Detail,
            KeyCode::Char('h') => return self.open_health(),
            KeyCode::Char('s') => {
                if let Some(r) = self.rows.get(self.cursor) {
                    if r.detected.installed {
                        return Request::Start(r.tool);
                    }
                    self.notice = Some(format!("vbsd-{} is not installed", r.tool.key));
                }
            }
            KeyCode::Char('i') => self.open_confirm(Mode::Install),
            KeyCode::Char('x') => self.open_confirm(Mode::Remove),
            KeyCode::Char('d') => self.open_confirm(Mode::Download),
            KeyCode::Char('q') | KeyCode::Esc => return Request::Quit,
            _ => {}
        }
        Request::None
    }

    fn open_health(&mut self) -> Request {
        self.screen = Screen::Health;
        self.health = None;
        self.health_cursor = 0;
        Request::CheckHealth
    }

    /// The tools to ask: every installed one, with what the sources say their version is.
    #[must_use]
    pub fn installed_rows(&self) -> Vec<(&'static Tool, Detected)> {
        self.rows.iter().filter(|r| r.detected.installed).map(|r| (r.tool, r.detected.clone())).collect()
    }

    pub fn set_health(&mut self, h: Vec<Health>) {
        self.health = Some(h);
    }

    fn key_health(&mut self, code: KeyCode) -> Request {
        let n = self.health.as_ref().map_or(0, Vec::len);
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.health_cursor = self.health_cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.health_cursor = (self.health_cursor + 1).min(n.saturating_sub(1)),
            KeyCode::Char('r') => return self.open_health_again(),
            KeyCode::Enter => {
                if let Some(h) = self.health.as_ref().and_then(|v| v.get(self.health_cursor)) {
                    if let Some(t) = crate::tools::find(h.tool) {
                        return Request::Start(t);
                    }
                }
            }
            KeyCode::Esc | KeyCode::Char('h' | 'q') => self.screen = Screen::List,
            _ => {}
        }
        Request::None
    }

    fn open_health_again(&mut self) -> Request {
        self.health = None;
        Request::CheckHealth
    }

    fn open_confirm(&mut self, mode: Mode) {
        let chosen = self.chosen();
        if chosen.is_empty() {
            self.notice = Some("nothing is chosen yet: move to a tool and press Space".to_string());
            return;
        }
        if mode == Mode::Download && self.setup.from.is_some() {
            self.notice = Some("the sources come from --from: there is nothing to download".to_string());
            return;
        }
        let remove = mode == Mode::Remove;
        let s = &self.setup;
        let input = PlanInput {
            uninstall: remove,
            tools: &chosen,
            account: &s.account,
            jails: &s.jails,
            from: s.from.as_deref(),
            git_ref: s.git_ref.as_deref(),
            repo_url: &s.env.repo_url,
            work: &s.work,
            user: &s.env.user,
            privilege: s.env.privilege,
        };
        let (actions, plan_text) = if mode == Mode::Download {
            let a = plan::fetch_only(&input);
            let t = plan::render_download(&a);
            (a, t)
        } else {
            let a = plan::build(&input);
            let t = plan::render(&input, &a);
            (a, t)
        };
        let (problems, mut notes) = match mode {
            Mode::Install => (s.install_problems.clone(), s.install_notes.clone()),
            Mode::Remove => (Vec::new(), Vec::new()),
            Mode::Download => (if self.setup.has_git { Vec::new() } else { vec!["git is not installed (pkg install git)".to_string()] }, Vec::new()),
        };
        if remove {
            for r in self.rows.iter().filter(|r| r.selected && !r.detected.installed) {
                notes.push(format!("vbsd-{} does not look installed here", r.tool.key));
            }
        }
        self.confirm = Some(Confirm { mode, plan_text, actions, problems, notes });
        self.screen = Screen::Confirm;
    }

    fn key_confirm(&mut self, code: KeyCode) -> Request {
        match code {
            KeyCode::Char('y') => {
                if let Some(c) = &self.confirm {
                    if c.problems.is_empty() {
                        self.last_mode = c.mode;
                        return Request::Run(c.actions.clone());
                    }
                }
                Request::None
            }
            KeyCode::Char('n' | 'q') | KeyCode::Esc => {
                self.confirm = None;
                self.screen = Screen::List;
                Request::None
            }
            _ => Request::None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::must_use_candidate, clippy::field_reassign_with_default, clippy::missing_panics_doc)]
pub mod tests {
    use super::*;
    use crate::host::FakeHost;

    pub struct FakeWhy;

    impl WhySource for FakeWhy {
        fn why(&self, key: &str) -> Option<Why> {
            (key == "net").then(|| Why { why: "w".into(), needs: "n".into(), adds: "a".into(), removing: "r".into() })
        }
    }

    pub fn host() -> FakeHost {
        let mut h = FakeHost::default();
        h.freebsd = true;
        h.uid = 1000;
        h.user = "admin".into();
        h.privilege = Some("sudo");
        h.home = "/home/admin".into();
        h.accounts = vec!["admin".into()];
        h.tty = true;
        h.programs = vec!["cargo".into(), "git".into(), "sudo".into()];
        h.mem = 8_000_000_000;
        h
    }

    pub fn app() -> App {
        let h = host();
        let env = session::environment(&h).unwrap();
        let setup = Setup::new(&Options::default(), &h, env);
        App::new(setup, &[], Box::new(FakeWhy))
    }

    pub fn press(app: &mut App, c: KeyCode) -> Request {
        app.key(KeyEvent::new(c, KeyModifiers::NONE))
    }

    #[test]
    fn nothing_is_chosen_at_the_start() {
        let a = app();
        assert_eq!(a.rows.len(), 7);
        assert!(a.chosen().is_empty());
        assert_eq!(a.screen, Screen::List);
    }

    #[test]
    fn install_with_nothing_chosen_says_so_and_stays() {
        let mut a = app();
        press(&mut a, KeyCode::Char('i'));
        assert_eq!(a.screen, Screen::List);
        assert!(a.notice.as_deref().unwrap().contains("nothing is chosen"));
    }

    #[test]
    fn space_chooses_and_unchooses() {
        let mut a = app();
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Down);
        press(&mut a, KeyCode::Char(' '));
        assert_eq!(a.chosen().iter().map(|t| t.key).collect::<Vec<_>>(), ["net", "fw"]);
        press(&mut a, KeyCode::Char(' '));
        assert_eq!(a.chosen().len(), 1);
    }

    #[test]
    fn there_is_no_key_that_chooses_everything() {
        let mut a = app();
        for c in ['a', 'A', '*', '+'] {
            press(&mut a, KeyCode::Char(c));
        }
        assert!(a.chosen().is_empty());
    }

    #[test]
    fn the_last_screen_lists_what_would_run_and_only_y_runs_it() {
        let mut a = app();
        press(&mut a, KeyCode::Down);
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('i'));
        assert_eq!(a.screen, Screen::Confirm);
        let c = a.confirm.as_ref().unwrap();
        assert!(c.plan_text.contains("vbsd-fw: cargo build --release --locked"));
        assert!(!c.plan_text.contains("vbsd-net"));
        for k in [KeyCode::Enter, KeyCode::Char(' '), KeyCode::Char('i')] {
            assert_eq!(press(&mut a, k), Request::None);
        }
        let Request::Run(acts) = press(&mut a, KeyCode::Char('y')) else { panic!("did not run") };
        assert_eq!(acts.len(), 3);
        assert_eq!(acts.first().unwrap().tool, crate::plan::SOURCES, "the one fetch of the repository");
        assert!(acts.iter().skip(1).all(|x| x.tool == "fw"));
    }

    #[test]
    fn n_goes_back_and_nothing_runs() {
        let mut a = app();
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('i'));
        assert_eq!(press(&mut a, KeyCode::Char('n')), Request::None);
        assert_eq!(a.screen, Screen::List);
        assert_eq!(a.chosen().len(), 1);
    }

    #[test]
    fn a_missing_compiler_blocks_the_run_but_not_the_removal() {
        let mut h = host();
        h.programs = vec!["sudo".into()];
        let env = session::environment(&h).unwrap();
        let mut a = App::new(Setup::new(&Options::default(), &h, env), &[], Box::new(FakeWhy));
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('i'));
        assert!(a.confirm.as_ref().unwrap().problems.iter().any(|p| p.contains("cargo")));
        assert_eq!(press(&mut a, KeyCode::Char('y')), Request::None);
        press(&mut a, KeyCode::Esc);
        press(&mut a, KeyCode::Char('x'));
        assert!(a.confirm.as_ref().unwrap().problems.is_empty());
        assert!(matches!(press(&mut a, KeyCode::Char('y')), Request::Run(_)));
    }

    #[test]
    fn removal_lists_the_uninstall_scripts() {
        let mut a = app();
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('x'));
        let c = a.confirm.as_ref().unwrap();
        assert_eq!(c.mode, Mode::Remove);
        assert!(c.plan_text.contains("uninstall.sh"));
        assert!(c.notes.iter().any(|n| n.contains("does not look installed")));
    }

    #[test]
    fn after_a_run_the_choice_is_cleared() {
        let mut a = app();
        press(&mut a, KeyCode::Char(' '));
        a.finish(vec![], &[]);
        assert_eq!(a.screen, Screen::Result);
        assert!(a.chosen().is_empty());
        press(&mut a, KeyCode::Char('z'));
        assert_eq!(a.screen, Screen::List);
    }

    #[test]
    fn q_and_ctrl_c_quit() {
        let mut a = app();
        assert_eq!(press(&mut a, KeyCode::Char('q')), Request::Quit);
        assert_eq!(a.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)), Request::Quit);
    }

    #[test]
    fn h_opens_health_and_asks_for_the_lines_and_r_asks_again() {
        let mut a = app();
        assert_eq!(press(&mut a, KeyCode::Char('h')), Request::CheckHealth);
        assert_eq!(a.screen, Screen::Health);
        assert!(a.health.is_none());
        a.set_health(vec![]);
        assert_eq!(press(&mut a, KeyCode::Char('r')), Request::CheckHealth);
        assert!(a.health.is_none());
        assert_eq!(press(&mut a, KeyCode::Esc), Request::None);
        assert_eq!(a.screen, Screen::List);
    }

    #[test]
    fn health_changes_nothing_that_was_chosen() {
        let mut a = app();
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('h'));
        press(&mut a, KeyCode::Char('q'));
        assert_eq!(a.chosen().len(), 1);
    }

    #[test]
    fn s_starts_an_installed_tool_and_only_that() {
        let mut a = app();
        press(&mut a, KeyCode::Char('s'));
        assert!(a.notice.as_deref().unwrap().contains("not installed"));
        let det = [Detected { tool: "net", installed: true, version: None }];
        a.refresh(&det);
        let Request::Start(t) = press(&mut a, KeyCode::Char('s')) else { panic!("did not start") };
        assert_eq!(t.key, "net");
    }

    #[test]
    fn enter_on_a_health_line_starts_that_tool() {
        use crate::health::{Health, Level};
        let mut a = app();
        press(&mut a, KeyCode::Char('h'));
        a.set_health(vec![
            Health { tool: "net", level: Level::Ok, line: "x".into(), version_note: None },
            Health { tool: "fw", level: Level::Ok, line: "y".into(), version_note: None },
        ]);
        press(&mut a, KeyCode::Down);
        let Request::Start(t) = press(&mut a, KeyCode::Enter) else { panic!("did not start") };
        assert_eq!(t.key, "fw");
    }

    #[test]
    fn d_lists_only_the_fetches_and_runs_nothing_until_y() {
        let mut a = app();
        press(&mut a, KeyCode::Down);
        press(&mut a, KeyCode::Char(' '));
        assert_eq!(press(&mut a, KeyCode::Char('d')), Request::None);
        let c = a.confirm.as_ref().unwrap();
        assert_eq!(c.mode, Mode::Download);
        assert_eq!(c.actions.len(), 1);
        assert!(c.plan_text.contains("fetch https://") && c.plan_text.contains("nothing is built or installed"));
        assert!(!c.plan_text.contains("cargo") && !c.plan_text.contains("sudo"));
        let Request::Run(acts) = press(&mut a, KeyCode::Char('y')) else { panic!("did not run") };
        assert!(acts.iter().all(|x| x.kind == crate::plan::Kind::Fetch));
        assert_eq!(a.last_mode, Mode::Download);
    }

    #[test]
    fn nothing_is_downloaded_when_the_sources_come_from_from() {
        let h = host();
        let env = session::environment(&h).unwrap();
        let opts = Options { from: Some("/src".into()), ..Options::default() };
        let mut a = App::new(Setup::new(&opts, &h, env), &[], Box::new(FakeWhy));
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('d'));
        assert_eq!(a.screen, Screen::List);
        assert!(a.notice.as_deref().unwrap().contains("--from"));
    }

    #[test]
    fn download_needs_git_and_nothing_else() {
        let mut h = host();
        h.programs = vec!["sudo".into()];
        let env = session::environment(&h).unwrap();
        let mut a = App::new(Setup::new(&Options::default(), &h, env), &[], Box::new(FakeWhy));
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('d'));
        assert!(a.confirm.as_ref().unwrap().problems.iter().any(|p| p.contains("git")));
        assert_eq!(press(&mut a, KeyCode::Char('y')), Request::None);
    }
}
