//! The part that touches the real terminal and starts real processes. Everything it decides lives
//! in `app`, `run` and `ui`, which tests drive without a terminal.

use crate::app::{App, Request};
use crate::health;
use crate::detect::{self, RunError, RunOut, Runner};
use crate::plan::{Action, Kind};
use crate::run::{self, Executor};
use crate::ui;
use crossterm::event::{self, Event};
use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Starts the real programs (for `--version` and `--status`), giving up on one that does not answer.
pub struct RealRunner {
    pub timeout: Duration,
}

impl RealRunner {
    #[must_use]
    pub fn new() -> Self {
        RealRunner { timeout: Duration::from_secs(5) }
    }
}

impl Default for RealRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl Runner for RealRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<RunOut, RunError> {
        let mut child = match Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(RunError::NotFound),
            Err(e) => return Err(RunError::Other(e.to_string())),
        };
        let end = Instant::now() + self.timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() >= end => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RunError::TimedOut);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(RunError::Other(e.to_string())),
            }
        }
        match child.wait_with_output() {
            Ok(o) => Ok(RunOut { code: o.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&o.stdout).to_string() }),
            Err(e) => Err(RunError::Other(e.to_string())),
        }
    }
}

/// Runs the confirmed actions with the terminal handed over, so `sudo` can ask for the password.
pub struct RealExecutor {
    pub privilege: &'static str,
    pub work: String,
}

fn status_ok(cmd: &mut Command) -> bool {
    cmd.status().is_ok_and(|s| s.success())
}

impl RealExecutor {
    fn fetch(&self, a: &Action) -> bool {
        let Some(dir) = a.argv.last() else { return false };
        // The folder is only ever ours: the clone of the repository, `<work>/src/vbsd`.
        if *dir != crate::plan::repo_dir(&self.work) {
            return false;
        }
        if std::path::Path::new(dir).join(".git").is_dir() {
            let git_ref = a.argv.iter().position(|w| w == "--branch").and_then(|i| a.argv.get(i + 1));
            let mut fetch = Command::new("git");
            fetch.args(["-C", dir, "fetch", "--quiet", "--depth", "1", "origin"]);
            if let Some(r) = git_ref {
                fetch.arg(r);
            }
            return status_ok(&mut fetch) && status_ok(Command::new("git").args(["-C", dir, "checkout", "--quiet", "FETCH_HEAD"]));
        }
        let _ = std::fs::remove_dir_all(dir);
        if let Some(parent) = std::path::Path::new(dir).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let Some((prog, rest)) = a.argv.split_first() else { return false };
        status_ok(Command::new(prog).args(rest))
    }
}

impl Executor for RealExecutor {
    fn run(&mut self, a: &Action) -> bool {
        if a.kind == Kind::Fetch {
            return self.fetch(a);
        }
        let Some((prog, rest)) = a.argv.split_first() else { return false };
        let mut c = Command::new(prog);
        c.args(rest);
        if let Some(d) = &a.cwd {
            c.current_dir(d);
        }
        status_ok(&mut c)
    }

    fn is_file(&self, path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) || std::fs::metadata(path).is_ok_and(|m| m.is_file())
    }

    fn say(&mut self, line: &str) {
        println!("{line}");
    }
}

/// Ask for the password now, not in the middle of a long build (sudo only; doas asks when it runs).
fn warm_up_privilege(privilege: &str) -> bool {
    privilege != "sudo" || status_ok(Command::new("sudo").arg("-v"))
}

fn wait_for_enter() {
    print!("\nPress Enter to go back to the screens. ");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
}

fn source_version(app: &App, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(format!("{}/Cargo.toml", app.setup.src_dir(key))).ok()?;
    health::cargo_version(&text)
}

/// The plain run after the questions or the flags: the same steps and words as the shell script.
#[must_use]
pub fn run_plain(p: &crate::cli::Prepared) -> i32 {
    if !p.uninstall && !warm_up_privilege(p.privilege) {
        eprintln!("vbsd-install: {} did not accept the password", p.privilege);
        return 1;
    }
    let mut ex = RealExecutor { privilege: p.privilege, work: p.work.clone() };
    let results = run::execute(&p.actions, &mut ex);
    let (text, code) = run::summary(&results, p.uninstall, &p.account);
    print!("{text}");
    code
}

/// The screens until the person quits.
///
/// # Errors
/// A terminal error.
pub fn screens(mut app: App) -> std::io::Result<()> {
    let mut terminal = ratatui::init();
    let outcome = loop {
        if let Err(e) = terminal.draw(|f| ui::draw(f, &app)) {
            break Err(e);
        }
        let Event::Key(k) = (match event::read() {
            Ok(e) => e,
            Err(e) => break Err(e),
        }) else {
            continue;
        };
        match app.key(k) {
            Request::None => {}
            Request::Quit => break Ok(()),
            Request::CheckHealth => {
                let _ = terminal.draw(|f| ui::draw(f, &app));
                let rows: Vec<_> = app.installed_rows().into_iter().map(|(t, d)| (t, d, source_version(&app, t.key))).collect();
                app.set_health(health::check_all(&RealRunner::new(), &rows));
            }
            Request::Start(tool) => {
                ratatui::restore();
                let _ = Command::new(tool.program()).args(health::start_args(tool)).status();
                terminal = ratatui::init();
                let detected = detect::detect_all(&RealRunner::new());
                app.refresh(&detected);
            }
            Request::Run(actions) => {
                ratatui::restore();
                let privilege = app.setup.env.privilege;
                let results = if app.last_mode == crate::app::Mode::Install && !warm_up_privilege(privilege) {
                    println!("{privilege} did not accept the password; nothing was done");
                    Vec::new()
                } else {
                    let mut ex = RealExecutor { privilege, work: app.setup.work.clone() };
                    run::execute(&actions, &mut ex)
                };
                wait_for_enter();
                let detected = detect::detect_all(&RealRunner::new());
                app.finish(results, &detected);
                terminal = ratatui::init();
            }
        }
    };
    ratatui::restore();
    outcome
}
