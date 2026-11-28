//! The chooser program: the screens when a person is at a terminal and named no tools, the plain
//! questions and output otherwise.

use std::io::{BufRead, IsTerminal};
use vbsd_install::cli::{prepare, Outcome};
use vbsd_install::host::Host;

struct RealHost;

fn output_of(program: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(program).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn on_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

impl Host for RealHost {
    fn is_freebsd(&self) -> bool {
        cfg!(target_os = "freebsd")
    }
    fn uid(&self) -> u32 {
        output_of("id", &["-u"]).and_then(|s| s.parse().ok()).unwrap_or(0)
    }
    fn user(&self) -> String {
        output_of("id", &["-un"]).unwrap_or_default()
    }
    fn privilege_tool(&self) -> Option<&'static str> {
        if on_path("sudo") {
            Some("sudo")
        } else if on_path("doas") {
            Some("doas")
        } else {
            None
        }
    }
    fn home(&self) -> String {
        std::env::var("HOME").unwrap_or_default()
    }
    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
    fn account_exists(&self, name: &str) -> bool {
        std::process::Command::new("id").arg(name).output().is_ok_and(|o| o.status.success())
    }
    fn stdin_is_tty(&self) -> bool {
        std::io::stdin().is_terminal()
    }
    fn has_program(&self, name: &str) -> bool {
        on_path(name)
    }
    fn physmem(&self) -> u64 {
        output_of("sysctl", &["-n", "hw.physmem"]).and_then(|s| s.parse().ok()).unwrap_or(0)
    }
}

fn screens(opts: &vbsd_install::args::Options) -> std::process::ExitCode {
    let host = RealHost;
    let env = match vbsd_install::session::environment(&host) {
        Ok(e) => e,
        Err(m) => {
            eprintln!("vbsd-install: {m}");
            return std::process::ExitCode::from(1);
        }
    };
    let setup = vbsd_install::app::Setup::new(opts, &host, env);
    let dirs = (setup.from.clone(), setup.work.clone());
    let why = vbsd_install::why::DiskWhy {
        dir_of: Box::new(move |k| vbsd_install::plan::tool_dir(dirs.0.as_deref(), &dirs.1, k)),
    };
    let detected = vbsd_install::detect::detect_all(&vbsd_install::tui::RealRunner::new());
    let app = vbsd_install::app::App::new(setup, &detected, Box::new(why));
    match vbsd_install::tui::screens(app) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vbsd-install: terminal error: {e}");
            std::process::ExitCode::from(1)
        }
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Ok(vbsd_install::args::Parsed::Run(o)) = vbsd_install::args::parse(&args) {
        if vbsd_install::cli::wants_screens(&o, &RealHost) {
            return screens(&o);
        }
    }
    let stdin = std::io::stdin();
    let mut input: Box<dyn BufRead> = Box::new(stdin.lock());
    match prepare(&args, &RealHost, &mut input, &mut std::io::stdout(), &mut std::io::stderr()) {
        Outcome::Exit(c) => std::process::ExitCode::from(u8::try_from(c).unwrap_or(1)),
        Outcome::Proceed(p) => std::process::ExitCode::from(u8::try_from(vbsd_install::tui::run_plain(&p)).unwrap_or(1)),
    }
}
