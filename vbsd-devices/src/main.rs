use clap::Parser;
use crossterm::event::{self, Event, KeyEventKind};
use vbsd_devices::app::App;
use vbsd_devices::change::SystemRunner;
use vbsd_devices::model::{Model, RemoteSource};
use vbsd_devices::transport::{SshHelper, SystemExec};
use std::sync::Arc;
use vbsd_devices::names::BrokenNames;
use vbsd_devices::sudo::SudoHelper;
use vbsd_devices::{config, model, ui};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A guided TUI for DHCP reservations and local names on a FreeBSD router.
#[derive(Parser)]
#[command(name = vbsd_devices::TOOL, version)]
struct Cli {
    /// The config file (default: ~/.config/vbsd-devices/config.toml)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Print one line (seen, reserved, problems) and exit; no screen. Exit 1 if nothing could be read.
    #[arg(long)]
    status: bool,
    /// With --status: print JSON instead of the line.
    #[arg(long, requires = "status")]
    json: bool,
    /// The router to reach over ssh (default: this machine is the router)
    #[arg(long)]
    host: Option<String>,
    /// The account on the router (default: devadmin)
    #[arg(long)]
    user: Option<String>,
    /// Run on the router itself
    #[arg(long)]
    local: bool,
    /// Manage the services inside this jail (its helper is reached through the jail wrapper)
    #[arg(long)]
    jail: Option<String>,
}

/// Where the data comes from and how changes are made.
enum Where {
    /// This machine is the router: sudo and the local files.
    Local,
    /// Another machine, or a jail on this one: everything goes through the root helper, over ssh
    /// or through `sudo` and the jail wrapper.
    Remote(Arc<SshHelper<SystemExec>>),
}

impl Where {
    fn load(&self, cfg: &vbsd_devices::config::Config) -> Model {
        match self {
            Where::Local => model::load(cfg, &SystemRunner, now()),
            Where::Remote(ssh) => model::load_with(cfg, &RemoteSource { ssh }, now()),
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn main() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("vbsd-devices: {message}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: &Cli) -> Result<(), String> {
    let path = cli.config.clone().unwrap_or_else(|| config::default_path(std::env::var("XDG_CONFIG_HOME").ok().as_deref(), std::env::var("HOME").ok().as_deref()));
    let mut cfg = config::load(&path)?;
    if cli.local && cli.host.is_some() {
        return Err("--local and --host together: choose one".into());
    }
    if cli.local {
        cfg.host = None;
    }
    if let Some(h) = &cli.host {
        cfg.host = Some(h.clone());
    }
    if let Some(u) = &cli.user {
        cfg.user.clone_from(u);
    }
    if let Some(j) = &cli.jail {
        cfg.jail = Some(j.clone());
    }
    let place = match (&cfg.host, &cfg.jail) {
        (None, None) => Where::Local,
        (host, jail) => {
            let client = match host {
                Some(h) => SshHelper::new(SystemExec, h, &cfg.user).map_err(|e| e.to_string())?,
                None => SshHelper::local(SystemExec),
            };
            let client = match jail {
                Some(j) => client.with_jail(j).map_err(|e| e.to_string())?,
                None => client,
            };
            Where::Remote(Arc::new(client))
        }
    };
    if cli.status {
        let model = place.load(&cfg);
        let summary = vbsd_devices::status::summarize(&model);
        if !summary.readable {
            return Err(model.conf_error.unwrap_or_else(|| "nothing could be read from Kea or the network".into()));
        }
        println!("{}", if cli.json { vbsd_devices::status::json(&summary) } else { vbsd_devices::status::line(&summary) });
        return Ok(());
    }
    let model = place.load(&cfg);
    let names = model::names_backend(&cfg).unwrap_or_else(|why| Box::new(BrokenNames { kind: "adguard", why }));
    let (can_write, backend): (bool, Box<dyn vbsd_devices::job::Backend>) = match &place {
        Where::Local => (cfg.helper.is_file(), Box::new(SudoHelper::new(cfg.helper.clone(), SystemRunner))),
        Where::Remote(ssh) => (true, Box::new(ssh.clone())),
    };
    let mut app = App::new(model, cfg, can_write).with_backend(backend, names);
    let color = std::env::var_os("NO_COLOR").is_none();
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut app, &place, color);
    ratatui::restore();
    result.map_err(|e| format!("the terminal failed: {e}"))
}

fn event_loop(terminal: &mut ratatui::DefaultTerminal, app: &mut App, place: &Where, color: bool) -> std::io::Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app, color))?;
        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.key(key);
                }
            }
        }
        if app.take_reload() {
            let fresh = place.load(&app.cfg);
            app.finish_reload(fresh);
        }
        if app.quit {
            return Ok(());
        }
    }
}
