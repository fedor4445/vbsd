use clap::Parser;
use crossterm::event::{self, Event, KeyEventKind};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vbsd_dhcp::app::App;
use vbsd_dhcp::transport::{Helper, HelperClient, SystemExec};
use vbsd_dhcp::{config, model, status, ui, warnings};

/// A guided TUI for DHCP server (Kea) on a FreeBSD router.
#[derive(Parser)]
#[command(name = vbsd_dhcp::TOOL, version)]
struct Cli {
    /// The config file (default: ~/.config/vbsd-dhcp/config.toml)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Print one line (subnets, leases, problems) and exit; no screen. Exit 1 if nothing could be read.
    #[arg(long)]
    status: bool,
    /// With --status: print JSON instead of the line.
    #[arg(long, requires = "status")]
    json: bool,
    /// The router to reach over ssh (default: this machine is the router)
    #[arg(long)]
    host: Option<String>,
    /// The account on the router (default: dhcpadmin)
    #[arg(long)]
    user: Option<String>,
    /// Run on the router itself
    #[arg(long)]
    local: bool,
    /// Manage Kea inside this jail (its helper is reached through the jail wrapper)
    #[arg(long)]
    jail: Option<String>,
}

fn main() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("vbsd-dhcp: {message}");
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
    let client = match &cfg.host {
        Some(h) => HelperClient::new(SystemExec, h, &cfg.user).map_err(|e| e.to_string())?,
        None => HelperClient::local(SystemExec),
    };
    let client = match &cfg.jail {
        Some(j) => client.with_jail(j).map_err(|e| e.to_string())?,
        None => client,
    };
    let place = match (&cfg.host, &cfg.jail) {
        (Some(h), Some(j)) => format!("{h}, jail {j}"),
        (Some(h), None) => h.clone(),
        (None, Some(j)) => format!("jail {j}"),
        (None, None) => "this router".to_string(),
    };
    let helper: Box<dyn Helper> = Box::new(client);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let m = model::load(helper.as_ref(), now);
    if cli.status {
        let problems = warnings::warnings(&m).len();
        let summary = status::summarize(&m, problems);
        if !summary.readable {
            return Err(m.fatal.or(m.subnets.err()).unwrap_or_else(|| "nothing could be read".into()));
        }
        println!("{}", if cli.json { status::json(&summary) } else { status::line(&summary) });
        return Ok(());
    }
    let mut app = App::new(m, helper).with_place(&place);
    let color = std::env::var_os("NO_COLOR").is_none();
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut app, color);
    ratatui::restore();
    result.map_err(|e| format!("the terminal failed: {e}"))
}

fn event_loop(terminal: &mut ratatui::DefaultTerminal, app: &mut App, color: bool) -> std::io::Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app, color))?;
        if app.job_pending() {
            // The "working" line is on screen now; the job may take a few seconds.
            app.step();
            continue;
        }
        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.key(key);
                }
            }
        }
        if app.quit {
            return Ok(());
        }
    }
}
