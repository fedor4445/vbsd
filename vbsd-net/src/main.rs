use clap::Parser;
use crossterm::event::{self, Event, KeyEventKind};
use vbsd_net::app::{App, HelperState};
use vbsd_net::config::{self, Config};
use vbsd_net::sudoers::HELPER;
use vbsd_net::transport::{LocalTransport, SshTransport, SystemExec, Transport};
use vbsd_net::{model, ui};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(version, about = "Set up networking on a vanilla FreeBSD router: interfaces, IPv4 and IPv6, VLANs, routes")]
struct Cli {
    /// Config file (default: ~/.config/vbsd-net/config.toml)
    #[arg(long)]
    config: Option<PathBuf>,
    /// The router to reach over ssh
    #[arg(long)]
    host: Option<String>,
    /// The account on the router (default: netadmin)
    #[arg(long)]
    user: Option<String>,
    /// Run on the router itself
    #[arg(long)]
    local: bool,
    /// Manage the system inside this jail (its helper is reached through the jail wrapper)
    #[arg(long)]
    jail: Option<String>,
    /// Print one line about the router and exit (exit 1 when nothing could be read)
    #[arg(long)]
    status: bool,
    /// With --status: print JSON instead of a line
    #[arg(long, requires = "status")]
    json: bool,
}

fn main() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("vbsd-net: {message}");
            ExitCode::from(1)
        }
    }
}

/// The settings after the command line has had its say.
fn settings(cli: &Cli) -> Result<Config, String> {
    let path = cli.config.clone().unwrap_or_else(|| config::default_path(std::env::var("XDG_CONFIG_HOME").ok().as_deref(), std::env::var("HOME").ok().as_deref()));
    let mut cfg = config::load(&path)?;
    if cli.local && cli.host.is_some() {
        return Err("--local and --host together: choose one".into());
    }
    if cli.local {
        cfg.local = true;
        cfg.host = None;
    }
    if let Some(h) = &cli.host {
        cfg.local = false;
        cfg.host = Some(h.clone());
    }
    if let Some(u) = &cli.user {
        cfg.user.clone_from(u);
    }
    if let Some(j) = &cli.jail {
        cfg.jail = Some(j.clone());
    }
    Ok(cfg)
}

/// Where the tool looks, and what it can do there.
fn connect(cfg: &Config) -> Result<(Arc<dyn Transport>, String, HelperState), String> {
    if cfg.local {
        let t = LocalTransport::new(SystemExec, PathBuf::from("/etc/rc.conf"), std::env::var("SSH_CONNECTION").ok());
        let t = match &cfg.jail {
            Some(j) => t.with_jail(j).map_err(|e| e.to_string())?,
            None => t,
        };
        let helper = if cfg.jail.is_none() && !std::path::Path::new(HELPER).is_file() { HelperState::Missing(format!("{HELPER} is not installed")) } else { HelperState::Ready };
        return Ok((Arc::new(t), "local".to_string(), helper));
    }
    let Some(host) = &cfg.host else {
        return Err("say where the router is: --host <router> (or host = ... in the config), or --local on the router itself".into());
    };
    let t = SshTransport::new(SystemExec, host, &cfg.user).map_err(|e| e.to_string())?;
    let t = match &cfg.jail {
        Some(j) => t.with_jail(j).map_err(|e| e.to_string())?,
        None => t,
    };
    Ok((Arc::new(t), host.clone(), HelperState::Ready))
}

fn run(cli: &Cli) -> Result<(), String> {
    let cfg = settings(cli)?;
    let (transport, label, helper) = connect(&cfg)?;
    let first = model::load(transport.as_ref(), &label);
    if cli.status {
        let summary = vbsd_net::status::summarize(&first);
        if !summary.readable {
            return Err(summary.notes.first().cloned().unwrap_or_else(|| "nothing could be read from the router".into()));
        }
        println!("{}", if cli.json { vbsd_net::status::json(&summary) } else { vbsd_net::status::line(&summary) });
        return Ok(());
    }
    let mut app = App::new(first, cfg, helper, transport.clone());
    app.clock_source = Some(unix_now);
    let color = std::env::var_os("NO_COLOR").is_none();
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut app, &label, color);
    ratatui::restore();
    result.map_err(|e| format!("the terminal failed: {e}"))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn event_loop(terminal: &mut ratatui::DefaultTerminal, app: &mut App, label: &str, color: bool) -> std::io::Result<()> {
    loop {
        app.tick(unix_now());
        terminal.draw(|frame| ui::draw(frame, app, color))?;
        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.key(key);
                }
            }
        }
        if app.take_reload() {
            let fresh = model::load(app.transport.as_ref(), label);
            app.finish_reload(fresh);
        }
        if app.take_rescan() {
            let fresh = model::load(app.transport.as_ref(), label);
            app.finish_rescan(fresh);
        }
        if app.quit {
            return Ok(());
        }
    }
}
