//! vbsd-ids-admin: the only privileged piece of vbsd-ids. Run through sudo.
//!
//!   vbsd-ids-admin status
//!   vbsd-ids-admin info
//!   vbsd-ids-admin update
//!   vbsd-ids-admin suppress|unsuppress SID by_src|by_dst IP
//!   vbsd-ids-admin rules
//!   vbsd-ids-admin log suricata | update | admin
//!   vbsd-ids-admin alerts live | day K
//!   vbsd-ids-admin sources [refresh]
//!   vbsd-ids-admin source enable|disable NAME
//!   vbsd-ids-admin source key NAME          (the key on stdin, never on the command line)
//!   vbsd-ids-admin disable SID
//!   vbsd-ids-admin enable SID
//!   vbsd-ids-admin capture set rc|pcap|af-packet|netmap   (the card names on stdin, one per line)
//!   vbsd-ids-admin capture undo
//!   vbsd-ids-admin home set   (the home networks on stdin, one per line)
//!   vbsd-ids-admin home undo
//!   vbsd-ids-admin profile write NAME   (lines `card X` and `home NET` on stdin)
//!   vbsd-ids-admin profile remove NAME | profile start|stop|restart NAME
//!   vbsd-ids-admin suricata start|stop|restart
//!   vbsd-ids-admin instance NAME rules | disable SID | enable SID | update | suppress|unsuppress SID TRACK IP
//!                              | alerts live|day K | log suricata|update|admin
//!                              | sources [refresh] | source enable|disable NAME | source key NAME   (one profile's own files)
//!
//! Nothing else is accepted: no options, no paths, no free text.

use std::io::Write;
use std::process::ExitCode;
use vbsd_ids::admin::{apply, parse_sid, read_alerts, read_log, read_rules, status, Paths, ReadError, SystemRunner, Verb};
use vbsd_ids::threshold::{apply_suppress, Track};
use vbsd_ids::update::{apply_update, info};
use vbsd_ids::source::Range;

/// The reader closed the pipe (for example `| head`): not an error, stop quietly.
/// Anything else that stops stdout is a real failure.
fn print_failed(e: &std::io::Error) -> ExitCode {
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        ExitCode::SUCCESS
    } else {
        eprintln!("vbsd-ids-admin: cannot write output: {e}");
        ExitCode::from(1)
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: vbsd-ids-admin status | info | log suricata|update|admin | update | suppress|unsuppress SID by_src|by_dst IP | rules | sources [refresh] | source enable|disable NAME | source key NAME | alerts live | alerts day K | disable SID | enable SID | capture set rc|pcap|af-packet|netmap | capture undo | home set | home undo | profile write NAME | profile remove NAME | profile start|stop|restart NAME | suricata start|stop|restart | instance NAME rules|disable SID|enable SID|update|suppress ...|alerts ...|log ...");
    ExitCode::from(2)
}

/// One line from stdin: the key. Never taken from the arguments, where `ps` shows it.
fn read_key() -> Result<String, String> {
    use std::io::Read;
    let mut buf = String::new();
    std::io::stdin().take(300).read_to_string(&mut buf).map_err(|e| format!("cannot read the key: {e}"))?;
    Ok(buf.trim_end_matches(['\n', '\r']).to_string())
}

/// The card names of `capture set`: one per line on stdin, at most 32 lines and 600 bytes. Never taken
/// from the arguments.
fn read_cards() -> Result<Vec<String>, String> {
    read_list(600, 32)
}

/// The networks of `home set`: one per line on stdin, at most 64 lines (see `home::LIST_BYTES`).
fn read_networks() -> Result<Vec<String>, String> {
    read_list(vbsd_ids::home::LIST_BYTES, vbsd_ids::home::MAX_ENTRIES)
}

fn read_list(max_bytes: u64, max_lines: usize) -> Result<Vec<String>, String> {
    use std::io::Read;
    let mut buf = String::new();
    std::io::stdin().take(max_bytes + 1).read_to_string(&mut buf).map_err(|e| format!("cannot read the list: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err("the list is too long".into());
    }
    let items: Vec<String> = buf.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if items.len() > max_lines {
        return Err("the list is too long".into());
    }
    Ok(items)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut paths = Paths::production();
    // `instance NAME VERB ...` runs one of these verbs against a profile's own rules, lists and logs.
    if args.first().map(String::as_str) == Some("instance") {
        if args.len() < 3 || !matches!(args[2].as_str(), "rules" | "disable" | "enable" | "update" | "suppress" | "unsuppress" | "alerts" | "log" | "sources" | "source") {
            return usage();
        }
        match vbsd_ids::profile_admin::instance_paths(&paths, &args[1]) {
            Ok(p) => paths = p,
            Err(e) => {
                eprintln!("vbsd-ids-admin: {e}");
                return ExitCode::from(1);
            }
        }
        args.drain(..2);
    }
    let runner = SystemRunner;
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    // The read verbs stream to stdout and use their own exit codes
    // (3 = no log for that day), so they are handled before the change verbs.
    let read = match words.as_slice() {
        ["rules"] => Some(read_rules(&paths, &mut std::io::stdout().lock())),
        ["log", name] => Some(match read_log(&paths, name, &mut std::io::stdout().lock()) {
            // A log that has not been written yet is not an error for the screen.
            Err(ReadError::NoSuchDay) => {
                match writeln!(std::io::stdout(), "(this log file does not exist yet)") {
                    Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(ReadError::Other(e.to_string())),
                    _ => Ok(()),
                }
            }
            other => other,
        }),
        ["alerts", "live"] => Some(read_alerts(&paths, Range::Today, &mut std::io::stdout().lock())),
        ["alerts", "day", k] if k.len() <= 2 && k.bytes().all(|b| b.is_ascii_digit()) => {
            let k: u8 = k.parse().unwrap_or(255);
            Some(read_alerts(&paths, Range::Day(k), &mut std::io::stdout().lock()))
        }
        _ => None,
    };
    if let Some(r) = read {
        return match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(ReadError::NoSuchDay) => ExitCode::from(3),
            Err(ReadError::OutputClosed) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("vbsd-ids-admin: {e}");
                ExitCode::from(1)
            }
        };
    }
    // From here on the verb changes live files. If ssh or sudo goes away halfway
    // (hangup, Ctrl-C, terminate), the change must still run to its end so the
    // reload, the health check and any restore happen; the lock goes with it.
    // SIGKILL cannot be caught, but then nothing has been left half-written:
    // every file is replaced atomically.
    for sig in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGQUIT] {
        // SAFETY: setting a signal to "ignore" has no handler code to run.
        unsafe {
            libc::signal(sig, libc::SIG_IGN);
        }
    }
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["status"] => Ok(status(&paths, &runner)),
        ["info"] => Ok(info(&paths, &runner)),
        ["update"] => apply_update(&paths, &runner),
        ["sources"] => vbsd_ids::sources::list(&paths, &runner, false),
        ["sources", "refresh"] => vbsd_ids::sources::list(&paths, &runner, true),
        ["source", verb @ ("enable" | "disable"), name] => {
            vbsd_ids::sources::change(&paths, &runner, *verb == "enable", name)
        }
        ["source", "key", name] => match read_key() {
            Ok(k) => vbsd_ids::sources::set_key(&paths, &runner, name, &k),
            Err(e) => Err(e),
        },
        [verb @ ("suppress" | "unsuppress"), sid, track, ip] => {
            let (Some(sid), Some(track)) = (parse_sid(sid), Track::parse(track)) else {
                eprintln!("vbsd-ids-admin: not a valid sid or track (by_src | by_dst)");
                return ExitCode::from(2);
            };
            apply_suppress(&paths, &runner, *verb == "suppress", sid, track, ip)
        }
        [verb @ ("disable" | "enable"), sid] => {
            let Some(sid) = parse_sid(sid) else {
                eprintln!("vbsd-ids-admin: not a valid sid");
                return ExitCode::from(2);
            };
            let verb = if *verb == "disable" { Verb::Disable } else { Verb::Enable };
            apply(&paths, &runner, verb, sid)
        }
        ["capture", "set", place] => {
            let Some(place) = vbsd_ids::capture::Place::parse(place) else { return usage() };
            match read_cards() {
                Ok(cards) => vbsd_ids::capture_admin::apply_capture(&paths, &runner, &place, &cards),
                Err(e) => Err(e),
            }
        }
        ["profile", "write", name] => match read_list(vbsd_ids::profile::WRITE_BYTES, vbsd_ids::profile::WRITE_LINES) {
            Ok(lines) => {
                let cards: Vec<String> = lines.iter().filter_map(|l| l.strip_prefix("card ")).map(|c| c.trim().to_string()).collect();
                let nets: Vec<String> = lines.iter().filter_map(|l| l.strip_prefix("home ")).map(|c| c.trim().to_string()).collect();
                if cards.len() + nets.len() != lines.len() {
                    Err("every line must be `card NAME` or `home NETWORK`".to_string())
                } else {
                    vbsd_ids::profile_admin::profile_write(&paths, &runner, name, &cards, &nets)
                }
            }
            Err(e) => Err(e),
        },
        ["profile", "remove", name] => vbsd_ids::profile_admin::profile_remove(&paths, &runner, name),
        ["profile", action @ ("start" | "stop" | "restart"), name] => vbsd_ids::profile_admin::profile_service(&paths, &runner, name, action),
        ["home", "set"] => match read_networks() {
            Ok(nets) => vbsd_ids::home_admin::apply_home(&paths, &runner, &nets),
            Err(e) => Err(e),
        },
        ["home", "undo"] => vbsd_ids::home_admin::undo_home(&paths, &runner),
        ["capture", "undo"] => vbsd_ids::capture_admin::undo_capture(&paths, &runner),
        ["suricata", action @ ("start" | "stop" | "restart")] => vbsd_ids::capture_admin::service(&paths, &runner, action),
        _ => return usage(),
    };
    match result {
        Ok(rep) => {
            // Printing comes after the work is done, so a reader that went away
            // (`| head`) must not turn a finished change into a panic.
            let mut out = std::io::stdout().lock();
            let text = vbsd_ids::sources::redact(&paths, &rep.lines.join("\n"));
            for l in text.lines() {
                if let Err(e) = writeln!(out, "{l}") {
                    return print_failed(&e);
                }
            }
            match out.flush() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => print_failed(&e),
            }
        }
        Err(e) => {
            eprintln!("vbsd-ids-admin: {}", vbsd_ids::sources::redact(&paths, &e));
            ExitCode::from(1)
        }
    }
}
