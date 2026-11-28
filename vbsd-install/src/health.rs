//! Health: what each installed tool says about itself, from its own `--status`. Read-only; nothing
//! here is a thing the tool would not show on its own screen.

use crate::detect::{Detected, RunError, RunOut, Runner};
use crate::tools::Tool;
use crate::why::plain;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// It answered and nothing it said is wrong.
    Ok,
    /// It answered, and says something is down or has problems.
    Down,
    /// It answered, and says a rollback guard is waiting or did not finish: something to look at.
    Attention,
    /// The command failed.
    Failing,
    /// Not installed.
    Missing,
    /// It did not answer in time.
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub tool: &'static str,
    pub level: Level,
    /// The tool's own line (or why there is none).
    pub line: String,
    /// "installed 0.1.0, the sources have 0.2.0" when they differ.
    pub version_note: Option<String>,
}

/// The arguments that make a tool print its status line for this machine.
#[must_use]
pub fn status_args(tool: &Tool) -> Vec<&'static str> {
    if tool.key == "ids" {
        vec!["--status"]
    } else {
        vec!["--local", "--status"]
    }
}

/// The arguments that start a tool for this machine.
#[must_use]
pub fn start_args(tool: &Tool) -> Vec<&'static str> {
    if tool.key == "ids" {
        vec![]
    } else {
        vec!["--local"]
    }
}

/// `3 problems` with a number above 0.
fn has_problems(line: &str) -> bool {
    let words: Vec<&str> = line.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    words.windows(2).any(|w| matches!(w, [n, "problems" | "problem"] if n.parse::<u32>().is_ok_and(|n| n > 0)))
}

fn says_down(line: &str) -> bool {
    let l = line.to_lowercase();
    l.contains("not running") || l.contains("is down") || l.contains("stopped") || has_problems(&l)
}

#[must_use]
pub fn classify(out: Result<RunOut, RunError>) -> (Level, String) {
    match out {
        Err(RunError::NotFound) => (Level::Missing, "not installed".to_string()),
        Err(RunError::TimedOut) => (Level::TimedOut, "did not answer in time".to_string()),
        Err(RunError::Other(e)) => (Level::Failing, plain(&e)),
        Ok(o) => {
            let first = plain(o.stdout.lines().next().unwrap_or("").trim());
            let line: String = first.chars().take(200).collect();
            if o.code != 0 {
                (Level::Failing, if line.is_empty() { format!("exited with {}", o.code) } else { line })
            } else if line.is_empty() {
                (Level::Failing, "said nothing".to_string())
            } else if says_down(&line) {
                (Level::Down, line)
            } else if line.to_lowercase().contains("rollback guard") {
                (Level::Attention, line)
            } else {
                (Level::Ok, line)
            }
        }
    }
}

/// `version = "0.2.0"` in the `[package]` part of a Cargo.toml.
#[must_use]
pub fn cargo_version(text: &str) -> Option<String> {
    let mut in_package = false;
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with('[') {
            in_package = l == "[package]";
        } else if in_package {
            if let Some(rest) = l.strip_prefix("version") {
                let v = rest.trim_start().strip_prefix('=')?.trim().trim_matches('"');
                return Some(v.to_string());
            }
        }
    }
    None
}

fn version_note(installed: &Detected, source: Option<&str>) -> Option<String> {
    match (installed.version.as_deref(), source) {
        (Some(a), Some(b)) if a != b => Some(format!("installed {a}, the sources have {b}")),
        _ => None,
    }
}

#[must_use]
pub fn check(r: &dyn Runner, tool: &Tool, installed: &Detected, source_version: Option<&str>) -> Health {
    if !installed.installed {
        return Health { tool: tool.key, level: Level::Missing, line: "not installed".to_string(), version_note: None };
    }
    let (level, mut line) = classify(r.run(&tool.program(), &status_args(tool)));
    if !line.starts_with(&tool.program()) {
        line = format!("{}: {line}", tool.program());
    }
    Health { tool: tool.key, level, line, version_note: version_note(installed, source_version) }
}

/// Every tool, at once (a slow one does not hold up the others), in the table's order.
pub fn check_all(r: &(dyn Runner + Sync), rows: &[(&'static Tool, Detected, Option<String>)]) -> Vec<Health> {
    std::thread::scope(|s| {
        let handles: Vec<_> = rows.iter().map(|(t, d, v)| s.spawn(move || check(r, t, d, v.as_deref()))).collect();
        handles.into_iter().zip(rows).map(|(h, (t, d, _))| h.join().unwrap_or(Health { tool: t.key, level: Level::Failing, line: "the check stopped unexpectedly".to_string(), version_note: version_note(d, None) })).collect()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::unnecessary_wraps)]
mod tests {
    use super::*;
    use crate::tools::find;

    fn ok(code: i32, s: &str) -> Result<RunOut, RunError> {
        Ok(RunOut { code, stdout: s.to_string() })
    }

    #[test]
    fn a_plain_answer_is_ok() {
        assert_eq!(classify(ok(0, "vbsd-net: 1 interfaces, 1 up\n")).0, Level::Ok);
        assert_eq!(classify(ok(0, "vbsd-dhcp: 1 subnets, 0 leases, 0 pools nearly full, 0 problems")).0, Level::Ok);
    }

    #[test]
    fn something_down_or_a_problem_count_is_down() {
        assert_eq!(classify(ok(0, "vbsd-fw: pf not running, not enabled at boot")).0, Level::Down);
        assert_eq!(classify(ok(0, "vbsd-dns: running, 0 names, 2 problems")).0, Level::Down);
        assert_eq!(classify(ok(0, "vbsd-ids: 0 alerts today, suricata stopped")).0, Level::Down);
    }

    #[test]
    fn a_rollback_guard_is_something_to_look_at_not_a_failure() {
        assert_eq!(classify(ok(0, "vbsd-net: 5 interfaces, 4 up, wan em0 up, forwarding off, rollback guard waiting (42 s left)")).0, Level::Attention);
        assert_eq!(classify(ok(0, "vbsd-fw: pf running, a rollback guard did not finish")).0, Level::Attention);
        assert_eq!(classify(ok(0, "vbsd-fw: pf not running, rollback guard waiting (3 s left)")).0, Level::Down, "down wins");
    }

    #[test]
    fn a_failing_command_is_failing_and_shows_its_line() {
        assert_eq!(classify(ok(1, "vbsd-ids: alerts unreadable\n")), (Level::Failing, "vbsd-ids: alerts unreadable".to_string()));
        assert_eq!(classify(ok(3, "")), (Level::Failing, "exited with 3".to_string()));
        assert_eq!(classify(ok(0, "")).0, Level::Failing);
    }

    #[test]
    fn missing_and_timed_out_are_their_own() {
        assert_eq!(classify(Err(RunError::NotFound)).0, Level::Missing);
        assert_eq!(classify(Err(RunError::TimedOut)).0, Level::TimedOut);
    }

    #[test]
    fn the_tools_own_line_cannot_carry_escape_codes() {
        assert_eq!(classify(ok(0, "a\u{1b}[31mb")).1, "a[31mb");
    }

    #[test]
    fn versions_are_read_from_the_cargo_file() {
        assert_eq!(cargo_version("[package]\nname = \"x\"\nversion = \"0.2.0\"\n[dependencies]\nversion = \"9\"").as_deref(), Some("0.2.0"));
        assert_eq!(cargo_version("[dependencies]\nversion = \"9\""), None);
    }

    struct Fake;
    impl Runner for Fake {
        fn run(&self, program: &str, args: &[&str]) -> Result<RunOut, RunError> {
            match program {
                "vbsd-net" => {
                    assert_eq!(args, ["--local", "--status"]);
                    ok(0, "vbsd-net: fine")
                }
                "vbsd-ids" => {
                    assert_eq!(args, ["--status"]);
                    Err(RunError::TimedOut)
                }
                _ => Err(RunError::NotFound),
            }
        }
    }

    fn det(t: &'static str, installed: bool, v: Option<&str>) -> Detected {
        Detected { tool: t, installed, version: v.map(String::from) }
    }

    #[test]
    fn every_installed_tool_is_asked_and_the_others_are_not() {
        let rows = vec![
            (find("net").unwrap(), det("net", true, Some("0.1.0")), Some("0.2.0".to_string())),
            (find("fw").unwrap(), det("fw", false, None), None),
            (find("ids").unwrap(), det("ids", true, None), None),
        ];
        let h = check_all(&Fake, &rows);
        assert_eq!(h.iter().map(|x| x.level).collect::<Vec<_>>(), [Level::Ok, Level::Missing, Level::TimedOut]);
        assert_eq!(h.first().unwrap().version_note.as_deref(), Some("installed 0.1.0, the sources have 0.2.0"));
    }
}
