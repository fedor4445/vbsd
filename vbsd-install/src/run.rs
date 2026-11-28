//! Running the confirmed actions, one tool at a time. A failed step stops that tool and says which;
//! the other tools still run, and tools already done stay done (as the script did).

use crate::plan::{Action, Kind, SOURCES};
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    pub tool: &'static str,
    pub ok: bool,
    /// What went wrong, or empty.
    pub note: String,
}

/// What running needs from the machine. The real one starts processes with the terminal handed
/// over; tests record.
pub trait Executor {
    /// Run one action; true when it succeeded.
    fn run(&mut self, action: &Action) -> bool;
    /// Does this file exist (a plain file)?
    fn is_file(&self, path: &str) -> bool;
    /// Print a line for the person (the `== vbsd-net` headings).
    fn say(&mut self, line: &str);
}

fn dir_of(a: &Action) -> String {
    a.cwd.clone().unwrap_or_default()
}

/// Run the actions in order, tool by tool.
pub fn execute(actions: &[Action], ex: &mut dyn Executor) -> Vec<ToolResult> {
    let mut results: Vec<ToolResult> = Vec::new();
    let mut i = 0;
    if let Some(f) = actions.first().filter(|a| a.tool == SOURCES) {
        i = 1;
        ex.say("\n== sources");
        if !ex.run(f) {
            let url = f.argv.iter().rev().nth(1).cloned().unwrap_or_default();
            let mut tools: Vec<&'static str> = Vec::new();
            for a in actions.get(1..).unwrap_or_default() {
                if !tools.contains(&a.tool) {
                    tools.push(a.tool);
                }
            }
            return tools.into_iter().map(|tool| ToolResult { tool, ok: false, note: format!("cannot fetch the sources from {url}") }).collect();
        }
    }
    while let Some(first) = actions.get(i) {
        let tool = first.tool;
        let mut j = i;
        while actions.get(j).is_some_and(|a| a.tool == tool) {
            j += 1;
        }
        let group = actions.get(i..j).unwrap_or_default();
        i = j;
        ex.say(&format!("\n== vbsd-{tool}"));
        results.push(run_group(tool, group, ex));
    }
    results
}

fn run_group(tool: &'static str, group: &[Action], ex: &mut dyn Executor) -> ToolResult {
    let fail = |note: String| ToolResult { tool, ok: false, note };
    for a in group {
        match a.kind {
            Kind::Uninstall => {
                // argv: privilege, sh, .../uninstall.sh
                let script = a.argv.last().cloned().unwrap_or_default();
                if !ex.is_file(&script) {
                    return fail(format!("no sources for vbsd-{tool} at {script} (install it with this tool first, or use --from)"));
                }
                if !ex.run(a) {
                    return fail("the uninstaller stopped; read what it says above".to_string());
                }
            }
            Kind::Fetch => {
                if !ex.run(a) {
                    return fail("cannot fetch the sources".to_string());
                }
            }
            Kind::Build => {
                let installer = format!("{}/contrib/freebsd/install.sh", dir_of(a));
                if !ex.is_file(&installer) {
                    return fail(format!("vbsd-{tool} has no contrib/freebsd/install.sh in {}", dir_of(a)));
                }
                if !ex.run(a) {
                    return fail(format!("building vbsd-{tool} failed; it was not installed"));
                }
            }
            Kind::Install => {
                if !ex.run(a) {
                    return fail(format!("the installer of vbsd-{tool} stopped; read what it says above"));
                }
            }
        }
    }
    ToolResult { tool, ok: true, note: String::new() }
}

/// What the plain (no screen) run prints at the end, and its exit code: the script's lines.
#[must_use]
pub fn summary(results: &[ToolResult], uninstall: bool, account: &str) -> (String, i32) {
    let mut s = String::new();
    for r in results.iter().filter(|r| !r.ok) {
        s.push_str(&r.note);
        s.push('\n');
    }
    s.push('\n');
    let list = |ok: bool| results.iter().filter(|r| r.ok == ok).fold(String::new(), |mut a, r| {
        let _ = write!(a, " vbsd-{}", r.tool);
        a
    });
    if results.iter().any(|r| r.ok) {
        let _ = writeln!(s, "Done:{}", list(true));
    }
    if results.iter().any(|r| !r.ok) {
        let _ = writeln!(s, "Not done:{}", list(false));
        return (s, 1);
    }
    if !uninstall {
        let _ = write!(s, "\nNext: run a tool as {account}, for example  vbsd-net --local  (each tool's README.txt explains remote use).\n");
        s.push_str("Remove them again with:  sh vbsd-install --uninstall --all\n");
    }
    (s, 0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::plan::{build, PlanInput};
    use crate::tools::find;

    struct Rec {
        ran: Vec<String>,
        fail_on: Option<String>,
        files: bool,
    }

    impl Executor for Rec {
        fn run(&mut self, a: &Action) -> bool {
            self.ran.push(a.line.clone());
            self.fail_on.as_deref() != Some(a.line.as_str())
        }
        fn is_file(&self, _: &str) -> bool {
            self.files
        }
        fn say(&mut self, _: &str) {}
    }

    fn two() -> Vec<Action> {
        let tools = [find("net").unwrap(), find("fw").unwrap()];
        let i = PlanInput { uninstall: false, tools: &tools, account: "admin", jails: &[], from: Some("/src"), git_ref: None, repo_url: "https://x", work: "/w", user: "admin", privilege: "sudo" };
        build(&i)
    }

    #[test]
    fn everything_runs_in_order_when_nothing_fails() {
        let mut r = Rec { ran: vec![], fail_on: None, files: true };
        let res = execute(&two(), &mut r);
        assert_eq!(r.ran.len(), 4);
        assert!(res.iter().all(|x| x.ok));
    }

    #[test]
    fn a_failed_build_stops_that_tool_and_the_next_one_still_runs() {
        let acts = two();
        let bad = acts.iter().find(|a| a.tool == "net" && a.kind == Kind::Build).unwrap().line.clone();
        let mut r = Rec { ran: vec![], fail_on: Some(bad), files: true };
        let res = execute(&acts, &mut r);
        assert_eq!(res.iter().map(|x| x.ok).collect::<Vec<_>>(), [false, true]);
        assert!(res.first().unwrap().note.contains("was not installed"));
        // net: build only (no install); fw: build and install
        assert_eq!(r.ran.len(), 3);
        assert!(!r.ran.iter().any(|l| l.contains("vbsd-net") && l.contains("install.sh")));
    }

    fn fetched(tools: &[&'static crate::tools::Tool]) -> Vec<Action> {
        let i = PlanInput { uninstall: false, tools, account: "admin", jails: &[], from: None, git_ref: None, repo_url: "https://x/vbsd", work: "/w", user: "admin", privilege: "sudo" };
        build(&i)
    }

    #[test]
    fn the_sources_are_fetched_once_and_then_every_tool_runs() {
        let acts = fetched(&[find("net").unwrap(), find("fw").unwrap()]);
        let mut r = Rec { ran: vec![], fail_on: None, files: true };
        let res = execute(&acts, &mut r);
        assert_eq!(r.ran.len(), 5);
        assert_eq!(res.iter().map(|x| (x.tool, x.ok)).collect::<Vec<_>>(), [("net", true), ("fw", true)], "the fetch is not a tool of its own");
    }

    #[test]
    fn a_failed_fetch_leaves_every_tool_not_done_and_runs_nothing_else() {
        let acts = fetched(&[find("net").unwrap(), find("fw").unwrap()]);
        let bad = acts.first().unwrap().line.clone();
        let mut r = Rec { ran: vec![], fail_on: Some(bad), files: true };
        let res = execute(&acts, &mut r);
        assert_eq!(r.ran.len(), 1);
        assert_eq!(res.iter().map(|x| (x.tool, x.ok)).collect::<Vec<_>>(), [("net", false), ("fw", false)]);
        assert!(res.iter().all(|x| x.note == "cannot fetch the sources from https://x/vbsd"));
    }

    #[test]
    fn missing_sources_are_said_before_anything_runs() {
        let mut r = Rec { ran: vec![], fail_on: None, files: false };
        let res = execute(&two(), &mut r);
        assert!(r.ran.is_empty());
        assert!(res.iter().all(|x| !x.ok && x.note.contains("install.sh")));
    }

    #[test]
    fn the_summary_names_what_was_done_and_what_was_not() {
        let r = vec![ToolResult { tool: "net", ok: true, note: String::new() }, ToolResult { tool: "fw", ok: false, note: "the installer of vbsd-fw stopped".into() }];
        let (s, code) = summary(&r, false, "admin");
        assert_eq!(code, 1);
        assert!(s.contains("the installer of vbsd-fw stopped\n"));
        assert!(s.contains("Done: vbsd-net\n") && s.contains("Not done: vbsd-fw\n"));
        assert!(!s.contains("Next:"));
    }

    #[test]
    fn a_clean_install_ends_with_the_next_steps_and_a_removal_does_not() {
        let r = vec![ToolResult { tool: "net", ok: true, note: String::new() }];
        let (s, code) = summary(&r, false, "admin");
        assert_eq!(code, 0);
        assert!(s.contains("Next: run a tool as admin") && s.contains("--uninstall --all"));
        assert!(!summary(&r, true, "admin").0.contains("Next:"));
    }
}
