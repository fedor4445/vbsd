//! The exact list of things a choice would run. The plan text, `--dry-run` and (later) the
//! confirm screen all come from this one list, so what is shown is what runs.

use crate::tools::Tool;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Fetch,
    Build,
    Install,
    Uninstall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub tool: &'static str,
    pub kind: Kind,
    /// The line of the plan.
    pub line: String,
    /// The program and its arguments. For [`Kind::Fetch`] this is the first-time form (a clone); an
    /// existing checkout is updated instead.
    pub argv: Vec<String>,
    /// Where to run it (`None`: anywhere).
    pub cwd: Option<String>,
}

#[derive(Clone, Copy)]
pub struct PlanInput<'a> {
    pub uninstall: bool,
    pub tools: &'a [&'static Tool],
    pub account: &'a str,
    pub jails: &'a [String],
    pub from: Option<&'a str>,
    pub git_ref: Option<&'a str>,
    pub repo_url: &'a str,
    /// The folder the sources are kept in (`.../vbsd-install`).
    pub work: &'a str,
    /// Who builds (the person running the installer).
    pub user: &'a str,
    pub privilege: &'a str,
}

/// The `tool` of the one fetch: the whole repository, shared by every tool.
pub const SOURCES: &str = "sources";

/// Where the repository is cloned: every tool is a folder in it.
#[must_use]
pub fn repo_dir(work: &str) -> String {
    format!("{work}/src/vbsd")
}

/// Where the sources of one tool are: `FROM/vbsd-KEY`, or its folder in the clone.
#[must_use]
pub fn tool_dir(from: Option<&str>, work: &str, key: &str) -> String {
    match from {
        Some(f) => format!("{f}/vbsd-{key}"),
        None => format!("{}/vbsd-{key}", repo_dir(work)),
    }
}

#[must_use]
pub fn src_dir(i: &PlanInput, key: &str) -> String {
    tool_dir(i.from, i.work, key)
}

/// ` --jail NAME` for each jail, except for tools that have no jail mode.
fn jail_words(i: &PlanInput, key: &str) -> Vec<String> {
    if key == "ids" {
        return Vec::new();
    }
    i.jails.iter().flat_map(|j| ["--jail".to_string(), j.clone()]).collect()
}

#[must_use]
pub fn build(i: &PlanInput) -> Vec<Action> {
    let mut out = Vec::new();
    if !i.uninstall && i.from.is_none() && !i.tools.is_empty() {
        let dir = repo_dir(i.work);
        let reference = i.git_ref.map_or(String::new(), |r| format!(" ({r})"));
        let mut argv: Vec<String> = ["git", "clone", "--quiet", "--depth", "1"].map(String::from).to_vec();
        if let Some(r) = i.git_ref {
            argv.extend(["--branch".to_string(), r.to_string()]);
        }
        argv.extend([i.repo_url.to_string(), dir.clone()]);
        out.push(Action { tool: SOURCES, kind: Kind::Fetch, line: format!("  fetch {}{reference} into {dir}", i.repo_url), argv, cwd: None });
    }
    for t in i.tools {
        let key = t.key;
        let dir = src_dir(i, key);
        if i.uninstall {
            out.push(Action {
                tool: key,
                kind: Kind::Uninstall,
                line: format!("  vbsd-{key}: {} sh {dir}/contrib/freebsd/uninstall.sh", i.privilege),
                argv: vec![i.privilege.to_string(), "sh".into(), format!("{dir}/contrib/freebsd/uninstall.sh")],
                cwd: None,
            });
            continue;
        }
        out.push(Action {
            tool: key,
            kind: Kind::Build,
            line: format!("  vbsd-{key}: cargo build --release --locked   (as {})", i.user),
            argv: ["cargo", "build", "--release", "--locked"].map(String::from).to_vec(),
            cwd: Some(dir.clone()),
        });
        let jails = jail_words(i, key);
        let mut argv = vec![i.privilege.to_string(), "sh".into(), "contrib/freebsd/install.sh".into(), i.account.to_string()];
        argv.extend(jails.iter().cloned());
        let tail = jails.chunks(2).fold(String::new(), |mut acc, w| {
            let _ = write!(acc, " --jail {}", w.get(1).map_or("", String::as_str));
            acc
        });
        out.push(Action { tool: key, kind: Kind::Install, line: format!("  vbsd-{key}: {} sh contrib/freebsd/install.sh {}{tail}", i.privilege, i.account), argv, cwd: Some(dir) });
    }
    out
}

/// Only the fetch of the sources: nothing is built and nothing is installed. Empty when the
/// sources come from `--from`.
#[must_use]
pub fn fetch_only(i: &PlanInput) -> Vec<Action> {
    build(&PlanInput { uninstall: false, ..*i }).into_iter().filter(|a| a.kind == Kind::Fetch).collect()
}

/// The plan of a download: the same lines, a different heading, and what stays undone.
#[must_use]
pub fn render_download(actions: &[Action]) -> String {
    let mut s = String::from("\nPlan (download):\n");
    for a in actions {
        s.push_str(&a.line);
        s.push('\n');
    }
    s.push_str("  (nothing is built or installed)\n\n");
    s
}

/// The plan as the script printed it (a blank line, the heading, the lines, a blank line).
#[must_use]
pub fn render(i: &PlanInput, actions: &[Action]) -> String {
    let mut s = format!("\nPlan ({}):\n", if i.uninstall { "uninstall" } else { "install" });
    for a in actions {
        s.push_str(&a.line);
        s.push('\n');
    }
    if !i.uninstall && !i.jails.is_empty() && i.tools.iter().any(|t| t.key == "ids") {
        s.push_str("  (vbsd-ids has no jail mode: the jails are not applied to it)\n");
    }
    s.push('\n');
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tools::find;

    fn input<'a>(tools: &'a [&'static Tool], from: Option<&'a str>, uninstall: bool) -> PlanInput<'a> {
        PlanInput { uninstall, tools, account: "admin", jails: &[], from, git_ref: None, repo_url: "https://example.org/vbsd", work: "/w", user: "admin", privilege: "sudo" }
    }

    #[test]
    fn one_fetch_of_the_whole_repository_comes_first_and_each_tool_builds_in_its_folder() {
        let tools = [find("net").unwrap(), find("fw").unwrap()];
        let a = build(&input(&tools, None, false));
        let fetches: Vec<&Action> = a.iter().filter(|x| x.kind == Kind::Fetch).collect();
        assert_eq!(fetches.len(), 1);
        let f = fetches.first().unwrap();
        assert_eq!(a.first().unwrap().kind, Kind::Fetch);
        assert_eq!(f.tool, SOURCES);
        assert_eq!(f.argv.iter().rev().take(2).collect::<Vec<_>>(), [&"/w/src/vbsd".to_string(), &"https://example.org/vbsd".to_string()]);
        assert_eq!(f.line, "  fetch https://example.org/vbsd into /w/src/vbsd");
        let builds: Vec<Option<String>> = a.iter().filter(|x| x.kind == Kind::Build).map(|x| x.cwd.clone()).collect();
        assert_eq!(builds, [Some("/w/src/vbsd/vbsd-net".to_string()), Some("/w/src/vbsd/vbsd-fw".to_string())]);
    }

    #[test]
    fn no_fetch_with_from_on_removal_or_with_no_tools() {
        let tools = [find("net").unwrap()];
        assert!(build(&input(&tools, Some("/s"), false)).iter().all(|x| x.kind != Kind::Fetch));
        assert!(build(&input(&tools, None, true)).iter().all(|x| x.kind != Kind::Fetch));
        assert!(build(&input(&[], None, false)).is_empty());
        assert_eq!(src_dir(&input(&tools, Some("/s"), false), "net"), "/s/vbsd-net");
        assert_eq!(src_dir(&input(&tools, None, true), "net"), "/w/src/vbsd/vbsd-net");
    }

    #[test]
    fn a_download_is_the_one_fetch() {
        let tools = [find("net").unwrap(), find("dns").unwrap()];
        let a = fetch_only(&input(&tools, None, false));
        assert_eq!(a.len(), 1);
        assert!(render_download(&a).contains("  fetch https://example.org/vbsd into /w/src/vbsd\n"));
    }
}
