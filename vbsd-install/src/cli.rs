//! The front half of an install: read the options, check the host, ask what is missing, print the
//! plan, and either stop (dry run, or the person said no) or hand back what to run. The questions
//! and messages are the ones the shell script used, word for word.

use crate::args::{self, ArgError, Options, Parsed};
use crate::host::Host;
use crate::plan::{self, Action, PlanInput};
use crate::tools::{self, Tool, TOOLS, USAGE};
use std::io::{BufRead, Write};

pub use crate::session::DEFAULT_REPO_URL;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    pub uninstall: bool,
    pub account: String,
    pub tools: Vec<&'static Tool>,
    pub actions: Vec<Action>,
    pub privilege: &'static str,
    pub work: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Exit(i32),
    /// Everything was checked and confirmed: run these.
    Proceed(Prepared),
}

fn die(err: &mut dyn Write, msg: &str) -> Outcome {
    let _ = writeln!(err, "vbsd-install: {msg}");
    Outcome::Exit(1)
}

/// One line of input without its newline; `None` at the end of the input.
fn read_line(input: &mut dyn BufRead) -> Option<String> {
    let mut s = String::new();
    match input.read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim_end_matches(['\n', '\r']).to_string()),
    }
}

/// Ask which tools, until there is a usable answer. `Err` carries what to return at once.
fn ask_tools(mode: &str, input: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write) -> Result<Vec<String>, Outcome> {
    let _ = writeln!(out, "Which tools do you want to {mode}?");
    let _ = write!(out, "{}", tools::list_text());
    let mut tries = 0;
    loop {
        let _ = write!(out, "Names or numbers separated by spaces, a for all, q to quit: ");
        let _ = out.flush();
        let Some(answer) = read_line(input) else { return Err(die(err, "no answer given")) };
        let mut chosen: Vec<String> = Vec::new();
        let mut bad = String::new();
        match answer.as_str() {
            "q" | "Q" => {
                let _ = writeln!(out, "nothing to do");
                return Err(Outcome::Exit(0));
            }
            "" => bad = "nothing typed".to_string(),
            "a" | "A" | "all" => chosen = TOOLS.iter().map(|t| t.key.to_string()).collect(),
            _ => {
                for w in answer.split_whitespace() {
                    let digit = w.len() == 1 && w.bytes().all(|c| (b'1'..=b'9').contains(&c));
                    if digit {
                        let n = usize::from(w.as_bytes().first().copied().unwrap_or(b'0') - b'0');
                        if let Some(t) = n.checked_sub(1).and_then(|i| TOOLS.get(i)) {
                            chosen.push(t.key.to_string());
                        }
                    } else if let Some(t) = tools::find(w) {
                        chosen.push(t.key.to_string());
                    } else if bad.is_empty() {
                        bad = format!("not a tool: {}", w.strip_prefix("vbsd-").unwrap_or(w));
                    }
                }
            }
        }
        if bad.is_empty() {
            return Ok(chosen);
        }
        let _ = writeln!(out, "{bad}; try again (a number, a name, a for all, q to quit)");
        tries += 1;
        if tries >= 5 {
            return Err(die(err, "no usable answer"));
        }
    }
}

/// Open the screens: a terminal in front of the person, and nothing said about which tools,
/// how to ask, or what to do without asking. Every flag that answers one of those keeps the
/// plain questions and output (so scripts and the handbook examples stay true).
#[must_use]
pub fn wants_screens(o: &Options, host: &dyn Host) -> bool {
    host.stdin_is_tty() && !o.apps_given && !o.ask && !o.uninstall && !o.dry_run && !o.yes
}

/// Read the options and everything the script did before it started to build.
#[allow(clippy::too_many_lines)]
pub fn prepare(args: &[String], host: &dyn Host, input: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write) -> Outcome {
    let opts: Options = match args::parse(args) {
        Ok(Parsed::List) => {
            let _ = write!(out, "{}", tools::list_text());
            return Outcome::Exit(0);
        }
        Ok(Parsed::Help) => {
            let _ = write!(out, "{USAGE}");
            return Outcome::Exit(0);
        }
        Ok(Parsed::Run(o)) => o,
        Err(ArgError::Die(m)) => return die(err, &m),
        Err(ArgError::UnknownOption(o)) => {
            let _ = write!(err, "{USAGE}");
            return die(err, &format!("unknown option: {o}"));
        }
    };
    let env = match crate::session::environment(host) {
        Ok(e) => e,
        Err(m) => return die(err, &m),
    };
    let (repo_url, privilege) = (env.repo_url.clone(), env.privilege);
    let mode = if opts.uninstall { "uninstall" } else { "install" };

    let mut words = opts.apps.clone();
    if !opts.apps_given || opts.ask {
        match ask_tools(mode, input, out, err) {
            Ok(w) => words = w,
            Err(o) => return o,
        }
    }
    let mut named: Vec<&'static Tool> = Vec::new();
    for w in &words {
        match tools::find(w) {
            Some(t) => named.push(t),
            None => return die(err, &format!("unknown tool: {} (see --list)", w.strip_prefix("vbsd-").unwrap_or(w))),
        }
    }
    let chosen: Vec<&'static Tool> = TOOLS.iter().filter(|t| named.iter().any(|n| n.key == t.key)).collect();
    if chosen.is_empty() {
        return die(err, "no tool chosen (see --list)");
    }

    let mut account = String::new();
    if !opts.uninstall {
        account = opts.account.clone().unwrap_or_default();
        if opts.account.is_none() {
            account = host.user();
            if opts.ask || (!opts.yes && host.stdin_is_tty()) {
                let _ = write!(out, "The unix account that will run the tools [{account}]: ");
                let _ = out.flush();
                let reply = read_line(input).unwrap_or_default();
                if !reply.is_empty() {
                    account = reply;
                }
            }
        }
        if !args::valid_account(&account) {
            return die(err, &format!("not an account name the tools accept: {account} (an ordinary account, not root)"));
        }
        if !host.account_exists(&account) {
            return die(err, &format!("no such account: {account}"));
        }
        if let Some(j) = opts.jails.iter().find(|j| !args::valid_jail(j)) {
            return die(err, &format!("not a jail name: {j}"));
        }
    }

    if !opts.uninstall && !opts.dry_run {
        if !host.has_program("cargo") {
            return die(err, "cargo is not installed (pkg install rust)");
        }
        if opts.from.is_none() && !host.has_program("git") {
            return die(err, "git is not installed (pkg install git)");
        }
        let mem = host.physmem();
        if mem > 0 && mem < 1_800_000_000 {
            let _ = writeln!(err, "note: this machine has under 2 GB of memory; building from source may fail or be very slow");
        }
    }

    let work = crate::session::work_dir(host);
    let user = env.user.clone();
    let input_plan = PlanInput {
        uninstall: opts.uninstall,
        tools: &chosen,
        account: &account,
        jails: &opts.jails,
        from: opts.from.as_deref(),
        git_ref: opts.git_ref.as_deref(),
        repo_url: &repo_url,
        work: &work,
        user: &user,
        privilege,
    };
    let actions = plan::build(&input_plan);
    let _ = write!(out, "{}", plan::render(&input_plan, &actions));
    if opts.dry_run {
        let _ = writeln!(out, "dry run: nothing was done");
        return Outcome::Exit(0);
    }
    if !opts.yes {
        let _ = write!(out, "Go ahead? [y/N] ");
        let _ = out.flush();
        let go = read_line(input).unwrap_or_default();
        if !matches!(go.as_str(), "y" | "Y" | "yes") {
            let _ = writeln!(out, "stopped; nothing was done");
            return Outcome::Exit(0);
        }
    }
    Outcome::Proceed(Prepared { uninstall: opts.uninstall, account, tools: chosen, actions, privilege, work })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use crate::host::FakeHost;

    fn args_of(text: &str) -> Vec<String> {
        text.lines().map(str::to_string).collect()
    }

    /// Every case the shell script was run on (FreeBSD, `tests/golden`): same output, same exit code.
    #[test]
    fn screens_open_only_for_a_person_at_a_terminal_who_named_no_tools() {
        let mut h = FakeHost::default();
        h.tty = true;
        let o = Options::default();
        assert!(wants_screens(&o, &h));
        h.tty = false;
        assert!(!wants_screens(&o, &h));
        h.tty = true;
        for o in [
            Options { apps_given: true, ..Options::default() },
            Options { ask: true, ..Options::default() },
            Options { uninstall: true, ..Options::default() },
            Options { dry_run: true, ..Options::default() },
            Options { yes: true, ..Options::default() },
        ] {
            assert!(!wants_screens(&o, &h), "{o:?}");
        }
    }

    #[test]
    fn the_output_is_what_the_shell_script_printed() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().filter_map(Result::ok).filter_map(|e| e.file_name().to_string_lossy().strip_suffix(".args").map(str::to_string)).collect();
        names.sort();
        assert!(names.len() >= 20, "{names:?}");
        for name in names {
            let read = |ext: &str| std::fs::read_to_string(dir.join(format!("{name}.{ext}"))).unwrap();
            let mut host = FakeHost::default();
            if name == "err-base-url" {
                host.env.insert("VBSD_REPO_URL".into(), "http://x".into());
            }
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let stdin = read("stdin");
            let outcome = prepare(&args_of(&read("args")), &host, &mut stdin.as_bytes(), &mut out, &mut err);
            let code = match outcome {
                Outcome::Exit(c) => c,
                Outcome::Proceed(_) => panic!("{name}: no golden case runs anything"),
            };
            assert_eq!(String::from_utf8(out).unwrap(), read("out"), "{name}: stdout");
            assert_eq!(String::from_utf8(err).unwrap(), read("err"), "{name}: stderr");
            assert_eq!(code.to_string(), read("code").trim(), "{name}: exit code");
        }
    }

    fn go(args: &[&str], stdin: &str, host: &FakeHost) -> (Outcome, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let o = prepare(&args.iter().map(ToString::to_string).collect::<Vec<_>>(), host, &mut stdin.as_bytes(), &mut out, &mut err);
        (o, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn nothing_is_chosen_unless_the_person_names_it() {
        let h = FakeHost::default();
        let (o, out, _) = go(&["--dry-run"], "\n", &h);
        assert_eq!(o, Outcome::Exit(1), "{out}");
        assert!(out.contains("nothing typed"), "an empty answer chooses nothing: {out}");
        assert!(!out.contains("Plan"));
    }

    #[test]
    fn the_actions_are_exactly_the_lines_of_the_plan_and_run_in_order() {
        let h = FakeHost::default();
        let (o, out, _) = go(&["--apps", "dns,net", "--account", "admin", "--from", "/s", "--yes", "--jail", "kea"], "", &h);
        let Outcome::Proceed(p) = o else { panic!("{out}") };
        let lines: Vec<&str> = p.actions.iter().map(|a| a.line.as_str()).collect();
        assert_eq!(
            lines,
            [
                "  vbsd-net: cargo build --release --locked   (as admin)",
                "  vbsd-net: sudo sh contrib/freebsd/install.sh admin --jail kea",
                "  vbsd-dns: cargo build --release --locked   (as admin)",
                "  vbsd-dns: sudo sh contrib/freebsd/install.sh admin --jail kea",
            ]
        );
        assert!(lines.iter().all(|l| out.contains(l)), "every action is on screen: {out}");
        assert_eq!(p.actions.get(1).map(|a| a.argv.clone()), Some(["sudo", "sh", "contrib/freebsd/install.sh", "admin", "--jail", "kea"].map(String::from).to_vec()));
        assert_eq!(p.actions.get(1).and_then(|a| a.cwd.clone()).as_deref(), Some("/s/vbsd-net"));
    }

    #[test]
    fn a_go_ahead_of_yes_proceeds_and_anything_else_stops() {
        let h = FakeHost::default();
        assert!(matches!(go(&["--apps", "net", "--from", "/s"], "y\n", &h).0, Outcome::Proceed(_)));
        assert!(matches!(go(&["--apps", "net", "--from", "/s"], "yes\n", &h).0, Outcome::Proceed(_)));
        assert_eq!(go(&["--apps", "net", "--from", "/s"], "\n", &h).0, Outcome::Exit(0));
        assert_eq!(go(&["--apps", "net", "--from", "/s"], "maybe\n", &h).0, Outcome::Exit(0));
    }

    #[test]
    fn a_real_run_needs_cargo_and_git_but_a_dry_run_and_an_uninstall_do_not() {
        let mut h = FakeHost::default();
        h.programs.clear();
        assert!(go(&["--apps", "net", "--yes"], "", &h).2.contains("cargo is not installed"));
        assert_eq!(go(&["--apps", "net", "--dry-run"], "", &h).0, Outcome::Exit(0));
        assert!(matches!(go(&["--apps", "net", "--uninstall", "--yes", "--from", "/s"], "", &h).0, Outcome::Proceed(_)));
        h.programs = vec!["cargo".into()];
        assert!(go(&["--apps", "net", "--yes"], "", &h).2.contains("git is not installed"));
        assert!(matches!(go(&["--apps", "net", "--yes", "--from", "/s"], "", &h).0, Outcome::Proceed(_)), "--from needs no git");
    }

    #[test]
    fn root_a_foreign_system_and_no_privilege_tool_are_refused_before_anything_is_asked() {
        let mut h = FakeHost::default();
        h.uid = 0;
        assert!(go(&["--apps", "net", "--dry-run"], "", &h).2.contains("not as root"));
        h = FakeHost::default();
        h.freebsd = false;
        assert!(go(&["--apps", "net", "--dry-run"], "", &h).2.contains("for FreeBSD"));
        h = FakeHost::default();
        h.privilege = None;
        assert!(go(&["--apps", "net", "--dry-run"], "", &h).2.contains("neither sudo nor doas"));
        h.privilege = Some("doas");
        assert!(go(&["--apps", "net", "--dry-run", "--account", "admin", "--from", "/s"], "", &h).1.contains("  vbsd-net: doas sh contrib/freebsd/install.sh admin"));
    }

    #[test]
    fn the_sources_folder_follows_the_cache_variable_then_home() {
        let mut h = FakeHost::default();
        assert!(go(&["--apps", "net", "--dry-run", "--account", "admin"], "", &h).1.contains("into /home/admin/.cache/vbsd-install/src/vbsd\n"));
        h.env.insert("XDG_CACHE_HOME".into(), "/var/tmp/c".into());
        assert!(go(&["--apps", "net", "--dry-run", "--account", "admin"], "", &h).1.contains("into /var/tmp/c/vbsd-install/src/vbsd\n"));
    }
}
