//! The command line, read the way the shell script read it: left to right, the first problem wins.

use crate::tools::TOOLS;

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// The tool names as given (not yet checked); empty with `apps_given` false means "ask".
    pub apps: Vec<String>,
    pub apps_given: bool,
    pub account: Option<String>,
    pub jails: Vec<String>,
    pub from: Option<String>,
    pub git_ref: Option<String>,
    pub uninstall: bool,
    pub ask: bool,
    pub dry_run: bool,
    pub yes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Run(Options),
    List,
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgError {
    /// A sentence for `vbsd-install: ...`.
    Die(String),
    /// An option nobody knows: the usage is printed too.
    UnknownOption(String),
}

fn die<T>(m: &str) -> Result<T, ArgError> {
    Err(ArgError::Die(m.to_string()))
}

/// A tag or branch name: letters, digits and `. _ / -`, not starting with `-`, at most 100.
#[must_use]
pub fn valid_ref(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.len() <= 100 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
}

/// An ordinary account name the tools accept: not root, letters, digits and `. _ -`, at most 32.
#[must_use]
pub fn valid_account(s: &str) -> bool {
    !s.is_empty() && s != "root" && !s.starts_with('-') && s.len() <= 32 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A jail name: letters, digits, `_` and `-`, not starting with `-`, at most 32.
#[must_use]
pub fn valid_jail(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.len() <= 32 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

/// # Errors
/// [`ArgError`] for the first thing wrong.
pub fn parse(args: &[String]) -> Result<Parsed, ArgError> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--all" => {
                o.apps = TOOLS.iter().map(|t| t.key.to_string()).collect();
                o.apps_given = true;
            }
            "--apps" => {
                let Some(v) = it.next() else { return die("--apps needs a list") };
                o.apps = v.replace(',', " ").split_whitespace().map(str::to_string).collect();
                o.apps_given = true;
            }
            "--account" => {
                let Some(v) = it.next() else { return die("--account needs a name") };
                o.account = Some(v.clone());
            }
            "--jail" => {
                let Some(v) = it.next() else { return die("--jail needs a name") };
                o.jails.push(v.clone());
            }
            "--from" => {
                let Some(v) = it.next() else { return die("--from needs a folder") };
                o.from = Some(v.clone());
            }
            "--ref" => {
                let Some(v) = it.next() else { return die("--ref needs a tag or branch") };
                if !valid_ref(v) {
                    return die(&format!("not a tag or branch name: {v}"));
                }
                o.git_ref = Some(v.clone());
            }
            "--uninstall" => o.uninstall = true,
            "--ask" => o.ask = true,
            "--dry-run" => o.dry_run = true,
            "--yes" => o.yes = true,
            "--list" => return Ok(Parsed::List),
            "-h" | "--help" => return Ok(Parsed::Help),
            other => return Err(ArgError::UnknownOption(other.to_string())),
        }
    }
    Ok(Parsed::Run(o))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Parsed, ArgError> {
        parse(&a.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    #[test]
    fn options_are_read_left_to_right_and_the_last_apps_wins() {
        let Ok(Parsed::Run(o)) = p(&["--all", "--apps", "net,dns", "--jail", "a", "--jail", "b", "--ref", "v1.2"]) else { panic!() };
        assert_eq!(o.apps, ["net", "dns"]);
        assert!(o.apps_given && o.git_ref.as_deref() == Some("v1.2") && o.jails == ["a", "b"]);
        assert_eq!(p(&["--list", "--bogus"]), Ok(Parsed::List), "--list answers before a later mistake");
        assert_eq!(p(&["--bogus", "--list"]), Err(ArgError::UnknownOption("--bogus".into())));
    }

    #[test]
    fn a_missing_value_and_a_bad_name_are_said_in_words() {
        assert_eq!(p(&["--apps"]), Err(ArgError::Die("--apps needs a list".into())));
        assert_eq!(p(&["--ref", "-x"]), Err(ArgError::Die("not a tag or branch name: -x".into())));
        assert!(valid_account("admin") && !valid_account("root") && !valid_account("-x") && !valid_account("a b"));
        assert!(valid_jail("kea_1") && !valid_jail("a b") && !valid_jail("../x"));
        assert!(valid_ref("release/1.0") && !valid_ref("a;b") && !valid_ref(&"a".repeat(101)));
    }
}
