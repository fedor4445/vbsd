//! Which tools are installed, and at what version: ask the program itself.

use crate::tools::Tool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOut {
    pub code: i32,
    pub stdout: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// There is no such program.
    NotFound,
    /// It did not answer in time.
    TimedOut,
    Other(String),
}

/// Runs a program and says what it printed. The real one starts processes; tests use a fake.
pub trait Runner {
    /// # Errors
    /// [`RunError::NotFound`] when the program is not installed.
    fn run(&self, program: &str, args: &[&str]) -> Result<RunOut, RunError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    pub tool: &'static str,
    pub installed: bool,
    /// What `--version` said, when it said something usable.
    pub version: Option<String>,
}

/// `vbsd-x 0.1.0` gives `0.1.0`; anything else gives nothing.
#[must_use]
pub fn parse_version(text: &str) -> Option<String> {
    let last = text.lines().next()?.split_whitespace().last()?;
    last.chars().next().is_some_and(|c| c.is_ascii_digit()).then(|| last.to_string())
}

#[must_use]
pub fn detect(r: &dyn Runner, t: &'static Tool) -> Detected {
    match r.run(&t.program(), &["--version"]) {
        Err(RunError::NotFound) => Detected { tool: t.key, installed: false, version: None },
        Err(RunError::Other(_) | RunError::TimedOut) => Detected { tool: t.key, installed: true, version: None },
        Ok(o) => Detected { tool: t.key, installed: true, version: if o.code == 0 { parse_version(&o.stdout) } else { None } },
    }
}

#[must_use]
pub fn detect_all(r: &dyn Runner) -> Vec<Detected> {
    crate::tools::TOOLS.iter().map(|t| detect(r, t)).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tools::TOOLS;

    struct Fake;

    impl Runner for Fake {
        fn run(&self, program: &str, args: &[&str]) -> Result<RunOut, RunError> {
            assert_eq!(args, ["--version"], "only the version is asked");
            match program {
                "vbsd-net" => Ok(RunOut { code: 0, stdout: "vbsd-net 0.1.0\n".into() }),
                "vbsd-fw" => Ok(RunOut { code: 2, stdout: String::new() }),
                "vbsd-vpn" => Err(RunError::Other("permission denied".into())),
                "vbsd-dns" => Ok(RunOut { code: 0, stdout: "something odd\n".into() }),
                _ => Err(RunError::NotFound),
            }
        }
    }

    #[test]
    fn a_tool_is_installed_when_its_program_exists_and_the_version_is_read_when_it_can_be() {
        let d = detect_all(&Fake);
        let get = |k: &str| d.iter().find(|x| x.tool == k).unwrap().clone();
        assert_eq!((get("net").installed, get("net").version.as_deref()), (true, Some("0.1.0")));
        assert_eq!((get("fw").installed, get("fw").version), (true, None), "present, version unreadable");
        assert_eq!((get("vpn").installed, get("vpn").version), (true, None));
        assert_eq!((get("dns").installed, get("dns").version), (true, None));
        assert!(!get("ids").installed && !get("dhcp").installed);
        assert_eq!(d.len(), TOOLS.len());
    }
}
