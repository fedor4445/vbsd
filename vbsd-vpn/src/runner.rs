//! Starting programs: the real ones, and fakes in tests.

use std::io::{self, Write};
use std::process::{Command, Stdio};

/// What a program printed (standard output and error together) and how it ended.
///
/// Its `Debug` does not show the text, because the text of `wg` can hold keys.
#[derive(Clone, PartialEq, Eq)]
pub struct RunOut {
    pub code: i32,
    pub text: String,
}

impl std::fmt::Debug for RunOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RunOut {{ code: {}, text: <{} bytes> }}", self.code, self.text.len())
    }
}

/// The programs the helper runs, by full path.
pub const WG: &str = "/usr/bin/wg";
pub const IFCONFIG: &str = "/sbin/ifconfig";
pub const SYSRC: &str = "/usr/sbin/sysrc";

pub trait Runner {
    /// # Errors
    /// An I/O error if the program cannot be started.
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut>;

    /// Like `run`, with text on the program's standard input.
    ///
    /// # Errors
    /// An I/O error if the program cannot be started.
    fn run_stdin(&self, program: &str, args: &[&str], stdin: &str) -> io::Result<RunOut>;
}

pub struct SystemRunner;

fn collect(out: &std::process::Output) -> RunOut {
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    RunOut { code: out.status.code().unwrap_or(-1), text: text.trim().to_string() }
}

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        let out = Command::new(program).args(args).stdin(Stdio::null()).output()?;
        Ok(collect(&out))
    }

    fn run_stdin(&self, program: &str, args: &[&str], stdin: &str) -> io::Result<RunOut> {
        let mut child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(stdin.as_bytes())?;
        }
        Ok(collect(&child.wait_with_output()?))
    }
}
