//! Starting programs: the real ones, and fakes in tests.

use std::io;
use std::process::{Command, Stdio};

/// What a program printed (standard output and error together) and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOut {
    pub code: i32,
    pub text: String,
}

pub trait Runner {
    /// # Errors
    /// An I/O error if the program cannot be started.
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut>;
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        let out = Command::new(program).args(args).stdin(Stdio::null()).output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).to_string();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok(RunOut { code: out.status.code().unwrap_or(-1), text: text.trim().to_string() })
    }
}
