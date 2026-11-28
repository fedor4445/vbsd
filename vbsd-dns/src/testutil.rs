//! Helpers for tests only.

use crate::runner::{RunOut, Runner};
use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

/// A folder that is removed when it goes out of scope.
pub struct TempDir(PathBuf);

impl TempDir {
    /// # Panics
    /// If the folder cannot be made.
    #[must_use]
    pub fn new(tag: &str) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!("vbsd-dns-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type Script = Box<dyn Fn(&str, &[&str]) -> io::Result<RunOut>>;

/// Records every program started and answers from a script.
pub struct FakeRunner {
    pub calls: RefCell<Vec<String>>,
    script: Script,
}

impl FakeRunner {
    pub fn new(script: impl Fn(&str, &[&str]) -> io::Result<RunOut> + 'static) -> Self {
        FakeRunner { calls: RefCell::new(Vec::new()), script: Box::new(script) }
    }

    /// Every program succeeds and prints `text`.
    #[must_use]
    pub fn ok(text: &'static str) -> Self {
        Self::new(move |_, _| Ok(RunOut { code: 0, text: text.to_string() }))
    }

    #[must_use]
    pub fn log(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }
}

impl Runner for FakeRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<RunOut> {
        self.calls.borrow_mut().push(format!("{program} {}", args.join(" ")).trim().to_string());
        (self.script)(program, args)
    }
}

pub type Call = (String, Vec<String>, Option<String>);

/// Records every process the transport starts and answers by a word on the command line.
#[derive(Default)]
pub struct FakeExec {
    calls: std::sync::Mutex<Vec<Call>>,
    answers: std::sync::Mutex<Vec<(String, crate::transport::ExecOut)>>,
}

impl FakeExec {
    /// # Panics
    /// If a lock is poisoned.
    pub fn answer(&self, needle: &str, code: i32, stdout: &str, stderr: &str) {
        self.answers.lock().unwrap().push((needle.to_string(), crate::transport::ExecOut { code, stdout: stdout.into(), stderr: stderr.into() }));
    }

    /// # Panics
    /// If a lock is poisoned.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl crate::transport::Exec for FakeExec {
    fn exec(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<crate::transport::ExecOut> {
        self.calls.lock().unwrap().push((program.to_string(), args.to_vec(), stdin.map(str::to_string)));
        let line = format!("{program} {}", args.join(" "));
        let hit = self.answers.lock().unwrap().iter().rev().find(|(k, _)| line.contains(k.as_str())).map(|(_, o)| o.clone());
        Ok(hit.unwrap_or(crate::transport::ExecOut { code: 0, stdout: String::new(), stderr: String::new() }))
    }
}
