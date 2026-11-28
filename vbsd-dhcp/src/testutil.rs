//! Helpers for tests only.

#![allow(clippy::missing_panics_doc, clippy::must_use_candidate)]

use std::io;
use std::sync::Mutex;

// ---- a fake command runner and a sample Kea directory, for the apply flow ----

use crate::change::{KeaPaths, RunOut, Runner};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

type EnvList = Vec<(String, String)>;

/// Records every command, answers 0 unless scripted, and snapshots files for the tests.
#[derive(Default)]
pub struct FakeRunner {
    calls: Mutex<Vec<String>>,
    envs: Mutex<Vec<EnvList>>,
    scripted: Mutex<HashMap<String, VecDeque<i32>>>,
    watch: Mutex<Option<PathBuf>>,
    watched: Mutex<Vec<Option<String>>>,
    checked: Mutex<Vec<(PathBuf, String)>>,
    modes: Mutex<Vec<(u32, u32)>>,
    answers: Mutex<Vec<(String, String)>>,
    inputs: Mutex<Vec<String>>,
    fail_texts: Mutex<Vec<(String, String)>>,
}

impl FakeRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next runs of a program whose name contains `program` answer these exit codes in turn.
    pub fn script(&self, program: &str, codes: &[i32]) {
        self.scripted.lock().unwrap().insert(program.to_string(), codes.iter().copied().collect());
    }

    /// When a command whose program name contains `program` fails, it prints `text`.
    pub fn fail_text(&self, program: &str, text: &str) {
        self.fail_texts.lock().unwrap().push((program.to_string(), text.to_string()));
    }

    /// The text sent to the standard input of each `run_input` call.
    pub fn inputs(&self) -> Vec<String> {
        self.inputs.lock().unwrap().clone()
    }

    /// A command whose program name contains `program` prints `text` and succeeds.
    pub fn answer(&self, program: &str, text: &str) {
        self.answers.lock().unwrap().push((program.to_string(), text.to_string()));
    }

    /// Remember the content of this file at the time of every command.
    pub fn watch(&self, path: &Path) {
        *self.watch.lock().unwrap() = Some(path.to_path_buf());
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    pub fn envs(&self) -> Vec<EnvList> {
        self.envs.lock().unwrap().clone()
    }

    pub fn watched(&self) -> Vec<Option<String>> {
        self.watched.lock().unwrap().clone()
    }

    /// For every `kea-dhcp4` run: the permission bits of the config file it was given and of its folder.
    pub fn modes(&self) -> Vec<(u32, u32)> {
        self.modes.lock().unwrap().clone()
    }

    /// For every `kea-dhcp4` run: the config path it was given and that file's text at that moment.
    pub fn checked(&self) -> Vec<(PathBuf, String)> {
        self.checked.lock().unwrap().clone()
    }
}

impl Runner for FakeRunner {
    fn run_input(&self, program: &str, args: &[&str], env: &[(&str, &str)], input: &str) -> std::io::Result<RunOut> {
        self.inputs.lock().unwrap().push(input.to_string());
        self.run(program, args, env)
    }

    fn run(&self, program: &str, args: &[&str], env: &[(&str, &str)]) -> std::io::Result<RunOut> {
        self.calls.lock().unwrap().push(format!("{program} {}", args.join(" ")));
        self.envs.lock().unwrap().push(env.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        let snapshot = self.watch.lock().unwrap().as_ref().map(|p| std::fs::read_to_string(p).ok());
        if let Some(s) = snapshot {
            self.watched.lock().unwrap().push(s);
        }
        if program.rsplit('/').next() == Some("kea-dhcp4") {
            if let Some(last) = args.last() {
                let text = std::fs::read_to_string(last).unwrap_or_default();
                self.checked.lock().unwrap().push((PathBuf::from(last), text));
                let mode = |p: &Path| std::fs::metadata(p).map_or(0, |m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
                let dir = Path::new(last).parent().map(Path::to_path_buf).unwrap_or_default();
                self.modes.lock().unwrap().push((mode(Path::new(last)), mode(&dir)));
            }
        }
        let code = self
            .scripted
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(k, _)| program.contains(k.as_str()))
            .and_then(|(_, q)| q.pop_front())
            .unwrap_or(0);
        let text = if code == 0 {
            self.answers.lock().unwrap().iter().find(|(k, _)| program.contains(k.as_str())).map(|(_, t)| t.clone()).unwrap_or_default()
        } else {
            let custom = self.fail_texts.lock().unwrap().iter().find(|(k, _)| program.contains(k.as_str())).map(|(_, t)| t.clone());
            custom.unwrap_or_else(|| format!("{program} failed (scripted {code})"))
        };
        Ok(RunOut { code, text })
    }
}

/// A temporary Kea directory: a main config that includes one managed file, plus a backup folder.
pub struct KeaTree {
    pub dir: PathBuf,
    pub conf: PathBuf,
    pub managed: PathBuf,
    pub backups: PathBuf,
    pub paths: KeaPaths,
}

pub fn sample_kea_tree(tag: &str) -> KeaTree {
    let dir = std::env::temp_dir().join(format!("vbsd-dhcp-kea-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let backups = dir.join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    let managed = dir.join("reservations-1.json");
    std::fs::write(&managed, "[]\n").unwrap();
    let conf = dir.join("kea-dhcp4.conf");
    std::fs::write(
        &conf,
        format!(
            "{{ \"Dhcp4\": {{ \"subnet4\": [ {{ \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"reservations\": <?include \"{}\"?> }} ] }} }}\n",
            managed.display()
        ),
    )
    .unwrap();
    let paths = KeaPaths {
        conf: conf.clone(),
        backup_dir: backups.clone(),
        lock_file: backups.join(".kea-lock"),
        check: vec!["kea-dhcp4".into(), "-t".into()],
        reload: vec!["keactrl".into(), "reload".into(), "-s".into(), "dhcp4".into()],
        status: vec!["kea-status".into()],
    };
    KeaTree { dir, conf, managed, backups, paths }
}

/// Like [`sample_kea_tree`] but with the reservations inline in the main config and a lease file,
/// the way an owner's hand-written config looks before setup.
pub fn inline_kea_tree(tag: &str) -> KeaTree {
    let t = sample_kea_tree(tag);
    let leases = t.dir.join("kea-leases4.csv");
    std::fs::write(
        &leases,
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n192.0.2.150,aa:bb:cc:00:00:07,,600,9999999999,1,0,0,laptop,0,,0\n",
    )
    .unwrap();
    std::fs::write(
        &t.conf,
        format!(
            "// hand-written\n{{ \"Dhcp4\": {{\n  \"lease-database\": {{ \"type\": \"memfile\", \"name\": \"{}\" }},\n  \"subnet4\": [\n    {{ \"id\": 1, \"subnet\": \"192.0.2.0/24\",\n      \"reservations\": [\n        {{ \"hw-address\": \"aa:bb:cc:00:00:01\", \"ip-address\": \"192.0.2.20\", \"hostname\": \"printer\" }}\n      ] }}\n  ] }} }}\n",
            leases.display()
        ),
    )
    .unwrap();
    let _ = std::fs::remove_file(&t.managed);
    t
}


pub type Call = (String, Vec<String>, Option<String>);

/// Records every process the transport starts and answers by a word on the command line.
#[derive(Default)]
pub struct FakeExec {
    calls: Mutex<Vec<Call>>,
    answers: Mutex<Vec<(String, crate::transport::ExecOut)>>,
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
