//! The root helper's verbs. Each one is deterministic and validates its own arguments again,
//! whatever sudoers allowed: the person who can run them is not trusted with more than they do.

use crate::change::{apply, restore_latest, ChangeError, Paths};
use crate::dnsconf::{self, DnsConf};
use crate::runner::Runner;
use crate::sudoers;
use std::fmt;
use std::io::{Read, Write};

/// The most text any verb reads from its input.
pub const MAX_INPUT: u64 = 1024 * 1024;
/// The most of a file or a program's answer a read verb prints.
pub const MAX_OUT: usize = 1024 * 1024;
/// The most jails `print-sudoers` lists.
pub const MAX_JAILS: usize = 16;

pub const USAGE: &str = "usage: vbsd-dns-admin show-conf | show-system | show-ifconfig | status | flush | restore | apply SHA256 | print-sudoers USER [JAIL...]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// The request itself is wrong (exit 2).
    Usage(String),
    /// The request was fine but could not be done (exit 1).
    Failed(String),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminError::Usage(m) | AdminError::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AdminError {}

impl From<ChangeError> for AdminError {
    fn from(e: ChangeError) -> Self {
        AdminError::Failed(e.to_string())
    }
}

fn failed(message: impl Into<String>) -> AdminError {
    AdminError::Failed(message.into())
}

fn usage() -> AdminError {
    AdminError::Usage(USAGE.to_string())
}

fn check_sha(text: &str) -> Result<&str, AdminError> {
    if text.len() == 64 && text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        Ok(text)
    } else {
        Err(usage())
    }
}

fn say(out: &mut dyn Write, text: &str) -> Result<(), AdminError> {
    out.write_all(text.as_bytes()).map_err(|e| failed(format!("cannot write the answer: {e}")))
}

fn read_all(input: &mut dyn Read, cap: u64, what: &str) -> Result<String, AdminError> {
    let mut text = String::new();
    input.take(cap + 1).read_to_string(&mut text).map_err(|e| failed(format!("cannot read {what}: {e}")))?;
    if text.len() as u64 > cap {
        return Err(failed(format!("{what} is too big")));
    }
    Ok(text)
}

fn read_capped(path: &std::path::Path) -> Result<Option<String>, AdminError> {
    match crate::change::open_regular(path) {
        Ok(mut f) => read_all(&mut f, MAX_OUT as u64, &path.display().to_string()).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failed(format!("cannot read {}: {e}", path.display()))),
    }
}

/// Run one verb. `args` are the arguments after the program name.
///
/// # Errors
/// [`AdminError::Usage`] for a request that is not one of the verbs or has bad arguments,
/// [`AdminError::Failed`] with a plain sentence when it cannot be done.
pub fn run(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, p: &Paths, r: &dyn Runner) -> Result<(), AdminError> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["show-conf"] => say(out, &read_capped(&p.drop_in)?.unwrap_or_default()),
        ["show-system"] => show_system(p, out),
        ["show-ifconfig"] => show_program(r, "/sbin/ifconfig", &["-a"], out),
        ["status"] => status(p, r, out),
        ["flush"] => flush(p, r, out),
        ["restore"] => {
            restore_latest(p, r)?;
            say(out, "ok\n")
        }
        ["apply", sha] => apply_verb(p, r, check_sha(sha)?, stdin, out),
        ["print-sudoers", user, jails @ ..] if jails.len() <= MAX_JAILS => {
            let jails: Vec<String> = jails.iter().map(|j| (*j).to_string()).collect();
            say(out, &sudoers::render(user, &jails).map_err(AdminError::Usage)?)
        }
        _ => Err(usage()),
    }
}

/// The system's own forwarder file and the other files of the drop-in folder, by name, for the
/// screen that says what the tool does not own (read only).
fn show_system(p: &Paths, out: &mut dyn Write) -> Result<(), AdminError> {
    let dir = p.main_conf.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
    let forward = read_capped(&dir.join("forward.conf"))?.unwrap_or_default();
    say(out, &format!("== forward.conf\n{forward}\n"))?;
    let mut names: Vec<String> = std::fs::read_dir(p.drop_in.parent().unwrap_or(std::path::Path::new("/")))
        .map(|d| d.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| std::path::Path::new(n).extension().is_some_and(|x| x == "conf")).collect())
        .unwrap_or_default();
    names.sort();
    say(out, &format!("== other files\n{}\n", names.join("\n")))
}

fn show_program(r: &dyn Runner, program: &str, args: &[&str], out: &mut dyn Write) -> Result<(), AdminError> {
    let o = r.run(program, args).map_err(|e| failed(format!("cannot run {program}: {e}")))?;
    if o.code != 0 {
        return Err(failed(format!("{program} failed: {}", o.text)));
    }
    let mut t = o.text;
    if t.len() > MAX_OUT {
        let mut cut = MAX_OUT;
        while !t.is_char_boundary(cut) {
            cut -= 1;
        }
        t.truncate(cut);
    }
    say(out, &format!("{t}\n"))
}

fn control(p: &Paths, r: &dyn Runner, cmd: &str) -> Result<String, AdminError> {
    let (program, base) = p.control.split_first().ok_or_else(|| failed("no control command is configured"))?;
    let mut args: Vec<&str> = base.iter().map(String::as_str).collect();
    args.push(cmd);
    let o = r.run(program, &args).map_err(|e| failed(format!("cannot run {program}: {e}")))?;
    if o.code != 0 {
        return Err(failed(format!("the resolver's control channel said: {}", o.text)));
    }
    Ok(o.text)
}

/// `running` plus the resolver's counters. Counters need the control channel; a resolver without it
/// still reports `running`.
fn status(p: &Paths, r: &dyn Runner, out: &mut dyn Write) -> Result<(), AdminError> {
    let st = control(p, r, "status")?;
    let mut text = format!("== status\n{st}\n== stats\n");
    if let Ok(s) = control(p, r, "stats_noreset") {
        for line in s.lines().filter(|l| l.starts_with("total.") || l.starts_with("time.up") || l.starts_with("num.answer.rcode")) {
            text.push_str(line);
            text.push('\n');
        }
    }
    say(out, &text)
}

fn flush(p: &Paths, r: &dyn Runner, out: &mut dyn Write) -> Result<(), AdminError> {
    control(p, r, "flush_zone .")?;
    say(out, "ok\n")
}

/// Settings arrive as JSON on standard input, are checked and written by this program, and the
/// caller never supplies file text. A listening address or port that changes restarts the resolver.
fn apply_verb(p: &Paths, r: &dyn Runner, sha: &str, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<(), AdminError> {
    let json = read_all(stdin, MAX_INPUT, "the request")?;
    let conf: DnsConf = serde_json::from_str(&json).map_err(|e| failed(format!("the request is not valid settings: {e}")))?;
    let text = dnsconf::render(&conf).map_err(|e| failed(format!("{e}; nothing was changed")))?;
    let old = read_capped(&p.drop_in)?.unwrap_or_default();
    let restart = match dnsconf::parse(&old) {
        Ok(o) => o.listen != conf.listen || o.port != conf.port,
        Err(_) => !conf.listen.is_empty() || conf.port.is_some(),
    };
    let done = apply(p, r, &text, sha, restart)?;
    say(out, &format!("ok {}\n", done.new_sha))?;
    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::change::sha256_hex;
    use crate::dnsconf::{empty_text, Record};
    use crate::runner::RunOut;
    use crate::testutil::{FakeRunner, TempDir};

    fn paths(t: &TempDir) -> Paths {
        let root = t.path();
        std::fs::create_dir_all(root.join("conf.d")).unwrap();
        std::fs::write(root.join("unbound.conf"), format!("server:\ninclude: {}/conf.d/*.conf\n", root.display())).unwrap();
        std::fs::write(root.join("forward.conf"), "forward-zone:\n\tname: \".\"\n\tforward-addr: 192.0.2.1\n").unwrap();
        Paths {
            drop_in: root.join("conf.d/vbsd-dns.conf"),
            main_conf: root.join("unbound.conf"),
            backup_dir: root.join("backups"),
            check: vec!["/fake/checkconf".into()],
            service: vec!["/fake/service".into(), "local_unbound".into()],
            control: vec!["/fake/control".into()],
        }
    }

    fn go(args: &[&str], stdin: &str, p: &Paths, r: &dyn Runner) -> (Result<(), AdminError>, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let res = run(&args, &mut stdin.as_bytes(), &mut out, p, r);
        (res, String::from_utf8(out).unwrap())
    }

    fn good() -> FakeRunner {
        FakeRunner::new(|prog, args| {
            let text = match (prog.rsplit('/').next().unwrap(), args.first().copied()) {
                ("checkconf", _) => "no errors".to_string(),
                ("control", Some("stats_noreset")) => "thread0.num.queries=3\ntotal.num.queries=3\ntotal.num.cachehits=1\nsecret=1\ntime.up=12.5".to_string(),
                ("control", Some("status")) => "version: 1.25.1\nverbosity: 1".to_string(),
                _ => String::new(),
            };
            Ok(RunOut { code: 0, text })
        })
    }

    #[test]
    fn apply_renders_the_settings_itself_and_installs_them() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        let conf = DnsConf { records: vec![Record::Host { name: "a.example".into(), addr: "192.0.2.5".into(), ptr: false }], ..DnsConf::default() };
        let (res, out) = go(&["apply", &sha256_hex(b"")], &serde_json::to_string(&conf).unwrap(), &p, &good());
        res.unwrap();
        assert!(out.starts_with("ok "), "{out}");
        let text = std::fs::read_to_string(&p.drop_in).unwrap();
        assert_eq!(dnsconf::parse(&text).unwrap(), conf);
        assert!(out.contains(&sha256_hex(text.as_bytes())));
    }

    #[test]
    fn apply_never_takes_raw_config_text() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        let (res, _) = go(&["apply", &sha256_hex(b"")], "server:\n\tinterface: 0.0.0.0\n", &p, &good());
        assert!(res.is_err());
        assert!(!p.drop_in.exists());
        let (res, _) = go(&["apply", &sha256_hex(b"")], "{\"listen\":[],\"port\":null,\"access\":[],\"zones\":[],\"blocked\":[],\"records\":[],\"forwards\":[],\"raw\":\"x\"}", &p, &good());
        assert!(res.is_err(), "unknown fields are refused");
    }

    #[test]
    fn apply_with_invalid_settings_changes_nothing_and_says_why() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        let r = good();
        let conf = DnsConf { listen: vec!["nope".into()], ..DnsConf::default() };
        let (res, _) = go(&["apply", &sha256_hex(b"")], &serde_json::to_string(&conf).unwrap(), &p, &r);
        assert!(res.unwrap_err().to_string().contains("nope"));
        assert!(r.log().is_empty());
    }

    #[test]
    fn a_changed_listen_address_restarts_and_other_changes_reload() {
        let tmp = TempDir::new("admin");
        let p = paths(&tmp);
        let r = good();
        let first = DnsConf { listen: vec!["192.0.2.1".into()], ..DnsConf::default() };
        go(&["apply", &sha256_hex(b"")], &serde_json::to_string(&first).unwrap(), &p, &r).0.unwrap();
        assert!(r.log().iter().any(|c| c.ends_with("restart")), "{:?}", r.log());
        let sha = sha256_hex(std::fs::read(&p.drop_in).unwrap().as_slice());
        let again = good();
        let second = DnsConf { blocked: vec!["ads.example".into()], ..first.clone() };
        go(&["apply", &sha], &serde_json::to_string(&second).unwrap(), &p, &again).0.unwrap();
        assert!(again.log().iter().any(|c| c.ends_with("reload")) && !again.log().iter().any(|c| c.ends_with("restart")), "{:?}", again.log());
    }

    #[test]
    fn bad_arguments_are_usage_errors() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        for a in [vec![], vec!["apply"], vec!["apply", "xyz"], vec!["apply", &"A".repeat(64)], vec!["show-conf", "extra"], vec!["bogus"], vec!["print-sudoers"]] {
            let (res, _) = go(&a, "", &p, &good());
            assert!(matches!(res, Err(AdminError::Usage(_))), "{a:?}");
        }
    }

    #[test]
    fn show_conf_prints_the_file_or_nothing() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        assert_eq!(go(&["show-conf"], "", &p, &good()).1, "");
        std::fs::write(&p.drop_in, empty_text()).unwrap();
        assert_eq!(go(&["show-conf"], "", &p, &good()).1, empty_text());
    }

    #[test]
    fn show_conf_and_show_system_never_follow_a_link_or_wait_on_a_fifo() {
        let t = TempDir::new("admin-links");
        let p = paths(&t);
        let secret = p.drop_in.with_file_name("secret");
        std::fs::write(&secret, "TOP-SECRET").unwrap();
        std::os::unix::fs::symlink(&secret, &p.drop_in).unwrap();
        let (res, out) = go(&["show-conf"], "", &p, &good());
        assert!(res.is_err() && !out.contains("TOP-SECRET"), "{res:?} {out}");
        // forward.conf as a link to the secret
        let fwd = p.main_conf.parent().unwrap().join("forward.conf");
        let _ = std::fs::remove_file(&fwd);
        std::os::unix::fs::symlink(&secret, &fwd).unwrap();
        let (res, out) = go(&["show-system"], "", &p, &good());
        assert!(res.is_err() && !out.contains("TOP-SECRET"), "{res:?} {out}");
        // a fifo is refused at once, not waited on
        let _ = std::fs::remove_file(&fwd);
        assert!(std::process::Command::new("mkfifo").arg(&fwd).status().unwrap().success());
        assert!(go(&["show-system"], "", &p, &good()).0.is_err());
    }

    #[test]
    fn a_long_program_answer_is_cut_on_a_character_boundary() {
        let t = TempDir::new("admin-cut");
        let p = paths(&t);
        let r = FakeRunner::new(|_, _| Ok(crate::runner::RunOut { code: 0, text: format!("a{}", "é".repeat(MAX_OUT)) }));
        let (res, out) = go(&["show-ifconfig"], "", &p, &r);
        assert!(res.is_ok() && out.len() <= MAX_OUT + 1, "{res:?} {}", out.len());
    }

    #[test]
    fn show_system_lists_the_forwarder_file_and_other_files_read_only() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        std::fs::write(p.drop_in.with_file_name("mine.conf"), "x").unwrap();
        let out = go(&["show-system"], "", &p, &good()).1;
        assert!(out.contains("== forward.conf") && out.contains("forward-addr: 192.0.2.1"), "{out}");
        assert!(out.contains("== other files") && out.contains("mine.conf"), "{out}");
    }

    #[test]
    fn status_prints_only_the_counters_it_knows() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        let out = go(&["status"], "", &p, &good()).1;
        assert!(out.contains("version: 1.25.1") && out.contains("total.num.queries=3") && out.contains("time.up=12.5"), "{out}");
        assert!(!out.contains("secret") && !out.contains("thread0"), "{out}");
    }

    #[test]
    fn flush_flushes_the_whole_cache() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        let r = good();
        go(&["flush"], "", &p, &r).0.unwrap();
        assert_eq!(r.log(), vec!["/fake/control flush_zone ."]);
    }

    #[test]
    fn print_sudoers_works_and_refuses_bad_names() {
        let t = TempDir::new("admin");
        let p = paths(&t);
        assert!(go(&["print-sudoers", "alice"], "", &p, &good()).1.contains("alice ALL=(root)"));
        assert!(matches!(go(&["print-sudoers", "root"], "", &p, &good()).0, Err(AdminError::Usage(_))));
    }
}
