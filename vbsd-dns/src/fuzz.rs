//! Hostile-input tests for the code that runs as root: random and mutated input must never make
//! the parsers or the helper panic, and no value can make the writer emit a line of its own.
//! A small fixed-seed generator keeps them repeatable.

use crate::admin;
use crate::change::{sha256_hex, Paths};
use crate::dnsconf::{self, Access, Action, DnsConf, Forward, LocalZone, Record, Upstream, ZoneKind};
use crate::runner::RunOut;
use crate::testutil::{FakeRunner, TempDir};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64).max(1)).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const NASTY: &[&str] = &[
    "\n", "\r", "\t", " ", "\"", "'", "\\", "#", "$", "`", ";", "{", "}", "\0", "\u{e9}", "\u{202e}", "..", "*", "/", "@", "|", "%", "include: /etc/passwd", " IN A ", "\nserver:\n\tinterface: 0.0.0.0\n", "\n\taccess-control: 0.0.0.0/0 allow\n", "forward-addr: 192.0.2.1",
];
const GOOD: &[&str] = &["a", "b.example", "nas.home.example", "192.0.2.1", "2001:db8::1", "192.0.2.0/24", "::/0", "853", "dns.example", ".", "corp.example"];

fn text(r: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..=r.below(3) {
        if r.below(3) == 0 {
            s.push_str(r.pick(GOOD));
        } else {
            s.push_str(r.pick(NASTY));
        }
        if r.below(2) == 0 {
            s.push_str(r.pick(GOOD));
        }
    }
    s
}

fn conf(r: &mut Rng) -> DnsConf {
    let mut c = DnsConf::default();
    for _ in 0..r.below(3) {
        c.listen.push(text(r));
    }
    c.port = (r.below(2) == 0).then(|| u16::try_from(r.below(70_000)).unwrap_or(0));
    for _ in 0..r.below(3) {
        c.access.push(Access { net: text(r), action: *r.pick(&[Action::Allow, Action::Deny, Action::Refuse]) });
    }
    for _ in 0..r.below(3) {
        c.zones.push(LocalZone { name: text(r), kind: *r.pick(&[ZoneKind::Static, ZoneKind::Transparent]) });
        c.blocked.push(text(r));
    }
    for _ in 0..r.below(4) {
        c.records.push(if r.below(2) == 0 { Record::Host { name: text(r), addr: text(r), ptr: r.below(2) == 0 } } else { Record::Cname { name: text(r), target: text(r) } });
    }
    for _ in 0..r.below(3) {
        let servers = (0..=r.below(2)).map(|_| Upstream { addr: text(r), port: (r.below(2) == 0).then(|| u16::try_from(r.below(70_000)).unwrap_or(0)), tls_name: (r.below(2) == 0).then(|| text(r)) }).collect();
        c.forwards.push(Forward { zone: text(r), tls: r.below(2) == 0, servers });
    }
    c
}

const KEYS: &[&str] = &["interface", "port", "access-control", "local-zone", "local-data", "local-data-ptr", "name", "forward-tls-upstream", "forward-addr"];

/// Every line of a file the writer made is one the reader knows: nothing a value contained became a
/// line (or a control character) of its own.
fn shape_ok(t: &str) -> Result<(), String> {
    if t.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err("a control character".to_string());
    }
    for (i, l) in t.lines().enumerate() {
        let ok = i == 0 && l == dnsconf::MARK || l == "server:" || l == "forward-zone:" || l.strip_prefix('\t').and_then(|b| b.split_once(": ")).is_some_and(|(k, _)| KEYS.contains(&k));
        if !ok {
            return Err(format!("line {i}: {l:?}"));
        }
    }
    Ok(())
}

#[test]
fn no_value_can_make_the_writer_emit_a_line_of_its_own() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut written, mut refused) = (0, 0);
    for n in 0..30_000 {
        let c = conf(&mut r);
        match dnsconf::render(&c) {
            Ok(t) => {
                written += 1;
                shape_ok(&t).unwrap_or_else(|e| panic!("case {n}: {e}\n{t}\n{c:?}"));
                let back = dnsconf::parse(&t).unwrap_or_else(|e| panic!("case {n}: the writer's own file is not read back: {e}\n{t}"));
                assert_eq!(dnsconf::render(&back).unwrap(), t, "case {n}: not stable");
            }
            Err(_) => refused += 1,
        }
    }
    assert!(written > 100 && refused > 100, "the generator must reach both outcomes ({written} written, {refused} refused)");
}

fn mutate(r: &mut Rng, base: &str) -> String {
    let mut b: Vec<char> = base.chars().collect();
    for _ in 0..=r.below(6) {
        let at = r.below(b.len() + 1);
        match r.below(5) {
            0 => {
                for ch in r.pick(NASTY).chars() {
                    b.insert(at.min(b.len()), ch);
                }
            }
            1 if at < b.len() => {
                let end = (at + r.below(30)).min(b.len());
                b.drain(at..end);
            }
            2 => b.truncate(at),
            3 if at < b.len() => b.insert(at, b[at]),
            _ => {
                let s = r.pick(GOOD);
                for ch in s.chars() {
                    b.insert(at.min(b.len()), ch);
                }
            }
        }
    }
    b.into_iter().collect()
}

#[test]
fn the_reader_never_panics_on_mutated_files() {
    let base = dnsconf::render(&conf_good()).unwrap();
    let mut r = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..30_000 {
        let m = mutate(&mut r, &base);
        let _ = dnsconf::parse(&m);
    }
    for _ in 0..2_000 {
        let junk: String = (0..r.below(200)).map(|_| char::from_u32(u32::try_from(r.below(0x250)).unwrap_or(0)).unwrap_or('?')).collect();
        let _ = dnsconf::parse(&junk);
        let _ = dnsconf::parse(&format!("{}\n{junk}", dnsconf::MARK));
    }
}

fn conf_good() -> DnsConf {
    DnsConf {
        listen: vec!["192.0.2.1".into(), "2001:db8::1".into()],
        port: Some(5353),
        access: vec![Access { net: "192.0.2.0/24".into(), action: Action::Allow }],
        zones: vec![LocalZone { name: "home.example".into(), kind: ZoneKind::Static }],
        blocked: vec!["ads.example".into()],
        records: vec![Record::Host { name: "nas.home.example".into(), addr: "192.0.2.5".into(), ptr: true }, Record::Cname { name: "files.home.example".into(), target: "nas.home.example".into() }],
        forwards: vec![Forward { zone: "corp.example".into(), tls: true, servers: vec![Upstream { addr: "192.0.2.53".into(), port: Some(853), tls_name: Some("dns.example".into()) }] }],
    }
}

#[test]
fn the_helper_never_panics_and_never_changes_the_file_on_hostile_requests() {
    let mut r = Rng(0x0123_4567_89AB_CDEF);
    let verbs = ["show-conf", "show-system", "show-ifconfig", "status", "flush", "restore", "apply", "print-sudoers", "", "x", "--help", "apply apply", "../etc", "show-conf extra"];
    for n in 0..3_000 {
        let tmp = TempDir::new("fuzz");
        let root = tmp.path();
        std::fs::create_dir_all(root.join("conf.d")).unwrap();
        std::fs::write(root.join("unbound.conf"), format!("server:\ninclude: {}/conf.d/*.conf\n", root.display())).unwrap();
        let p = Paths {
            drop_in: root.join("conf.d/vbsd-dns.conf"),
            main_conf: root.join("unbound.conf"),
            backup_dir: root.join("backups"),
            check: vec!["/fake/check".into()],
            service: vec!["/fake/service".into(), "local_unbound".into()],
            control: vec!["/fake/control".into()],
        };
        let before = dnsconf::render(&conf_good()).unwrap();
        std::fs::write(&p.drop_in, &before).unwrap();
        let sha = if r.below(2) == 0 { sha256_hex(before.as_bytes()) } else { text(&mut r) };
        let mut args: Vec<String> = vec![r.pick(&verbs).to_string()];
        if r.below(2) == 0 {
            args.push(sha);
        }
        if r.below(4) == 0 {
            args.push(text(&mut r));
        }
        let stdin = match r.below(3) {
            0 => serde_json::to_string(&conf(&mut r)).unwrap(),
            1 => mutate(&mut r, &serde_json::to_string(&conf_good()).unwrap()),
            _ => text(&mut r),
        };
        let runner = FakeRunner::new(|_, _| Ok(RunOut { code: 0, text: "no errors".to_string() }));
        let mut out = Vec::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| admin::run(&args, &mut stdin.as_bytes(), &mut out, &p, &runner)));
        let res = res.unwrap_or_else(|_| panic!("case {n}: the helper panicked on {args:?} with input {stdin:?}"));
        let after = std::fs::read_to_string(&p.drop_in).unwrap();
        if res.is_err() {
            assert_eq!(after, before, "case {n}: a refused request {args:?} changed the file");
        } else if after != before {
            shape_ok(&after).unwrap_or_else(|e| panic!("case {n}: a written file is malformed ({e}) after {args:?}"));
        }
        let mut names: Vec<String> = std::fs::read_dir(root.join("conf.d")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        names.sort();
        assert_eq!(names, ["vbsd-dns.conf"], "case {n}: other files appeared in the folder");
    }
}
