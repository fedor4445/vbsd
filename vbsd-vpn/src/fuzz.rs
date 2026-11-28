//! Hostile-input tests for the code that runs as root: random and mutated input must never make
//! the reader or the helper panic, a private key never appears in redacted text or in anything the
//! helper prints, and a refused request never changes the config file.

use crate::admin;
use crate::change::{sha256_hex, Paths};
use crate::testutil::{temp_dir, FakeSystem};
use crate::wgconf;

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

const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PUB: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const NASTY: &[&str] = &["\n", "\r", "\t", "\"", "'", "\\", "#", "$", "`", ";", "[", "]", "=", "\0", "\u{e9}", "[Interface]\n", "\n[Peer]\n", "PostUp = id\n", "\nPostUp = reboot\n"];
const GOOD: &[&str] = &["a", "wg9", "Phone", "10.77.0.2/32", "fd00:77::2/128", "0.0.0.0/0", "192.0.2.1:51820", "[2001:db8::1]:51820", "51820", "25", PUB, PRIV];

fn text(r: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..=r.below(3) {
        s.push_str(if r.below(2) == 0 { r.pick(GOOD) } else { r.pick(NASTY) });
        if r.below(2) == 0 {
            s.push_str(r.pick(GOOD));
        }
    }
    s
}

fn mutate(r: &mut Rng, base: &str) -> String {
    let mut b: Vec<char> = base.chars().collect();
    for _ in 0..=r.below(6) {
        let at = r.below(b.len() + 1);
        match r.below(4) {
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
            _ => {
                for ch in r.pick(GOOD).chars() {
                    b.insert(at.min(b.len()), ch);
                }
            }
        }
    }
    b.into_iter().collect()
}

const FILE: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nListenPort = 51899\n\n# name: Phone\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nPresharedKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAllowedIPs = 10.77.0.2/32, fd00:77::2/128\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 25\n";

#[test]
fn the_reader_never_panics_and_redacted_text_never_holds_a_key() {
    let mut r = Rng(0xDEAD_BEEF_CAFE_F00D);
    let mut parsed = 0;
    for n in 0..30_000 {
        let m = mutate(&mut r, FILE);
        let f = wgconf::parse(&m);
        parsed += usize::from(f.problem.is_none());
        let red = f.render_redacted();
        assert!(!red.contains(PRIV), "case {n}: a key in redacted text of {m:?}");
        let _ = f.render();
        let line = text(&mut r);
        let _ = wgconf::parse_cidr(&line);
        let _ = wgconf::parse_endpoint(&line);
        let _ = wgconf::Secret::parse(&line);
    }
    assert!(parsed > 100, "the generator must reach well-formed files too ({parsed})");
}

#[test]
fn nothing_the_writer_emits_can_hold_a_setting_of_its_own() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut written = 0;
    for n in 0..30_000 {
        let mut f = wgconf::parse(FILE);
        f.peers[0].name = (r.below(2) == 0).then(|| text(&mut r));
        if let Ok(t) = f.render() {
            written += 1;
            for l in t.lines() {
                let ok = l.is_empty()
                    || l.starts_with("# ")
                    || l == "[Interface]"
                    || l == "[Peer]"
                    || ["PrivateKey = ", "ListenPort = ", "PublicKey = ", "PresharedKey = ", "AllowedIPs = ", "Endpoint = ", "PersistentKeepalive = "].iter().any(|k| l.starts_with(k));
                assert!(ok, "case {n}: an unexpected line {l:?} in\n{t}");
            }
            assert!(!wgconf::parse(&t).problem.is_some_and(|p| p.contains("PostUp")), "case {n}");
        }
    }
    assert!(written > 100, "the generator must reach the writer ({written})");
}

#[test]
fn the_helper_never_panics_never_prints_a_key_and_never_changes_the_file_on_a_refused_request() {
    let mut r = Rng(0x0123_4567_89AB_CDEF);
    let verbs = ["show-vpn-conf", "show-wg", "show-rcconf", "show-ifconfig", "show-guard", "apply", "confirm", "restore", "guard-clear", "guard-run", "print-sudoers", "", "x", "../etc", "show-wg extra", "apply --guard 99"];
    for n in 0..1_500 {
        let dir = temp_dir("fuzz");
        let p = Paths { rc_lock: dir.join("rc.lock"), conf_dir: dir.join("conf"), start_if_dir: dir.join("etc"), backup_dir: dir.join("backups"), state_dir: dir.join("state") };
        std::fs::create_dir_all(&p.start_if_dir).unwrap();
        std::fs::create_dir_all(&p.conf_dir).unwrap();
        let cf = p.conf("wg9");
        std::fs::write(&cf, FILE).unwrap();
        let sys = FakeSystem::new();
        let mut args: Vec<String> = vec![r.pick(&verbs).to_string()];
        if r.below(2) == 0 {
            args.push(if r.below(2) == 0 { sha256_hex(FILE.as_bytes()) } else { text(&mut r) });
        }
        if r.below(3) == 0 {
            args.push(text(&mut r));
        }
        let js = |s: &str| serde_json::to_string(s).unwrap();
        let req = |r: &mut Rng| match r.below(3) {
            0 => format!("{{\"op\":\"add_peer\",\"iface\":{},\"public_key\":{},\"label\":{},\"allowed\":[{}],\"endpoint\":null,\"keepalive\":{},\"preshared\":false}}", js(&if r.below(2) == 0 { "wg9".to_string() } else { text(r) }), js(&if r.below(2) == 0 { PUB.to_string() } else { text(r) }), js(&text(r)), js(&text(r)), r.below(100_000)),
            1 => format!("{{\"op\":\"remove_peer\",\"iface\":\"wg9\",\"public_key\":{}}}", js(&text(r))),
            _ => text(r),
        };
        let stdin = match r.below(3) {
            0 => format!("[{},{}]", req(&mut r), req(&mut r)),
            1 => {
                let base = format!("[{}]", req(&mut r));
                mutate(&mut r, &base)
            }
            _ => text(&mut r),
        };
        let mut out = Vec::new();
        let (clock, sleep, pause) = (|| 1_794_749_707_u64, |_: u64| {}, || {});
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| admin::run(&args, &mut stdin.as_bytes(), &mut out, &p, &sys, &clock, &sleep, &pause)));
        let res = res.unwrap_or_else(|_| panic!("case {n}: the helper panicked on {args:?} with input {stdin:?}"));
        let printed = String::from_utf8_lossy(&out);
        assert!(!printed.contains(PRIV), "case {n}: {args:?} printed a private key");
        if res.is_err() {
            assert_eq!(std::fs::read_to_string(&cf).unwrap(), FILE, "case {n}: a refused request {args:?} with {stdin:?} changed the config");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
