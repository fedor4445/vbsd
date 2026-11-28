//! Hostile-input tests for the code that runs as root: random and mutated input must never make
//! the reader or the helper panic, no value that passes the check can carry a shell metacharacter
//! into `rc.conf` (it is read by a shell at boot), and a refused request never changes the file.

use crate::admin;
use crate::change::{sha256_hex, validate};
use crate::edit::VarChange;
use crate::rcconf;
use crate::testutil::{rc_tree, FakeRunner, SAMPLE_RC};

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

const NASTY: &[&str] = &["\n", "\r", "\t", "\"", "'", "\\", "#", "$", "$(id)", "`id`", ";", "&", "|", "<", ">", "(", ")", "{", "}", "*", "?", "!", "~", "\0", "\u{e9}", " ", "&& rm -rf /", "\"; reboot; \""];
const VALUES: &[&str] = &["DHCP", "SYNCDHCP", "inet 192.0.2.1/24", "inet 192.0.2.1 netmask 255.255.255.0", "inet6 accept_rtadv", "inet6 2001:db8::1 prefixlen 64", "YES", "NO", "10 20", "192.0.2.254", "2001:db8::fe", "WAN", "em0 em1", "up", "a b"];
const NAMES: &[&str] = &["ifconfig_em0", "ifconfig_em0_ipv6", "ifconfig_em0_descr", "ifconfig_em0_alias0", "ifconfig_em1_10", "vlans_em1", "defaultrouter", "ipv6_defaultrouter", "gateway_enable", "ipv6_gateway_enable", "rtadvd_enable", "rtadvd_interfaces", "sshd_enable", "hostname", "pf_enable", "ifconfig_", "x", "ifconfig_em0;id", "ifconfig_em0 foo", "$(id)"];

fn text(r: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..=r.below(3) {
        s.push_str(if r.below(2) == 0 { r.pick(VALUES) } else { r.pick(NASTY) });
        if r.below(2) == 0 {
            s.push_str(r.pick(VALUES));
        }
    }
    s
}

#[test]
fn nothing_a_shell_could_read_as_more_than_a_value_passes_the_check() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut accepted, mut refused) = (0, 0);
    for n in 0..60_000 {
        let name = if r.below(3) == 0 { text(&mut r) } else { r.pick(NAMES).to_string() };
        let value = (r.below(8) != 0).then(|| if r.below(2) == 0 { text(&mut r) } else { r.pick(VALUES).to_string() });
        let c = VarChange { name: name.clone(), value: value.clone() };
        match validate(&c) {
            Ok(()) => {
                accepted += 1;
                assert!(name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_'), "case {n}: an odd variable name was accepted: {name:?}");
                if let Some(v) = &value {
                    assert!(v.chars().all(|ch| ch.is_ascii_alphanumeric() || " ./:_-".contains(ch)), "case {n}: {name}={v:?} was accepted");
                }
            }
            Err(_) => refused += 1,
        }
    }
    assert!(accepted > 300 && refused > 300, "the generator must reach both outcomes ({accepted} accepted, {refused} refused)");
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
                for ch in r.pick(VALUES).chars() {
                    b.insert(at.min(b.len()), ch);
                }
            }
        }
    }
    b.into_iter().collect()
}

#[test]
fn the_reader_never_panics_on_mutated_files() {
    let mut r = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..30_000 {
        let m = mutate(&mut r, SAMPLE_RC);
        let _ = rcconf::parse(&m);
        let _ = crate::ifmodel::parse_v4(&text(&mut r));
        let _ = crate::ifmodel::parse_v6(&text(&mut r));
    }
    for _ in 0..3_000 {
        let junk: String = (0..r.below(300)).map(|_| char::from_u32(u32::try_from(r.below(0x250)).unwrap_or(0)).unwrap_or('?')).collect();
        let _ = rcconf::parse(&junk);
    }
}

#[test]
fn the_helper_never_panics_and_never_changes_the_file_on_a_refused_request() {
    let mut r = Rng(0x0123_4567_89AB_CDEF);
    let verbs = [
        "show-rcconf",
        "show-ifconfig",
        "show-routes",
        "show-hw",
        "show-guard",
        "show-arp-log",
        "arp-log on",
        "arp-log",
        "arp-log maybe",
        "apply",
        "confirm",
        "restore",
        "guard-clear",
        "guard-run",
        "print-sudoers",
        "",
        "x",
        "../etc",
        "show-rcconf extra",
        "apply --guard 99",
        "apply --guard x",
    ];
    for n in 0..1_500 {
        let t = rc_tree("fuzz", SAMPLE_RC);
        let before = std::fs::read_to_string(&t.rc).unwrap();
        let mut args: Vec<String> = vec![r.pick(&verbs).to_string()];
        if r.below(2) == 0 {
            args.push(if r.below(2) == 0 { sha256_hex(before.as_bytes()) } else { text(&mut r) });
        }
        if r.below(3) == 0 {
            args.push(text(&mut r));
        }
        let change = |r: &mut Rng| serde_json::json!({"name": if r.below(2) == 0 { r.pick(NAMES).to_string() } else { text(r) }, "value": text(r)});
        let stdin = match r.below(3) {
            0 => serde_json::to_string(&vec![change(&mut r), change(&mut r)]).unwrap(),
            1 => {
                let base = serde_json::to_string(&vec![change(&mut r)]).unwrap();
                mutate(&mut r, &base)
            }
            _ => text(&mut r),
        };
        let runner = FakeRunner::new();
        let mut out = Vec::new();
        let slept = |_: u64| {};
        let pause = || {};
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| admin::run(&args, &mut stdin.as_bytes(), &mut out, &t.paths, &runner, &|| 1_794_749_707, &slept, &pause)));
        let res = res.unwrap_or_else(|_| panic!("case {n}: the helper panicked on {args:?} with input {stdin:?}"));
        let after = std::fs::read_to_string(&t.rc).unwrap();
        if res.is_err() {
            assert_eq!(after, before, "case {n}: a refused request {args:?} with {stdin:?} changed rc.conf");
        } else if after != before {
            // A change that went through only touched lines of the families this tool owns.
            for l in after.lines().filter(|l| !before.lines().any(|b| b == *l)) {
                let name = l.split('=').next().unwrap_or("");
                assert!(crate::change::validate(&VarChange { name: name.to_string(), value: None }).is_ok(), "case {n}: a line of another family was written: {l:?}");
            }
        }
    }
}
