//! Hostile-input tests for the code that runs as root: random and mutated input must never make
//! the readers or the helper panic, no value can make a rule line carry anything but the rule,
//! and a refused request never changes `pf.conf`. A small fixed-seed generator keeps them repeatable.

use crate::admin;
use crate::change::sha256_hex;
use crate::rules::{self, Rule};
use crate::testutil::{pf_tree, FakeRunner};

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

const NASTY: &[&str] = &["\n", "\r", "\t", "\"", "'", "\\", "#", "$", "`", ";", "&", "|", "<", ">", "(", ")", "{", "}", "*", "?", "!", "~", "\0", "\u{e9}", " ", "\npass all\n", "\nblock all # x", " to any ", " ; ", "/*", "include \"/etc/passwd\""];
const GOOD: &[&str] = &["em0", "em1.10", "igb0", "lab", "web server", "a-b_c.d", "10.0.0.0/8", "192.0.2.1", "2001:db8::1", "8080", "8000:8010", "tcp", "udp"];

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

fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn rule_json(r: &mut Rng) -> String {
    let (a, b, n) = (js(&text(r)), js(&text(r)), if r.below(2) == 0 { "null".to_string() } else { js(&text(r)) });
    let family = js(r.pick(&["v4", "v6"]));
    let end = |r: &mut Rng| match r.below(5) {
        0 => js("any"),
        1 => js("this_network"),
        2 => js("router"),
        3 => format!("{{\"network\":{}}}", js(&if r.below(2) == 0 { "10.0.0.0/8".to_string() } else { text(r) })),
        _ => format!("{{\"hosts\":[{}]}}", (0..=r.below(3)).map(|_| js(&if r.below(2) == 0 { "192.0.2.7/32".to_string() } else { text(r) })).collect::<Vec<_>>().join(",")),
    };
    match r.below(6) {
        5 => {
            let ports = if r.below(2) == 0 { "null".to_string() } else { js(&if r.below(2) == 0 { "445".to_string() } else { text(r) }) };
            let (from, to) = (end(r), end(r));
            format!("{{\"net\":{{\"iface\":{a},\"action\":{},\"family\":{family},\"proto\":{},\"from\":{from},\"to\":{to},\"ports\":{ports},\"note\":{n}}}}}", js(r.pick(&["block", "pass"])), js(r.pick(&["any", "tcp", "udp", "icmp"])))
        }
        0 => format!("{{\"nat\":{{\"ext\":{a},\"source\":{},\"note\":{n}}}}}", js(&if r.below(2) == 0 { "10.0.0.0/8".to_string() } else { text(r) })),
        1 => format!("{{\"forward\":{{\"ext\":{a},\"proto\":{},\"port\":{},\"to\":{},\"to_port\":null,\"note\":{n}}}}}", js(r.pick(&["tcp", "udp"])), js(&if r.below(2) == 0 { "8080".to_string() } else { text(r) }), js(&if r.below(2) == 0 { "10.0.0.5".to_string() } else { b })),
        2 => format!("{{\"forward_pass\":{{\"ext\":{a},\"proto\":{},\"to\":{},\"port\":{},\"note\":{n}}}}}", js(r.pick(&["tcp", "udp"])), js("10.0.0.5"), js(&if r.below(2) == 0 { "8080".to_string() } else { b })),
        3 => format!("{{\"policy\":{{\"iface\":{a},\"dir\":{},\"action\":{},\"family\":{family},\"note\":{n}}}}}", js(r.pick(&["in", "out"])), js(r.pick(&["block", "pass"]))),
        _ => format!("{{\"allow\":{{\"iface\":{a},\"preset\":{},\"family\":{family},\"note\":{n}}}}}", js(r.pick(&["ssh", "dns", "dhcp4", "dhcp6", "icmp", "icmp6"]))),
    }
}

#[test]
fn no_value_can_make_a_rule_line_carry_more_than_the_rule() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut written, mut refused, mut unread) = (0, 0, 0);
    for n in 0..40_000 {
        let json = rule_json(&mut r);
        let Ok(rule) = serde_json::from_str::<Rule>(&json) else {
            unread += 1;
            continue;
        };
        match rule.to_line() {
            Ok(line) => {
                written += 1;
                assert!(!line.chars().any(char::is_control), "case {n}: a control character in {line:?} from {json}");
                assert!(["match ", "pass ", "block "].iter().any(|k| line.starts_with(k)), "case {n}: {line:?}");
                assert_eq!(Rule::from_line(&line), Some(rule), "case {n}: the line {line:?} does not read back as the rule {json}");
                assert!(!line.contains(';') && !line.contains('`') && !line.contains('$') && !line.contains("/*"), "case {n}: {line:?}");
            }
            Err(_) => refused += 1,
        }
    }
    assert!(written > 100 && refused > 100, "the generator must reach both outcomes ({written} written, {refused} refused, {unread} unreadable)");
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

const PF: &str = "set skip on lo0\n# vbsd-fw begin nat\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\n# vbsd-fw end nat\nblock in all\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\npass in quick on em1 inet proto tcp from any to 10.0.0.5 port 8080\n# vbsd-fw end filter\n";

#[test]
fn the_readers_never_panic_on_mutated_files() {
    let mut r = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..30_000 {
        let m = mutate(&mut r, PF);
        let _ = crate::pffile::parse(&m, &rules::canonical);
        let _ = Rule::from_line(&m);
        let line = text(&mut r);
        let _ = Rule::from_line(&line);
        let _ = rules::parse_cidr(&line);
        let _ = rules::parse_ip(&line);
        let _ = rules::parse_port_range(&line);
        let _ = crate::live::parse_ifconfig(&mutate(&mut r, "em0: flags=1\n\tinet 192.0.2.1 netmask 0xffffff00\n"));
        let _ = crate::nics::parse_hw(&mutate(&mut r, "hw em0 pci1 Intel\n"));
    }
}

#[test]
fn the_helper_never_panics_and_never_changes_pf_conf_on_a_refused_request() {
    let mut r = Rng(0x0123_4567_89AB_CDEF);
    let verbs = ["show-pfconf", "show-pf-rules", "show-pf-info", "show-pf-enable", "show-ifconfig", "show-routes", "show-hw", "show-guard", "apply", "confirm", "restore", "guard-clear", "reset-states", "guard-run", "print-sudoers", "", "x", "../etc", "show-pfconf extra", "apply --guard 99"];
    for n in 0..1_500 {
        let t = pf_tree("fuzz", Some(PF));
        let before = std::fs::read_to_string(&t.pf).unwrap();
        let mut args: Vec<String> = vec![r.pick(&verbs).to_string()];
        if r.below(2) == 0 {
            args.push(if r.below(2) == 0 { sha256_hex(before.as_bytes()) } else { text(&mut r) });
        }
        if r.below(3) == 0 {
            args.push(text(&mut r));
        }
        let req = |r: &mut Rng| match r.below(3) {
            0 => format!("{{\"place\":{{\"block\":{},\"before_line\":{}}}}}", js(r.pick(&["nat", "rdr", "filter"])), r.below(30)),
            1 => format!("{{\"edit\":{{\"add\":{}}}}}", rule_json(r)),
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
        let runner = FakeRunner::new();
        let mut out = Vec::new();
        let (clock, sleep, pause) = (|| 1_794_749_707_u64, |_: u64| {}, || {});
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| admin::run(&args, &mut stdin.as_bytes(), &mut out, &t.paths, &runner, &clock, &sleep, &pause)));
        let res = res.unwrap_or_else(|_| panic!("case {n}: the helper panicked on {args:?} with input {stdin:?}"));
        let after = std::fs::read_to_string(&t.pf).unwrap();
        if res.is_err() {
            assert_eq!(after, before, "case {n}: a refused request {args:?} with {stdin:?} changed pf.conf");
        } else if after != before {
            // Everything outside the marked blocks is still byte for byte what it was.
            let outside = |t: &str| {
                let mut keep = vec![];
                let mut inside = false;
                for l in t.lines() {
                    if l.starts_with("# vbsd-fw begin ") {
                        inside = true;
                    }
                    if !inside {
                        keep.push(l.to_string());
                    }
                    if l.starts_with("# vbsd-fw end ") {
                        inside = false;
                    }
                }
                keep
            };
            assert_eq!(outside(&after).iter().filter(|l| !l.starts_with("# vbsd-fw")).collect::<Vec<_>>(), outside(&before).iter().filter(|l| !l.starts_with("# vbsd-fw")).collect::<Vec<_>>(), "case {n}: a line outside the blocks changed after {args:?}");
        }
    }
}
