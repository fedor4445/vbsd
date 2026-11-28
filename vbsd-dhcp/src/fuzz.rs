//! Hostile-input tests for the code that runs as root: random and mutated input must never make
//! the parsers or the helper panic, no value can make the writer emit an extra key, and a refused
//! request never changes a file. A small fixed-seed generator keeps them repeatable.

use crate::admin;
use crate::change::{sha256_hex, KeaPaths};
use crate::subnets::{self, Pool, Reservations, Subnet4, SubnetReq};
use crate::testutil::{inline_kea_tree, FakeRunner};
use crate::{kea_conf, setup, span};
use serde_json::Map;
use std::net::Ipv4Addr;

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
    "\n", "\r", "\t", " ", "\"", "'", "\\", "#", "//", "/*", "*/", "$", "`", ";", "{", "}", "[", "]", ",", ":", "\0", "\u{e9}", "<?include \"/etc/passwd\"?>", "<?include", "?>", "\",\"hooks-libraries\":[{\"library\":\"/tmp/x.so\"}],\"x\":\"",
];
const GOOD: &[&str] = &["a", "em0", "192.0.2.1", "192.0.2.0/24", "192.0.2.100 - 192.0.2.150", "home.example", "10.0.0.1", "3600", "2001:db8::1"];

fn text(r: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..=r.below(3) {
        s.push_str(if r.below(3) == 0 { r.pick(GOOD) } else { r.pick(NASTY) });
        if r.below(2) == 0 {
            s.push_str(r.pick(GOOD));
        }
    }
    s
}

fn ip(r: &mut Rng) -> Ipv4Addr {
    Ipv4Addr::from(u32::try_from(r.next() & 0xffff_ffff).unwrap_or(0))
}

fn subnet(r: &mut Rng, id: u32) -> Subnet4 {
    // Mostly a subnet that is fine except for what the random text does to it; sometimes pure noise.
    if r.below(5) == 0 {
        let mut s = Subnet4::new(u32::try_from(r.below(5)).unwrap_or(0), &if r.below(2) == 0 { text(r) } else { format!("{}/{}", ip(r), r.below(34)) });
        s.pools.push(Pool { start: ip(r), end: ip(r), extra: Map::new() });
        s.routers.push(ip(r));
        return s;
    }
    let mut s = Subnet4::new(id, &format!("10.{id}.0.0/24"));
    let at = |n: u32| Ipv4Addr::new(10, u8::try_from(id).unwrap_or(1), 0, u8::try_from(n).unwrap_or(1));
    s.pools.push(Pool { start: at(10), end: at(200), extra: Map::new() });
    s.routers.push(at(1));
    s.dns.push(at(1));
    if r.below(2) == 0 {
        s.interface = Some(text(r));
    }
    if r.below(2) == 0 {
        s.domain = Some(text(r));
    }
    if r.below(2) == 0 {
        s.lifetime = Some(u32::try_from(r.below(100_000)).unwrap_or(0));
    }
    s.reservations = Reservations::None;
    s
}

/// Every line a written file has is one this tool writes: no value became a key of its own.
fn written_keys_ok(t: &str) -> Result<(), String> {
    let marked: &str = t.strip_prefix(subnets::MARK).ok_or("no mark")?;
    let v: serde_json::Value = serde_json::from_str(&kea_conf::strip_comments(marked)).map_err(|e| format!("not JSON: {e}"))?;
    for s in v.as_array().ok_or("not a list")? {
        for k in s.as_object().ok_or("not an object")?.keys() {
            if !["id", "subnet", "interface", "valid-lifetime", "pools", "option-data"].contains(&k.as_str()) {
                return Err(format!("an unexpected key {k:?}"));
            }
        }
    }
    Ok(())
}

#[test]
fn no_value_can_add_a_key_or_break_the_subnet_file() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut written, mut refused) = (0, 0);
    for n in 0..30_000 {
        let list: Vec<Subnet4> = (0..=r.below(2)).map(|i| subnet(&mut r, u32::try_from(i + 1).unwrap_or(1))).collect();
        if !subnets::problems(&list).is_empty() {
            refused += 1;
            continue;
        }
        written += 1;
        let t = subnets::render(&list);
        written_keys_ok(&t).unwrap_or_else(|e| panic!("case {n}: {e}\n{t}\n{list:?}"));
        let back = subnets::parse(&t).unwrap_or_else(|e| panic!("case {n}: the writer's own file is not read back: {e}\n{t}"));
        assert_eq!(subnets::render(&back), t, "case {n}: not stable");
    }
    assert!(written > 20 && refused > 20, "the generator must reach both outcomes ({written} written, {refused} refused)");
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
                for ch in r.pick(GOOD).chars() {
                    b.insert(at.min(b.len()), ch);
                }
            }
        }
    }
    b.into_iter().collect()
}

const MAIN: &str = "// my router\n{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ \"em1\" ] }, # c\n \"option-data\": [ { \"name\": \"domain-name-servers\", \"data\": \"192.0.2.1\" } ],\n \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\", \"pools\": [ { \"pool\": \"192.0.2.100 - 192.0.2.199\" } ],\n \"option-data\": [ { \"name\": \"routers\", \"data\": \"192.0.2.1\" } ],\n \"reservations\": [ { \"hw-address\": \"aa:bb:cc:00:00:01\", \"ip-address\": \"192.0.2.20\" } ] } ] } }\n";

#[test]
fn the_readers_never_panic_on_mutated_files() {
    let file = subnets::render(&subnets::parse_numbering(&MAIN[MAIN.find("\"subnet4\": ").unwrap() + 11..=MAIN.rfind("] } }").unwrap()]).unwrap());
    let mut r = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..20_000 {
        let m = mutate(&mut r, &file);
        let _ = subnets::parse(&m);
        let _ = subnets::parse_numbering(&m);
        let m = mutate(&mut r, MAIN);
        let _ = kea_conf::parse(&m, &|_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "x")));
        let _ = span::find(&m, &["Dhcp4", "subnet4"]);
        let _ = span::find(&m, &["Dhcp4", "interfaces-config", "interfaces"]);
        let _ = setup::state(&m, std::path::Path::new("/k"));
        let _ = setup::plan(&m, std::path::Path::new("/k"));
        let _ = crate::kea_blocks::parse(&m);
        let _ = crate::model::parse_ifconfig(&m);
    }
    for _ in 0..3_000 {
        let junk: String = (0..r.below(300)).map(|_| char::from_u32(u32::try_from(r.below(0x250)).unwrap_or(0)).unwrap_or('?')).collect();
        let _ = subnets::parse(&junk);
        let _ = span::find(&junk, &["a"]);
        let _ = kea_conf::strip_comments(&junk);
    }
}

fn req(r: &mut Rng) -> String {
    let list: Vec<SubnetReq> = (0..=r.below(2)).map(|i| subnet(r, u32::try_from(i + 1).unwrap_or(1)).req()).collect();
    serde_json::to_string(&list).unwrap()
}

#[test]
fn the_helper_never_panics_and_never_changes_a_file_on_a_refused_request() {
    let mut r = Rng(0x0123_4567_89AB_CDEF);
    let verbs = ["leases", "show-kea-conf", "show-ifconfig", "subnets-apply", "subnets-restore", "interfaces-apply", "setup-apply", "setup-revert", "setup-restore", "print-sudoers", "", "x", "../etc", "leases extra"];
    for n in 0..1_500 {
        let t = inline_kea_tree(&format!("fuzz{}", n % 50));
        let paths: &KeaPaths = &t.paths;
        let main_before = std::fs::read_to_string(&t.conf).unwrap();
        let sha = if r.below(2) == 0 { sha256_hex(main_before.as_bytes()) } else { text(&mut r) };
        let mut args: Vec<String> = vec![r.pick(&verbs).to_string()];
        if r.below(2) == 0 {
            args.push(sha);
        }
        if r.below(4) == 0 {
            args.push(text(&mut r));
        }
        let stdin = match r.below(4) {
            0 => req(&mut r),
            1 => {
                let base = req(&mut r);
                mutate(&mut r, &base)
            }
            2 => mutate(&mut r, "[\"em0\",\"em1\"]"),
            _ => text(&mut r),
        };
        let runner = FakeRunner::new();
        let mut out = Vec::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| admin::run(&args, &mut stdin.as_bytes(), &mut out, paths, &runner)));
        let res = res.unwrap_or_else(|_| panic!("case {n}: the helper panicked on {args:?} with input {stdin:?}"));
        let main_after = std::fs::read_to_string(&t.conf).unwrap();
        if res.is_err() {
            assert_eq!(main_after, main_before, "case {n}: a refused request {args:?} changed the main config");
        }
        // Whatever happened, the main config is still a config this tool can read (or it was not touched).
        if main_after != main_before {
            assert!(span::find(&main_after, &["Dhcp4"]).is_ok(), "case {n}: the main config was left unreadable by {args:?}");
        }
        let names: Vec<String> = std::fs::read_dir(&t.dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        assert!(!names.iter().any(|n| n.contains("..") || n.starts_with('/')), "case {n}: odd file names appeared: {names:?}");
    }
}
