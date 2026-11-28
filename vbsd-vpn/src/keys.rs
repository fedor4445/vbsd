//! Making keys on the router and reading `wg` without ever letting a key out.
//!
//! The only `wg` commands run here are `genkey`, `genpsk`, `pubkey` (key on standard input) and
//! the read forms of `show` that never print a key. Errors are fixed sentences: the output of a
//! failed `wg` is not repeated, because it could hold a key.

use crate::runner::{Runner, WG};
use crate::wgconf::{valid_iface, valid_pubkey, Secret};
use std::fmt;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeyError {}

fn fail(what: &str) -> KeyError {
    KeyError(format!("{what} did not work"))
}

fn one_key(r: &dyn Runner, sub: &str) -> Result<Secret, KeyError> {
    let what = format!("wg {sub}");
    let out = r.run(WG, &[sub]).map_err(|_| fail(&what))?;
    let text = out.text.trim();
    if out.code != 0 || text.lines().count() != 1 {
        return Err(fail(&what));
    }
    let key = Secret::parse(text).map_err(|_| fail(&what))?;
    if key.is_hidden() {
        return Err(fail(&what));
    }
    Ok(key)
}

/// A new private key, made by `wg genkey`.
///
/// # Errors
/// A fixed sentence when `wg` fails or prints something that is not a key.
pub fn generate_key(r: &dyn Runner) -> Result<Secret, KeyError> {
    one_key(r, "genkey")
}

/// A new preshared key, made by `wg genpsk`.
///
/// # Errors
/// As `generate_key`.
pub fn generate_psk(r: &dyn Runner) -> Result<Secret, KeyError> {
    one_key(r, "genpsk")
}

/// The public key of a private key (`wg pubkey`, key on standard input).
///
/// # Errors
/// A fixed sentence when `wg` fails or prints something that is not a public key.
pub fn public_of(r: &dyn Runner, private: &Secret) -> Result<String, KeyError> {
    let out = r.run_stdin(WG, &["pubkey"], &format!("{}\n", private.expose())).map_err(|_| fail("wg pubkey"))?;
    let text = out.text.trim();
    if out.code != 0 || !valid_pubkey(text) {
        return Err(fail("wg pubkey"));
    }
    Ok(text.to_string())
}

/// Write a file that only root can read, atomically: it is created 0600 under a temporary name in
/// the same folder, flushed, then renamed over `path`.
///
/// # Errors
/// An I/O error from creating, writing or renaming.
pub fn write_private_file(path: &Path, contents: &str) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().map_or_else(|| "file".to_string(), |n| n.to_string_lossy().to_string());
    let tmp = dir.join(format!(".{name}.new-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    let result = f.write_all(contents.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Lines of `wg show` that may be shown: everything except the two key lines is public, and those
/// two keep their label with the value hidden. Unknown lines are dropped.
#[must_use]
pub fn filter_wg_show(text: &str) -> String {
    const OK: [&str; 8] = ["interface:", "public key:", "listening port:", "fwmark:", "peer:", "endpoint:", "allowed ips:", "latest handshake:"];
    const MORE: [&str; 2] = ["transfer:", "persistent keepalive:"];
    let mut out = String::new();
    for raw in text.lines() {
        let t = raw.trim();
        let indent = &raw[..raw.len() - raw.trim_start().len()];
        if t.is_empty() {
            out.push('\n');
        } else if t.starts_with("private key:") || t.starts_with("preshared key:") {
            let label = t.split(':').next().unwrap_or("key");
            out.push_str(&format!("{indent}{label}: (hidden)\n"));
        } else if OK.iter().chain(MORE.iter()).any(|p| t.starts_with(p)) {
            out.push_str(raw.trim_end());
            out.push('\n');
        }
    }
    out
}

/// One peer as read from a running interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub public_key: String,
    pub endpoint: Option<String>,
    /// Unix time of the last handshake, `None` for never.
    pub handshake: Option<u64>,
    pub rx: u64,
    pub tx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceStatus {
    pub name: String,
    pub public_key: String,
    pub listen_port: Option<u16>,
    pub peers: Vec<PeerStatus>,
}

/// Read a running interface with the forms of `wg show` that never print a key, and return them
/// in one line-oriented text (the helper's `show-wg` answer):
/// `interface NAME PUBKEY PORT` then `peer KEY ENDPOINT HANDSHAKE RX TX` with `-` for none.
///
/// # Errors
/// A fixed sentence when the interface name is not `wgN` or a command fails.
pub fn read_status(r: &dyn Runner, iface: &str) -> Result<String, KeyError> {
    if !valid_iface(iface) {
        return Err(KeyError(format!("{iface:?} is not a WireGuard interface name")));
    }
    let get = |what: &str| -> Result<String, KeyError> {
        let out = r.run(WG, &["show", iface, what]).map_err(|_| fail("wg show"))?;
        if out.code != 0 {
            return Err(KeyError(format!("could not read {iface} ({what})")));
        }
        Ok(out.text)
    };
    let public = get("public-key")?;
    let port = get("listen-port")?;
    let mut text = format!(
        "interface {iface} {} {}\n",
        if valid_pubkey(public.trim()) { public.trim() } else { "-" },
        if port.trim().chars().all(|c| c.is_ascii_digit()) && !port.trim().is_empty() { port.trim() } else { "-" }
    );
    let shakes = get("latest-handshakes")?;
    let transfer = get("transfer")?;
    let endpoints = get("endpoints")?;
    let col = |s: &str, key: &str, i: usize| -> Option<String> { s.lines().find_map(|l| { let mut p = l.split('\t'); (p.next() == Some(key)).then(|| p.nth(i - 1).map(str::to_string)).flatten() }) };
    for line in get("peers")?.lines() {
        let key = line.trim();
        if !valid_pubkey(key) {
            continue;
        }
        let hs = col(&shakes, key, 1).filter(|v| v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty()).unwrap_or_else(|| "0".to_string());
        let rx = col(&transfer, key, 1).filter(|v| v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty()).unwrap_or_else(|| "0".to_string());
        let tx = col(&transfer, key, 2).filter(|v| v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty()).unwrap_or_else(|| "0".to_string());
        let ep = col(&endpoints, key, 1).filter(|v| crate::wgconf::parse_endpoint(v).is_ok()).unwrap_or_else(|| "-".to_string());
        text.push_str(&format!("peer {key} {ep} {hs} {rx} {tx}\n"));
    }
    Ok(text)
}

/// Parse the text from `read_status`. Lines that do not fit are skipped.
#[must_use]
pub fn parse_status(text: &str) -> Vec<IfaceStatus> {
    let mut out: Vec<IfaceStatus> = Vec::new();
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["interface", name, key, port] if valid_iface(name) => out.push(IfaceStatus {
                name: (*name).to_string(),
                public_key: if valid_pubkey(key) { (*key).to_string() } else { String::new() },
                listen_port: port.parse().ok(),
                peers: Vec::new(),
            }),
            ["peer", key, ep, hs, rx, tx] if valid_pubkey(key) => {
                if let (Some(i), Ok(hs), Ok(rx), Ok(tx)) = (out.last_mut(), hs.parse::<u64>(), rx.parse(), tx.parse()) {
                    i.peers.push(PeerStatus { public_key: (*key).to_string(), endpoint: (*ep != "-").then(|| (*ep).to_string()), handshake: (hs > 0).then_some(hs), rx, tx });
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::RunOut;
    use crate::testutil::{temp_dir, FakeRunner};
    use std::io;
    use std::os::unix::fs::PermissionsExt;

    const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PSK: &str = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";
    const PUB: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const PEER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /// A `wg` that leaks keys everywhere it can and fails on request.
    struct LeakyWg {
        code: i32,
        text: String,
    }

    impl Runner for LeakyWg {
        fn run(&self, _p: &str, _a: &[&str]) -> io::Result<RunOut> {
            Ok(RunOut { code: self.code, text: self.text.clone() })
        }

        fn run_stdin(&self, _p: &str, _a: &[&str], _s: &str) -> io::Result<RunOut> {
            Ok(RunOut { code: self.code, text: self.text.clone() })
        }
    }

    #[test]
    fn genkey_returns_a_secret_that_does_not_print() {
        let r = FakeRunner::new();
        r.answer("wg genkey", PRIV);
        let k = generate_key(&r).unwrap();
        assert_eq!(k.expose(), PRIV);
        assert!(!format!("{k:?}").contains(PRIV));
        r.answer("wg genpsk", PSK);
        assert_eq!(generate_psk(&r).unwrap().expose(), PSK);
    }

    #[test]
    fn failed_or_odd_wg_output_is_never_echoed() {
        for (code, text) in [
            (1, format!("wg: oops {PRIV}")),
            (0, format!("warning {PRIV}\n{PSK}")),
            (0, "not a key".to_string()),
            (0, String::new()),
            (0, "(hidden)".to_string()),
        ] {
            let r = LeakyWg { code, text };
            for e in [generate_key(&r).unwrap_err(), generate_psk(&r).unwrap_err()] {
                let s = format!("{e} {e:?}");
                assert!(!s.contains(PRIV) && !s.contains(PSK) && !s.contains("oops"), "{s}");
            }
        }
        let r = LeakyWg { code: 1, text: format!("bad {PRIV}") };
        let e = public_of(&r, &Secret::parse(PRIV).unwrap()).unwrap_err();
        assert!(!format!("{e:?}").contains(PRIV));
    }

    #[test]
    fn pubkey_takes_the_key_on_stdin_and_never_in_arguments() {
        let r = FakeRunner::new();
        r.answer("wg pubkey", PUB);
        assert_eq!(public_of(&r, &Secret::parse(PRIV).unwrap()).unwrap(), PUB);
        let calls = r.calls().join("\n");
        assert!(calls.contains("wg pubkey <stdin>") && !calls.contains(PRIV));
        let bad = FakeRunner::new();
        bad.answer("wg pubkey", "garbage");
        assert!(public_of(&bad, &Secret::parse(PRIV).unwrap()).is_err());
    }

    #[test]
    fn private_files_are_created_0600_and_replaced_atomically() {
        let d = temp_dir("keys");
        let p = d.join("wg0.conf");
        std::fs::write(&p, "old").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&p, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left.len(), 1, "no temporary file left: {left:?}");
        let q = d.join("fresh.conf");
        write_private_file(&q, "x").unwrap();
        assert_eq!(std::fs::metadata(&q).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(write_private_file(&d.join("no/such/dir/f"), "x").is_err());
    }

    #[test]
    fn show_filter_hides_keys_and_drops_unknown_lines() {
        let raw = format!(
            "interface: wg0\n  public key: {PUB}\n  private key: {PRIV}\n  listening port: 51820\n\npeer: {PEER}\n  preshared key: {PSK}\n  endpoint: 192.0.2.7:51820\n  allowed ips: 10.77.0.2/32\n  latest handshake: 3 seconds ago\n  transfer: 1 KiB received, 2 KiB sent\n  secret thing: {PRIV}\n"
        );
        let out = filter_wg_show(&raw);
        assert!(!out.contains(PRIV) && !out.contains(PSK), "{out}");
        assert!(out.contains("  private key: (hidden)") && out.contains("  preshared key: (hidden)"));
        assert!(out.contains(PUB) && out.contains(PEER) && out.contains("latest handshake: 3 seconds ago"));
        assert!(!out.contains("secret thing"));
    }

    fn status_fake() -> FakeRunner {
        let r = FakeRunner::new();
        r.answer("wg show wg0 public-key", PUB);
        r.answer("wg show wg0 listen-port", "51820");
        r.answer("wg show wg0 peers", &format!("{PEER}\nnot-a-key"));
        r.answer("wg show wg0 latest-handshakes", &format!("{PEER}\t1794766963"));
        r.answer("wg show wg0 transfer", &format!("{PEER}\t124\t392"));
        r.answer("wg show wg0 endpoints", &format!("{PEER}\t192.0.2.7:51820"));
        r
    }

    #[test]
    fn status_uses_only_the_read_forms_that_never_print_keys() {
        let r = status_fake();
        let text = read_status(&r, "wg0").unwrap();
        let all = r.calls().join("\n");
        for banned in ["dump", "showconf", "private-key", "preshared-keys"] {
            assert!(!all.contains(banned), "{banned} must never be run: {all}");
        }
        let s = parse_status(&text);
        assert_eq!(s.len(), 1);
        let i = s.first().unwrap();
        assert_eq!((i.name.as_str(), i.public_key.as_str(), i.listen_port), ("wg0", PUB, Some(51820)));
        let p = i.peers.first().unwrap();
        assert_eq!((p.public_key.as_str(), p.endpoint.as_deref(), p.handshake, p.rx, p.tx), (PEER, Some("192.0.2.7:51820"), Some(1_794_766_963), 124, 392));
    }

    #[test]
    fn never_and_missing_values_are_shown_as_none() {
        let r = status_fake();
        r.answer("wg show wg0 latest-handshakes", &format!("{PEER}\t0"));
        r.answer("wg show wg0 endpoints", &format!("{PEER}\t(none)"));
        let s = parse_status(&read_status(&r, "wg0").unwrap());
        let p = s.first().unwrap().peers.first().unwrap();
        assert_eq!((p.handshake, p.endpoint.clone()), (None, None));
    }

    #[test]
    fn hostile_interface_names_and_leaky_output_are_refused() {
        let r = status_fake();
        for bad in ["wg0;rm", "../wg0", "eth0", "", "wg0 dump"] {
            assert!(read_status(&r, bad).is_err(), "{bad}");
        }
        assert!(r.calls().is_empty());
        // A wg that returns a private key where a port belongs must not pass it on.
        let leaky = FakeRunner::new();
        leaky.answer("public-key", &format!("oops {PRIV}"));
        leaky.answer("listen-port", &format!("oops {PRIV}"));
        let text = read_status(&leaky, "wg0").unwrap();
        assert!(!text.contains(PRIV), "{text}");
    }

    #[test]
    fn parse_status_skips_garbage() {
        let s = parse_status(&format!("junk\ninterface wg0 {PUB} 51820\npeer {PEER} - x 1 2\npeer {PEER} - 5 1 2\npeer short - 5 1 2\n"));
        assert_eq!(s.first().unwrap().peers.len(), 1);
    }
}
