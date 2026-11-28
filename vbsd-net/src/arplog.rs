//! The switch for the kernel's ARP log messages (moved MAC addresses, permanent entries changed, ARP
//! from the wrong interface). FreeBSD logs all three by default, which fills the log of a router on a
//! busy segment. "Off" writes a marked block of three lines to `/etc/sysctl.conf` and sets the values
//! now; "on" removes the block (the default is back) and sets them now. Nothing else in the file is
//! touched, and the lines stay when the tool is removed.

use crate::change::{install_atomic, rc_lock, ChangeError, Paths, Runner};

pub const NAMES: [&str; 3] = [
    "net.link.ether.inet.log_arp_movements",
    "net.link.ether.inet.log_arp_permanent_modify",
    "net.link.ether.inet.log_arp_wrong_iface",
];
const BEGIN: &str = "# vbsd-net begin arp-log";
const END: &str = "# vbsd-net end arp-log";

/// Is ARP logging on? `None` when the text of `sysctl` could not be understood. Logging counts as
/// off only when every one of the three is 0.
#[must_use]
pub fn parse_state(sysctl_output: &str) -> Option<bool> {
    let values: Vec<&str> = sysctl_output
        .lines()
        .filter_map(|l| {
            l.split_once(':')
                .or_else(|| l.split_once('='))
                .map(|(_, v)| v.trim())
        })
        .collect();
    if values.len() != NAMES.len() || values.iter().any(|v| !matches!(*v, "0" | "1")) {
        return None;
    }
    Some(values.contains(&"1"))
}

/// The file text with the block for "logging off" (`off`) or without a block, everything else as it was.
///
/// # Errors
/// A sentence when the markers are damaged (one without the other): the file is left for the person.
pub fn render(text: &str, off: bool) -> Result<String, String> {
    let mut kept: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        match line.trim_end() {
            BEGIN if !inside => inside = true,
            END if inside => inside = false,
            BEGIN | END => {
                return Err(
                    "the vbsd-net markers in sysctl.conf are damaged: fix the file by hand".into(),
                )
            }
            _ if !inside => kept.push(line),
            _ => {}
        }
    }
    if inside {
        return Err("the vbsd-net markers in sysctl.conf are damaged: fix the file by hand".into());
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    if off {
        out.push_str(BEGIN);
        out.push('\n');
        for n in NAMES {
            out.push_str(&format!("{n}=0\n"));
        }
        out.push_str(END);
        out.push('\n');
    }
    Ok(out)
}

/// Switch ARP logging on or off, now and at the next boot.
///
/// # Errors
/// [`ChangeError`] when the file cannot be read or written, the markers are damaged, or `sysctl` refuses
/// (the file is then put back as it was).
pub fn set(p: &Paths, r: &dyn Runner, on: bool) -> Result<(), ChangeError> {
    let _lock = rc_lock(p)?;
    let old = match std::fs::read(&p.sysctl_conf) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(ChangeError::Io(format!(
                "cannot read {}: {e}",
                p.sysctl_conf.display()
            )))
        }
    };
    let text = String::from_utf8(old.clone())
        .map_err(|_| ChangeError::Io(format!("{} is not text", p.sysctl_conf.display())))?;
    let new = render(&text, !on).map_err(ChangeError::Io)?;
    // A file that never had the block and is not getting one is left alone (and not created).
    let write = new != text;
    if write {
        install_atomic(&p.sysctl_conf, new.as_bytes()).map_err(|e| {
            ChangeError::Io(format!("cannot write {}: {e}", p.sysctl_conf.display()))
        })?;
    }
    let value = u8::from(on);
    for n in NAMES {
        let out = r
            .run("/sbin/sysctl", &[&format!("{n}={value}")])
            .map_err(|e| ChangeError::Io(format!("cannot run sysctl: {e}")))?;
        if out.code != 0 {
            if write {
                let _ = install_atomic(&p.sysctl_conf, &old);
            }
            return Err(ChangeError::Io(format!(
                "sysctl refused {n}: the file was put back as it was"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{rc_tree, FakeRunner};

    const BLOCK: &str = "# vbsd-net begin arp-log\nnet.link.ether.inet.log_arp_movements=0\nnet.link.ether.inet.log_arp_permanent_modify=0\nnet.link.ether.inet.log_arp_wrong_iface=0\n# vbsd-net end arp-log\n";

    #[test]
    fn the_state_is_read_from_the_three_values_and_unknown_text_is_not_guessed() {
        let on = "net.link.ether.inet.log_arp_movements: 1\nnet.link.ether.inet.log_arp_permanent_modify: 1\nnet.link.ether.inet.log_arp_wrong_iface: 1\n";
        assert_eq!(parse_state(on), Some(true));
        assert_eq!(parse_state(&on.replace(": 1", ": 0")), Some(false));
        assert_eq!(
            parse_state(&on.replacen(": 1", ": 0", 1)),
            Some(true),
            "one still logging counts as on"
        );
        assert_eq!(parse_state(""), None);
        assert_eq!(
            parse_state("net.link.ether.inet.log_arp_movements: 1\n"),
            None
        );
        assert_eq!(parse_state(&on.replace(": 1", ": x")), None);
    }

    #[test]
    fn off_appends_one_block_on_removes_it_and_everything_else_stays_byte_for_byte() {
        let base = "kern.ipc.somaxconn=1024\n# my note\nnet.inet.ip.redirect=0\n";
        let off = render(base, true).unwrap();
        assert_eq!(off, format!("{base}{BLOCK}"));
        assert_eq!(
            render(&off, true).unwrap(),
            off,
            "twice is the same as once"
        );
        assert_eq!(render(&off, false).unwrap(), base);
        assert_eq!(render("", true).unwrap(), BLOCK);
        assert_eq!(render("", false).unwrap(), "");
        let middle = format!("a=1\n{BLOCK}b=2\n");
        assert_eq!(render(&middle, false).unwrap(), "a=1\nb=2\n");
        assert_eq!(
            render(&middle, true).unwrap(),
            format!("a=1\nb=2\n{BLOCK}"),
            "the block moves to the end so it wins over a line above it"
        );
    }

    #[test]
    fn damaged_markers_are_refused_not_repaired() {
        for t in [
            "# vbsd-net begin arp-log\nx=1\n",
            "# vbsd-net end arp-log\n",
            "# vbsd-net begin arp-log\n# vbsd-net begin arp-log\n# vbsd-net end arp-log\n",
        ] {
            assert!(render(t, true).unwrap_err().contains("damaged"), "{t}");
            assert!(render(t, false).is_err());
        }
    }

    #[test]
    fn set_off_writes_the_block_and_sets_the_values_and_set_on_undoes_both() {
        let t = rc_tree("arp", "");
        std::fs::write(&t.paths.sysctl_conf, "x=1\n").unwrap();
        let r = FakeRunner::new();
        set(&t.paths, &r, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(&t.paths.sysctl_conf).unwrap(),
            format!("x=1\n{BLOCK}")
        );
        assert_eq!(
            r.calls(),
            NAMES
                .iter()
                .map(|n| format!("sysctl {n}=0"))
                .collect::<Vec<_>>()
        );
        r.clear();
        set(&t.paths, &r, true).unwrap();
        assert_eq!(
            std::fs::read_to_string(&t.paths.sysctl_conf).unwrap(),
            "x=1\n"
        );
        assert_eq!(
            r.calls(),
            NAMES
                .iter()
                .map(|n| format!("sysctl {n}=1"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_missing_file_is_created_for_off_and_not_created_for_on() {
        let t = rc_tree("arp2", "");
        let r = FakeRunner::new();
        set(&t.paths, &r, true).unwrap();
        assert!(!t.paths.sysctl_conf.exists());
        set(&t.paths, &r, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(&t.paths.sysctl_conf).unwrap(),
            BLOCK
        );
    }

    #[test]
    fn a_sysctl_that_fails_puts_the_file_back() {
        let t = rc_tree("arp3", "");
        std::fs::write(&t.paths.sysctl_conf, "x=1\n").unwrap();
        let r = FakeRunner::new();
        r.script("log_arp_permanent_modify", &[1]);
        let e = set(&t.paths, &r, false).unwrap_err();
        assert!(
            matches!(&e, ChangeError::Io(m) if m.contains("put back")),
            "{e:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&t.paths.sysctl_conf).unwrap(),
            "x=1\n"
        );
    }

    #[test]
    fn damaged_markers_stop_before_anything_runs() {
        let t = rc_tree("arp4", "");
        std::fs::write(&t.paths.sysctl_conf, "# vbsd-net begin arp-log\n").unwrap();
        let r = FakeRunner::new();
        assert!(set(&t.paths, &r, false).is_err());
        assert!(r.calls().is_empty());
    }
}
