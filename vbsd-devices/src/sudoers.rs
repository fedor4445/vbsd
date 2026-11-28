//! The sudoers drop-in, printed by `vbsd-devices-admin print-sudoers USER`. It lists exactly the helper
//! commands vbsd-devices runs, nothing else.

/// The root helper's fixed path.
pub const HELPER: &str = "/usr/local/sbin/vbsd-devices-admin";

/// Every helper command vbsd-devices may run through `sudo -n`, with exact argument shapes: sudoers
/// reads `*` as "anything, spaces included", so none is used. A SHA-256 is 64 `[0-9a-f]` classes and a
/// subnet id 1 to 9 digits (one entry per length). The helper validates its own arguments again.
#[must_use]
pub fn commands() -> Vec<String> {
    let sha = "[0-9a-f]".repeat(64);
    let digits = |n: usize| "[0-9]".repeat(n);
    let mut c: Vec<String> = ["leases", "show-kea-conf", "show-arp", "setup-restore"].map(String::from).to_vec();
    c.extend((1..=9).map(|n| format!("reservations-apply {} {sha}", digits(n))));
    c.extend((1..=9).map(|n| format!("reservations-restore {}", digits(n))));
    // wake SUBNET_ID MAC: the colons are escaped because sudoers treats a bare colon as a separator.
    let mac = ["[0-9a-f][0-9a-f]"; 6].join("\\:");
    c.extend((1..=9).map(|n| format!("wake {} {mac}", digits(n))));
    c.push(format!("setup-apply {sha}"));
    c.push(format!("setup-revert {sha}"));
    c
}

/// The jail wrapper's fixed path.
pub const JAIL_WRAPPER: &str = "/usr/local/libexec/vbsd-devices-jail";

/// A jail name: letters, digits, `_` and `-`, at most 32, not starting with `-` (what the wrapper and
/// the gate accept).
#[must_use]
pub fn valid_jail(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && !name.starts_with('-') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The wrapper commands for the listed jails: every verb shape, once per jail, with the jail's name
/// written out (so no `*` is needed to let a name through).
#[must_use]
pub fn jail_commands(jails: &[String]) -> Vec<String> {
    jails.iter().flat_map(|j| commands().into_iter().map(move |c| format!("{j} {c}"))).collect()
}

/// A unix account name: letters, digits, `_`, `-`, `.`; starts with a letter or `_`.
#[must_use]
pub fn valid_user(u: &str) -> bool {
    let b = u.as_bytes();
    let Some(first) = b.first() else {
        return false;
    };
    b.len() <= 32
        && (first.is_ascii_alphabetic() || *first == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(c))
        && u != "root"
        // sudoers reads `ALL` and any all-capitals word as a keyword or a User_Alias, so such a
        // name could grant the helper to more than one account.
        && !(first.is_ascii_uppercase() && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_'))
}

/// The whole file for `user`, with the jail wrapper's commands for each listed jail.
///
/// # Errors
/// A sentence if `user` is not a usable account name or a jail name is not one.
pub fn render(user: &str, jails: &[String]) -> Result<String, String> {
    if !valid_user(user) {
        return Err("not a usable account name (letters, digits, _ - .; not root)".to_string());
    }
    if let Some(bad) = jails.iter().find(|j| !valid_jail(j)) {
        return Err(format!("{bad:?} is not a usable jail name (letters, digits, _ -; at most 32)"));
    }
    let mut s = String::from(
        "# vbsd-devices: the only privileges the TUI user has. Everything goes through the\n\
         # root-owned helper, which validates its own arguments.\n\
         Cmnd_Alias VBSD_DEVICES = ",
    );
    for (i, c) in commands().iter().enumerate() {
        if i > 0 {
            s.push_str(", \\\n                    ");
        }
        s.push_str(&format!("{HELPER} {c}"));
    }
    for c in jail_commands(jails) {
        s.push_str(&format!(", \\\n                    {JAIL_WRAPPER} {c}"));
    }
    s.push_str(&format!("\n{user} ALL=(root) NOPASSWD: VBSD_DEVICES\n"));
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_names_only_the_helper_and_one_user() {
        let t = render("alice", &[]).unwrap();
        assert!(t.ends_with("alice ALL=(root) NOPASSWD: VBSD_DEVICES\n"), "{t}");
        for l in t.lines().filter(|l| l.contains("vbsd-devices-admin")) {
            let l = l.trim_start_matches("Cmnd_Alias VBSD_DEVICES = ").trim_start();
            assert!(l.starts_with("/usr/local/sbin/vbsd-devices-admin "), "{l}");
        }
        assert_eq!(t.matches("vbsd-devices-admin").count(), commands().len());
        assert!(!t.contains("ALL=(ALL)"));
    }

    #[test]
    fn arguments_have_exact_shapes_so_a_star_cannot_let_extra_words_through() {
        let c = commands();
        assert!(c.iter().all(|x| !x.contains('*')), "no star anywhere: {c:?}");
        let sha = "[0-9a-f]".repeat(64);
        for n in 1..=9 {
            assert!(c.contains(&format!("reservations-apply {} {sha}", "[0-9]".repeat(n))), "{n}");
            assert!(c.contains(&format!("reservations-restore {}", "[0-9]".repeat(n))), "{n}");
        }
        assert!(c.contains(&format!("setup-apply {sha}")) && c.contains(&format!("setup-revert {sha}")));
        assert!(!c.iter().any(|x| x.contains("[0-9]*") || x.contains("[0-9a-f]*")));
    }

    #[test]
    fn wake_has_exact_shapes_with_escaped_colons_one_per_subnet_id_length() {
        let c = commands();
        let mac = "[0-9a-f][0-9a-f]\\:[0-9a-f][0-9a-f]\\:[0-9a-f][0-9a-f]\\:[0-9a-f][0-9a-f]\\:[0-9a-f][0-9a-f]\\:[0-9a-f][0-9a-f]";
        for n in 1..=9 {
            assert!(c.contains(&format!("wake {} {mac}", "[0-9]".repeat(n))), "{n}");
        }
        assert_eq!(c.iter().filter(|x| x.starts_with("wake ")).count(), 9);
        assert!(!c.iter().any(|x| x.starts_with("wake") && x.contains('*')));
    }

    #[test]
    fn the_verbs_are_pinned() {
        let mut verbs: Vec<String> = commands().iter().map(|c| c.split(' ').next().unwrap_or_default().to_string()).collect();
        verbs.dedup();
        assert_eq!(verbs, ["leases", "show-kea-conf", "show-arp", "setup-restore", "reservations-apply", "reservations-restore", "wake", "setup-apply", "setup-revert"], "a new verb must be a conscious change to this list");
    }

    #[test]
    fn each_listed_jail_gets_exact_entries_and_nothing_else_changes() {
        let plain = render("alice", &[]).unwrap();
        let jails = vec!["kea".to_string(), "dns-1".to_string()];
        let t = render("alice", &jails).unwrap();
        assert!(t.starts_with(plain.trim_end_matches("alice ALL=(root) NOPASSWD: VBSD_DEVICES\n").trim_end()), "the host entries are unchanged");
        assert_eq!(t.matches(JAIL_WRAPPER).count(), 2 * commands().len());
        assert!(t.contains(&format!("{JAIL_WRAPPER} kea leases")) && t.contains(&format!("{JAIL_WRAPPER} dns-1 show-kea-conf")));
        assert!(!t.contains('*'), "no star anywhere");
        for l in t.lines().filter(|l| l.contains(JAIL_WRAPPER)) {
            assert!(l.contains(&format!("{JAIL_WRAPPER} kea ")) || l.contains(&format!("{JAIL_WRAPPER} dns-1 ")), "{l}");
        }
        for bad in ["", "-x", "a b", "a;b", "../x", "a\nb", &"k".repeat(33)] {
            assert!(render("alice", &[bad.to_string()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn print_sudoers_is_not_granted_to_the_account() {
        // Printing the file is done at install time by root, never through sudo.
        assert!(!commands().iter().any(|c| c.starts_with("print-sudoers")));
    }

    #[test]
    fn odd_account_names_are_refused() {
        for bad in ["", "root", "a b", "a;b", "-x", "a\nb", "a:b", &"a".repeat(33), "x,y", "ALL", "ADMINS", "A_1"] {
            assert!(render(bad, &[]).is_err(), "{bad:?}");
        }
        assert!(render("_svc-1.x", &[]).is_ok());
    }
}
