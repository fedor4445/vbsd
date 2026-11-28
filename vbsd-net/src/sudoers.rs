//! The sudoers drop-in, printed by `vbsd-net-admin print-sudoers USER`. It lists exactly the helper
//! commands vbsd-net runs, nothing else.

/// The root helper's fixed path.
pub const HELPER: &str = "/usr/local/sbin/vbsd-net-admin";

/// Every helper command vbsd-net may run through `sudo -n`, with exact argument shapes: sudoers
/// reads `*` as "anything, spaces included", so none is used. A SHA-256 is 64 `[0-9a-f]` classes,
/// a guard window is 2 or 3 digits (10 to 600) and a guard id 10 to 12 digits. The helper validates
/// its own arguments again. `guard-run` is not here: the helper starts the guard itself, as root.
#[must_use]
pub fn commands() -> Vec<String> {
    let sha = "[0-9a-f]".repeat(64);
    let digits = |n: usize| "[0-9]".repeat(n);
    let mut c = vec![format!("apply {sha}"), format!("apply {sha} --guard {}", digits(2)), format!("apply {sha} --guard {}", digits(3))];
    c.extend((10..=12).map(|n| format!("confirm {}", digits(n))));
    c.extend(
        [
            "restore",
            "guard-clear",
            "show-rcconf",
            "show-rcconf-local",
            "show-ifconfig",
            "show-routes",
            "show-hw",
            "show-guard",
            "show-arp-log",
            "arp-log on",
            "arp-log off",
        ]
        .map(String::from),
    );
    c
}

/// The jail wrapper's fixed path.
pub const JAIL_WRAPPER: &str = "/usr/local/libexec/vbsd-net-jail";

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
    crate::transport::valid_user(u)
        && u != "root"
        // sudoers reads `ALL` and any all-capitals word as a keyword or a User_Alias.
        && !b.first().is_some_and(|f| f.is_ascii_uppercase() && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_'))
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
        "# vbsd-net: the only privileges the TUI user has. Everything goes through the\n\
         # root-owned helper, which validates its own arguments.\n\
         Cmnd_Alias VBSD_NET = ",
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
    s.push_str(&format!("\n{user} ALL=(root) NOPASSWD: VBSD_NET\n"));
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_names_only_the_helper_and_one_user() {
        let t = render("alice", &[]).unwrap();
        assert!(t.ends_with("alice ALL=(root) NOPASSWD: VBSD_NET\n"), "{t}");
        for l in t.lines().filter(|l| l.contains("vbsd-net-admin")) {
            let l = l.trim_start_matches("Cmnd_Alias VBSD_NET = ").trim_start();
            assert!(l.starts_with("/usr/local/sbin/vbsd-net-admin "), "{l}");
        }
    }

    #[test]
    fn arguments_have_exact_shapes_so_a_star_cannot_let_extra_words_through() {
        let c = commands();
        let sha = "[0-9a-f]".repeat(64);
        assert!(c.contains(&format!("apply {sha}")));
        assert!(c.iter().all(|x| !x.contains('*')), "no star anywhere: {c:?}");
        assert!(c.contains(&format!("apply {sha} --guard [0-9][0-9]")) && c.contains(&format!("apply {sha} --guard [0-9][0-9][0-9]")));
        for n in 10..=12 {
            assert!(c.contains(&format!("confirm {}", "[0-9]".repeat(n))), "{n}");
        }
    }

    #[test]
    fn the_verbs_are_pinned() {
        let verbs: Vec<String> = commands().iter().map(|c| c.split(' ').next().unwrap_or_default().to_string()).collect();
        let mut distinct = verbs.clone();
        distinct.dedup();
        assert_eq!(
            distinct,
            [
                "apply",
                "confirm",
                "restore",
                "guard-clear",
                "show-rcconf",
                "show-rcconf-local",
                "show-ifconfig",
                "show-routes",
                "show-hw",
                "show-guard",
                "show-arp-log",
                "arp-log"
            ],
            "a new verb must be a conscious change to this list"
        );
        assert!(
            !verbs.iter().any(|c| c == "guard-run"),
            "the guard is started by the helper itself, as root"
        );
    }

    #[test]
    fn each_listed_jail_gets_exact_entries_and_nothing_else_changes() {
        let plain = render("alice", &[]).unwrap();
        let jails = vec!["kea".to_string(), "dns-1".to_string()];
        let t = render("alice", &jails).unwrap();
        assert!(t.starts_with(plain.trim_end_matches("alice ALL=(root) NOPASSWD: VBSD_NET\n").trim_end()), "the host entries are unchanged");
        assert_eq!(t.matches(JAIL_WRAPPER).count(), 2 * commands().len());
        assert!(t.contains(&format!("{JAIL_WRAPPER} kea show-rcconf")) && t.contains(&format!("{JAIL_WRAPPER} dns-1 restore")));
        assert!(!t.contains('*'), "no star anywhere");
        for l in t.lines().filter(|l| l.contains(JAIL_WRAPPER)) {
            assert!(l.contains(&format!("{JAIL_WRAPPER} kea ")) || l.contains(&format!("{JAIL_WRAPPER} dns-1 ")), "{l}");
        }
        for bad in ["", "-x", "a b", "a;b", "../x", "a\nb", &"k".repeat(33)] {
            assert!(render("alice", &[bad.to_string()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn bad_account_names_are_refused() {
        for bad in ["", "root", "ALL", "A B", "a;b", "-x", "1abc", "x".repeat(33).as_str()] {
            assert!(render(bad, &[]).is_err(), "{bad:?}");
        }
        for good in ["alice", "net-admin", "_svc", "a.b"] {
            assert!(render(good, &[]).is_ok(), "{good}");
        }
    }
}
