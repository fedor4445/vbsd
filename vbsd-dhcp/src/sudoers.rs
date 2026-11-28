//! The sudoers drop-in, printed by `vbsd-dhcp-admin print-sudoers USER`. It lists exactly the helper
//! commands vbsd-dhcp runs, nothing else, and no `*`.

/// The root helper's fixed path.
pub const HELPER: &str = "/usr/local/sbin/vbsd-dhcp-admin";
/// The jail wrapper's fixed path.
pub const JAIL_WRAPPER: &str = "/usr/local/libexec/vbsd-dhcp-jail";

/// Every helper command vbsd-dhcp may run through `sudo -n`, with exact argument shapes. A SHA-256
/// is 64 `[0-9a-f]` classes. The helper validates its own arguments again.
#[must_use]
pub fn commands() -> Vec<String> {
    let sha = "[0-9a-f]".repeat(64);
    let mut c: Vec<String> = ["leases", "show-kea-conf", "show-ifconfig", "subnets-restore", "setup-restore"].map(String::from).to_vec();
    for verb in ["subnets-apply", "interfaces-apply", "setup-apply", "setup-revert"] {
        c.push(format!("{verb} {sha}"));
    }
    c
}

/// A jail name: letters, digits, `_` and `-`, at most 32, not starting with `-`.
#[must_use]
pub fn valid_jail(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && !name.starts_with('-') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The wrapper commands for the listed jails: every verb shape, once per jail.
#[must_use]
pub fn jail_commands(jails: &[String]) -> Vec<String> {
    jails.iter().flat_map(|j| commands().into_iter().map(move |c| format!("{j} {c}"))).collect()
}

/// A unix account name: letters, digits, `_`, `-`, `.`; starts with a letter or `_`; not root; not
/// an all-capitals word (sudoers reads those as keywords or aliases).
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
        "# vbsd-dhcp: the only privileges the TUI user has. Everything goes through the\n\
         # root-owned helper, which validates its own arguments.\n\
         Cmnd_Alias VBSD_DHCP = ",
    );
    for (i, c) in commands().iter().enumerate() {
        if i > 0 {
            s.push_str(", \\\n                  ");
        }
        s.push_str(&format!("{HELPER} {c}"));
    }
    for c in jail_commands(jails) {
        s.push_str(&format!(", \\\n                  {JAIL_WRAPPER} {c}"));
    }
    s.push_str(&format!("\n{user} ALL=(root) NOPASSWD: VBSD_DHCP\n"));
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_exact_shapes_and_no_wildcard() {
        let s = render("alice", &[]).unwrap();
        assert!(!s.contains('*'), "{s}");
        assert!(s.contains(&"[0-9a-f]".repeat(64)));
        assert!(s.ends_with("alice ALL=(root) NOPASSWD: VBSD_DHCP\n"));
        for v in ["leases", "show-kea-conf", "show-ifconfig", "subnets-restore", "setup-restore", "subnets-apply ", "interfaces-apply ", "setup-apply ", "setup-revert "] {
            assert!(s.contains(&format!("vbsd-dhcp-admin {v}")), "{v}");
        }
    }

    #[test]
    fn jails_get_their_own_exact_entries_and_bad_names_are_refused() {
        let s = render("alice", &["kea1".to_string()]).unwrap();
        assert!(s.contains("/usr/local/libexec/vbsd-dhcp-jail kea1 subnets-apply "));
        assert!(render("alice", &["-x".to_string()]).is_err());
        for u in ["root", "", "ALL", "-x", "a b", "a;b"] {
            assert!(render(u, &[]).is_err(), "{u:?}");
        }
    }
}
