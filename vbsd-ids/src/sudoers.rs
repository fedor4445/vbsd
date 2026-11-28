//! The sudoers drop-in for local mode, printed by `vbsd-ids print-sudoers USER`.
//! It lists exactly the helper commands the TUI runs, nothing else.

use crate::local::HELPER;

/// Every helper command the TUI may run through `sudo -n`. `*` and `[0-9]`
/// are sudoers patterns; the helper validates its own arguments again.
///
/// Unlike the other vbsd- tools, some commands here end in `*`: a source name, a sid or an address
/// has no fixed length, so no exact shape can be written. That is safe because sudoers reads `*` as
/// "anything, spaces included", but the helper matches each verb by its exact number of words
/// (`source enable NAME`, `disable SID`, `suppress SID TRACK IP`, ...) and sends anything else to
/// usage (exit 2), and then validates every word (`sources::valid_name`, `valid_key`, `parse_sid`,
/// `parse_ip_spec`). The test `wildcards_are_only_where_the_helper_checks_the_word` pins the
/// wildcard set, so a new one must be a conscious change.
const COMMANDS: &[&str] = &[
    "info",
    "update",
    "rules",
    "sources",
    "sources refresh",
    "source enable *",
    "source disable *",
    "source key *",
    "log suricata",
    "log update",
    "log admin",
    "alerts live",
    "alerts day [0-9]",
    "alerts day 1[0-3]",
    "disable [0-9]*",
    "enable [0-9]*",
    "suppress [0-9]* by_src *",
    "suppress [0-9]* by_dst *",
    "unsuppress [0-9]* by_src *",
    "unsuppress [0-9]* by_dst *",
    "capture set rc",
    "capture set pcap",
    "capture set af-packet",
    "capture set netmap",
    "capture undo",
    "home set",
    "home undo",
    "profile write *",
    "profile remove *",
    "profile start *",
    "profile stop *",
    "profile restart *",
    "instance * rules",
    "instance * update",
    "instance * disable [0-9]*",
    "instance * enable [0-9]*",
    "instance * suppress [0-9]* by_src *",
    "instance * suppress [0-9]* by_dst *",
    "instance * unsuppress [0-9]* by_src *",
    "instance * unsuppress [0-9]* by_dst *",
    "instance * alerts live",
    "instance * alerts day [0-9]",
    "instance * alerts day 1[0-3]",
    "instance * log suricata",
    "instance * log update",
    "instance * log admin",
    "instance * sources",
    "instance * sources refresh",
    "instance * source enable *",
    "instance * source disable *",
    "instance * source key *",
    "suricata start",
    "suricata stop",
    "suricata restart",
];

/// A unix account name: letters, digits, `_`, `-`, `.`; starts with a letter or `_`.
pub fn valid_user(u: &str) -> bool {
    let b = u.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(c))
        && u != "root"
        // sudoers reads `ALL` and any all-capitals word as a keyword or a
        // User_Alias, so such a name could grant the helper to more than one account.
        && !(b[0].is_ascii_uppercase() && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_'))
}

/// The whole file for `user`.
pub fn render(user: &str) -> Result<String, String> {
    if !valid_user(user) {
        return Err("not a usable account name (letters, digits, _ - .; not root)".to_string());
    }
    let mut s = String::from(
        "# vbsd-ids: the only privileges the TUI user has. Everything goes through the\n\
         # root-owned helper, which validates its own arguments.\n\
         Cmnd_Alias VBSD_IDS = ",
    );
    for (i, c) in COMMANDS.iter().enumerate() {
        if i > 0 {
            s.push_str(", \\\n                     ");
        }
        s.push_str(&format!("{HELPER} {c}"));
    }
    s.push_str(&format!("\n{user} ALL=(root) NOPASSWD: VBSD_IDS\n"));
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_names_only_the_helper_and_one_user() {
        let t = render("alice").unwrap();
        assert!(t.ends_with("alice ALL=(root) NOPASSWD: VBSD_IDS\n"));
        for l in t.lines().filter(|l| l.contains("vbsd-ids-admin")) {
            let l = l.trim_start_matches("Cmnd_Alias VBSD_IDS = ").trim_start();
            assert!(l.starts_with("/usr/local/sbin/vbsd-ids-admin "), "{l}");
        }
        assert_eq!(t.matches("vbsd-ids-admin").count(), COMMANDS.len());
        assert!(!t.contains("ALL=(ALL)"));
    }

    #[test]
    fn odd_account_names_are_refused() {
        for bad in ["", "root", "a b", "a;b", "-x", "a\nb", "a:b", &"a".repeat(33), "x,y", "ALL", "ADMINS", "A_1"] {
            assert!(render(bad).is_err(), "{bad:?}");
        }
        assert!(render("_svc-1.x").is_ok());
    }

    #[test]
    fn wildcards_are_only_where_the_helper_checks_the_word() {
        let with_star: Vec<&str> = COMMANDS.iter().copied().filter(|c| c.contains('*')).collect();
        assert_eq!(
            with_star,
            [
                "source enable *",
                "source disable *",
                "source key *",
                "disable [0-9]*",
                "enable [0-9]*",
                "suppress [0-9]* by_src *",
                "suppress [0-9]* by_dst *",
                "unsuppress [0-9]* by_src *",
                "unsuppress [0-9]* by_dst *",
                "profile write *",
                "profile remove *",
                "profile start *",
                "profile stop *",
                "profile restart *",
                "instance * rules",
                "instance * update",
                "instance * disable [0-9]*",
                "instance * enable [0-9]*",
                "instance * suppress [0-9]* by_src *",
                "instance * suppress [0-9]* by_dst *",
                "instance * unsuppress [0-9]* by_src *",
                "instance * unsuppress [0-9]* by_dst *",
                "instance * alerts live",
                "instance * alerts day [0-9]",
                "instance * alerts day 1[0-3]",
                "instance * log suricata",
                "instance * log update",
                "instance * log admin",
                "instance * sources",
                "instance * sources refresh",
                "instance * source enable *",
                "instance * source disable *",
                "instance * source key *",
            ],
            "a new wildcard must be a conscious change: say where the helper validates it"
        );
        // Every other command is an exact line, no pattern characters at all.
        for c in COMMANDS.iter().filter(|c| !c.contains('*')) {
            assert!(c.chars().all(|ch| ch != '?' && ch != '\\'), "{c}");
        }
    }

    #[test]
    fn only_commands_the_tui_runs_are_granted() {
        // `status` is a helper verb, but no TUI screen calls it.
        assert!(!COMMANDS.iter().any(|c| c.starts_with("status")));
    }

    #[test]
    fn every_command_is_one_the_helper_knows() {
        // The helper's verbs, by first word: a command here that the helper does
        // not accept would be a dead sudo rule.
        let known = ["status", "info", "update", "rules", "sources", "source", "log", "alerts", "disable", "enable", "suppress", "unsuppress", "capture", "home", "profile", "instance", "suricata"];
        for c in COMMANDS {
            assert!(known.contains(&c.split(' ').next().unwrap()), "{c}");
        }
    }
}
