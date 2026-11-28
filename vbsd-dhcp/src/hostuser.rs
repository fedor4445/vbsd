//! Checks on the account and host names that end up on a command line (ssh and sudo).

/// A host name or address that is safe to hand to ssh: letters, digits and `. - _ :`, not starting
/// with `-` (ssh would read it as an option).
#[must_use]
pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && !h.starts_with('-') && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// A unix account name that is safe to hand to ssh and sudo: letters, digits, `_`, `-`, `.`, at most
/// 32, starting with a letter or `_`.
#[must_use]
pub fn valid_user(u: &str) -> bool {
    let first = u.chars().next();
    !u.is_empty() && u.len() <= 32 && first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) && u != "root"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_that_ssh_could_misread_are_refused() {
        for ok in ["router", "router.example", "192.0.2.1", "2001:db8::1", "a_b-c"] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in ["", "-oProxyCommand=x", "a b", "a;b", "a\nb", "a$b", &"x".repeat(254)] {
            assert!(!valid_host(bad), "{bad:?}");
        }
    }

    #[test]
    fn users_are_plain_account_names() {
        for ok in ["admin", "_svc", "a.b-c"] {
            assert!(valid_user(ok), "{ok}");
        }
        for bad in ["", "-x", "1abc", "a b", "a;b", "a/b", "root", &"x".repeat(33)] {
            assert!(!valid_user(bad), "{bad:?}");
        }
    }
}
