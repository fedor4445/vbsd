//! A tolerant reader for `rc.conf`-style files.

use std::collections::BTreeMap;

/// One assignment as written in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RcVar {
    pub name: String,
    pub value: String,
    /// 1-based line where the assignment starts.
    pub line: usize,
}

/// Every assignment of one file, in order (later ones shadow earlier ones).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RcConf {
    pub vars: Vec<RcVar>,
}

impl RcConf {
    /// The value in force: the last assignment of `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars.iter().rev().find(|v| v.name == name).map(|v| v.value.as_str())
    }

    /// How many earlier assignments of `name` the last one hides.
    #[must_use]
    pub fn shadowed(&self, name: &str) -> usize {
        self.vars.iter().filter(|v| v.name == name).count().saturating_sub(1)
    }
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Read a file. Comments and lines that are not assignments are skipped; a quoted value may
/// run over several lines. Nothing here ever fails: odd lines are simply ignored.
#[must_use]
pub fn parse(text: &str) -> RcConf {
    let mut vars = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let line = lines.get(i).copied().unwrap_or_default().trim_start();
        i += 1;
        let Some((name, rest)) = line.split_once('=') else { continue };
        if line.starts_with('#') || !valid_name(name) {
            continue;
        }
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let mut acc = rest.get(1..).unwrap_or_default().to_string();
                loop {
                    if let Some(end) = acc.find(q) {
                        acc.truncate(end);
                        break acc;
                    }
                    match lines.get(i) {
                        Some(next) => {
                            acc.push('\n');
                            acc.push_str(next);
                            i += 1;
                        }
                        None => break acc,
                    }
                }
            }
            _ => rest.split(['#', ' ', '\t']).next().unwrap_or_default().to_string(),
        };
        vars.push(RcVar { name: name.to_string(), value, line: start + 1 });
    }
    RcConf { vars }
}

/// An interface name such as `em0`, `igb1` or `epair0a`.
pub(crate) fn is_ifname(s: &str) -> bool {
    let letters = s.chars().take_while(char::is_ascii_lowercase).count();
    let rest = s.get(letters..).unwrap_or_default();
    letters > 0 && rest.chars().next().is_some_and(|c| c.is_ascii_digit()) && rest.chars().all(|c| c.is_ascii_alphanumeric())
}

/// An interface name, or a VLAN on one (`em1.10`).
pub(crate) fn is_ifname_or_vlan(s: &str) -> bool {
    let (base, vid) = s.split_once('.').map_or((s, None), |(b, v)| (b, Some(v)));
    is_ifname(base) && vid.is_none_or(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
}

/// The interface an `ifconfig_...` variable belongs to: `em1` for `ifconfig_em1_ipv6`, `em1.10` for
/// `ifconfig_em1_10_descr`.
#[must_use]
pub fn iface_of_var(name: &str) -> Option<String> {
    let rest = name.strip_prefix("ifconfig_")?;
    let mut parts = rest.split('_');
    let base = parts.next().filter(|b| is_ifname(b))?;
    match parts.next() {
        Some(vid) if !vid.is_empty() && vid.chars().all(|c| c.is_ascii_digit()) => Some(format!("{base}.{vid}")),
        _ => Some(base.to_string()),
    }
}

/// Is this a variable the tool may edit? (The owned families; see the design.)
#[must_use]
pub fn is_owned(name: &str) -> bool {
    const EXACT: [&str; 10] = [
        "defaultrouter",
        "ipv6_defaultrouter",
        "gateway_enable",
        "ipv6_gateway_enable",
        "ipv6_activate_all_interfaces",
        "rtsold_enable",
        "rtsold_flags",
        "rtadvd_enable",
        "rtadvd_interfaces",
        "ip6addrctl_policy",
    ];
    if EXACT.contains(&name) {
        return true;
    }
    if let Some(rest) = name.strip_prefix("vlans_") {
        return is_ifname(rest);
    }
    if let Some(rest) = name.strip_prefix("create_args_") {
        let (base, vid) = rest.split_once('_').map_or((rest, None), |(b, v)| (b, Some(v)));
        return is_ifname(base) && vid.is_none_or(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()));
    }
    if let Some(rest) = name.strip_prefix("ifconfig_") {
        let digits = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit());
        let mut parts = rest.split('_');
        if !parts.next().is_some_and(is_ifname) {
            return false;
        }
        let tail: Vec<&str> = parts.collect();
        // An optional VLAN id, then one of: nothing, ipv6, descr, aliasN, ipv6_aliasN.
        let tail = match tail.split_first() {
            Some((first, more)) if digits(first) => more,
            _ => tail.as_slice(),
        };
        return match tail {
            [] | ["ipv6" | "descr"] => true,
            [a] | ["ipv6", a] => a.strip_prefix("alias").is_some_and(digits),
            _ => false,
        };
    }
    false
}

/// A value in force and the file it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    pub value: String,
    pub from: String,
}

/// The values in force across `rc.conf` and the files read after it (later files win).
#[must_use]
pub fn effective(base: &RcConf, overrides: &[(&str, RcConf)]) -> BTreeMap<String, Effective> {
    let mut out = BTreeMap::new();
    let mut add = |file: &str, conf: &RcConf| {
        for v in &conf.vars {
            out.insert(v.name.clone(), Effective { value: v.value.clone(), from: file.to_string() });
        }
    };
    add("rc.conf", base);
    for (file, conf) in overrides {
        add(file, conf);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# a comment
hostname=\"h1\"   # trailing comment
ifconfig_em0='DHCP'
ifconfig_em1=\"inet 192.0.2.1 netmask 255.255.255.0\"
zfs_enable=YES
dup=\"a\"
dup=\"b\"
  indented=\"yes\"
multi=\"line one
line two\"
after=\"ok\"
";

    #[test]
    fn quotes_comments_and_trailing_comments_are_read() {
        let c = parse(SAMPLE);
        assert_eq!(c.get("hostname"), Some("h1"));
        assert_eq!(c.get("ifconfig_em0"), Some("DHCP"));
        assert_eq!(c.get("ifconfig_em1"), Some("inet 192.0.2.1 netmask 255.255.255.0"));
        assert_eq!(c.get("zfs_enable"), Some("YES"));
        assert_eq!(c.get("indented"), Some("yes"));
        assert_eq!(c.get("nothing"), None);
    }

    #[test]
    fn a_variable_set_twice_takes_the_last_and_reports_the_shadowed() {
        let c = parse(SAMPLE);
        assert_eq!(c.get("dup"), Some("b"));
        assert_eq!(c.shadowed("dup"), 1);
        assert_eq!(c.shadowed("hostname"), 0);
    }

    #[test]
    fn a_quoted_value_may_span_lines_and_reading_goes_on_after_it() {
        let c = parse(SAMPLE);
        assert_eq!(c.get("multi"), Some("line one\nline two"));
        assert_eq!(c.get("after"), Some("ok"));
    }

    #[test]
    fn line_numbers_are_one_based() {
        let c = parse(SAMPLE);
        let v = c.vars.iter().find(|v| v.name == "hostname").unwrap();
        assert_eq!(v.line, 2);
    }

    #[test]
    fn junk_lines_are_skipped_not_fatal() {
        let c = parse("1bad=x\n=y\nnot an assignment\ngood=1\n");
        assert_eq!(c.vars.len(), 1);
        assert_eq!(c.get("good"), Some("1"));
    }

    #[test]
    fn owned_families_include_interface_vlan_and_ipv6_names_and_exclude_everything_else() {
        for owned in [
            "ifconfig_em0",
            "ifconfig_em0_ipv6",
            "ifconfig_em0_alias0",
            "ifconfig_em0_ipv6_alias1",
            "ifconfig_em0_descr",
            "ifconfig_em1_10",
            "ifconfig_em1_10_ipv6",
            "ifconfig_em1_10_descr",
            "ifconfig_em1_10_alias0",
            "vlans_em1",
            "create_args_em1_10",
            "defaultrouter",
            "ipv6_defaultrouter",
            "gateway_enable",
            "ipv6_gateway_enable",
            "ipv6_activate_all_interfaces",
            "rtsold_enable",
            "rtsold_flags",
            "rtadvd_enable",
            "rtadvd_interfaces",
        ] {
            assert!(is_owned(owned), "{owned}");
        }
        for other in ["zfs_enable", "hostname", "sshd_enable", "suricata_interface", "ifconfig_DEFAULT", "ifconfig_em0_name", "ifconfig_em1_10_name", "ifconfig_em1_x_ipv6", "ifconfig_", "vlans_", "pf_enable", "kea_dhcp4_enable"] {
            assert!(!is_owned(other), "{other}");
        }
    }

    #[test]
    fn an_override_in_rc_conf_local_wins_and_is_named() {
        let base = parse("ifconfig_em0=\"DHCP\"\nhostname=\"h\"\n");
        let local = parse("ifconfig_em0=\"inet 192.0.2.9/24\"\n");
        let eff = effective(&base, &[("rc.conf.local", local)]);
        let e = eff.get("ifconfig_em0").unwrap();
        assert_eq!((e.value.as_str(), e.from.as_str()), ("inet 192.0.2.9/24", "rc.conf.local"));
        let h = eff.get("hostname").unwrap();
        assert_eq!((h.value.as_str(), h.from.as_str()), ("h", "rc.conf"));
    }
}
