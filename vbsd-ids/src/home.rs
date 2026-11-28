//! `HOME_NET` in suricata.yaml: which addresses Suricata calls "ours". Pure: no I/O.
//!
//! Only the one active `HOME_NET:` line inside `vars:` / `address-groups:` is read or replaced, every other
//! byte of the file stays. `EXTERNAL_NET` (normally `!$HOME_NET`) is never touched.

use crate::networks::network_of;

/// More entries than this is a mistake (or a script).
/// The most bytes `home set` reads on stdin: every entry at its longest (an IPv6 network, 43 characters) and a newline.
pub const LIST_BYTES: u64 = MAX_ENTRIES as u64 * 48 + 64;

pub const MAX_ENTRIES: usize = 64;

/// The byte range of the value of the active `HOME_NET:` line, and its indentation, within `text`.
fn find_line(text: &str) -> Option<(usize, usize)> {
    let mut in_vars = false;
    let mut in_groups = false;
    let mut at = 0usize;
    for line in text.split_inclusive('\n') {
        let t = line.trim_end_matches(['\n', '\r']);
        let body = t.trim_start();
        let indent = t.len() - body.len();
        if !body.is_empty() && !body.starts_with('#') {
            if indent == 0 {
                in_vars = body.starts_with("vars:");
                in_groups = false;
            } else if in_vars && body.starts_with("address-groups:") {
                in_groups = true;
            } else if in_vars && in_groups && body.starts_with("HOME_NET:") {
                return Some((at, at + line.len()));
            }
        }
        at += line.len();
    }
    None
}

/// The value part of `HOME_NET: "..."` (quotes and brackets removed), and what follows it on the line.
fn split_value(line: &str) -> Option<(String, String)> {
    let rest = line.trim_start().strip_prefix("HOME_NET:")?.trim_start();
    let (value, tail) = if let Some(r) = rest.strip_prefix('"') {
        let end = r.find('"')?;
        (&r[..end], &r[end + 1..])
    } else {
        let end = rest.find(" #").unwrap_or(rest.len());
        (rest[..end].trim_end(), &rest[end..])
    };
    Some((value.to_string(), tail.trim_end_matches(['\n', '\r']).to_string()))
}

/// The entries of the active `HOME_NET`: `[a,b]` gives a and b, `10.0.0.0/8` gives itself, `any` gives
/// `any`. None when the file has no active HOME_NET.
#[must_use]
pub fn read(yaml: &str) -> Option<Vec<String>> {
    let (a, b) = find_line(yaml)?;
    let (value, _) = split_value(&yaml[a..b])?;
    let v = value.trim();
    let inner = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(v);
    Some(inner.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
}

/// An address or network the tool itself will write: `a.b.c.d`, `a.b.c.d/n`, or the IPv6 forms.
#[must_use]
pub fn valid_entry(s: &str) -> bool {
    let (a, p) = s.split_once('/').unwrap_or((s, ""));
    if a.is_empty() || !a.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':') {
        return false;
    }
    let Ok(ip) = a.parse::<std::net::IpAddr>() else { return false };
    if p.is_empty() && !s.contains('/') {
        return true;
    }
    network_of(&format!("{ip}/{p}")).is_some()
}

/// A word that was already in the file and may be kept as it stands (`any`, `!10.0.0.0/8`,
/// `$MY_NETS`): only letters, digits and these few characters.
#[must_use]
pub fn plain_word(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"./:!$_-".contains(&b))
}

/// The text with the active `HOME_NET` set to `entries`.
///
/// # Errors
/// A sentence: the file has no active `HOME_NET`, no entries, too many, or an entry that is neither valid
/// nor already in the file.
pub fn set(yaml: &str, entries: &[String]) -> Result<String, String> {
    if entries.is_empty() {
        return Err("HOME_NET needs at least one network: with none, Suricata would treat every address as outside".into());
    }
    if entries.len() > MAX_ENTRIES {
        return Err(format!("more than {MAX_ENTRIES} networks"));
    }
    let (a, b) = find_line(yaml).ok_or("suricata.yaml has no active HOME_NET line under vars / address-groups; nothing was changed")?;
    let old = read(yaml).unwrap_or_default();
    for e in entries {
        if !(valid_entry(e) || (old.contains(e) && plain_word(e))) {
            return Err(format!("{e:?} is not an address or network"));
        }
    }
    let mut seen: Vec<&String> = Vec::new();
    for e in entries {
        if seen.contains(&e) {
            return Err(format!("{e} is listed twice"));
        }
        seen.push(e);
    }
    let line = &yaml[a..b];
    let indent = &line[..line.len() - line.trim_start().len()];
    let (_, tail) = split_value(line).ok_or("the HOME_NET line is not in a form this tool can change")?;
    let eol = if line.ends_with("\r\n") { "\r\n" } else if line.ends_with('\n') { "\n" } else { "" };
    let value = if entries.len() == 1 { entries[0].clone() } else { format!("[{}]", entries.join(",")) };
    let new_line = format!("{indent}HOME_NET: \"{value}\"{tail}{eol}");
    Ok(format!("{}{new_line}{}", &yaml[..a], &yaml[b..]))
}

/// The ways a choice of home networks can go wrong in practice, in words (not refusals).
#[must_use]
pub fn warnings(router_nets: &[crate::networks::Net], home: &[String]) -> Vec<String> {
    let mut w = Vec::new();
    if home.iter().any(|h| h == "any") {
        w.push("HOME_NET is \"any\": every address counts as ours, so rules about attacks from outside never match".to_string());
    }
    let covered = |cidr: &str| home.iter().any(|h| h == cidr || (valid_entry(h) && crate::networks::contains(h, cidr.split('/').next().unwrap_or(cidr)) && wider(h, cidr)));
    if !router_nets.is_empty() && !router_nets.iter().any(|n| covered(&n.cidr)) {
        w.push("none of the router's own networks is in HOME_NET".to_string());
    }
    w
}

fn wider(outer: &str, inner: &str) -> bool {
    let bits = |s: &str| s.split_once('/').and_then(|(_, p)| p.parse::<u8>().ok()).unwrap_or(if s.contains(':') { 128 } else { 32 });
    bits(outer) <= bits(inner)
}

/// What the Networks screen needs from the machine.
#[derive(Debug, Clone)]
pub struct Input {
    /// The entries of the active HOME_NET, or why they cannot be read.
    pub home: Result<Vec<String>, String>,
    pub nets: Vec<crate::networks::Net>,
}

/// One line of the Networks screen: a network of the router, or an entry already in HOME_NET.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub cidr: String,
    /// The card the router has this network on; None for an entry that is only in the file.
    pub card: Option<String>,
    pub was: bool,
    pub want: bool,
    /// A wider entry of HOME_NET that already covers this network.
    pub covered_by: Option<String>,
}

#[derive(Debug, Clone)]
pub struct View {
    pub current: Result<Vec<String>, String>,
    pub rows: Vec<Row>,
    pub selected: usize,
    nets: Vec<crate::networks::Net>,
}

impl View {
    #[must_use]
    pub fn new(input: &Input) -> View {
        let cur: Vec<String> = input.home.clone().unwrap_or_default();
        let mut rows: Vec<Row> = input
            .nets
            .iter()
            .map(|n| {
                let was = cur.contains(&n.cidr);
                let covered_by = if was {
                    None
                } else {
                    cur.iter().find(|h| valid_entry(h) && h.as_str() != n.cidr && crate::networks::contains(h, n.cidr.split('/').next().unwrap_or("")) && wider(h, &n.cidr)).cloned()
                };
                Row { cidr: n.cidr.clone(), card: Some(n.card.clone()), was, want: was, covered_by }
            })
            .collect();
        for e in &cur {
            if !rows.iter().any(|r| &r.cidr == e) {
                rows.push(Row { cidr: e.clone(), card: None, was: true, want: true, covered_by: None });
            }
        }
        View { current: input.home.clone(), rows, selected: 0, nets: input.nets.clone() }
    }

    pub fn move_by(&mut self, delta: isize) {
        let n = self.rows.len();
        if n > 0 {
            self.selected = self.selected.saturating_add_signed(delta).min(n - 1);
        }
    }

    /// Switch the highlighted network in or out of HOME_NET.
    ///
    /// # Errors
    /// A sentence: the last network cannot be switched off.
    pub fn toggle(&mut self) -> Result<(), String> {
        let wanted = self.rows.iter().filter(|r| r.want).count();
        let Some(r) = self.rows.get_mut(self.selected) else { return Ok(()) };
        if r.want && wanted == 1 {
            return Err("at least one network must stay: with none, every address would count as outside".into());
        }
        r.want = !r.want;
        Ok(())
    }

    #[must_use]
    pub fn changed(&self) -> bool {
        self.rows.iter().any(|r| r.was != r.want)
    }

    #[must_use]
    pub fn wanted(&self) -> Vec<String> {
        self.rows.iter().filter(|r| r.want).map(|r| r.cidr.clone()).collect()
    }

    #[must_use]
    pub fn diff(&self) -> String {
        let mut parts: Vec<String> = self.rows.iter().filter(|r| r.want && !r.was).map(|r| format!("+{}", r.cidr)).collect();
        parts.extend(self.rows.iter().filter(|r| !r.want && r.was).map(|r| format!("-{}", r.cidr)));
        parts.join(" ")
    }

    /// Words about the list as it would be, including what an unticked router network means.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let want = self.wanted();
        let mut w = warnings(&self.nets, &want);
        for r in self.rows.iter().filter(|r| !r.want && r.was) {
            if let Some(c) = &r.card {
                w.push(format!("{} ({c}) will count as outside: rules about outside attackers can then alert on its traffic.", r.cidr));
            }
        }
        for r in self.rows.iter().filter(|r| r.want && !r.was) {
            if let Some(c) = &r.card {
                w.push(format!("{} ({c}) will count as home: an untrusted network that is home stops raising \"from outside\" alerts.", r.cidr));
            }
        }
        w
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = "%YAML 1.1\n---\n# top\nvars:\n  # comment\n  address-groups:\n    HOME_NET: \"[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]\"\n    #HOME_NET: \"[192.168.0.0/16]\"\n    #HOME_NET: \"any\"\n\n    EXTERNAL_NET: \"!$HOME_NET\"\n    HTTP_SERVERS: \"$HOME_NET\"\n  port-groups:\n    HTTP_PORTS: \"80\"\nother:\n  HOME_NET: \"decoy\"\n";

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn the_active_line_is_read_and_commented_ones_are_not() {
        assert_eq!(read(YAML).unwrap(), s(&["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]));
        assert_eq!(read("vars:\n  address-groups:\n    #HOME_NET: \"any\"\n"), None);
        assert_eq!(read("other:\n  HOME_NET: \"x\"\n"), None, "only the one under vars");
    }

    #[test]
    fn single_and_bare_values_are_read() {
        assert_eq!(read("vars:\n  address-groups:\n    HOME_NET: \"10.0.0.0/8\"\n").unwrap(), s(&["10.0.0.0/8"]));
        assert_eq!(read("vars:\n  address-groups:\n    HOME_NET: any  # all\n").unwrap(), s(&["any"]));
        assert_eq!(read("vars:\n  address-groups:\n    HOME_NET: \"[ 10.0.0.0/8 , 2001:db8::/32 ]\"\n").unwrap(), s(&["10.0.0.0/8", "2001:db8::/32"]));
    }

    #[test]
    fn set_replaces_only_that_line() {
        let new = set(YAML, &s(&["198.51.100.0/24", "192.0.2.0/24"])).unwrap();
        assert_eq!(new, YAML.replace("[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]", "[198.51.100.0/24,192.0.2.0/24]"));
        assert_eq!(read(&new).unwrap(), s(&["198.51.100.0/24", "192.0.2.0/24"]));
        // round trip: setting it back gives the original bytes
        assert_eq!(set(&new, &s(&["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"])).unwrap(), YAML);
    }

    #[test]
    fn one_entry_is_written_without_brackets_and_a_trailing_comment_stays() {
        let y = "vars:\n  address-groups:\n    HOME_NET: \"[10.0.0.0/8]\"   # mine\n";
        assert_eq!(set(y, &s(&["10.1.0.0/16"])).unwrap(), "vars:\n  address-groups:\n    HOME_NET: \"10.1.0.0/16\"   # mine\n");
    }

    #[test]
    fn refusals() {
        assert!(set(YAML, &[]).unwrap_err().contains("at least one"));
        assert!(set(YAML, &s(&["10.0.0.0/33"])).is_err());
        assert!(set(YAML, &s(&["any"])).is_err(), "a word that is not in the file cannot be introduced");
        assert!(set(YAML, &s(&["10.0.0.0/8", "10.0.0.0/8"])).unwrap_err().contains("twice"));
        assert!(set(YAML, &s(&["10.0.0.0/8\"; evil"])).is_err());
        assert!(set("vars:\n  address-groups:\n    #HOME_NET: \"any\"\n", &s(&["10.0.0.0/8"])).unwrap_err().contains("no active HOME_NET"));
        let many: Vec<String> = (0..65).map(|i| format!("10.{i}.0.0/16")).collect();
        assert!(set(YAML, &many).is_err());
    }

    #[test]
    fn a_word_already_in_the_file_is_kept() {
        let y = "vars:\n  address-groups:\n    HOME_NET: \"[$LAN,10.0.0.0/8]\"\n";
        assert_eq!(set(y, &s(&["$LAN", "192.0.2.0/24"])).unwrap(), "vars:\n  address-groups:\n    HOME_NET: \"[$LAN,192.0.2.0/24]\"\n");
    }

    fn net(card: &str, cidr: &str) -> crate::networks::Net {
        crate::networks::Net { card: card.into(), cidr: cidr.into() }
    }

    fn view(home: &[&str], nets: &[(&str, &str)]) -> View {
        View::new(&Input { home: Ok(s(home)), nets: nets.iter().map(|(c, n)| net(c, n)).collect() })
    }

    #[test]
    fn the_view_lists_router_networks_then_entries_that_are_only_in_the_file() {
        let v = view(&["192.168.0.0/16", "198.51.100.0/24"], &[("igb1", "198.51.100.0/24"), ("igb2.20", "192.168.20.0/24")]);
        let names: Vec<&str> = v.rows.iter().map(|r| r.cidr.as_str()).collect();
        assert_eq!(names, ["198.51.100.0/24", "192.168.20.0/24", "192.168.0.0/16"]);
        assert!(v.rows[0].want && v.rows[0].card.as_deref() == Some("igb1"));
        assert!(!v.rows[1].want, "covered, but not itself an entry");
        assert_eq!(v.rows[1].covered_by.as_deref(), Some("192.168.0.0/16"));
        assert!(v.rows[2].card.is_none() && v.rows[2].want);
        assert!(!v.changed());
    }

    #[test]
    fn switching_networks_gives_the_list_diff_and_warnings() {
        let mut v = view(&["198.51.100.0/24"], &[("igb1", "198.51.100.0/24"), ("igb2.30", "203.0.113.0/24")]);
        v.selected = 1;
        v.toggle().unwrap();
        assert_eq!(v.wanted(), ["198.51.100.0/24", "203.0.113.0/24"]);
        assert_eq!(v.diff(), "+203.0.113.0/24");
        assert!(v.warnings().iter().any(|w| w.contains("203.0.113.0/24 (igb2.30) will count as home")));
        v.selected = 0;
        v.toggle().unwrap();
        assert!(v.warnings().iter().any(|w| w.contains("198.51.100.0/24 (igb1) will count as outside")));
        v.selected = 1;
        assert!(v.toggle().unwrap_err().contains("at least one"), "the last one stays");
    }

    #[test]
    fn a_file_without_home_net_gives_an_empty_view_and_the_reason() {
        let v = View::new(&Input { home: Err("no HOME_NET".into()), nets: vec![net("igb1", "198.51.100.0/24")] });
        assert!(v.current.is_err());
        assert!(v.rows.iter().all(|r| !r.want));
    }

    #[test]
    fn warnings_say_when_nothing_of_the_router_is_home() {
        let nets = vec![crate::networks::Net { card: "igb1".into(), cidr: "198.51.100.0/24".into() }];
        assert!(warnings(&nets, &s(&["10.0.0.0/8"])).iter().any(|w| w.contains("none of the router's own")));
        assert!(warnings(&nets, &s(&["198.51.0.0/16"])).is_empty(), "a wider entry covers it");
        assert!(warnings(&nets, &s(&["any"])).iter().any(|w| w.contains("\"any\"")));
    }
}
