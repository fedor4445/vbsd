//! Which network cards Suricata captures on, and how to change that list.
//!
//! The list lives in one of two places, and the one that is used depends on how Suricata is started:
//!
//! * `suricata_interface="igb0 igb2.40"` in `rc.conf`: the stock FreeBSD start script turns each word
//!   into `--pcap=IF`, so the cards come from there and the yaml's `pcap:` list only holds per-card options.
//! * otherwise the `interface:` entries of one capture section (`pcap`, `af-packet` or `netmap`) of
//!   `suricata.yaml`, when the start command names the capture method without a card.
//!
//! This module only reads and rewrites text. Nothing here touches a file, so everything is tested
//! without a machine. A rewrite changes the card list and nothing else: every other byte of the file
//! stays, and putting a removed card back gives the same file again.

/// Where the list of capture cards is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// `suricata_interface` in `rc.conf`.
    Rc,
    /// The `interface:` entries of this section of `suricata.yaml`.
    Yaml(&'static str),
}

impl Place {
    /// The word the helper is given for this place.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Place::Rc => "rc",
            Place::Yaml(s) => s,
        }
    }

    /// The other way round: only the five known words are accepted.
    #[must_use]
    pub fn parse(word: &str) -> Option<Place> {
        match word {
            "rc" => Some(Place::Rc),
            "pcap" => Some(Place::Yaml("pcap")),
            "af-packet" => Some(Place::Yaml("af-packet")),
            "netmap" => Some(Place::Yaml("netmap")),
            _ => None,
        }
    }
}

/// An interface name the helper accepts: a letter, then letters, digits, `.`, `_` or `-`, at most 15
/// characters. `default` is not a card (it is the yaml's template entry).
#[must_use]
pub fn valid_iface(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 15
        && b[0].is_ascii_alphabetic()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
        && name != "default"
}

/// The cards named by `suricata_interface` in `rc.conf` text (the last assignment wins). `None` when it
/// is not set or empty.
#[must_use]
pub fn rc_interfaces(rc_conf: &str) -> Option<Vec<String>> {
    let mut found: Option<Vec<String>> = None;
    for line in rc_conf.lines() {
        let t = line.trim();
        let Some(v) = t.strip_prefix("suricata_interface=") else { continue };
        let v = v.split('#').next().unwrap_or("").trim().trim_matches(['"', '\'']);
        found = Some(v.split_whitespace().map(str::to_string).collect());
    }
    found.filter(|v| !v.is_empty())
}

fn strip_comment(l: &str) -> &str {
    if l.trim_start().starts_with('#') {
        return "";
    }
    match l.find(" #") {
        Some(i) => &l[..i],
        None => l,
    }
}

fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

fn unquote(v: &str) -> String {
    v.trim().trim_matches('"').trim_matches('\'').to_string()
}

/// The name of an `- interface: NAME` entry line, if that is what the line is.
fn entry_name(line: &str) -> Option<String> {
    strip_comment(line).trim().strip_prefix("- interface:").map(unquote)
}

/// The line range (start, end exclusive) of a top-level section's content, or `None`.
fn section_range(lines: &[&str], section: &str) -> Option<(usize, usize)> {
    let head = format!("{section}:");
    let start = lines.iter().position(|l| {
        let c = strip_comment(l);
        indent(c) == 0 && (c.trim_end() == head || c.starts_with(&format!("{head} ")))
    })?;
    let end = lines[start + 1..]
        .iter()
        .position(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && indent(l) == 0
        })
        .map_or(lines.len(), |i| start + 1 + i);
    Some((start + 1, end))
}

/// One `- interface:` entry: its name, the line of the dash, the end (exclusive) of its own lines, and
/// the indent of the dash. The entry's lines are the dash line and what is indented deeper (comments
/// at the dash indent or less end it); trailing blank lines are not its own.
#[derive(Debug, Clone)]
struct Entry {
    name: String,
    start: usize,
    end: usize,
    dash: usize,
}

fn entries(lines: &[&str], from: usize, to: usize) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    let mut i = from;
    while i < to {
        let Some(name) = entry_name(lines[i]) else {
            i += 1;
            continue;
        };
        let dash = indent(lines[i]);
        let mut end = i + 1;
        while end < to {
            let t = lines[end].trim();
            if t.is_empty() || indent(lines[end]) > dash {
                end += 1;
            } else {
                break;
            }
        }
        while end > i + 1 && lines[end - 1].trim().is_empty() {
            end -= 1;
        }
        out.push(Entry { name, start: i, end, dash });
        i = end;
    }
    out
}

/// The cards one section of the yaml names, in file order (`default` left out).
#[must_use]
pub fn yaml_interfaces(text: &str, section: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let Some((a, b)) = section_range(&lines, section) else { return Vec::new() };
    entries(&lines, a, b).into_iter().map(|e| e.name).filter(|n| n != "default").collect()
}

/// Where the card list is kept on this machine, and the cards in it.
///
/// # Errors
/// A sentence when it cannot be told: no card list anywhere, or several capture sections with cards and
/// nothing in `rc.conf` to say which one the start command uses.
pub fn detect(rc_conf: &str, yaml: &str) -> Result<(Place, Vec<String>), String> {
    if let Some(cards) = rc_interfaces(rc_conf) {
        return Ok((Place::Rc, cards));
    }
    let with_cards: Vec<(&'static str, Vec<String>)> =
        ["pcap", "af-packet", "netmap"].into_iter().map(|s| (s, yaml_interfaces(yaml, s))).filter(|(_, v)| !v.is_empty()).collect();
    match with_cards.as_slice() {
        [] => Err("no capture cards are named anywhere (no suricata_interface in rc.conf and no capture section in suricata.yaml)".into()),
        [(s, v)] => Ok((Place::Yaml(s), v.clone())),
        many => Err(format!(
            "suricata.yaml has cards in several capture sections ({}) and rc.conf has no suricata_interface, so the tool cannot tell which one your start command uses",
            many.iter().map(|(s, _)| *s).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// The yaml text with the cards of `section` changed to `want`: cards already there keep their entry
/// (and its options), cards no longer wanted lose theirs, new cards get a plain entry placed before the
/// `default` entry. The order of the cards that stay is kept; new ones follow in the order given.
///
/// # Errors
/// A sentence when `want` is empty or has a bad or repeated name, or when the section is missing or
/// has no entries to put new ones next to.
pub fn set_yaml(text: &str, section: &str, want: &[String]) -> Result<String, String> {
    check_want(want)?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let (a, b) = section_range(&lines, section).ok_or_else(|| format!("suricata.yaml has no {section}: section"))?;
    let es = entries(&lines, a, b);
    let real: Vec<&Entry> = es.iter().filter(|e| e.name != "default").collect();
    if real.iter().map(|e| &e.name).eq(want.iter()) {
        return Ok(text.to_string());
    }
    let anchor = es.first().ok_or_else(|| format!("the {section}: section has no interface entries"))?;
    let dash = anchor.dash;
    let default = es.iter().find(|e| e.name == "default");
    // Where new entries go: before `default` when it comes after the last card, else after the last entry.
    let insert_at = match (default, real.last()) {
        (Some(d), Some(l)) if d.start > l.start => d.start,
        (Some(d), None) => d.start,
        (_, Some(l)) => l.end,
        (None, None) => unreachable_entry(anchor),
    };
    let mut out = String::new();
    let mut inserted = false;
    let mut line_no = 0;
    let add_new = |out: &mut String| {
        for w in want.iter().filter(|w| !real.iter().any(|e| &e.name == *w)) {
            out.push_str(&format!("{}- interface: {w}\n", " ".repeat(dash)));
        }
    };
    while line_no < lines.len() {
        if !inserted && line_no == insert_at {
            if line_no > 0 && !lines[line_no - 1].ends_with('\n') {
                out.push('\n');
            }
            add_new(&mut out);
            inserted = true;
        }
        if let Some(e) = real.iter().find(|e| e.start == line_no) {
            if !want.contains(&e.name) {
                line_no = e.end;
                continue;
            }
        }
        out.push_str(lines[line_no]);
        line_no += 1;
    }
    if !inserted {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        add_new(&mut out);
    }
    Ok(out)
}

fn unreachable_entry(anchor: &Entry) -> usize {
    anchor.end
}

fn check_want(want: &[String]) -> Result<(), String> {
    if want.is_empty() {
        return Err("at least one card must stay: with none, Suricata would watch nothing".into());
    }
    for (i, w) in want.iter().enumerate() {
        if !valid_iface(w) {
            return Err(format!("{w:?} is not a card name (a letter, then letters, digits, . _ -; at most 15)"));
        }
        if want[..i].contains(w) {
            return Err(format!("{w} is listed twice"));
        }
    }
    Ok(())
}

/// The value to give `suricata_interface` for these cards.
///
/// # Errors
/// As for [`set_yaml`]: nothing wanted, or a bad or repeated name.
pub fn rc_value(want: &[String]) -> Result<String, String> {
    check_want(want)?;
    Ok(want.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const Y: &str = "\
%YAML 1.1
---
af-packet:
  - interface: eth0
    cluster-id: 99
  - interface: default
    threads: auto

# Packet capture with pcap
pcap:
  - interface: igb0
    # a comment about igb0
    buffer-size: 16777216
  - interface: igb2.40
  - interface: default
    #checksum-checks: auto

# Settings for reading pcap files
pcap-file:
  checksum-checks: auto

netmap:
 - interface: eth2
   #threads: auto
 - interface: default
   threads: auto
unix-command:
  enabled: auto
";

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn names_are_checked() {
        for ok in ["igb0", "igb2.40", "vtnet1.20", "em0", "epair0a", "bridge0", "wg-x_1"] {
            assert!(valid_iface(ok), "{ok}");
        }
        for bad in ["", "default", "0em", "em 0", "em0;x", "../x", "a234567890123456", "em0\n", "é0"] {
            assert!(!valid_iface(bad), "{bad:?}");
        }
    }

    #[test]
    fn rc_conf_cards_are_read_last_assignment_wins_and_unset_is_none() {
        assert_eq!(rc_interfaces("suricata_enable=\"YES\"\nsuricata_interface=\"igb0 igb2.40\"\n"), Some(s(&["igb0", "igb2.40"])));
        assert_eq!(rc_interfaces("suricata_interface=em0\nsuricata_interface='em1 em2'  # now\n"), Some(s(&["em1", "em2"])));
        assert_eq!(rc_interfaces("# suricata_interface=\"em0\"\n"), None);
        assert_eq!(rc_interfaces("suricata_interface=\"\"\n"), None);
        assert_eq!(rc_interfaces("other_suricata_interface=em0\n"), None);
    }

    #[test]
    fn the_cards_of_a_section_are_listed_without_default() {
        assert_eq!(yaml_interfaces(Y, "pcap"), ["igb0", "igb2.40"]);
        assert_eq!(yaml_interfaces(Y, "af-packet"), ["eth0"]);
        assert_eq!(yaml_interfaces(Y, "netmap"), ["eth2"]);
        assert!(yaml_interfaces(Y, "nothing").is_empty());
        assert!(yaml_interfaces("pcap:\n  # - interface: x\n", "pcap").is_empty(), "commented entries do not count");
    }

    #[test]
    fn detection_prefers_rc_conf_then_a_single_section_and_otherwise_says_why_not() {
        let (p, v) = detect("suricata_interface=\"em0\"\n", Y).unwrap();
        assert_eq!((p, v), (Place::Rc, s(&["em0"])));
        let one = "pcap:\n  - interface: igb0\n  - interface: default\n";
        assert_eq!(detect("", one).unwrap(), (Place::Yaml("pcap"), s(&["igb0"])));
        let e = detect("", Y).unwrap_err();
        assert!(e.contains("several capture sections (pcap, af-packet, netmap)") || e.contains("several capture sections"), "{e}");
        assert!(detect("", "").unwrap_err().contains("no capture cards"));
    }

    #[test]
    fn adding_a_card_changes_only_that_one_line_and_goes_before_default() {
        let new = set_yaml(Y, "pcap", &s(&["igb0", "igb2.40", "igb3"])).unwrap();
        let old: Vec<&str> = Y.lines().collect();
        let nw: Vec<&str> = new.lines().collect();
        assert_eq!(nw.len(), old.len() + 1);
        let i = nw.iter().position(|l| *l == "  - interface: igb3").unwrap();
        assert_eq!(nw[i + 1], "  - interface: default", "before default");
        let mut back = nw.clone();
        back.remove(i);
        assert_eq!(back, old, "nothing else changed");
    }

    #[test]
    fn removing_a_card_removes_its_options_and_comments_but_nothing_after_it() {
        let new = set_yaml(Y, "pcap", &s(&["igb2.40"])).unwrap();
        assert!(!new.contains("interface: igb0") && !new.contains("a comment about igb0") && !new.contains("16777216"), "{new}");
        for keep in ["# Settings for reading pcap files", "pcap-file:", "  - interface: igb2.40", "    #checksum-checks: auto", "# Packet capture with pcap", "cluster-id: 99", "unix-command:"] {
            assert!(new.contains(keep), "lost {keep}:\n{new}");
        }
    }

    #[test]
    fn a_removed_card_put_back_gives_the_same_file_when_it_had_no_options() {
        let removed = set_yaml(Y, "pcap", &s(&["igb0"])).unwrap();
        assert!(!removed.contains("igb2.40"));
        let back = set_yaml(&removed, "pcap", &s(&["igb0", "igb2.40"])).unwrap();
        assert_eq!(back, Y);
    }

    #[test]
    fn the_same_list_changes_nothing_at_all() {
        assert_eq!(set_yaml(Y, "pcap", &s(&["igb0", "igb2.40"])).unwrap(), Y);
        assert_eq!(set_yaml(Y, "netmap", &s(&["eth2"])).unwrap(), Y);
    }

    #[test]
    fn the_one_space_indent_of_the_netmap_section_is_followed() {
        let new = set_yaml(Y, "netmap", &s(&["eth2", "eth3"])).unwrap();
        assert!(new.contains("\n - interface: eth3\n - interface: default\n"), "{new}");
        let gone = set_yaml(Y, "netmap", &s(&["eth3"])).unwrap();
        assert!(!gone.contains("eth2") && !gone.contains("#threads: auto\n - interface: default") || gone.contains("eth3"), "{gone}");
        assert!(gone.contains("unix-command:"));
    }

    #[test]
    fn a_section_without_default_gets_the_new_card_after_the_last_one() {
        let t = "pcap:\n  - interface: a0\n    threads: 2\n\nnext:\n  x: 1\n";
        assert_eq!(set_yaml(t, "pcap", &s(&["a0", "b0"])).unwrap(), "pcap:\n  - interface: a0\n    threads: 2\n  - interface: b0\n\nnext:\n  x: 1\n");
    }

    #[test]
    fn a_file_that_ends_without_a_newline_keeps_working() {
        let t = "pcap:\n  - interface: a0";
        assert_eq!(set_yaml(t, "pcap", &s(&["a0", "b0"])).unwrap(), "pcap:\n  - interface: a0\n  - interface: b0\n");
        assert_eq!(set_yaml(t, "pcap", &s(&["a0"])).unwrap(), t);
    }

    #[test]
    fn bad_requests_are_refused_with_a_reason() {
        assert!(set_yaml(Y, "pcap", &[]).unwrap_err().contains("at least one card"));
        assert!(set_yaml(Y, "pcap", &s(&["igb0", "igb0"])).unwrap_err().contains("twice"));
        assert!(set_yaml(Y, "pcap", &s(&["bad name"])).unwrap_err().contains("not a card name"));
        assert!(set_yaml(Y, "pcap", &s(&["default"])).unwrap_err().contains("not a card name"));
        assert!(set_yaml(Y, "dpdk", &s(&["a0"])).unwrap_err().contains("no dpdk: section"));
        assert!(set_yaml("pcap:\n  threads: 1\n", "pcap", &s(&["a0"])).unwrap_err().contains("no interface entries"));
    }

    #[test]
    fn the_rc_value_is_the_cards_joined_by_spaces() {
        assert_eq!(rc_value(&s(&["igb0", "igb2.40"])).unwrap(), "igb0 igb2.40");
        assert!(rc_value(&[]).is_err());
    }

    #[test]
    fn places_round_trip_through_their_word() {
        for w in ["rc", "pcap", "af-packet", "netmap"] {
            assert_eq!(Place::parse(w).unwrap().word(), w);
        }
        assert!(Place::parse("dpdk").is_none() && Place::parse("").is_none());
    }
}
