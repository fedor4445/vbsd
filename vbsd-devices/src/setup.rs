//! The one-time setup: move each subnet's reservations into a file vbsd-devices owns, leaving a single
//! include line in the owner's Kea config; and the reverse ("eject"), so the tool can be removed
//! with nothing of it left in the config. Pure: it plans text, it never touches a file.

use crate::kea_conf::{self, KeaConf};
use crate::reserve;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupState {
    /// Every subnet's reservations already come from an include file.
    Done,
    /// These subnet ids still have their reservations inline (or none at all).
    Needed(Vec<u32>),
    /// vbsd-devices cannot manage this config, and says why.
    Unsupported(String),
}

/// What setup (or its reverse) would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPlan {
    /// The whole new main config.
    pub new_main: String,
    /// New managed files to create: (path, text). Empty for a revert.
    pub files: Vec<(PathBuf, String)>,
    /// The change as `-`/`+` lines with a line of context, for the person to read.
    pub diff: String,
}

/// Is this (already read) config set up for vbsd-devices?
#[must_use]
pub fn state(conf: &KeaConf) -> SetupState {
    if let Some(s) = conf.subnets.iter().find(|s| s.unmanaged_reservations > 0) {
        return SetupState::Unsupported(format!(
            "subnet {} has reservations by client-id or without an address, which vbsd-devices does not manage",
            s.id
        ));
    }
    let needed: Vec<u32> = conf.subnets.iter().filter(|s| s.reservations_include.is_none()).map(|s| s.id).collect();
    if needed.is_empty() {
        SetupState::Done
    } else {
        SetupState::Needed(needed)
    }
}

// ---- a small scanner that knows strings and comments, so edits touch only what they must ----

fn at(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

fn skip_line(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && at(b, i) != b'\n' {
        i += 1;
    }
    i
}

/// Skip white space and comments (`#`, `//`, `/* */`).
fn skip_trivia(b: &[u8], mut i: usize) -> usize {
    loop {
        match at(b, i) {
            c if c != 0 && c.is_ascii_whitespace() => i += 1,
            b'#' => i = skip_line(b, i),
            b'/' if at(b, i + 1) == b'/' => i = skip_line(b, i),
            b'/' if at(b, i + 1) == b'*' => {
                i += 2;
                while i < b.len() && !(at(b, i) == b'*' && at(b, i + 1) == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            _ => return i,
        }
    }
}

/// `i` is at an opening quote: the index just after the closing quote.
fn string_end(b: &[u8], i: usize) -> Result<usize, String> {
    let mut j = i + 1;
    loop {
        match at(b, j) {
            0 if j >= b.len() => return Err("a string in the Kea config is not closed".into()),
            b'\\' => j += 2,
            b'"' => return Ok(j + 1),
            _ => j += 1,
        }
    }
}

/// `i` is at `{` or `[`: the index just after the matching closer.
fn match_bracket(b: &[u8], i: usize) -> Result<usize, String> {
    let mut stack: Vec<u8> = Vec::new();
    let mut j = i;
    while j < b.len() {
        match at(b, j) {
            b'"' => {
                j = string_end(b, j)?;
                continue;
            }
            b'#' => j = skip_line(b, j),
            b'/' if at(b, j + 1) == b'/' => j = skip_line(b, j),
            b'/' if at(b, j + 1) == b'*' => {
                j = skip_trivia(b, j);
                continue;
            }
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            c @ (b'}' | b']') => {
                if stack.pop() != Some(c) {
                    return Err("the brackets in the Kea config do not match".into());
                }
                if stack.is_empty() {
                    return Ok(j + 1);
                }
            }
            _ => {}
        }
        j += 1;
    }
    Err("the Kea config ends before a bracket is closed".into())
}

/// The end of the value that starts at `i`.
fn value_end(b: &[u8], i: usize) -> Result<usize, String> {
    match at(b, i) {
        b'"' => string_end(b, i),
        b'{' | b'[' => match_bracket(b, i),
        b'<' if at(b, i + 1) == b'?' => b
            .get(i..)
            .and_then(|rest| rest.windows(2).position(|w| w == b"?>"))
            .map(|p| i + p + 2)
            .ok_or_else(|| "an include directive in the Kea config is not closed".to_string()),
        0 => Err("the Kea config ends where a value was expected".into()),
        _ => {
            let mut j = i;
            while !matches!(at(b, j), 0 | b',' | b'}' | b']') && !at(b, j).is_ascii_whitespace() {
                j += 1;
            }
            Ok(j)
        }
    }
}

struct Member {
    key: String,
    value_start: usize,
    value_end: usize,
}

/// The members of the object that opens at `open`.
fn members(b: &[u8], open: usize) -> Result<Vec<Member>, String> {
    let mut out = Vec::new();
    let mut j = open + 1;
    loop {
        j = skip_trivia(b, j);
        match at(b, j) {
            b'}' => return Ok(out),
            b',' => j += 1,
            b'"' => {
                let kend = string_end(b, j)?;
                let key = String::from_utf8_lossy(b.get(j + 1..kend - 1).unwrap_or(&[])).to_string();
                j = skip_trivia(b, kend);
                if at(b, j) != b':' {
                    return Err(format!("expected a colon after \"{key}\" in the Kea config"));
                }
                let value_start = skip_trivia(b, j + 1);
                let value_end = value_end(b, value_start)?;
                out.push(Member { key, value_start, value_end });
                j = value_end;
            }
            0 if j >= b.len() => return Err("the Kea config ends inside an object".into()),
            other => return Err(format!("unexpected {:?} in the Kea config", char::from(other))),
        }
    }
}

fn elements(b: &[u8], open: usize) -> Result<Vec<usize>, String> {
    let mut out = Vec::new();
    let mut j = open + 1;
    loop {
        j = skip_trivia(b, j);
        match at(b, j) {
            b']' => return Ok(out),
            b',' => j += 1,
            0 if j >= b.len() => return Err("the Kea config ends inside a list".into()),
            _ => {
                out.push(j);
                j = value_end(b, j)?;
            }
        }
    }
}

struct Site {
    id: u32,
    open: usize,
    reservations: Option<(usize, usize)>,
    last_value_end: Option<usize>,
}

fn scan(text: &str) -> Result<Vec<Site>, String> {
    let b = text.as_bytes();
    let root = skip_trivia(b, 0);
    if at(b, root) != b'{' {
        return Err("the Kea config does not start with a { (is it a Kea config?)".into());
    }
    let top = members(b, root)?;
    let dhcp = top.iter().find(|m| m.key == "Dhcp4").ok_or("the Kea config has no Dhcp4 section")?;
    if at(b, dhcp.value_start) != b'{' {
        return Err("the Dhcp4 section of the Kea config is not an object".into());
    }
    let inner = members(b, dhcp.value_start)?;
    let Some(list) = inner.iter().find(|m| m.key == "subnet4") else {
        return Ok(Vec::new());
    };
    if b.get(list.value_start..).is_some_and(|t| t.starts_with(b"<?include")) {
        return Err("the subnet list is in an include file (for example the subnets.json of vbsd-dhcp), which vbsd-devices does not edit: run vbsd-devices' setup before vbsd-dhcp's, or press E in vbsd-dhcp first".into());
    }
    if at(b, list.value_start) != b'[' {
        return Err("subnet4 in the Kea config is not a list".into());
    }
    let mut sites = Vec::new();
    for (index, open) in elements(b, list.value_start)?.into_iter().enumerate() {
        if at(b, open) != b'{' {
            return Err("an entry of subnet4 is not an object".into());
        }
        let m = members(b, open)?;
        let id = m
            .iter()
            .find(|x| x.key == "id")
            .and_then(|x| std::str::from_utf8(b.get(x.value_start..x.value_end)?).ok()?.trim().parse().ok())
            .unwrap_or_else(|| u32::try_from(index + 1).unwrap_or(u32::MAX));
        let reservations = m.iter().find(|x| x.key == "reservations").map(|x| (x.value_start, x.value_end));
        sites.push(Site { id, open, reservations, last_value_end: m.last().map(|x| x.value_end) });
    }
    Ok(sites)
}

fn apply_edits(text: &str, mut edits: Vec<(usize, usize, String)>) -> String {
    edits.sort_by_key(|e| std::cmp::Reverse(e.0));
    let mut out = text.to_string();
    for (start, end, replacement) in edits {
        out.replace_range(start..end, &replacement);
    }
    out
}

/// A plain line diff: changed lines as `- old` and `+ new`, with one unchanged line around each change.
#[allow(clippy::many_single_char_names)]
fn diff(old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let (n, m) = (a.len(), b.len());
    let mut table = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let down = table.get(i + 1).and_then(|r| r.get(j)).copied().unwrap_or(0);
            let right = table.get(i).and_then(|r| r.get(j + 1)).copied().unwrap_or(0);
            let both = table.get(i + 1).and_then(|r| r.get(j + 1)).copied().unwrap_or(0) + 1;
            let value = if a.get(i) == b.get(j) { both } else { down.max(right) };
            if let Some(cell) = table.get_mut(i).and_then(|r| r.get_mut(j)) {
                *cell = value;
            }
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && a.get(i) == b.get(j) {
            ops.push((' ', a.get(i).copied().unwrap_or("")));
            i += 1;
            j += 1;
        } else if j < m && (i >= n || table.get(i).and_then(|r| r.get(j + 1)) >= table.get(i + 1).and_then(|r| r.get(j))) {
            ops.push(('+', b.get(j).copied().unwrap_or("")));
            j += 1;
        } else {
            ops.push(('-', a.get(i).copied().unwrap_or("")));
            i += 1;
        }
    }
    let mut out = String::new();
    for (k, (sign, line)) in ops.iter().enumerate() {
        let near_change = |at: usize| ops.get(at).is_some_and(|(s, _)| *s != ' ');
        let show = *sign != ' ' || near_change(k.wrapping_sub(1)) || near_change(k + 1);
        if show {
            out.push_str(&format!("{sign} {line}\n"));
        }
    }
    out
}

fn include_directive(dir: &Path, id: u32) -> String {
    format!("<?include \"{}/reservations-{id}.json\"?>", dir.display())
}

/// Plan the setup for this main config text: every subnet's reservations move into
/// `dir/reservations-<id>.json`. Everything outside those places stays byte for byte as it was.
///
/// # Errors
/// A sentence if the config cannot be scanned or a subnet has reservations vbsd-devices does not manage.
pub fn plan(main_text: &str, dir: &Path) -> Result<SetupPlan, String> {
    let sites = scan(main_text)?;
    // Subnets that already include a file are skipped, so their files are not needed here.
    let conf = kea_conf::parse(main_text, &|_: &Path| Ok("[]".to_string())).map_err(|e| e.to_string())?;
    if let SetupState::Unsupported(why) = state(&conf) {
        return Err(why);
    }
    let mut edits = Vec::new();
    let mut files: Vec<(PathBuf, String)> = Vec::new();
    for site in &sites {
        let directive = include_directive(dir, site.id);
        let path = dir.join(format!("reservations-{}.json", site.id));
        if files.iter().any(|(p, _)| *p == path) {
            return Err(format!("two subnets have the id {}", site.id));
        }
        match site.reservations {
            Some((start, _)) if main_text.get(start..).is_some_and(|t| t.starts_with("<?")) => {}
            Some((start, end)) => {
                let list = conf.subnets.iter().find(|s| s.id == site.id).map(|s| s.reservations.clone()).unwrap_or_default();
                edits.push((start, end, directive));
                files.push((path, reserve::render(&list)));
            }
            None => {
                let (at, text) = match site.last_value_end {
                    Some(end) => (end, format!(", \"reservations\": {directive}")),
                    None => (site.open + 1, format!(" \"reservations\": {directive} ")),
                };
                edits.push((at, at, text));
                files.push((path, reserve::render(&[])));
            }
        }
    }
    let new_main = apply_edits(main_text, edits);
    let diff = diff(main_text, &new_main);
    Ok(SetupPlan { new_main, files, diff })
}

fn is_ours(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("reservations-")?.strip_suffix(".json"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()))
}

/// The reverse of [`plan`]: put every reservations file vbsd-devices made back inline and drop the
/// include lines. Includes that are not `reservations-<id>.json` are left alone, and the managed
/// files themselves stay on disk.
///
/// # Errors
/// A sentence naming a managed file that is missing or not a JSON list.
pub fn revert_plan(main_text: &str, read_file: &dyn Fn(&Path) -> io::Result<String>) -> Result<SetupPlan, String> {
    let sites = scan(main_text)?;
    let mut edits = Vec::new();
    for site in &sites {
        let Some((start, end)) = site.reservations else { continue };
        let Some(directive) = main_text.get(start..end).filter(|d| d.starts_with("<?include")) else { continue };
        let Some(path) = directive.split('"').nth(1).map(Path::new).filter(|p| is_ours(p)) else { continue };
        let text = read_file(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let stripped = kea_conf::strip_comments(&text);
        match serde_json::from_str::<serde_json::Value>(&stripped) {
            Ok(serde_json::Value::Array(_)) => {}
            _ => return Err(format!("{} is not a JSON list of reservations", path.display())),
        }
        let line_start = main_text.get(..start).and_then(|t| t.rfind('\n')).map_or(0, |p| p + 1);
        let indent: String = main_text.get(line_start..start).unwrap_or("").chars().take_while(|c| c.is_whitespace()).collect();
        let inline = text.trim().lines().collect::<Vec<_>>().join(&format!("\n{indent}"));
        edits.push((start, end, inline));
    }
    let new_main = apply_edits(main_text, edits);
    let diff = diff(main_text, &new_main);
    Ok(SetupPlan { new_main, files: Vec::new(), diff })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subnet_list_that_comes_from_an_include_file_is_explained() {
        let main = "{ \"Dhcp4\": { \"subnet4\": <?include \"/k/subnets.json\"?> } }";
        let e = plan(main, Path::new("/k")).unwrap_err();
        assert!(e.contains("include file") && e.contains("vbsd-dhcp"), "{e}");
        assert!(revert_plan(main, &|_: &Path| Ok(String::new())).unwrap_err().contains("include file"));
    }
    use crate::kea_conf::parse;
    use std::collections::HashMap;
    use std::io;
    use std::path::{Path, PathBuf};

    const DIR: &str = "/usr/local/etc/kea";

    const MAIN: &str = r#"// Kea config, edited by hand
{ "Dhcp4": {
  "interfaces-config": { "interfaces": [ "vtnet0" ] },   # which NICs
  "subnet4": [
    { "id": 1, "subnet": "192.0.2.0/24",
      "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
      "reservations": [
        { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "client-classes": ["printers"] },
        { "hw-address": "aa:bb:cc:00:00:02", "ip-address": "192.0.2.30" }   # laptop
      ] },
    { "id": 2, "subnet": "198.51.100.0/24" }
  ] } }
"#;

    fn no_files(_: &Path) -> io::Result<String> {
        Err(io::Error::new(io::ErrorKind::NotFound, "no such file"))
    }

    fn reader(files: &[(PathBuf, String)]) -> impl Fn(&Path) -> io::Result<String> {
        let map: HashMap<PathBuf, String> = files.iter().cloned().collect();
        move |p: &Path| map.get(p).cloned().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
    }

    fn plan_main() -> SetupPlan {
        plan(MAIN, Path::new(DIR)).unwrap()
    }

    #[test]
    fn state_of_a_fresh_config_lists_the_subnets_that_need_setup() {
        let conf = parse(MAIN, &no_files).unwrap();
        assert_eq!(state(&conf), SetupState::Needed(vec![1, 2]));
    }

    #[test]
    fn setup_plan_changes_only_the_reservation_ranges() {
        let p = plan_main();
        let inc1 = format!("<?include \"{DIR}/reservations-1.json\"?>");
        let inc2 = format!(", \"reservations\": <?include \"{DIR}/reservations-2.json\"?>");
        assert!(p.new_main.contains(&inc1) && p.new_main.contains(&inc2), "{}", p.new_main);
        // Undo the two edits and the text must be byte-identical to the original, comments included.
        let old_array_start = MAIN.find("[\n        { \"hw-address\"").unwrap();
        let old_array_end = MAIN[old_array_start..].find("\n      ] },").unwrap() + old_array_start + "\n      ]".len();
        let old_array = &MAIN[old_array_start..old_array_end];
        let restored = p.new_main.replace(&inc1, old_array).replace(&inc2, "");
        assert_eq!(restored, MAIN);
        assert!(p.new_main.contains("// Kea config, edited by hand") && p.new_main.contains("# which NICs"));
    }

    #[test]
    fn setup_moves_inline_reservations_with_extra_fields() {
        let p = plan_main();
        let (path, text) = &p.files[0];
        assert_eq!(path, &PathBuf::from(format!("{DIR}/reservations-1.json")));
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 2);
        assert_eq!(v[0]["client-classes"][0], "printers");
    }

    #[test]
    fn setup_adds_the_key_to_a_subnet_without_reservations() {
        let p = plan_main();
        let (path, text) = &p.files[1];
        assert_eq!(path, &PathBuf::from(format!("{DIR}/reservations-2.json")));
        assert_eq!(text, "[]\n");
    }

    #[test]
    fn setup_result_parses_to_the_same_reservations() {
        let p = plan_main();
        let before = parse(MAIN, &no_files).unwrap();
        let after = parse(&p.new_main, &reader(&p.files)).unwrap();
        for (a, b) in before.subnets.iter().zip(&after.subnets) {
            assert_eq!(a.reservations, b.reservations, "subnet {}", a.id);
            assert_eq!((a.id, a.cidr, &a.pools), (b.id, b.cidr, &b.pools));
        }
        assert!(after.subnets.iter().all(|s| s.reservations_include.is_some()));
    }

    #[test]
    fn setup_on_an_already_migrated_config_is_done() {
        let p = plan_main();
        let conf = parse(&p.new_main, &reader(&p.files)).unwrap();
        assert_eq!(state(&conf), SetupState::Done);
    }

    #[test]
    fn the_diff_names_what_changes() {
        let p = plan_main();
        assert!(p.diff.contains("reservations-1.json") && p.diff.contains("reservations-2.json"), "{}", p.diff);
        assert!(p.diff.lines().any(|l| l.starts_with("- ")) && p.diff.lines().any(|l| l.starts_with("+ ")), "{}", p.diff);
    }

    #[test]
    fn setup_refuses_a_config_it_cannot_scan() {
        for bad in ["{ \"Dhcp4\": { \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\"", "not json at all", "{ \"Dhcp6\": {} }"] {
            let e = plan(bad, Path::new(DIR)).unwrap_err();
            assert!(e.len() > 15, "{bad}: {e}");
        }
    }

    #[test]
    fn a_subnet_with_unmanaged_reservations_makes_setup_unsupported() {
        let text = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24",
          "reservations": [ { "client-id": "01:02", "ip-address": "192.0.2.5" } ] } ] } }"#;
        let conf = parse(text, &no_files).unwrap();
        assert!(matches!(state(&conf), SetupState::Unsupported(_)));
        assert!(plan(text, Path::new(DIR)).is_err());
    }

    #[test]
    fn strings_that_look_like_keys_do_not_confuse_the_scanner() {
        let text = r#"{ "Dhcp4": { "comment": "\"reservations\": [ not real ] {",
          "subnet4": [ { "id": 3, "subnet": "192.0.2.0/24", "user-context": { "note": "[ ] } {" } } ] } }"#;
        let p = plan(text, Path::new(DIR)).unwrap();
        assert!(p.new_main.contains("reservations-3.json") && p.new_main.contains("\\\"reservations\\\": [ not real ] {"), "{}", p.new_main);
        assert!(parse(&p.new_main, &reader(&p.files)).is_ok());
    }

    #[test]
    fn revert_inlines_everything_and_leaves_no_include_lines() {
        let p = plan_main();
        let reverted = revert_plan(&p.new_main, &reader(&p.files)).unwrap();
        assert!(!reverted.new_main.contains("<?include"), "{}", reverted.new_main);
        assert!(reverted.files.is_empty(), "the managed files are left on disk, not rewritten");
        let conf = parse(&reverted.new_main, &no_files).unwrap();
        assert_eq!(state(&conf), SetupState::Needed(vec![1, 2]));
    }

    #[test]
    fn revert_after_setup_round_trips_the_reservations() {
        let p = plan_main();
        let reverted = revert_plan(&p.new_main, &reader(&p.files)).unwrap();
        let before = parse(MAIN, &no_files).unwrap();
        let after = parse(&reverted.new_main, &no_files).unwrap();
        for (a, b) in before.subnets.iter().zip(&after.subnets) {
            assert_eq!(a.reservations, b.reservations, "subnet {}", a.id);
        }
        assert!(reverted.new_main.contains("// Kea config, edited by hand") && reverted.new_main.contains("# which NICs"));
    }

    #[test]
    fn revert_refuses_when_a_managed_file_is_missing_or_broken() {
        let p = plan_main();
        let e = revert_plan(&p.new_main, &no_files).unwrap_err();
        assert!(e.contains("reservations-1.json"), "{e}");
        let broken = vec![(PathBuf::from(format!("{DIR}/reservations-1.json")), "[ {oops".to_string()), p.files[1].clone()];
        assert!(revert_plan(&p.new_main, &reader(&broken)).is_err());
    }

    #[test]
    fn revert_leaves_includes_that_are_not_ours_alone() {
        let text = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "reservations": <?include "/etc/kea/my-own.json"?> } ] } }"#;
        let r = revert_plan(text, &no_files).unwrap();
        assert_eq!(r.new_main, text);
    }
}
