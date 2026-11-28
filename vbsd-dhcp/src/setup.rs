//! The one-time setup: move the `subnet4` list into a file vbsd-dhcp owns, leaving a single include
//! line in the owner's Kea config; and the reverse ("eject"), so the tool can be removed with
//! nothing of it left in the config. Pure: it plans text, it never touches a file.

use crate::kea_conf::strip_comments;
use crate::span;
use crate::subnets::{self, Subnet4};
use std::io;
use std::path::{Path, PathBuf};

/// The file vbsd-dhcp owns, next to the Kea config.
pub const FILE_NAME: &str = "subnets.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupState {
    /// The subnet list already comes from the tool's file.
    Done,
    /// The subnets are written inline in the main config.
    Needed,
    /// vbsd-dhcp cannot manage this config, and says why.
    Unsupported(String),
}

/// What the setup would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The whole new main config.
    pub new_main: String,
    /// New files to create: (path, text).
    pub files: Vec<(PathBuf, String)>,
}

#[must_use]
pub fn file_path(dir: &Path) -> PathBuf {
    dir.join(FILE_NAME)
}

/// The include line that stands in for the subnet list.
#[must_use]
pub fn directive(dir: &Path) -> String {
    format!("<?include \"{}\"?>", file_path(dir).display())
}

const LIST: [&str; 2] = ["Dhcp4", "subnet4"];

fn shared_networks_in_use(main: &str) -> bool {
    match span::find(main, &["Dhcp4", "shared-networks"]) {
        Ok((a, b)) => main.get(a..b).is_some_and(|t| strip_comments(t).replace(char::is_whitespace, "") != "[]"),
        Err(_) => false,
    }
}

/// Is this (already read) config set up for vbsd-dhcp?
#[must_use]
pub fn state(main: &str, dir: &Path) -> SetupState {
    let Ok((a, b)) = span::find(main, &LIST) else {
        return SetupState::Unsupported("the Kea config has no \"subnet4\" list".to_string());
    };
    let value = main.get(a..b).unwrap_or("");
    if value.starts_with("<?include") {
        return if value == directive(dir) { SetupState::Done } else { SetupState::Unsupported("the subnet list comes from an include file that vbsd-dhcp did not make".to_string()) };
    }
    if shared_networks_in_use(main) {
        return SetupState::Unsupported("this config uses shared networks, which vbsd-dhcp does not manage".to_string());
    }
    SetupState::Needed
}

/// The setup for an inline subnet list.
///
/// # Errors
/// A sentence saying why vbsd-dhcp cannot take this config over.
pub fn plan(main: &str, dir: &Path) -> Result<Plan, String> {
    match state(main, dir) {
        SetupState::Done => return Err("the subnets are already set up".to_string()),
        SetupState::Unsupported(why) => return Err(why),
        SetupState::Needed => {}
    }
    let (a, b) = span::find(main, &LIST)?;
    let parsed = subnets::parse_numbering(main.get(a..b).unwrap_or(""))?;
    let problems = subnets::problems(&parsed);
    if !problems.is_empty() {
        return Err(format!("the subnets in the config cannot be taken over as they are: {}", problems.join("; ")));
    }
    Ok(Plan { new_main: span::replace(main, (a, b), &directive(dir)), files: vec![(file_path(dir), subnets::render(&parsed))] })
}

/// The main config with the subnet list written back inline.
///
/// # Errors
/// A sentence when the list is not the tool's include or its file cannot be read.
pub fn revert_plan(main: &str, read: &dyn Fn(&Path) -> io::Result<String>, dir: &Path) -> Result<String, String> {
    let (a, b) = span::find(main, &LIST)?;
    if main.get(a..b) != Some(directive(dir).as_str()) {
        return Err("the subnet list is not the one vbsd-dhcp made; nothing to put back".to_string());
    }
    let path = file_path(dir);
    let text = read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let parsed: Vec<Subnet4> = subnets::parse(&text)?;
    Ok(span::replace(main, (a, b), &subnets::render_inline(&parsed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "/usr/local/etc/kea";

    const MAIN: &str = r#"// my router
{ "Dhcp4": {
  // interfaces
  "interfaces-config": { "interfaces": [ "em1" ] },   # keep
  "valid-lifetime": 4000,
  "subnet4": [
    { "id": 1, "subnet": "192.0.2.0/24",
      "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
      "option-data": [ { "name": "routers", "data": "192.0.2.1" } ],
      "reservations": <?include "/usr/local/etc/kea/reservations-1.json"?> },
    { "subnet": "198.51.100.0/24" }
  ],
  "loggers": [ ]
} }
"#;

    fn dir() -> &'static Path {
        Path::new(DIR)
    }

    #[test]
    fn the_inline_list_moves_to_the_tools_file_and_only_that_changes() {
        assert_eq!(state(MAIN, dir()), SetupState::Needed);
        let p = plan(MAIN, dir()).unwrap();
        assert!(p.new_main.contains(&directive(dir())));
        assert!(p.new_main.contains("// my router") && p.new_main.contains("# keep") && p.new_main.contains("\"valid-lifetime\": 4000") && p.new_main.contains("\"loggers\": [ ]"));
        assert!(!p.new_main.contains("192.0.2.100"));
        assert_eq!(p.files.len(), 1);
        assert_eq!(p.files[0].0, Path::new("/usr/local/etc/kea/subnets.json"));
        let moved = subnets::parse(&p.files[0].1).unwrap();
        assert_eq!(moved.len(), 2);
        assert_eq!(moved[1].id, 2, "a subnet with no id gets its position");
        assert!(matches!(moved[0].reservations, subnets::Reservations::Include(_)), "the reservations include stays where it was");
        assert_eq!(state(&p.new_main, dir()), SetupState::Done);
    }

    #[test]
    fn eject_puts_the_list_back_and_a_second_setup_round_trip_is_stable() {
        let p = plan(MAIN, dir()).unwrap();
        let file = p.files[0].1.clone();
        let read = move |_: &Path| Ok(file.clone());
        let back = revert_plan(&p.new_main, &read, dir()).unwrap();
        assert!(!back.contains("subnets.json"));
        assert!(back.contains("// my router") && back.contains("# keep") && back.contains("\"loggers\": [ ]"));
        let again = plan(&back, dir()).unwrap();
        assert_eq!(again.files[0].1, p.files[0].1, "ejecting and setting up again gives the same file");
        let (a, b) = span::find(&back, &LIST).unwrap();
        let moved_back = subnets::parse(&back[a..b]).unwrap();
        assert_eq!(moved_back, subnets::parse(&p.files[0].1).unwrap());
    }

    #[test]
    fn an_unmanageable_config_is_refused_with_the_reason() {
        let shared = r#"{ "Dhcp4": { "shared-networks": [ { "name": "x", "subnet4": [] } ], "subnet4": [ ] } }"#;
        assert!(matches!(state(shared, dir()), SetupState::Unsupported(w) if w.contains("shared networks")));
        assert!(plan(shared, dir()).unwrap_err().contains("shared networks"));
        let empty_shared = r#"{ "Dhcp4": { "shared-networks": [ ], "subnet4": [ ] } }"#;
        assert_eq!(state(empty_shared, dir()), SetupState::Needed);
        let other = r#"{ "Dhcp4": { "subnet4": <?include "/elsewhere/s.json"?> } }"#;
        assert!(matches!(state(other, dir()), SetupState::Unsupported(w) if w.contains("did not make")));
        assert!(matches!(state("{ \"Dhcp4\": { } }", dir()), SetupState::Unsupported(w) if w.contains("no \"subnet4\"")));
        assert!(matches!(state("not json", dir()), SetupState::Unsupported(_)));
    }

    #[test]
    fn subnets_that_cannot_be_taken_over_as_they_are_say_why() {
        let dup = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24" }, { "id": 1, "subnet": "198.51.100.0/24" } ] } }"#;
        let e = plan(dup, dir()).unwrap_err();
        assert!(e.contains("used twice"), "{e}");
        let odd = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "option-data": [ { "name": "routers", "data": "192.0.2.1", "always-send": true } ] } ] } }"#;
        assert!(plan(odd, dir()).unwrap_err().contains("does not manage"));
    }

    #[test]
    fn eject_refuses_a_list_that_is_not_the_tools_and_reports_a_missing_file() {
        let other = r#"{ "Dhcp4": { "subnet4": [ ] } }"#;
        let read = |_: &Path| Ok(String::new());
        assert!(revert_plan(other, &read, dir()).unwrap_err().contains("not the one vbsd-dhcp made"));
        let main = format!("{{ \"Dhcp4\": {{ \"subnet4\": {} }} }}", directive(dir()));
        let missing = |p: &Path| Err(io::Error::new(io::ErrorKind::NotFound, format!("no {}", p.display())));
        assert!(revert_plan(&main, &missing, dir()).unwrap_err().contains("cannot read"));
    }

    #[test]
    fn an_empty_list_round_trips() {
        let main = r#"{ "Dhcp4": { "subnet4": [ ] } }"#;
        let p = plan(main, dir()).unwrap();
        assert_eq!(p.files[0].1, subnets::render(&[]));
        let file = p.files[0].1.clone();
        let back = revert_plan(&p.new_main, &move |_: &Path| Ok(file.clone()), dir()).unwrap();
        assert_eq!(subnets::parse(&back[span::find(&back, &LIST).unwrap().0..span::find(&back, &LIST).unwrap().1]).unwrap().len(), 0);
    }
}
