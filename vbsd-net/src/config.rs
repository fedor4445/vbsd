//! `~/.config/vbsd-net/config.toml`.

use crate::transport::{valid_host, valid_user};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// The settings. Every key is optional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Run on the router itself.
    pub local: bool,
    /// The router to reach over ssh (when not local).
    pub host: Option<String>,
    /// The account on the router (default `netadmin`).
    pub user: String,
    /// How long the rollback guard waits for a confirmation.
    pub guard_seconds: u64,
    /// How often the interface list is read again to notice new or removed cards: `None` is the
    /// default (5 s on the router, 15 s over ssh), `Some(0)` turns it off.
    pub autodetect_seconds: Option<u64>,
    /// A jail whose helper to use instead of the host's (reached through the jail wrapper).
    pub jail: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    host: Option<String>,
    user: Option<String>,
    local: Option<bool>,
    guard_seconds: Option<u64>,
    autodetect_seconds: Option<u64>,
    jail: Option<String>,
}

/// # Errors
/// A sentence saying which key is wrong.
pub fn parse(text: &str) -> Result<Config, String> {
    let raw: Raw = toml::from_str(text).map_err(|e| e.to_string())?;
    let user = raw.user.unwrap_or_else(|| "netadmin".to_string());
    if !valid_user(&user) {
        return Err(format!("user = {user:?} is not a usable account name"));
    }
    if let Some(h) = &raw.host {
        if !valid_host(h) {
            return Err(format!("host = {h:?} is not a host name or address ssh can safely be given"));
        }
    }
    if let Some(j) = &raw.jail {
        if !crate::sudoers::valid_jail(j) {
            return Err(format!("jail = {j:?} is not a usable jail name (letters, digits, _ -; at most 32)"));
        }
    }
    let local = raw.local.unwrap_or(false);
    if local && raw.host.is_some() {
        return Err("local = true and host = ... together: choose one (local runs on the router, host reaches it over ssh)".to_string());
    }
    let guard_seconds = raw.guard_seconds.unwrap_or(60);
    if !(10..=600).contains(&guard_seconds) {
        return Err(format!("guard_seconds = {guard_seconds}: use 10 to 600"));
    }
    if let Some(n) = raw.autodetect_seconds {
        if n != 0 && !(2..=600).contains(&n) {
            return Err(format!("autodetect_seconds = {n}: use 0 (off) or 2 to 600"));
        }
    }
    Ok(Config { local, host: raw.host, user, guard_seconds, autodetect_seconds: raw.autodetect_seconds, jail: raw.jail })
}

#[must_use]
pub fn default_path(xdg_config_home: Option<&str>, home: Option<&str>) -> PathBuf {
    match (xdg_config_home.filter(|x| !x.is_empty()), home) {
        (Some(x), _) => PathBuf::from(x).join(crate::TOOL).join("config.toml"),
        (None, Some(h)) => PathBuf::from(h).join(".config").join(crate::TOOL).join("config.toml"),
        (None, None) => PathBuf::from("config.toml"),
    }
}

/// A missing file is the defaults.
///
/// # Errors
/// A sentence naming the file when it cannot be read or is wrong.
pub fn load(path: &Path) -> Result<Config, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => parse(""),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_file_gives_the_defaults() {
        let c = parse("").unwrap();
        assert_eq!((c.local, c.host, c.user.as_str(), c.guard_seconds), (false, None, "netadmin", 60));
    }

    #[test]
    fn every_key_is_read() {
        let c = parse("host = \"router.example\"\nuser = \"ops\"\nlocal = false\nguard_seconds = 90\n").unwrap();
        assert_eq!((c.host.as_deref(), c.user.as_str(), c.guard_seconds), (Some("router.example"), "ops", 90));
        assert!(parse("local = true\n").unwrap().local);
    }

    #[test]
    fn an_unknown_key_is_refused_by_name() {
        let e = parse("hots = \"x\"\n").unwrap_err();
        assert!(e.contains("hots"), "{e}");
    }

    #[test]
    fn a_host_or_user_ssh_could_misread_is_refused() {
        assert!(parse("host = \"-oProxyCommand=x\"\n").is_err());
        assert!(parse("host = \"a b\"\n").is_err());
        assert!(parse("user = \"-x\"\n").is_err());
        assert!(parse("user = \"a;b\"\n").is_err());
    }

    #[test]
    fn a_jail_is_read_and_checked() {
        assert_eq!(parse("jail = \"kea\"\n").unwrap().jail.as_deref(), Some("kea"));
        assert!(parse("").unwrap().jail.is_none());
        for bad in ["jail = \"-x\"", "jail = \"a b\"", "jail = \"../x\"", "jail = \"\""] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_guard_window_must_be_10_to_600_seconds() {
        assert!(parse("guard_seconds = 5\n").is_err());
        assert!(parse("guard_seconds = 601\n").is_err());
        assert!(parse("guard_seconds = 10\n").is_ok());
        assert!(parse("guard_seconds = 600\n").is_ok());
    }

    #[test]
    fn local_and_a_host_together_are_refused() {
        let e = parse("local = true\nhost = \"router\"\n").unwrap_err();
        assert!(e.contains("local") && e.contains("host"), "{e}");
    }

    #[test]
    fn default_path_follows_xdg_then_home() {
        assert_eq!(default_path(Some("/x/cfg"), Some("/home/u")), std::path::PathBuf::from("/x/cfg/vbsd-net/config.toml"));
        assert_eq!(default_path(None, Some("/home/u")), std::path::PathBuf::from("/home/u/.config/vbsd-net/config.toml"));
        assert_eq!(default_path(Some(""), Some("/home/u")), std::path::PathBuf::from("/home/u/.config/vbsd-net/config.toml"));
    }

    #[test]
    fn a_missing_file_is_the_defaults_and_a_broken_one_names_the_file() {
        let dir = std::env::temp_dir().join(format!("vbsd-net-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(load(&dir.join("nope.toml")).unwrap().user, "netadmin");
        std::fs::write(dir.join("bad.toml"), "host = [").unwrap();
        assert!(load(&dir.join("bad.toml")).unwrap_err().contains("bad.toml"));
    }

    #[test]
    fn autodetect_seconds_is_off_or_two_to_six_hundred() {
        assert_eq!(parse("").unwrap().autodetect_seconds, None, "the default depends on local or remote");
        assert_eq!(parse("autodetect_seconds = 0\n").unwrap().autodetect_seconds, Some(0));
        assert_eq!(parse("autodetect_seconds = 30\n").unwrap().autodetect_seconds, Some(30));
        for bad in ["autodetect_seconds = 1\n", "autodetect_seconds = 601\n"] {
            assert!(parse(bad).unwrap_err().contains("autodetect_seconds"), "{bad}");
        }
    }
}
