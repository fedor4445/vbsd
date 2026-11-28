//! `~/.config/vbsd-dhcp/config.toml`: how to reach the router. A missing file means the defaults.

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The router to reach over ssh; `None` means this machine is the router.
    pub host: Option<String>,
    /// The account on the router (remote mode).
    pub user: String,
    /// A jail whose helper to use instead of the host's (reached through the jail wrapper).
    pub jail: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config { host: None, user: "dhcpadmin".to_string(), jail: None }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    host: Option<String>,
    user: Option<String>,
    local: Option<bool>,
    jail: Option<String>,
}

/// Where the config file is: `$XDG_CONFIG_HOME/vbsd-dhcp/config.toml`, else `~/.config/...`.
#[must_use]
pub fn default_path(xdg: Option<&str>, home: Option<&str>) -> PathBuf {
    match (xdg.filter(|x| !x.is_empty()), home) {
        (Some(x), _) => Path::new(x).join("vbsd-dhcp/config.toml"),
        (None, Some(h)) => Path::new(h).join(".config/vbsd-dhcp/config.toml"),
        (None, None) => PathBuf::from("vbsd-dhcp.toml"),
    }
}

/// # Errors
/// A sentence naming the file and what is wrong with it.
pub fn parse(text: &str, file: &Path) -> Result<Config, String> {
    let raw: Raw = toml::from_str(text).map_err(|e| format!("{}: {}", file.display(), e.message()))?;
    let mut c = Config::default();
    if raw.local == Some(true) {
        if raw.host.is_some() {
            return Err(format!("{}: `local = true` and `host` together: choose one", file.display()));
        }
    } else {
        c.host = raw.host;
    }
    if let Some(u) = raw.user {
        c.user = u;
    }
    c.jail = raw.jail;
    Ok(c)
}

/// # Errors
/// A sentence when the file exists but cannot be read or understood.
pub fn load(path: &Path) -> Result<Config, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => parse(&t, path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_when_there_is_no_file() {
        assert_eq!(load(Path::new("/nonexistent/vbsd-dhcp.toml")).unwrap(), Config::default());
        assert_eq!(Config::default().user, "dhcpadmin");
    }

    #[test]
    fn reads_host_user_and_jail() {
        let c = parse("host = \"router.example\"\nuser = \"ops\"\njail = \"kea1\"\n", Path::new("c.toml")).unwrap();
        assert_eq!((c.host.as_deref(), c.user.as_str(), c.jail.as_deref()), (Some("router.example"), "ops", Some("kea1")));
    }

    #[test]
    fn an_unknown_key_is_named_in_the_error() {
        let e = parse("hots = \"x\"\n", Path::new("c.toml")).unwrap_err();
        assert!(e.contains("hots") && e.contains("c.toml"), "{e}");
    }

    #[test]
    fn local_and_host_together_are_refused_and_local_alone_clears_the_host() {
        assert!(parse("local = true\nhost = \"r\"\n", Path::new("c.toml")).is_err());
        assert_eq!(parse("local = true\n", Path::new("c.toml")).unwrap().host, None);
    }

    #[test]
    fn the_default_path_follows_xdg() {
        assert_eq!(default_path(Some("/x"), Some("/h")), PathBuf::from("/x/vbsd-dhcp/config.toml"));
        assert_eq!(default_path(None, Some("/h")), PathBuf::from("/h/.config/vbsd-dhcp/config.toml"));
        assert_eq!(default_path(Some(""), Some("/h")), PathBuf::from("/h/.config/vbsd-dhcp/config.toml"));
    }
}
