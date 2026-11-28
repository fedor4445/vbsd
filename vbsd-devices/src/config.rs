//! `~/.config/vbsd-devices/config.toml`: where Kea lives, which names backend to use, how to log in to it.

use crate::sudoers::HELPER;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub kea_conf: PathBuf,
    pub helper: PathBuf,
    /// The suffix added to names (`printer` becomes `printer.lan`).
    pub domain: String,
    /// `none` or `adguard`.
    pub names: String,
    pub adguard_url: Option<String>,
    pub adguard_user: Option<String>,
    pub adguard_password_file: Option<PathBuf>,
    /// Subnet id to the name shown for it.
    pub labels: BTreeMap<u32, String>,
    /// Switches on the "not seen for N days" check.
    pub not_seen_days: Option<u64>,
    pub state_dir: PathBuf,
    /// The router to reach over ssh; `None` means this machine is the router.
    pub host: Option<String>,
    /// The account on the router (remote mode).
    pub user: String,
    /// A jail whose helper to use instead of the host's (reached through the jail wrapper).
    pub jail: Option<String>,
}

impl Config {
    /// The name shown for a subnet: its label, else `subnet N`.
    #[must_use]
    pub fn label(&self, id: u32) -> String {
        self.labels.get(&id).cloned().unwrap_or_else(|| format!("subnet {id}"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    kea_conf: Option<String>,
    helper: Option<String>,
    domain: Option<String>,
    names: Option<String>,
    adguard_url: Option<String>,
    adguard_user: Option<String>,
    adguard_password_file: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    not_seen_days: Option<u64>,
    state_dir: Option<String>,
    host: Option<String>,
    user: Option<String>,
    local: Option<bool>,
    jail: Option<String>,
}

/// Where the config lives when `--config` is not given.
#[must_use]
pub fn default_path(xdg_config_home: Option<&str>, home: Option<&str>) -> PathBuf {
    match (xdg_config_home, home) {
        (Some(x), _) if !x.is_empty() => PathBuf::from(x).join(crate::TOOL).join("config.toml"),
        (_, Some(h)) => PathBuf::from(h).join(".config").join(crate::TOOL).join("config.toml"),
        _ => PathBuf::from(format!("{}.toml", crate::TOOL)),
    }
}

fn expand(text: &str, home: &Path) -> PathBuf {
    if text == "~" {
        home.to_path_buf()
    } else if let Some(rest) = text.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(text)
    }
}

/// Read the config text; `home` replaces a leading `~`.
///
/// # Errors
/// A plain sentence for an unknown key or a value that makes no sense.
pub fn parse(text: &str, home: &Path) -> Result<Config, String> {
    let raw: Raw = toml::from_str(text).map_err(|e| format!("the config file is not valid: {e}"))?;
    let names = raw.names.unwrap_or_else(|| "none".into());
    if names != "none" && names != "adguard" {
        return Err(format!("names = {names:?} is not known: use \"none\" or \"adguard\""));
    }
    let domain = raw.domain.unwrap_or_else(|| "lan".into()).trim().trim_start_matches('.').to_string();
    if domain.is_empty() || !domain.split('.').all(crate::net::valid_label) {
        return Err(format!("domain = {domain:?} is not a domain like lan or home.arpa (lower-case letters, digits, - and dots)"));
    }
    let adguard_url = raw.adguard_url.map(|u| u.trim().trim_end_matches('/').to_string());
    if adguard_url.as_deref().is_some_and(|u| !u.starts_with("http://")) {
        return Err("adguard_url must start with http:// (reach AdGuard on this router, or through an ssh tunnel)".into());
    }
    let user = raw.user.unwrap_or_else(|| "devadmin".to_string());
    if !crate::hostuser::valid_user(&user) {
        return Err(format!("user = {user:?} is not a usable account name"));
    }
    if let Some(h) = &raw.host {
        if !crate::hostuser::valid_host(h) {
            return Err(format!("host = {h:?} is not a host name or address ssh can safely be given"));
        }
    }
    if let Some(j) = &raw.jail {
        if !crate::sudoers::valid_jail(j) {
            return Err(format!("jail = {j:?} is not a usable jail name (letters, digits, _ -; at most 32)"));
        }
    }
    if raw.local == Some(true) && raw.host.is_some() {
        return Err("local = true and host = ... together: choose one (local runs on the router, host reaches it over ssh)".to_string());
    }
    let mut labels = BTreeMap::new();
    for (key, value) in raw.labels {
        let id: u32 = key.parse().map_err(|_| format!("label {key:?} is not a subnet id (a number)"))?;
        labels.insert(id, value);
    }
    Ok(Config {
        kea_conf: raw.kea_conf.map_or_else(|| PathBuf::from("/usr/local/etc/kea/kea-dhcp4.conf"), |t| expand(&t, home)),
        helper: raw.helper.map_or_else(|| PathBuf::from(HELPER), |t| expand(&t, home)),
        domain,
        names,
        adguard_url,
        adguard_user: raw.adguard_user,
        adguard_password_file: raw.adguard_password_file.map(|t| expand(&t, home)),
        labels,
        not_seen_days: raw.not_seen_days,
        state_dir: raw.state_dir.map_or_else(|| home.join(".local/state").join(crate::TOOL), |t| expand(&t, home)),
        host: raw.host,
        user,
        jail: raw.jail,
    })
}

/// Read the config file. A missing file is not an error: it means the defaults.
///
/// # Errors
/// A sentence naming the file if it exists but cannot be read or understood.
pub fn load(path: &Path) -> Result<Config, String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/".into());
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read the config file {}: {e}", path.display())),
    };
    parse(&text, Path::new(&home)).map_err(|e| format!("{}: {e}", path.display()))
}

/// The names backend's password: `None` when no file is set. The file must be a regular file
/// private to its owner and hold one line.
///
/// # Errors
/// A sentence that names the file and never shows its content.
pub fn read_password(cfg: &Config) -> Result<Option<String>, String> {
    let Some(path) = &cfg.adguard_password_file else {
        return Ok(None);
    };
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("password file {shown}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("password file {shown} must be a regular file (not a link or a folder)"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("password file {shown} can be read by other users; run: chmod 600 {shown}"));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("password file {shown}: {e}"))?;
    let pass = text.trim();
    if pass.is_empty() || pass.contains(char::is_whitespace) {
        return Err(format!("password file {shown} must hold exactly one line: the password"));
    }
    Ok(Some(pass.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const HOME: &str = "/home/someone";

    fn ok(text: &str) -> Config {
        parse(text, Path::new(HOME)).unwrap_or_else(|e| panic!("{e}"))
    }

    fn err(text: &str) -> String {
        parse(text, Path::new(HOME)).unwrap_err()
    }

    #[test]
    fn an_empty_config_gives_the_defaults() {
        let c = ok("");
        assert_eq!(c.kea_conf, PathBuf::from("/usr/local/etc/kea/kea-dhcp4.conf"));
        assert_eq!(c.helper, PathBuf::from("/usr/local/sbin/vbsd-devices-admin"));
        assert_eq!((c.domain.as_str(), c.names.as_str()), ("lan", "none"));
        assert_eq!(c.state_dir, PathBuf::from("/home/someone/.local/state/vbsd-devices"));
        assert!(c.labels.is_empty() && c.not_seen_days.is_none() && c.adguard_url.is_none());
    }

    #[test]
    fn the_router_to_reach_over_ssh_is_read_and_checked() {
        let c = ok("host = \"router.example\"\nuser = \"ops\"\n");
        assert_eq!((c.host.as_deref(), c.user.as_str()), (Some("router.example"), "ops"));
        let d = ok("");
        assert_eq!((d.host, d.user.as_str()), (None, "devadmin"));
        assert!(ok("local = true\n").host.is_none());
        assert_eq!(ok("jail = \"kea\"\n").jail.as_deref(), Some("kea"));
        assert!(d.jail.is_none());
        for bad in ["jail = \"-x\"", "jail = \"a b\"", "jail = \"../x\"", "jail = \"\""] {
            assert!(parse(bad, Path::new(HOME)).is_err(), "{bad}");
        }
        for bad in ["host = \"-oProxyCommand=x\"", "host = \"a b\"", "user = \"-x\"", "user = \"a;b\""] {
            assert!(parse(bad, Path::new(HOME)).is_err(), "{bad}");
        }
        let e = err("local = true\nhost = \"router\"\n");
        assert!(e.contains("local") && e.contains("host") && e.contains("choose one"), "{e}");
    }

    #[test]
    fn a_missing_file_gives_the_defaults_and_a_broken_one_is_an_error() {
        let dir = std::env::temp_dir().join(format!("vbsd-devices-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(load(&dir.join("nope.toml")).unwrap().names, "none");
        std::fs::write(dir.join("bad.toml"), "names = [").unwrap();
        assert!(load(&dir.join("bad.toml")).unwrap_err().contains("bad.toml"));
    }

    #[test]
    fn a_full_config_is_read() {
        let c = ok(r#"
            kea_conf = "/etc/kea/k.conf"
            domain = "home.arpa"
            names = "adguard"
            adguard_url = "http://127.0.0.1:3000/"
            adguard_user = "admin"
            adguard_password_file = "~/.config/vbsd-devices/adguard.pass"
            not_seen_days = 45
            state_dir = "~/state"
            [labels]
            10 = "Servers"
            20 = "Main LAN"
        "#);
        assert_eq!(c.kea_conf, PathBuf::from("/etc/kea/k.conf"));
        assert_eq!((c.domain.as_str(), c.names.as_str()), ("home.arpa", "adguard"));
        assert_eq!(c.adguard_url.as_deref(), Some("http://127.0.0.1:3000"));
        assert_eq!(c.adguard_password_file, Some(PathBuf::from("/home/someone/.config/vbsd-devices/adguard.pass")));
        assert_eq!((c.not_seen_days, c.state_dir.clone()), (Some(45), PathBuf::from("/home/someone/state")));
        assert_eq!(c.labels.get(&10).map(String::as_str), Some("Servers"));
        assert_eq!(c.label(20), "Main LAN");
        assert_eq!(c.label(99), "subnet 99");
    }

    #[test]
    fn unknown_keys_and_bad_values_are_refused_in_words() {
        for (text, word) in [
            ("nmes = \"none\"", "nmes"),
            ("names = \"bind\"", "names"),
            ("adguard_url = \"https://x\"", "http://"),
            ("[labels]\nx = \"a\"", "label"),
            ("domain = \"my lan\"", "domain"),
            ("domain = \"\"", "domain"),
        ] {
            let e = err(text);
            assert!(e.contains(word), "{text} -> {e}");
        }
    }

    fn pass_file(mode: u32, text: &str) -> (PathBuf, Config) {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("vbsd-devices-pass-{mode:o}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("pass");
        std::fs::write(&f, text).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut c = ok("");
        c.adguard_password_file = Some(f.clone());
        (f, c)
    }

    #[test]
    fn a_private_password_file_is_read_and_trimmed() {
        let (_, c) = pass_file(0o600, "s3cret\n");
        assert_eq!(read_password(&c).unwrap(), Some("s3cret".to_string()));
        assert_eq!(read_password(&ok("")).unwrap(), None);
    }

    #[test]
    fn a_password_file_others_can_read_is_refused_without_showing_it() {
        let (_, c) = pass_file(0o640, "hunter2-secret\n");
        let e = read_password(&c).unwrap_err();
        assert!(e.contains("chmod 600") && !e.contains("hunter2-secret"), "{e}");
    }

    #[test]
    fn an_empty_or_multiline_password_file_is_refused() {
        let (_, c) = pass_file(0o600, "\n");
        assert!(read_password(&c).is_err());
        let (_, c) = pass_file(0o600, "one\ntwo\n");
        assert!(read_password(&c).is_err());
    }

    #[test]
    fn a_password_file_that_is_a_link_is_refused() {
        let (f, mut c) = pass_file(0o600, "pw\n");
        let link = f.with_file_name("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&f, &link).unwrap();
        c.adguard_password_file = Some(link);
        assert!(read_password(&c).unwrap_err().contains("regular file"));
    }

    #[test]
    fn the_default_path_follows_xdg_then_home() {
        assert_eq!(default_path(Some("/x"), Some("/h")), PathBuf::from("/x/vbsd-devices/config.toml"));
        assert_eq!(default_path(None, Some("/h")), PathBuf::from("/h/.config/vbsd-devices/config.toml"));
        assert_eq!(default_path(Some(""), Some("/h")), PathBuf::from("/h/.config/vbsd-devices/config.toml"));
    }
}
