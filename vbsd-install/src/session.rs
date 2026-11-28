//! What every start checks, whichever way the tools are chosen (the questions, or the screens).

use crate::host::Host;

pub const DEFAULT_REPO_URL: &str = "https://github.com/fedor4445/vbsd";

pub struct Env {
    pub repo_url: String,
    pub privilege: &'static str,
    pub user: String,
}

fn repo_url_problem(url: &str) -> Option<String> {
    if !(url.starts_with("https://") || url.starts_with("ssh://") || url.starts_with("git@")) {
        return Some(format!("VBSD_REPO_URL must start with https://, ssh:// or git@ (not {url})"));
    }
    if !url.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b':' | b'@' | b'~' | b'-')) {
        return Some("VBSD_REPO_URL has characters a repository address does not need".to_string());
    }
    None
}

/// The address, the system and the person. The sentence is what to say when it is not fine.
///
/// # Errors
/// The first problem, as a sentence.
pub fn environment(host: &dyn Host) -> Result<Env, String> {
    let repo_url = host.env("VBSD_REPO_URL").unwrap_or_else(|| DEFAULT_REPO_URL.to_string());
    if let Some(m) = repo_url_problem(&repo_url) {
        return Err(m);
    }
    if !host.is_freebsd() {
        return Err("this installer is for FreeBSD".to_string());
    }
    if host.uid() == 0 {
        return Err("run this as an ordinary user with sudo, not as root (the tools are built as you, and only their install step runs as root)".to_string());
    }
    let Some(privilege) = host.privilege_tool() else { return Err("neither sudo nor doas is installed (pkg install sudo)".to_string()) };
    Ok(Env { repo_url, privilege, user: host.user() })
}

/// The folder the installer keeps fetched sources in.
#[must_use]
pub fn work_dir(host: &dyn Host) -> String {
    let cache = host.env("XDG_CACHE_HOME").filter(|v| !v.is_empty()).unwrap_or_else(|| format!("{}/.cache", host.home()));
    format!("{cache}/vbsd-install")
}
