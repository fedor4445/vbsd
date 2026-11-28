#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use std::path::PathBuf;
use std::process::{Command, Output};

#[test]
fn version_flag_prints_name_and_version() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vbsd-devices 0.1.0");
}

#[test]
fn admin_binary_prints_usage_without_arguments() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices-admin")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    for verb in ["leases", "reservations-apply", "setup-apply"] {
        assert!(err.contains(verb), "usage should name {verb}: {err}");
    }
}

#[test]
fn a_bad_config_prints_a_clear_error_and_exits_1_before_touching_the_terminal() {
    let dir = std::env::temp_dir().join(format!("vbsd-devices-cli-badconfig-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.toml");
    std::fs::write(&file, "nmes = \"none\"\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--config").arg(&file).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("nmes") && err.contains("config.toml") && !err.contains("panicked"), "{err}");
    assert!(out.stdout.is_empty());
}

// ---- --status ----

fn status_config(tag: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("vbsd-devices-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("emptybin")).unwrap();
    std::fs::write(
        dir.join("kea.conf"),
        r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24",
          "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ] } ] } }"#,
    )
    .unwrap();
    let config = dir.join("config.toml");
    std::fs::write(&config, format!("kea_conf = \"{}\"\nstate_dir = \"{}\"\nhelper = \"{}\"\n", dir.join("kea.conf").display(), dir.join("state").display(), dir.join("none").display())).unwrap();
    (dir, config)
}

fn status(config: &std::path::Path, dir: &std::path::Path, extra: &[&str]) -> Output {
    // An empty PATH: `arp` is not found, so only Kea's own data is read and the numbers are exact.
    Command::new(env!("CARGO_BIN_EXE_vbsd-devices"))
        .arg("--config")
        .arg(config)
        .arg("--status")
        .args(extra)
        .env("PATH", dir.join("emptybin"))
        .output()
        .unwrap()
}

#[test]
fn status_prints_one_line_and_exits_0() {
    let (dir, config) = status_config("status-line");
    let out = status(&config, &dir, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vbsd-devices: 1 seen, 1 reserved, 0 problems");
}

#[test]
fn status_json_has_the_same_numbers() {
    let (dir, config) = status_config("status-json");
    let out = status(&config, &dir, &["--json"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((v["seen"].as_u64(), v["reserved"].as_u64(), v["problems"].as_u64()), (Some(1), Some(1), Some(0)));
}

#[test]
fn status_exits_1_when_nothing_can_be_read() {
    let (dir, config) = status_config("status-nothing");
    std::fs::remove_file(dir.join("kea.conf")).unwrap();
    let out = status(&config, &dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("kea.conf"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn status_records_sightings_but_never_opens_the_terminal() {
    let (dir, config) = status_config("status-quiet");
    let out = status(&config, &dir, &[]);
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains('\u{1b}'), "no terminal escape codes in a status line");
}

#[test]
fn help_names_every_flag() {
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--help").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    for flag in ["--config", "--status", "--json", "--host", "--user", "--local", "--jail"] {
        assert!(text.contains(flag), "{flag} missing:\n{text}");
    }
}

// ---- the router reached over ssh, through a fake `ssh` that plays the helper ----

const REMOTE_KEA: &str = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24",
  "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ] } ] } }"#;

/// A folder with a fake `ssh`: it logs its arguments and answers the helper's read verbs, or fails
/// like a router that cannot be reached. Returns the folder and a config file that names no router.
fn fake_ssh(tag: &str, unreachable: bool) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("vbsd-devices-fakessh-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let blocks = vbsd_devices::kea_blocks::render(&[vbsd_devices::kea_blocks::KeaFile { path: "/usr/local/etc/kea/kea-dhcp4.conf".into(), text: REMOTE_KEA.into() }]);
    std::fs::write(dir.join("kea"), blocks).unwrap();
    let body = if unreachable {
        "echo 'ssh: connect to host router.example port 22: Connection timed out' >&2\nexit 255\n".to_string()
    } else {
        format!(
            "echo \"$@\" >> \"{d}/ssh.log\"\nfor a; do last=$a; done\ncase \"$last\" in\n  *show-kea-conf) cat \"{d}/kea\" ;;\n  *leases) echo 'address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id' ;;\n  *show-arp) echo '? (192.0.2.20) at aa:bb:cc:00:00:01 on em1 expires in 100 seconds [ethernet]' ;;\n  *) exit 2 ;;\nesac\n",
            d = dir.display()
        )
    };
    let ssh = dir.join("ssh");
    std::fs::write(&ssh, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(&config, format!("state_dir = \"{}\"\n", dir.join("state").display())).unwrap();
    (dir, config)
}

fn remote_status(dir: &std::path::Path, config: &std::path::Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vbsd-devices"))
        .arg("--config")
        .arg(config)
        .args(["--host", "router.example", "--status"])
        .args(extra)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .output()
        .unwrap()
}

#[test]
fn status_over_ssh_prints_the_same_line_and_uses_exact_helper_commands() {
    let (dir, config) = fake_ssh("line", false);
    let out = remote_status(&dir, &config, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vbsd-devices: 1 seen, 1 reserved, 0 problems");
    let log = std::fs::read_to_string(dir.join("ssh.log")).unwrap();
    assert!(log.contains("BatchMode=yes") && log.contains("StrictHostKeyChecking=yes") && log.contains("-- devadmin@router.example"), "{log}");
    for verb in ["show-kea-conf", "leases", "show-arp"] {
        assert!(log.contains(&format!("sudo -n /usr/local/sbin/vbsd-devices-admin {verb}")), "{verb}: {log}");
    }
    assert!(dir.join("state/seen.json").exists(), "the last-seen file stays on this machine");
}

#[test]
fn status_over_ssh_json_and_a_user_from_the_command_line() {
    let (dir, config) = fake_ssh("json", false);
    let out = remote_status(&dir, &config, &["--json", "--user", "ops"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((v["seen"].as_u64(), v["reserved"].as_u64()), (Some(1), Some(1)));
    assert!(std::fs::read_to_string(dir.join("ssh.log")).unwrap().contains("-- ops@router.example"));
}

#[test]
fn status_over_ssh_exits_1_with_words_when_the_router_cannot_be_reached() {
    let (dir, config) = fake_ssh("down", true);
    let out = remote_status(&dir, &config, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot reach the router"), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
}

#[test]
fn a_host_ssh_could_misread_and_local_with_host_are_refused_before_ssh_starts() {
    let (dir, config) = fake_ssh("hostile", false);
    let run = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--config").arg(&config).args(args).env("PATH", format!("{}:/usr/bin:/bin", dir.display())).output().unwrap();
    let out = run(&["--host=-oProxyCommand=x", "--status"]);
    assert_eq!(out.status.code(), Some(1));
    let out = run(&["--local", "--host", "router.example", "--status"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("choose one"));
    assert!(!dir.join("ssh.log").exists(), "ssh was never started");
}

// ---- a jail: `--jail NAME` calls the wrapper through sudo (here a fake `sudo`), also over ssh ----

/// A folder with a fake `sudo` that logs its arguments and answers the wrapper's read verbs.
fn fake_sudo(tag: &str) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let (dir, config) = fake_ssh(tag, false);
    let body = format!(
        "printf '%s\\n' \"$*\" >> \"{d}/sudo.log\"\nfor a; do last=$a; done\ncase \"$last\" in\n  show-kea-conf) cat \"{d}/kea\" ;;\n  leases) echo 'address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id' ;;\n  show-arp) echo '? (192.0.2.20) at aa:bb:cc:00:00:01 on em1 expires in 100 seconds [ethernet]' ;;\n  *) exit 2 ;;\nesac\n",
        d = dir.display()
    );
    let sudo = dir.join("sudo");
    std::fs::write(&sudo, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
    (dir, config)
}

#[test]
fn status_for_a_jail_on_this_machine_reads_everything_through_the_wrapper() {
    let (dir, config) = fake_sudo("jail-local");
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--config").arg(&config).args(["--jail", "kea", "--status"]).env("PATH", format!("{}:/usr/bin:/bin", dir.display())).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "vbsd-devices: 1 seen, 1 reserved, 0 problems");
    let log = std::fs::read_to_string(dir.join("sudo.log")).unwrap();
    for verb in ["show-kea-conf", "leases", "show-arp"] {
        assert!(log.contains(&format!("-n /usr/local/libexec/vbsd-devices-jail kea {verb}")), "{verb}: {log}");
    }
    assert!(!dir.join("ssh.log").exists());
}

#[test]
fn a_jail_over_ssh_and_a_jail_named_in_the_config_use_the_wrapper_too() {
    let (dir, config) = fake_ssh("jail-ssh", false);
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--config").arg(&config).args(["--host", "router.example", "--jail", "dns", "--status"]).env("PATH", format!("{}:/usr/bin:/bin", dir.display())).output().unwrap();
    // The fake ssh answers by verb name only, so the jail form of the command line is matched too.
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let log = std::fs::read_to_string(dir.join("ssh.log")).unwrap();
    assert!(log.contains("sudo -n /usr/local/libexec/vbsd-devices-jail dns show-kea-conf"), "{log}");
    let (dir, config) = fake_sudo("jail-config");
    std::fs::write(&config, format!("jail = \"kea\"\nstate_dir = \"{}\"\n", dir.join("state").display())).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--config").arg(&config).arg("--status").env("PATH", format!("{}:/usr/bin:/bin", dir.display())).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_hostile_jail_name_is_refused_before_sudo_or_ssh_starts() {
    let (dir, config) = fake_sudo("jail-evil");
    for bad in ["-x", "a;b", "../x", "a b"] {
        let out = Command::new(env!("CARGO_BIN_EXE_vbsd-devices")).arg("--config").arg(&config).arg(format!("--jail={bad}")).arg("--status").env("PATH", format!("{}:/usr/bin:/bin", dir.display())).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{bad}");
    }
    assert!(!dir.join("sudo.log").exists() && !dir.join("ssh.log").exists(), "nothing was started");
}

// ---- contrib/freebsd scripts (run against a DESTDIR tree, never the real system) ----

fn script(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contrib/freebsd").join(name)
}

fn put(root: &std::path::Path, rel: &str, text: &str) -> PathBuf {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, text).unwrap();
    p
}

fn uninstall(dest: &std::path::Path, args: &[&str]) -> Output {
    Command::new("sh")
        .arg(script("uninstall.sh"))
        .args(args)
        .env("DESTDIR", dest)
        .env("VBSD_DEVICES_HOME", dest.join("home/admin"))
        .output()
        .unwrap()
}

const PLAIN_KEA: &str = "{ \"Dhcp4\": { \"subnet4\": [] } }\n";

/// A folder that is removed when the test ends (a copy of the helper binary in it is tens of MB).
struct Tree(PathBuf);

impl std::ops::Deref for Tree {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fake router tree: vbsd-devices installed, a plain Kea config, and files that must survive.
fn fake_router(tag: &str, kea: &str) -> Tree {
    let d = std::env::temp_dir().join(format!("vbsd-devices-un-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    put(&d, "usr/local/bin/vbsd-devices", "program");
    put(&d, "usr/local/sbin/vbsd-devices-admin", "helper");
    put(&d, "usr/local/libexec/vbsd-devices-gate", "gate");
    put(&d, "usr/local/etc/sudoers.d/vbsd-devices", "admin ALL=(root) NOPASSWD: /usr/local/sbin/vbsd-devices-admin leases\n");
    put(&d, "usr/local/bin/vbsd-devices.prev", "old program");
    put(&d, "usr/local/etc/sudoers.d/other", "someone else's entry\n");
    put(&d, "usr/local/etc/kea/kea-dhcp4.conf", kea);
    put(&d, "usr/local/etc/kea/reservations-1.json", "[]\n");
    put(&d, "var/db/vbsd-devices/backups/reservations-1.json.00000000000000000001", "[]\n");
    put(&d, "home/admin/.config/vbsd-devices/config.toml", "names = \"none\"\n");
    put(&d, "home/admin/.local/state/vbsd-devices/seen.json", "{}\n");
    Tree(d)
}

#[test]
fn uninstall_removes_only_the_programs_and_the_sudoers_file() {
    let d = fake_router("basic", PLAIN_KEA);
    let out = uninstall(&d, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for gone in ["usr/local/bin/vbsd-devices", "usr/local/sbin/vbsd-devices-admin", "usr/local/libexec/vbsd-devices-gate", "usr/local/etc/sudoers.d/vbsd-devices"] {
        assert!(!d.join(gone).exists(), "{gone} should be gone");
    }
    for kept in [
        "usr/local/bin/vbsd-devices.prev",
        "usr/local/etc/sudoers.d/other",
        "usr/local/etc/kea/kea-dhcp4.conf",
        "usr/local/etc/kea/reservations-1.json",
        "var/db/vbsd-devices/backups/reservations-1.json.00000000000000000001",
        "home/admin/.config/vbsd-devices/config.toml",
        "home/admin/.local/state/vbsd-devices/seen.json",
    ] {
        assert!(d.join(kept).exists(), "{kept} must be left alone");
    }
    assert!(String::from_utf8_lossy(&out.stdout).contains("Left alone on purpose"));
}

#[test]
fn uninstall_refuses_while_an_include_line_is_present_and_says_to_eject_first() {
    let kea = "{ \"Dhcp4\": { \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\",\n \"reservations\": <?include \"/usr/local/etc/kea/reservations-1.json\"?> } ] } }\n";
    let d = fake_router("include", kea);
    let out = uninstall(&d, &[]);
    assert_eq!(out.status.code(), Some(1));
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(text.to_lowercase().contains("eject"), "{text}");
    assert!(d.join("usr/local/bin/vbsd-devices").exists() && d.join("usr/local/etc/sudoers.d/vbsd-devices").exists(), "nothing may be removed");
}

#[test]
fn an_include_of_something_else_does_not_block_the_uninstall() {
    let kea = "{ \"Dhcp4\": { \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\",\n \"reservations\": <?include \"/etc/kea/my-own.json\"?> } ] } }\n";
    let d = fake_router("otherinc", kea);
    assert!(uninstall(&d, &[]).status.success());
    assert!(!d.join("usr/local/bin/vbsd-devices").exists());
}

#[test]
fn an_include_line_inside_a_comment_does_not_block_the_uninstall() {
    let kea = "{ \"Dhcp4\": {\n // \"reservations\": <?include \"/usr/local/etc/kea/reservations-1.json\"?>\n \"subnet4\": [] } }\n";
    let d = fake_router("commented", kea);
    assert!(uninstall(&d, &[]).status.success());
}

#[test]
fn purge_removes_only_the_state_folder() {
    let d = fake_router("purge", PLAIN_KEA);
    let out = uninstall(&d, &["--purge"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!d.join("home/admin/.local/state/vbsd-devices").exists(), "the sightings store goes");
    for kept in ["home/admin/.config/vbsd-devices/config.toml", "usr/local/etc/kea/reservations-1.json", "var/db/vbsd-devices/backups/reservations-1.json.00000000000000000001"] {
        assert!(d.join(kept).exists(), "{kept} must survive even --purge");
    }
}

#[test]
fn uninstalling_twice_or_when_nothing_is_installed_is_harmless() {
    let d = std::env::temp_dir().join(format!("vbsd-devices-un-nothing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let out = uninstall(&d, &[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("not installed"));
    let d = fake_router("twice", PLAIN_KEA);
    assert!(uninstall(&d, &[]).status.success());
    assert!(uninstall(&d, &[]).status.success());
}

#[test]
fn an_unknown_argument_is_refused_and_removes_nothing() {
    let d = fake_router("badarg", PLAIN_KEA);
    let out = uninstall(&d, &["--everything"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(d.join("usr/local/bin/vbsd-devices").exists());
}

#[test]
fn the_installer_refuses_to_run_without_root_and_without_an_account() {
    let out = Command::new("sh").arg(script("install.sh")).arg("alice").env_remove("DESTDIR").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("as root"), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn the_shell_scripts_parse() {
    for name in ["install.sh", "uninstall.sh", "vbsd-devices-gate", "vbsd-devices-jail"] {
        let out = Command::new("sh").arg("-n").arg(script(name)).output().unwrap();
        assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

// ---- the jail options of the scripts, with a fake `jls` and `jexec` ----

/// A fake router tree with vbsd-devices installed for the jails `kea` and `dns`.
fn jail_router(tag: &str) -> (Tree, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let d = fake_router(tag, PLAIN_KEA);
    std::fs::copy(env!("CARGO_BIN_EXE_vbsd-devices-admin"), d.join("usr/local/sbin/vbsd-devices-admin")).unwrap();
    put(&d, "usr/local/libexec/vbsd-devices-jail", "wrapper");
    put(&d, "usr/local/etc/vbsd-jails.allow", "# jails the vbsd tools may manage\nkea\ndns\nother /opt/helper\n");
    let sudoers = vbsd_devices::sudoers::render("alice", &["kea".to_string(), "dns".to_string()]).unwrap();
    put(&d, "usr/local/etc/sudoers.d/vbsd-devices", &sudoers);
    let bin = d.join("fakebin");
    std::fs::create_dir_all(&bin).unwrap();
    let exe = |name: &str, body: &str| {
        std::fs::write(bin.join(name), format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    exe("jls", &format!("grep -qx \"$2\" \"{}/running\"\n", d.display()));
    exe("jexec", &format!("printf '%s\\n' \"$*\" >> \"{d}/jexec.log\"\ncase \"$*\" in\n  *'cat /usr/local/etc/kea'*) cat \"{d}/jail-kea.conf\" 2>/dev/null ;;\nesac\nexit 0\n", d = d.display()));
    std::fs::write(d.join("running"), "kea\ndns\nother\n").unwrap();
    (d, bin)
}

fn uninstall_jail(d: &std::path::Path, bin: &std::path::Path, args: &[&str]) -> Output {
    Command::new("sh").arg(script("uninstall.sh")).args(args).env("DESTDIR", d).env("VBSD_DEVICES_HOME", d.join("home/admin")).env("PATH", format!("{}:/usr/bin:/bin", bin.display())).output().unwrap()
}

#[test]
fn uninstalling_one_jail_removes_its_helper_its_allowlist_line_and_its_sudoers_entries_only() {
    let (d, bin) = jail_router("uj-one");
    let out = uninstall_jail(&d, &bin, &["--jail", "kea"]);
    assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let log = std::fs::read_to_string(d.join("jexec.log")).unwrap();
    assert!(log.contains("kea rm -f /usr/local/sbin/vbsd-devices-admin /usr/local/sbin/vbsd-devices-admin.new"), "{log}");
    assert_eq!(std::fs::read_to_string(d.join("usr/local/etc/vbsd-jails.allow")).unwrap(), "# jails the vbsd tools may manage\ndns\nother /opt/helper\n");
    let sudoers = std::fs::read_to_string(d.join("usr/local/etc/sudoers.d/vbsd-devices")).unwrap();
    assert!(!sudoers.contains("vbsd-devices-jail kea ") && sudoers.contains("vbsd-devices-jail dns leases") && sudoers.contains("alice ALL=(root) NOPASSWD: VBSD_DEVICES"), "{sudoers}");
    for kept in ["usr/local/bin/vbsd-devices", "usr/local/libexec/vbsd-devices-gate", "usr/local/libexec/vbsd-devices-jail", "usr/local/sbin/vbsd-devices-admin"] {
        assert!(d.join(kept).exists(), "{kept} stays: only the jail was removed");
    }
}

#[test]
fn removing_the_last_jail_removes_the_wrapper_and_a_helper_path_from_the_allowlist_is_used() {
    let (d, bin) = jail_router("uj-last");
    assert!(uninstall_jail(&d, &bin, &["--jail", "kea"]).status.success());
    assert!(uninstall_jail(&d, &bin, &["--jail", "other"]).status.success(), "a jail on the allowlist but not in the sudoers file");
    let log = std::fs::read_to_string(d.join("jexec.log")).unwrap();
    assert!(log.contains("other rm -f /opt/helper /opt/helper.new"), "the helper path from the allowlist: {log}");
    assert!(uninstall_jail(&d, &bin, &["--jail", "dns"]).status.success());
    assert!(!d.join("usr/local/libexec/vbsd-devices-jail").exists(), "no jail left, so the wrapper goes");
    let sudoers = std::fs::read_to_string(d.join("usr/local/etc/sudoers.d/vbsd-devices")).unwrap();
    assert!(!sudoers.contains("vbsd-devices-jail"), "{sudoers}");
}

#[test]
fn a_jail_whose_kea_still_includes_our_files_a_stopped_jail_and_an_unlisted_one_change_nothing() {
    let (d, bin) = jail_router("uj-refuse");
    std::fs::write(d.join("jail-kea.conf"), "{ \"Dhcp4\": { \"subnet4\": [ { \"id\": 1, \"reservations\": <?include \"/usr/local/etc/kea/reservations-1.json\"?> } ] } }\n").unwrap();
    let allow = std::fs::read_to_string(d.join("usr/local/etc/vbsd-jails.allow")).unwrap();
    let out = uninstall_jail(&d, &bin, &["--jail", "kea"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("E (eject)"), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!std::fs::read_to_string(d.join("jexec.log")).unwrap_or_default().contains("rm -f"), "nothing was removed");
    assert_eq!(std::fs::read_to_string(d.join("usr/local/etc/vbsd-jails.allow")).unwrap(), allow);
    std::fs::write(d.join("running"), "").unwrap();
    assert_eq!(uninstall_jail(&d, &bin, &["--jail", "dns"]).status.code(), Some(1), "a stopped jail");
    std::fs::write(d.join("running"), "nobody\n").unwrap();
    let out = uninstall_jail(&d, &bin, &["--jail", "nobody"]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("not on the allowlist"));
    assert_eq!(std::fs::read_to_string(d.join("usr/local/etc/vbsd-jails.allow")).unwrap(), allow);
}

#[test]
fn bad_jail_arguments_are_refused_by_both_scripts() {
    let (d, bin) = jail_router("uj-bad");
    for args in [vec!["--jail"], vec!["--jail", "-x"], vec!["--jail", "a b"], vec!["--jail", "../x"], vec!["--jail", "kea", "--purge"], vec!["--jail", "kea;id"]] {
        let out = uninstall_jail(&d, &bin, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
    }
    assert!(!d.join("jexec.log").exists());
    for bad in ["a b", "-x", "../x", "k".repeat(33).as_str()] {
        let out = Command::new("sh").arg(script("install.sh")).args(["alice", "--jail", bad]).env_remove("DESTDIR").output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{bad}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("usable jail name"), "{}", String::from_utf8_lossy(&out.stdout));
    }
    let out = Command::new("sh").arg(script("install.sh")).args(["alice", "--jail"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn the_plain_uninstall_removes_the_wrapper_but_leaves_the_jails_and_says_so() {
    let (d, bin) = jail_router("uj-plain");
    let out = uninstall_jail(&d, &bin, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(!d.join("usr/local/libexec/vbsd-devices-jail").exists());
    assert!(String::from_utf8_lossy(&out.stdout).contains("uninstall.sh --jail NAME"), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(d.join("usr/local/etc/vbsd-jails.allow").exists(), "the allowlist is shared and is not ours to delete");
    assert!(!std::fs::read_to_string(d.join("jexec.log")).unwrap_or_default().contains("rm -f"), "no jail was touched");
}

#[test]
fn a_jail_stays_on_the_shared_allowlist_while_another_tool_still_uses_it() {
    let (d, bin) = jail_router("uj-shared");
    put(&d, "usr/local/etc/sudoers.d/vbsd-other", "bob ALL=(root) NOPASSWD: /usr/local/libexec/vbsd-other-jail kea leases\n");
    let out = uninstall_jail(&d, &bin, &["--jail", "kea"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stdout).contains("stays on"));
    assert!(std::fs::read_to_string(d.join("usr/local/etc/vbsd-jails.allow")).unwrap().contains("kea\n"));
    assert!(std::fs::read_to_string(d.join("jexec.log")).unwrap().contains("kea rm -f"));
}
