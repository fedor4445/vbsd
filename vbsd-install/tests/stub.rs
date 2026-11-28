//! The `vbsd-install` file is only a stub: it must parse, hand every argument on, and hold no
//! install logic of its own.

use std::process::Command;

fn stub() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vbsd-install")).unwrap_or_default()
}

#[test]
fn the_stub_is_valid_sh() {
    let ok = Command::new("sh").arg("-n").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/vbsd-install")).status().is_ok_and(|s| s.success());
    assert!(ok);
}

#[test]
fn the_stub_passes_every_argument_on_and_installs_nothing_itself() {
    let s = stub();
    assert!(s.contains("exec \"$BIN\" \"$@\""));
    for word in ["sudo", "doas", "install.sh", "uninstall.sh", "visudo"] {
        assert!(!s.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| l.contains(word)), "{word}");
    }
}
