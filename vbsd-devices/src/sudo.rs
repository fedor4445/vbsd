//! Calls the root helper through `sudo -n`, the way the TUI changes anything.

use crate::change::Runner;
use crate::job::{KeaApplier, SetupApplier, Waker};
use std::path::PathBuf;

/// The root helper as seen from the TUI: every verb is `sudo -n <helper> <verb> ...`.
pub struct SudoHelper<R: Runner> {
    helper: PathBuf,
    runner: R,
}

impl<R: Runner> SudoHelper<R> {
    #[must_use]
    pub fn new(helper: PathBuf, runner: R) -> Self {
        SudoHelper { helper, runner }
    }

    #[must_use]
    pub fn runner(&self) -> &R {
        &self.runner
    }

    fn call(&self, args: &[&str], input: Option<&str>) -> Result<String, String> {
        let helper = self.helper.display().to_string();
        let mut all: Vec<&str> = vec!["-n", helper.as_str()];
        all.extend_from_slice(args);
        let out = match input {
            Some(text) => self.runner.run_input("sudo", &all, &[], text),
            None => self.runner.run("sudo", &all, &[]),
        }
        .map_err(|e| format!("cannot run sudo: {e}"))?;
        if out.code == 0 {
            return Ok(out.text);
        }
        let text = out.text.trim();
        Err(if text.is_empty() { format!("the helper failed (exit code {})", out.code) } else { text.to_string() })
    }
}

impl<R: Runner> KeaApplier for SudoHelper<R> {
    fn apply(&self, subnet_id: u32, new_text: &str, expect_sha: &str) -> Result<bool, String> {
        self.call(&["reservations-apply", &subnet_id.to_string(), expect_sha], Some(new_text)).map(|t| !t.trim_end().ends_with("stopped"))
    }

    fn restore(&self, subnet_id: u32) -> Result<(), String> {
        self.call(&["reservations-restore", &subnet_id.to_string()], None).map(|_| ())
    }
}

impl<R: Runner> Waker for SudoHelper<R> {
    fn wake(&self, subnet_id: u32, mac: &str) -> Result<String, String> {
        crate::wake::parse_target(mac)?;
        self.call(&["wake", &subnet_id.to_string(), mac], None).map(|t| t.trim().to_string())
    }
}

impl<R: Runner> SetupApplier for SudoHelper<R> {
    fn setup_apply(&self, sha: &str) -> Result<(), String> {
        self.call(&["setup-apply", sha], None).map(|_| ())
    }

    fn setup_revert(&self, sha: &str) -> Result<(), String> {
        self.call(&["setup-revert", sha], None).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::{KeaApplier, SetupApplier};
    use crate::testutil::FakeRunner;
    use std::path::PathBuf;

    fn helper(r: FakeRunner) -> SudoHelper<FakeRunner> {
        SudoHelper::new(PathBuf::from("/usr/local/sbin/vbsd-devices-admin"), r)
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn wake_runs_exactly_the_verb_with_the_subnet_and_the_mac_and_refuses_a_bad_mac_before_sudo() {
        let h = helper(FakeRunner::new());
        h.wake(3, "aa:bb:cc:01:02:03").unwrap();
        assert_eq!(h.runner().calls(), vec!["sudo -n /usr/local/sbin/vbsd-devices-admin wake 3 aa:bb:cc:01:02:03".to_string()]);
        assert!(h.wake(3, "AA:BB:CC:01:02:03").is_err() && h.wake(3, "ff:ff:ff:ff:ff:ff; id").is_err());
        assert_eq!(h.runner().calls().len(), 1, "nothing was run for the bad ones");
    }

    #[test]
    fn reservations_apply_sends_the_text_on_stdin_with_the_right_arguments() {
        let h = helper(FakeRunner::new());
        h.apply(3, "[ ]\n", SHA).unwrap();
        let fake = h.runner();
        assert_eq!(fake.calls(), vec![format!("sudo -n /usr/local/sbin/vbsd-devices-admin reservations-apply 3 {SHA}")]);
        assert_eq!(fake.inputs(), vec!["[ ]\n".to_string()]);
    }

    #[test]
    fn the_other_verbs_use_no_input() {
        let h = helper(FakeRunner::new());
        h.restore(3).unwrap();
        h.setup_apply(SHA).unwrap();
        h.setup_revert(SHA).unwrap();
        assert_eq!(
            h.runner().calls(),
            vec![
                "sudo -n /usr/local/sbin/vbsd-devices-admin reservations-restore 3".to_string(),
                format!("sudo -n /usr/local/sbin/vbsd-devices-admin setup-apply {SHA}"),
                format!("sudo -n /usr/local/sbin/vbsd-devices-admin setup-revert {SHA}"),
            ]
        );
    }

    #[test]
    fn a_refusal_comes_back_as_its_own_sentence() {
        let r = FakeRunner::new();
        r.script("sudo", &[1]);
        let h = helper(r);
        let e = h.apply(1, "[]", SHA).unwrap_err();
        assert!(e.contains("failed"), "the helper's own words are passed on: {e}");
    }

    #[test]
    fn a_missing_sudo_or_helper_is_said_in_words() {
        struct Broken;
        impl crate::change::Runner for Broken {
            fn run(&self, _: &str, _: &[&str], _: &[(&str, &str)]) -> std::io::Result<crate::change::RunOut> {
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no such program"))
            }
        }
        let h = SudoHelper::new(PathBuf::from("/x"), Broken);
        let e = h.restore(1).unwrap_err();
        assert!(e.contains("cannot run sudo"), "{e}");
    }
}
