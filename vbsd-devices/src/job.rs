//! One device job: change Kea first, then the names backend, and undo Kea if the names step fails.

use crate::change::sha256_hex;
use crate::kea_conf::Reservation;
use crate::names::{NameEntry, Names};
use crate::net::name_from_input;
use crate::reserve::{apply_edit, preview_lines, render, Ctx, Edit, EditError, Warning};

/// Changes a subnet's managed reservations file. The app implements it with the root helper;
/// tests use a fake.
pub trait KeaApplier {
    /// Returns whether Kea was running and was reloaded (`false`: it was stopped, so the checked file
    /// was only saved).
    ///
    /// # Errors
    /// A plain sentence if the change was refused or failed (the old file is back).
    fn apply(&self, subnet_id: u32, new_text: &str, expect_sha: &str) -> Result<bool, String>;

    /// Put the previous file back.
    ///
    /// # Errors
    /// A plain sentence if there is nothing to restore or it failed.
    fn restore(&self, subnet_id: u32) -> Result<(), String>;
}

/// The one-time setup and its reverse, through the helper.
pub trait SetupApplier {
    /// Move every subnet's reservations into the files vbsd-devices owns. `sha` is the hash of the main
    /// config the preview was made from.
    ///
    /// # Errors
    /// A plain sentence if it was refused or failed (the old config is back).
    fn setup_apply(&self, sha: &str) -> Result<(), String>;

    /// Put the reservations back inline and drop the include lines (the eject).
    ///
    /// # Errors
    /// A plain sentence if it was refused or failed.
    fn setup_revert(&self, sha: &str) -> Result<(), String>;
}

/// Sends one wake-up packet through the helper.
pub trait Waker {
    /// Wake the device with this MAC (six lower-case pairs) on the network of Kea subnet `subnet_id`.
    /// Returns the helper's one-line answer.
    ///
    /// # Errors
    /// A plain sentence if it was refused or failed.
    fn wake(&self, subnet_id: u32, mac: &str) -> Result<String, String>;
}

impl<T: Waker + ?Sized> Waker for std::sync::Arc<T> {
    fn wake(&self, subnet_id: u32, mac: &str) -> Result<String, String> {
        (**self).wake(subnet_id, mac)
    }
}

/// Everything the TUI asks the helper to do.
pub trait Backend: KeaApplier + SetupApplier + Waker {}

impl<T: KeaApplier + SetupApplier + Waker + ?Sized> Backend for T {}

impl<T: KeaApplier + ?Sized> KeaApplier for std::sync::Arc<T> {
    fn apply(&self, subnet_id: u32, new_text: &str, expect_sha: &str) -> Result<bool, String> {
        (**self).apply(subnet_id, new_text, expect_sha)
    }

    fn restore(&self, subnet_id: u32) -> Result<(), String> {
        (**self).restore(subnet_id)
    }
}

impl<T: SetupApplier + ?Sized> SetupApplier for std::sync::Arc<T> {
    fn setup_apply(&self, sha: &str) -> Result<(), String> {
        (**self).setup_apply(sha)
    }

    fn setup_revert(&self, sha: &str) -> Result<(), String> {
        (**self).setup_revert(sha)
    }
}

/// The change to the names backend that goes with a reservation change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameChange {
    Add(NameEntry),
    Replace { old: NameEntry, new: NameEntry },
    Remove(NameEntry),
}

/// Everything decided before anything is changed, ready to preview and then run.
#[derive(Debug, Clone, PartialEq)]
pub struct JobPlan {
    pub edit: Edit,
    pub subnet_id: u32,
    pub new_text: String,
    /// The SHA-256 of the managed file the plan was made from.
    pub expect_sha: String,
    /// `None` when the backend is `none`, or the name does not change.
    pub names: Option<NameChange>,
    pub preview: Vec<String>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOutcome {
    Done,
    /// Done, but Kea is stopped: nothing was loaded; the change takes effect when Kea starts.
    DoneKeaStopped,
    /// Kea was not changed.
    KeaFailed(String),
    /// The names step failed and Kea was put back.
    NamesFailedKeaRolledBack(String),
    /// The names step failed and Kea could NOT be put back: the person must look.
    NamesFailedRollbackFailed { names: String, rollback: String },
}

fn with_hostname(edit: Edit, host: Option<&str>) -> Edit {
    let set = |mut r: Reservation| {
        if let Some(h) = host {
            r.hostname = Some(h.to_string());
        }
        r
    };
    match edit {
        Edit::Add(r) => Edit::Add(set(r)),
        Edit::Change { mac, new } => Edit::Change { mac, new: set(new) },
        Edit::Remove(mac) => Edit::Remove(mac),
    }
}

fn entry_of(r: &Reservation, domain: &str) -> Option<NameEntry> {
    Some(NameEntry { name: format!("{}.{domain}", r.hostname.as_deref()?), ip: r.ip })
}

fn describe_entry(e: &NameEntry) -> String {
    format!("{} -> {}", e.name, e.ip)
}

/// Decide a job: apply the rules to the reservations, work out the name change, and write the
/// preview. `current_text` is the managed file as it is now (its hash guards the change).
///
/// # Errors
/// An [`EditError`] for a bad name or any refused edit.
pub fn plan(
    edit: Edit,
    name: Option<&str>,
    domain: &str,
    backend_is_none: bool,
    ctx: &Ctx,
    current_text: &str,
    existing: &[NameEntry],
) -> Result<JobPlan, EditError> {
    let host = name.map(name_from_input).transpose().map_err(EditError)?;
    let edit = with_hostname(edit, host.as_deref());
    // The list is read from the very text whose hash guards the write: a file that changed since
    // the model was loaded is edited as it is now, never overwritten from an older snapshot.
    let current = crate::kea_conf::parse_reservations(current_text).map_err(|e| EditError(format!("the managed reservation file cannot be read: {e}")))?;
    let (list, mut warnings) = apply_edit(&current, &edit, ctx)?;

    let mut names = None;
    if !backend_is_none {
        let present = |e: &NameEntry| existing.contains(e);
        let mut check_elsewhere = |e: &NameEntry, replaced: Option<&NameEntry>| {
            if let Some(other) = existing.iter().find(|x| x.name == e.name && x.ip != e.ip && Some(*x) != replaced) {
                warnings.push(Warning::NameElsewhere { name: e.name.clone(), ip: other.ip });
            }
        };
        names = match &edit {
            Edit::Add(r) => entry_of(r, domain).and_then(|e| {
                check_elsewhere(&e, None);
                (!present(&e)).then_some(NameChange::Add(e))
            }),
            Edit::Change { mac, new } => {
                let old = current.iter().find(|r| r.mac == *mac).and_then(|r| entry_of(r, domain)).filter(|e| present(e));
                let new = entry_of(new, domain);
                match (old, new) {
                    (Some(o), Some(n)) if o == n => None,
                    (Some(o), Some(n)) => {
                        check_elsewhere(&n, Some(&o));
                        Some(NameChange::Replace { old: o, new: n })
                    }
                    (Some(o), None) => Some(NameChange::Remove(o)),
                    (None, Some(n)) => {
                        check_elsewhere(&n, None);
                        (!present(&n)).then_some(NameChange::Add(n))
                    }
                    (None, None) => None,
                }
            }
            Edit::Remove(mac) => current.iter().find(|r| r.mac == *mac).and_then(|r| entry_of(r, domain)).filter(|e| present(e)).map(NameChange::Remove),
        };
    }

    let mut preview = preview_lines(&edit, ctx.subnet.id);
    match &names {
        Some(NameChange::Add(e)) => preview.push(format!("DNS  + {}", describe_entry(e))),
        Some(NameChange::Replace { old, new }) => preview.push(format!("DNS  ~ {} becomes {}", describe_entry(old), describe_entry(new))),
        Some(NameChange::Remove(e)) => preview.push(format!("DNS  - {}", describe_entry(e))),
        None => {}
    }
    Ok(JobPlan {
        edit,
        subnet_id: ctx.subnet.id,
        new_text: render(&list),
        expect_sha: sha256_hex(current_text.as_bytes()),
        names,
        preview,
        warnings,
    })
}

/// Run a planned job: Kea first; then the names backend; if that fails, undo Kea.
pub fn run(plan: &JobPlan, kea: &dyn KeaApplier, names: &dyn Names) -> JobOutcome {
    let running = match kea.apply(plan.subnet_id, &plan.new_text, &plan.expect_sha) {
        Ok(running) => running,
        Err(e) => return JobOutcome::KeaFailed(e),
    };
    let done = if running { JobOutcome::Done } else { JobOutcome::DoneKeaStopped };
    let result = match &plan.names {
        None => return done,
        Some(NameChange::Add(e)) => names.add(e),
        Some(NameChange::Replace { old, new }) => names.replace(old, new),
        Some(NameChange::Remove(e)) => names.delete(e),
    };
    match result {
        Ok(()) => done,
        Err(e) => match kea.restore(plan.subnet_id) {
            Ok(()) => JobOutcome::NamesFailedKeaRolledBack(e.to_string()),
            Err(rollback) => JobOutcome::NamesFailedRollbackFailed { names: e.to_string(), rollback },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::sha256_hex;
    use crate::kea_conf::{parse, Subnet};
    use crate::net::Mac;
    use crate::testutil::{FakeKea, FakeNames};
    use std::io;
    use std::path::Path;

    fn subnet() -> Subnet {
        let text = r#"{ "Dhcp4": { "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24",
          "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
          "reservations": [ { "hw-address": "aa:bb:cc:00:00:01", "ip-address": "192.0.2.20", "hostname": "printer" } ] } ] } }"#;
        parse(text, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap().subnets.remove(0)
    }

    fn mac(n: u8) -> Mac {
        format!("aa:bb:cc:00:00:{n:02x}").parse().unwrap()
    }

    fn res(n: u8, ip: &str, host: Option<&str>) -> Reservation {
        Reservation { mac: mac(n), ip: ip.parse().unwrap(), hostname: host.map(str::to_string), extra: serde_json::Map::new() }
    }

    fn entry(name: &str, ip: &str) -> NameEntry {
        NameEntry { name: name.into(), ip: ip.parse().unwrap() }
    }

    fn current_text(s: &Subnet) -> String {
        crate::reserve::render(&s.reservations)
    }

    fn make(edit: Edit, name: Option<&str>, none: bool, existing: &[NameEntry]) -> (JobPlan, FakeKea) {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let text = current_text(&s);
        let plan = plan(edit, name, "lan", none, &ctx, &text, existing).unwrap();
        (plan, FakeKea::new(&text))
    }

    #[test]
    fn a_stopped_kea_is_reported_as_done_with_a_note() {
        let (p, kea) = make(Edit::Remove(mac(1)), None, true, &[]);
        kea.set_stopped();
        assert_eq!(run(&p, &kea, &FakeNames::new()), JobOutcome::DoneKeaStopped);
    }

    #[test]
    fn changing_a_named_devices_ip_does_not_warn_about_the_entry_being_replaced() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let text = current_text(&s);
        let existing = [entry("printer.lan", "192.0.2.20")];
        let edit = Edit::Change { mac: mac(1), new: res(1, "192.0.2.21", Some("printer")) };
        let p = plan(edit, None, "lan", false, &ctx, &text, &existing).unwrap();
        assert!(matches!(p.names, Some(NameChange::Replace { .. })), "{:?}", p.names);
        assert!(!p.warnings.iter().any(|w| matches!(w, Warning::NameElsewhere { .. })), "{:?}", p.warnings);
    }

    #[test]
    fn the_list_is_edited_from_the_text_that_is_hashed_not_from_the_startup_snapshot() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        // Someone added a reservation by hand after vbsd-devices loaded its snapshot.
        let fresh = crate::reserve::render(&[res(1, "192.0.2.20", Some("printer")), res(9, "192.0.2.90", Some("outsider"))]);
        let p = plan(Edit::Add(res(2, "192.0.2.21", Some("tv"))), None, "lan", true, &ctx, &fresh, &[]).unwrap();
        assert!(p.new_text.contains("192.0.2.90"), "the outside edit must survive: {}", p.new_text);
        assert_eq!(p.expect_sha, sha256_hex(fresh.as_bytes()));
    }

    #[test]
    fn a_managed_file_that_is_not_a_reservation_list_is_refused() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let e = plan(Edit::Add(res(2, "192.0.2.21", None)), None, "lan", true, &ctx, "{oops", &[]).unwrap_err();
        assert!(e.0.contains("reservation"), "{e}");
    }

    #[test]
    fn add_makes_a_reservation_with_hostname_and_a_name_with_the_domain_suffix() {
        let (p, kea) = make(Edit::Add(res(2, "192.0.2.30", None)), Some("laptop"), false, &[]);
        assert!(p.new_text.contains("\"hostname\": \"laptop\""), "{}", p.new_text);
        assert_eq!(p.names, Some(NameChange::Add(entry("laptop.lan", "192.0.2.30"))));
        assert_eq!(p.preview.len(), 2, "{:?}", p.preview);
        assert!(p.preview[0].starts_with("Kea  + reservation") && p.preview[1].starts_with("DNS  + laptop.lan -> 192.0.2.30"), "{:?}", p.preview);
        let names = FakeNames::new();
        assert_eq!(run(&p, &kea, &names), JobOutcome::Done);
        assert_eq!(names.entries(), vec![entry("laptop.lan", "192.0.2.30")]);
        assert!(kea.current().contains("laptop"));
    }

    #[test]
    fn with_the_none_backend_only_kea_changes_and_no_name_call_is_made() {
        let (p, kea) = make(Edit::Add(res(2, "192.0.2.30", None)), Some("laptop"), true, &[]);
        assert_eq!(p.names, None);
        assert_eq!(p.preview.len(), 1);
        assert!(p.new_text.contains("laptop"), "the name is still kept as the reservation hostname");
        let names = FakeNames::new();
        assert_eq!(run(&p, &kea, &names), JobOutcome::Done);
        assert!(names.calls().is_empty(), "{:?}", names.calls());
    }

    #[test]
    fn an_add_without_a_name_changes_only_kea() {
        let (p, kea) = make(Edit::Add(res(2, "192.0.2.30", None)), None, false, &[]);
        assert_eq!(p.names, None);
        let names = FakeNames::new();
        assert_eq!(run(&p, &kea, &names), JobOutcome::Done);
        assert!(names.calls().is_empty());
    }

    #[test]
    fn kea_failure_stops_before_names() {
        let (p, kea) = make(Edit::Add(res(2, "192.0.2.30", None)), Some("laptop"), false, &[]);
        kea.fail_apply();
        let names = FakeNames::new();
        assert!(matches!(run(&p, &kea, &names), JobOutcome::KeaFailed(m) if m.contains("refused")));
        assert!(names.calls().is_empty());
    }

    #[test]
    fn names_failure_rolls_kea_back_and_says_which_side_failed() {
        let (p, kea) = make(Edit::Add(res(2, "192.0.2.30", None)), Some("laptop"), false, &[]);
        let before = kea.current();
        let names = FakeNames::new();
        names.fail_on("add");
        let out = run(&p, &kea, &names);
        assert!(matches!(&out, JobOutcome::NamesFailedKeaRolledBack(m) if m.contains("told to fail")), "{out:?}");
        assert_eq!(kea.current(), before, "Kea is back as it was");
        assert_eq!(kea.calls(), vec!["apply 1".to_string(), "restore 1".to_string()]);
    }

    #[test]
    fn rollback_failure_is_reported_loudly() {
        let (p, kea) = make(Edit::Add(res(2, "192.0.2.30", None)), Some("laptop"), false, &[]);
        kea.fail_restore();
        let names = FakeNames::new();
        names.fail_on("add");
        assert!(matches!(run(&p, &kea, &names), JobOutcome::NamesFailedRollbackFailed { .. }));
    }

    #[test]
    fn stale_sha_is_refused_before_anything_changes() {
        let (mut p, kea) = make(Edit::Add(res(2, "192.0.2.30", None)), Some("laptop"), false, &[]);
        p.expect_sha = sha256_hex(b"an older version");
        let names = FakeNames::new();
        let before = kea.current();
        assert!(matches!(run(&p, &kea, &names), JobOutcome::KeaFailed(m) if m.contains("changed")));
        assert_eq!(kea.current(), before);
        assert!(names.calls().is_empty());
    }

    #[test]
    fn remove_deletes_the_entry_too() {
        let existing = [entry("printer.lan", "192.0.2.20")];
        let (p, kea) = make(Edit::Remove(mac(1)), None, false, &existing);
        assert_eq!(p.names, Some(NameChange::Remove(entry("printer.lan", "192.0.2.20"))));
        assert!(p.preview[1].starts_with("DNS  - printer.lan"), "{:?}", p.preview);
        let names = FakeNames::new();
        names.add(&existing[0]).unwrap();
        assert_eq!(run(&p, &kea, &names), JobOutcome::Done);
        assert!(names.entries().is_empty());
        assert_eq!(kea.current(), "[]\n");
    }

    #[test]
    fn remove_with_no_dns_entry_changes_only_kea() {
        let (p, _) = make(Edit::Remove(mac(1)), None, false, &[]);
        assert_eq!(p.names, None);
    }

    #[test]
    fn change_of_ip_replaces_the_entry() {
        let existing = [entry("printer.lan", "192.0.2.20")];
        let (p, kea) = make(Edit::Change { mac: mac(1), new: res(1, "192.0.2.21", Some("printer")) }, Some("printer"), false, &existing);
        assert_eq!(p.names, Some(NameChange::Replace { old: entry("printer.lan", "192.0.2.20"), new: entry("printer.lan", "192.0.2.21") }));
        let names = FakeNames::new();
        names.add(&existing[0]).unwrap();
        assert_eq!(run(&p, &kea, &names), JobOutcome::Done);
        assert_eq!(names.entries(), vec![entry("printer.lan", "192.0.2.21")]);
    }

    #[test]
    fn a_change_that_leaves_the_name_alone_makes_no_dns_call() {
        let existing = [entry("printer.lan", "192.0.2.20")];
        let mut new = res(1, "192.0.2.20", Some("printer"));
        new.extra.insert("client-classes".into(), serde_json::json!(["x"]));
        let (p, _) = make(Edit::Change { mac: mac(1), new }, Some("printer"), false, &existing);
        assert_eq!(p.names, None);
    }

    #[test]
    fn a_name_that_already_points_elsewhere_is_a_warning() {
        let existing = [entry("laptop.lan", "192.0.2.99")];
        let (p, _) = make(Edit::Add(res(2, "192.0.2.30", None)), Some("laptop"), false, &existing);
        assert!(p.warnings.contains(&Warning::NameElsewhere { name: "laptop.lan".into(), ip: "192.0.2.99".parse().unwrap() }), "{:?}", p.warnings);
        assert!(p.warnings.last().unwrap().describe().contains("laptop.lan"));
    }

    #[test]
    fn a_bad_name_is_refused_in_the_plan() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let e = plan(Edit::Add(res(2, "192.0.2.30", None)), Some("My Laptop"), "lan", false, &ctx, &current_text(&s), &[]).unwrap_err();
        assert!(e.to_string().contains("name"), "{e}");
    }

    #[test]
    fn rules_of_the_edit_still_apply_inside_the_job() {
        let s = subnet();
        let ctx = Ctx { subnet: &s, leases: &[] };
        let e = plan(Edit::Add(res(2, "192.0.2.20", None)), Some("dup"), "lan", false, &ctx, &current_text(&s), &[]).unwrap_err();
        assert!(e.to_string().contains("192.0.2.20"), "{e}");
    }
}
