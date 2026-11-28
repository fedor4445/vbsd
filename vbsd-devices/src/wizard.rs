//! The guided jobs: add, pin, change and remove a device, and the one-time setup and its eject.

use crate::app::{App, Mode};
use crate::change::sha256_hex;
use crate::input::TextField;
use crate::job::{self, JobOutcome, JobPlan};
use crate::kea_conf::{Reservation, Subnet};
use crate::net::Mac;
use crate::reserve::{Ctx, Edit};
use crate::setup::{self, SetupPlan, SetupState};
use std::path::PathBuf;
use crossterm::event::{KeyCode, KeyEvent};
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Add,
    Pin,
    Change,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Name,
    Mac,
    Ip,
    Description,
    Preview,
}

#[derive(Debug, Clone)]
pub struct JobWizard {
    pub kind: Kind,
    pub subnet_id: u32,
    pub subnet_label: String,
    pub step: Step,
    pub name: TextField,
    pub mac: TextField,
    pub ip: TextField,
    /// The note kept with the reservation (Kea's `user-context` `comment`).
    pub description: TextField,
    /// Set for pin, change and remove: the device is already chosen.
    pub fixed_mac: Option<Mac>,
    /// The reservation being changed.
    pub old: Option<Reservation>,
    pub error: Option<String>,
    pub plan: Option<JobPlan>,
    /// Devices on the network without a reservation, for Tab at the MAC step.
    pub candidates: Vec<Mac>,
    pub pick: usize,
}

#[derive(Debug, Clone)]
pub struct SetupWizard {
    /// False for the setup, true for the eject.
    pub revert: bool,
    pub plan: SetupPlan,
    /// The hash of the main config the plan was made from.
    pub sha: String,
    /// One entry per subnet the change touches: its name, how many reservations, and the file.
    pub items: Vec<SetupItem>,
    /// True once the person asked to see the exact change (`d`).
    pub show_diff: bool,
}

#[derive(Debug, Clone)]
pub struct SetupItem {
    pub label: String,
    pub count: usize,
    pub file: PathBuf,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Wizard {
    Job(JobWizard),
    Setup(SetupWizard),
}

/// The longest description the form accepts.
pub const MAX_DESCRIPTION: usize = 120;

/// Put `text` into the `comment` of the reservation's `user-context` (or take it out when empty),
/// leaving every other key of the context, and every other field, as it was.
pub fn set_comment(extra: &mut serde_json::Map<String, serde_json::Value>, text: &str) {
    use serde_json::Value;
    let mut ctx = match extra.remove("user-context") {
        Some(Value::Object(o)) => o,
        Some(other) => {
            // Not an object: not ours to rewrite unless there is a description to add.
            if text.is_empty() {
                extra.insert("user-context".into(), other);
                return;
            }
            serde_json::Map::new()
        }
        None => serde_json::Map::new(),
    };
    if text.is_empty() {
        ctx.remove("comment");
    } else {
        ctx.insert("comment".into(), Value::String(text.to_string()));
    }
    if !ctx.is_empty() {
        extra.insert("user-context".into(), Value::Object(ctx));
    }
}

/// The lowest address in the subnet that is free to reserve: not the network or broadcast address,
/// not the router, outside every pool, and not in `taken`.
#[must_use]
pub fn suggest_ip(subnet: &Subnet, taken: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let (first, last) = (u32::from(subnet.cidr.network()), u32::from(subnet.cidr.broadcast()));
    (first.saturating_add(1)..last).map(Ipv4Addr::from).find(|ip| {
        subnet.router != Some(*ip) && !taken.contains(ip) && !subnet.pools.iter().any(|(a, b)| a <= ip && ip <= b)
    })
}

impl JobWizard {
    fn verb(&self) -> &'static str {
        match self.kind {
            Kind::Add => "Add",
            Kind::Pin => "Pin",
            Kind::Change => "Change",
            Kind::Remove => "Remove",
        }
    }

    /// The popup's title.
    #[must_use]
    pub fn verb_title(&self) -> String {
        format!("{} a device", self.verb())
    }

    fn field(&mut self) -> Option<&mut TextField> {
        match self.step {
            Step::Name => Some(&mut self.name),
            Step::Mac => Some(&mut self.mac),
            Step::Ip => Some(&mut self.ip),
            Step::Description => Some(&mut self.description),
            Step::Preview => None,
        }
    }

    /// The lines the popup shows for the current step.
    #[must_use]
    pub fn screen_lines(&self, names_kind: &str) -> Vec<String> {
        let mut out = vec![format!("{} a device in {}", self.verb(), self.subnet_label), String::new()];
        let mac_known = self.fixed_mac.map(|m| m.to_string()).or_else(|| (!self.mac.text().is_empty() && self.step != Step::Mac).then(|| self.mac.text().to_string()));
        if self.step != Step::Name && !self.name.text().is_empty() {
            out.push(format!("Name: {}", self.name.text()));
        }
        if !matches!(self.step, Step::Name | Step::Mac | Step::Ip) && !self.ip.text().is_empty() {
            out.push(format!("IP: {}", self.ip.text().trim()));
        }
        if self.step == Step::Name {
            if let Some(m) = &mac_known {
                out.push(format!("MAC: {m}"));
            }
        } else if let Some(m) = &mac_known {
            out.push(format!("MAC: {m}"));
        }
        match self.step {
            Step::Name => {
                out.push("Name (one word; leave empty for none):".into());
                out.push(format!("> {}_", self.name.text()));
            }
            Step::Mac => {
                out.push("MAC address (Tab picks a device that is on the network):".into());
                out.push(format!("> {}_", self.mac.text()));
            }
            Step::Ip => {
                out.push("IP address (outside the DHCP pool):".into());
                out.push(format!("> {}_", self.ip.text()));
            }
            Step::Description => {
                out.push("Description (a note kept with the reservation; leave empty for none):".into());
                out.push(format!("> {}_", self.description.text()));
            }
            Step::Preview => {
                out.push("This will change:".into());
                if let Some(p) = &self.plan {
                    out.extend(p.preview.iter().map(|l| format!("  {l}")));
                    out.extend(p.warnings.iter().map(|w| format!("! {}", w.describe())));
                    if names_kind == "none" && !self.name.text().is_empty() && self.kind != Kind::Remove {
                        out.push("  (no DNS records here: the name is kept as the reservation's hostname)".into());
                    }
                }
                out.push(String::new());
                out.push("y applies it, Esc cancels".into());
            }
        }
        if let Some(e) = &self.error {
            out.push(String::new());
            out.push(format!("! {e}"));
        }
        if self.step != Step::Preview {
            out.push(String::new());
            out.push("Enter next, Esc cancels".into());
        }
        out
    }
}

impl SetupWizard {
    /// The lines the popup shows: what happens in plain words, and (on `d`) the exact change.
    #[must_use]
    pub fn screen_lines(&self) -> Vec<String> {
        let plural = |n: usize, tail: &str| if n == 1 { format!("1 reservation moves{tail}") } else { format!("{n} reservations move{tail}") };
        let mut out = Vec::new();
        if self.revert {
            out.push("Eject: take vbsd-devices out of your Kea config".into());
            out.push(String::new());
            out.push("This puts every reservation back inline in your Kea config and removes the include".into());
            out.push("lines. Afterwards nothing else in your config refers to vbsd-devices, so you can uninstall it.".into());
            out.push(String::new());
            out.push("What will happen".into());
            for it in &self.items {
                out.push(format!("  - {}: {} into the config", it.label, plural(it.count, " back")));
            }
            out.push("  - The files vbsd-devices made stay on disk, untouched.".into());
        } else {
            out.push("Set up vbsd-devices".into());
            out.push(String::new());
            out.push("vbsd-devices keeps each subnet's reservations in a file of its own, so it can add, change".into());
            out.push("and remove them without touching the rest of your Kea config.".into());
            out.push(String::new());
            out.push("What will happen".into());
            for it in &self.items {
                out.push(format!("  - {}: {} to {}", it.label, plural(it.count, ""), it.file.display()));
            }
            out.push("  - Your Kea config gets one include line per file; everything else stays as it is.".into());
            out.push("  - Comments inside the moved lists (such as a note after a reservation) are not kept.".into());
        }
        out.push("  - A backup of the config is saved first. Kea then reloads; if it does not accept".into());
        out.push("    the result, the change is undone.".into());
        if self.show_diff {
            out.push(String::new());
            out.push("The exact change:".into());
            out.extend(self.plan.diff.lines().map(str::to_string));
        }
        out.push(String::new());
        out.push(if self.show_diff { "y  apply     d  hide the exact change     Esc  cancel".into() } else { "y  apply     d  show the exact change     Esc  cancel".into() });
        out
    }
}

fn outcome_text(w: &JobWizard, plan: &JobPlan, outcome: &JobOutcome) -> String {
    let who = match &plan.edit {
        Edit::Add(r) | Edit::Change { new: r, .. } => r.hostname.clone().unwrap_or_else(|| r.mac.to_string()),
        Edit::Remove(mac) => w.old.as_ref().and_then(|r| r.hostname.clone()).unwrap_or_else(|| mac.to_string()),
    };
    match outcome {
        JobOutcome::Done | JobOutcome::DoneKeaStopped => {
            let said = match &plan.edit {
                Edit::Add(r) => format!("added {who} ({})", r.ip),
                Edit::Change { new, .. } => format!("changed {who} ({})", new.ip),
                Edit::Remove(_) => format!("removed {who}"),
            };
            if matches!(outcome, JobOutcome::DoneKeaStopped) {
                format!("{said}; Kea is not running, so nothing was loaded: it takes effect when you start Kea")
            } else {
                said
            }
        }
        JobOutcome::KeaFailed(m) => format!("Kea was not changed: {m}"),
        JobOutcome::NamesFailedKeaRolledBack(m) => format!("the name could not be saved ({m}); the reservation was undone, nothing changed"),
        JobOutcome::NamesFailedRollbackFailed { names, rollback } => {
            format!("WARNING: the name could not be saved ({names}) AND the reservation could not be undone ({rollback}): check the reservations file by hand")
        }
    }
}

impl App {
    fn conf_subnet(&self, id: u32) -> Option<Subnet> {
        self.model.conf.as_ref()?.subnets.iter().find(|s| s.id == id).cloned()
    }

    /// The subnet a job works in: the device's own, else the filtered one, else the first.
    fn job_subnet(&self, device_subnet: Option<u32>) -> Option<Subnet> {
        let conf = self.model.conf.as_ref()?;
        device_subnet
            .or(self.model.subnet_filter)
            .and_then(|id| self.conf_subnet(id))
            .or_else(|| conf.subnets.first().cloned())
    }

    fn taken_addresses(&self) -> Vec<Ipv4Addr> {
        let mut taken: Vec<Ipv4Addr> = self.model.devices.iter().flat_map(|d| d.ips.clone()).collect();
        taken.extend(self.model.leases.iter().map(|l| l.ip));
        if let Some(c) = &self.model.conf {
            taken.extend(c.subnets.iter().flat_map(|s| s.reservations.iter().map(|r| r.ip)));
        }
        taken
    }

    pub(crate) fn read_only(&mut self) -> bool {
        if self.can_write {
            return false;
        }
        self.status = "read-only: changing things needs the helper (contrib/freebsd/install.sh sets it up)".into();
        true
    }

    /// Open the guided job for the highlighted device (or a new one).
    pub(crate) fn start_job(&mut self, kind: Kind) {
        if self.read_only() {
            return;
        }
        if self.model.conf.is_none() {
            self.status = "the Kea config could not be read, so nothing can be changed".into();
            return;
        }
        let device = self.selected().cloned();
        if kind != Kind::Add && device.is_none() {
            self.status = "no device is highlighted".into();
            return;
        }
        match (kind, &device) {
            (Kind::Pin, Some(d)) if d.in_reservations => {
                self.status = format!("{} already has a reservation: press e to change it", d.name.as_deref().unwrap_or("this device"));
                return;
            }
            (Kind::Change | Kind::Remove, Some(d)) if !d.in_reservations => {
                self.status = "that device has no reservation: press p to pin it first".into();
                return;
            }
            _ => {}
        }
        let Some(subnet) = self.job_subnet(device.as_ref().filter(|_| kind != Kind::Add).and_then(|d| d.subnet_id)) else {
            self.status = "the Kea config has no subnet".into();
            return;
        };
        if subnet.reservations_include.is_none() {
            self.status = "this subnet is not set up for vbsd-devices yet: press S to run the setup wizard".into();
            return;
        }
        let taken = self.taken_addresses();
        let suggestion = suggest_ip(&subnet, &taken);
        let old = device.as_ref().filter(|_| matches!(kind, Kind::Change | Kind::Remove)).and_then(|d| subnet.reservations.iter().find(|r| r.mac == d.mac).cloned());
        let mut w = JobWizard {
            kind,
            subnet_id: subnet.id,
            subnet_label: self.cfg.label(subnet.id),
            step: if kind == Kind::Remove { Step::Preview } else { Step::Name },
            name: TextField::new(device.as_ref().filter(|_| kind != Kind::Add).and_then(|d| d.name.as_deref()).unwrap_or("")),
            mac: TextField::default(),
            ip: TextField::new(&suggestion.map(|i| i.to_string()).unwrap_or_default()),
            description: TextField::new(device.as_ref().filter(|_| matches!(kind, Kind::Change)).and_then(|d| d.description.as_deref()).unwrap_or("")),
            fixed_mac: device.as_ref().filter(|_| kind != Kind::Add).map(|d| d.mac),
            old,
            error: None,
            plan: None,
            candidates: self.model.devices.iter().filter(|d| !d.in_reservations).map(|d| d.mac).collect(),
            pick: 0,
        };
        if let (Some(d), true) = (&device, matches!(kind, Kind::Pin | Kind::Change)) {
            let current = d.ips.iter().find(|ip| subnet.cidr.contains(**ip));
            if let Some(ip) = current {
                w.ip = TextField::new(&ip.to_string());
            }
        }
        if kind == Kind::Remove {
            match self.build_plan(&w) {
                Ok(p) => w.plan = Some(p),
                Err(e) => {
                    self.status = e;
                    return;
                }
            }
        }
        self.wizard = Some(Wizard::Job(w));
        self.mode = Mode::Wizard;
    }

    /// The reservations file of a subnet, as read when the Kea config was loaded (from this machine
    /// or from the router).
    fn managed_text(&self, subnet: &Subnet) -> Result<String, String> {
        let path = subnet.reservations_include.as_ref().ok_or("this subnet is not set up for vbsd-devices yet: press S to run the setup wizard")?;
        self.model.file_text(path).map(str::to_string).ok_or_else(|| format!("cannot read {}: it was not part of the Kea config that was read", path.display()))
    }

    fn build_plan(&self, w: &JobWizard) -> Result<JobPlan, String> {
        let subnet = self.conf_subnet(w.subnet_id).ok_or("that subnet is no longer in the Kea config")?;
        let text = self.managed_text(&subnet)?;
        let mac = match w.fixed_mac {
            Some(m) => m,
            None => w.mac.text().trim().parse::<Mac>()?,
        };
        let edit = match w.kind {
            Kind::Remove => Edit::Remove(mac),
            Kind::Add | Kind::Pin | Kind::Change => {
                let ip: Ipv4Addr = w.ip.text().trim().parse().map_err(|_| format!("{:?} is not an IPv4 address like 192.0.2.20", w.ip.text().trim()))?;
                // The name comes only from the Name field (job::plan sets it when it is not empty),
                // so an emptied field really clears the name; the other fields are kept.
                let mut extra = w.old.as_ref().map(|r| r.extra.clone()).unwrap_or_default();
                set_comment(&mut extra, w.description.text().trim());
                let new = Reservation { mac, ip, hostname: None, extra };
                if w.kind == Kind::Change {
                    Edit::Change { mac, new }
                } else {
                    Edit::Add(new)
                }
            }
        };
        let name = Some(w.name.text().trim()).filter(|n| !n.is_empty());
        let ctx = Ctx { subnet: &subnet, leases: &self.model.leases };
        job::plan(edit, name, &self.cfg.domain, self.names.kind() == "none", &ctx, &text, &self.model.names).map_err(|e| e.to_string())
    }

    /// Start the one-time setup (`revert` false) or the eject (`revert` true).
    pub(crate) fn start_setup(&mut self, revert: bool) {
        if self.read_only() {
            return;
        }
        let Some(conf) = self.model.conf.as_ref() else {
            self.status = self.model.conf_error.clone().unwrap_or_else(|| "the Kea config could not be read".into());
            return;
        };
        let Some(main_file) = self.model.main_file() else {
            self.status = "the Kea config could not be read".into();
            return;
        };
        let main = main_file.text.clone();
        let dir = Path::new(&main_file.path).parent().map_or_else(|| Path::new("/").to_path_buf(), Path::to_path_buf);
        let read_file = |p: &Path| -> std::io::Result<String> {
            self.model.file_text(p).map(str::to_string).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "it was not part of the Kea config that was read"))
        };
        let plan = if revert {
            match setup::revert_plan(&main, &read_file) {
                Ok(p) if p.new_main == main => {
                    self.status = "nothing to eject: no reservations file of vbsd-devices is included".into();
                    return;
                }
                Ok(p) => p,
                Err(e) => {
                    self.status = e;
                    return;
                }
            }
        } else {
            match setup::state(conf) {
                SetupState::Done => {
                    self.status = "already set up: nothing to do".into();
                    return;
                }
                SetupState::Unsupported(why) => {
                    self.status = why;
                    return;
                }
                SetupState::Needed(_) => match setup::plan(&main, &dir) {
                    Ok(p) => p,
                    Err(e) => {
                        self.status = e;
                        return;
                    }
                },
            }
        };
        let items = self.setup_items(revert, &plan);
        self.wizard = Some(Wizard::Setup(SetupWizard { revert, plan, sha: sha256_hex(main.as_bytes()), items, show_diff: false }));
        self.mode = Mode::Wizard;
    }

    /// Which subnets a setup or eject touches, for the plain-words summary.
    fn setup_items(&self, revert: bool, plan: &SetupPlan) -> Vec<SetupItem> {
        let Some(conf) = self.model.conf.as_ref() else { return Vec::new() };
        conf.subnets
            .iter()
            .filter_map(|s| {
                let file = if revert {
                    s.reservations_include.clone()?
                } else {
                    plan.files.iter().map(|(p, _)| p).find(|p| p.file_name().is_some_and(|n| n.to_string_lossy() == format!("reservations-{}.json", s.id)))?.clone()
                };
                Some(SetupItem { label: self.cfg.label(s.id), count: s.reservations.len(), file })
            })
            .collect()
    }

    fn close_wizard(&mut self) {
        self.wizard = None;
        self.mode = Mode::Normal;
    }

    pub(crate) fn key_wizard(&mut self, key: KeyEvent) {
        match self.wizard.take() {
            Some(Wizard::Job(w)) => self.key_job(key, w),
            Some(Wizard::Setup(w)) => self.key_setup(key, w),
            None => self.mode = Mode::Normal,
        }
    }

    fn key_setup(&mut self, key: KeyEvent, w: SetupWizard) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('n') => self.close_wizard(),
            KeyCode::Char('d') => {
                let mut w = w;
                w.show_diff = !w.show_diff;
                self.wizard = Some(Wizard::Setup(w));
            }
            KeyCode::Char('y') => {
                let result = if w.revert { self.backend.setup_revert(&w.sha) } else { self.backend.setup_apply(&w.sha) };
                self.status = match (result, w.revert) {
                    (Ok(()), false) => "set up: the reservations now live in files vbsd-devices owns".into(),
                    (Ok(()), true) => "ejected: your Kea config is plain again; you can uninstall vbsd-devices".into(),
                    (Err(e), false) => format!("the setup did not work, nothing was changed: {e}"),
                    (Err(e), true) => format!("the eject did not work, nothing was changed: {e}"),
                };
                self.close_wizard();
                self.reload = true;
            }
            _ => self.wizard = Some(Wizard::Setup(w)),
        }
    }

    fn key_job(&mut self, key: KeyEvent, mut w: JobWizard) {
        if key.code == KeyCode::Esc || (w.step == Step::Preview && key.code == KeyCode::Char('n')) {
            self.close_wizard();
            return;
        }
        if w.step == Step::Preview {
            if key.code == KeyCode::Char('y') {
                self.apply_job(&w);
            } else {
                self.wizard = Some(Wizard::Job(w));
            }
            return;
        }
        match key.code {
            KeyCode::Enter => self.advance(&mut w),
            KeyCode::Tab if w.step == Step::Mac && !w.candidates.is_empty() => {
                w.pick = (w.pick + usize::from(!w.mac.text().is_empty())) % w.candidates.len();
                if let Some(m) = w.candidates.get(w.pick) {
                    w.mac = TextField::new(&m.to_string());
                }
                w.error = None;
            }
            _ => {
                if let Some(f) = w.field() {
                    f.key(key);
                }
                w.error = None;
            }
        }
        self.wizard = Some(Wizard::Job(w));
    }

    fn advance(&mut self, w: &mut JobWizard) {
        w.error = None;
        match w.step {
            Step::Name => {
                let name = w.name.text().trim();
                if !name.is_empty() {
                    if let Err(e) = crate::net::name_from_input(name) {
                        w.error = Some(e);
                        return;
                    }
                }
                w.step = if w.kind == Kind::Add { Step::Mac } else { Step::Ip };
            }
            Step::Mac => match w.mac.text().trim().parse::<Mac>() {
                Ok(m) => {
                    w.mac = TextField::new(&m.to_string());
                    w.step = Step::Ip;
                }
                Err(e) => w.error = Some(e),
            },
            Step::Ip => match w.ip.text().trim().parse::<Ipv4Addr>() {
                Ok(_) => w.step = Step::Description,
                Err(_) => w.error = Some(format!("{:?} is not an IPv4 address like 192.0.2.20", w.ip.text().trim())),
            },
            Step::Description => {
                let d = w.description.text().trim();
                if d.chars().count() > MAX_DESCRIPTION || d.chars().any(char::is_control) {
                    w.error = Some(format!("a description is at most {MAX_DESCRIPTION} characters, on one line"));
                    return;
                }
                match self.build_plan(w) {
                    Ok(p) => {
                        w.plan = Some(p);
                        w.step = Step::Preview;
                    }
                    Err(e) => w.error = Some(e),
                }
            }
            Step::Preview => {}
        }
    }

    fn apply_job(&mut self, w: &JobWizard) {
        let Some(plan) = w.plan.clone() else {
            self.close_wizard();
            return;
        };
        let outcome = job::run(&plan, &*self.backend, &*self.names);
        self.status = outcome_text(w, &plan, &outcome);
        self.close_wizard();
        self.reload = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Mode;
    use crate::kea_conf::{parse, Subnet};
    use crate::testutil::{inline_app, managed_app, managed_app_without_names, press, screen_text};
    use std::io;
    use std::path::Path;

    fn subnet(text: &str) -> Subnet {
        let full = format!(r#"{{ "Dhcp4": {{ "subnet4": [ {text} ] }} }}"#);
        parse(&full, &|_: &Path| Err(io::Error::new(io::ErrorKind::NotFound, "x"))).unwrap().subnets.remove(0)
    }

    fn ip(s: &str) -> std::net::Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn suggest_ip_skips_pool_router_taken_network_and_broadcast() {
        let s = subnet(
            r#"{ "id": 1, "subnet": "192.0.2.0/28", "pools": [ { "pool": "192.0.2.8 - 192.0.2.14" } ],
                 "option-data": [ { "name": "routers", "data": "192.0.2.1" } ] }"#,
        );
        assert_eq!(suggest_ip(&s, &[]), Some(ip("192.0.2.2")), ".0 is the network and .1 the router");
        assert_eq!(suggest_ip(&s, &[ip("192.0.2.2"), ip("192.0.2.3")]), Some(ip("192.0.2.4")));
        let all: Vec<_> = (2..8).map(|n| ip(&format!("192.0.2.{n}"))).collect();
        assert_eq!(suggest_ip(&s, &all), None, "the pool and the broadcast address are never suggested");
    }

    #[test]
    fn add_wizard_walks_name_mac_ip_preview_and_applies_on_y() {
        let mut f = managed_app("add");
        press(&mut f.app, "a");
        assert!(matches!(f.app.mode, Mode::Wizard));
        press(&mut f.app, "tv<Enter>aa:bb:cc:00:00:55<Enter>");
        assert!(screen_text(&f.app).contains("192.0.2.2"), "the suggested free address is offered:\n{}", screen_text(&f.app));
        press(&mut f.app, "<Enter>");
        assert!(screen_text(&f.app).contains("Description"), "{}", screen_text(&f.app));
        press(&mut f.app, "<Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("Kea  + reservation tv aa:bb:cc:00:00:55 -> 192.0.2.2") && s.contains("DNS  + tv.lan -> 192.0.2.2"), "{s}");
        assert!(f.kea.calls().is_empty(), "nothing is applied before y");
        press(&mut f.app, "y");
        assert!(matches!(f.app.mode, Mode::Normal));
        let text = f.kea.current();
        assert!(text.contains("aa:bb:cc:00:00:55") && text.contains("\"hostname\": \"tv\""), "{text}");
        assert!(f.names.entries().iter().any(|e| e.name == "tv.lan"));
        assert!(f.app.status.contains("tv") && f.app.status.contains("added"), "{}", f.app.status);
        assert!(f.app.take_reload(), "the list is read again after a change");
    }

    #[test]
    fn bad_name_and_bad_mac_are_refused_in_place_with_a_sentence() {
        let mut f = managed_app("bad");
        press(&mut f.app, "aMy TV<Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("no spaces"), "{s}");
        press(&mut f.app, "<C-u>tv<Enter>zz<Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("not a MAC address"), "{s}");
        press(&mut f.app, "<C-u>aa:bb:cc:00:00:20<Enter>");
        assert!(screen_text(&f.app).contains("IP address"), "a good MAC moves on");
        press(&mut f.app, "<C-u>192.0.2.20<Enter><Enter>");
        assert!(screen_text(&f.app).contains("already reserved"), "{}", screen_text(&f.app));
        assert!(f.kea.calls().is_empty());
    }

    #[test]
    fn tab_at_the_mac_step_picks_a_device_that_is_on_the_network() {
        let mut f = managed_app("tabmac");
        press(&mut f.app, "atv<Enter><Tab>");
        assert!(screen_text(&f.app).contains("aa:bb:cc:00:00:07"), "{}", screen_text(&f.app));
        press(&mut f.app, "<Tab>");
        assert!(screen_text(&f.app).contains("aa:bb:cc:00:00:08"), "the next candidate: the lease");
    }

    #[test]
    fn pin_prefills_the_mac_and_suggests_a_name_from_the_lease_hostname() {
        let mut f = managed_app("pin");
        press(&mut f.app, "G");
        assert_eq!(f.app.selected().unwrap().name.as_deref(), Some("laptop"));
        press(&mut f.app, "p");
        let s = screen_text(&f.app);
        assert!(s.contains("Pin") && s.contains("laptop") && s.contains("aa:bb:cc:00:00:08"), "{s}");
        press(&mut f.app, "<Enter>");
        assert!(screen_text(&f.app).contains("192.0.2.150"), "the address it has now is offered");
        press(&mut f.app, "<Enter><Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("Kea  + reservation laptop") && s.contains("inside the dynamic pool"), "{s}");
        press(&mut f.app, "y");
        assert!(f.kea.current().contains("aa:bb:cc:00:00:08"));
    }

    #[test]
    fn pinning_or_changing_the_wrong_kind_of_row_says_why() {
        let mut f = managed_app("wrongrow");
        press(&mut f.app, "jp");
        assert!(f.app.status.contains("already"), "{}", f.app.status);
        press(&mut f.app, "gj");
        press(&mut f.app, "k");
        f.app.status.clear();
        press(&mut f.app, "e");
        assert!(f.app.status.contains("no reservation") || f.app.status.contains("not reserved"), "{}", f.app.status);
        assert!(matches!(f.app.mode, Mode::Normal));
    }

    #[test]
    fn change_and_remove_show_conflict_warnings_in_the_preview() {
        let mut f = managed_app("change");
        press(&mut f.app, "j");
        assert_eq!(f.app.selected().unwrap().name.as_deref(), Some("printer"));
        press(&mut f.app, "e<Enter><C-u>192.0.2.150<Enter><Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("Kea  ~ reservation aa:bb:cc:00:00:01 becomes printer") && s.contains("leased to aa:bb:cc:00:00:08"), "{s}");
        assert!(s.contains("DNS  ~ printer.lan -> 192.0.2.20 becomes printer.lan -> 192.0.2.150"), "{s}");
        press(&mut f.app, "<Esc>");
        press(&mut f.app, "d");
        let s = screen_text(&f.app);
        assert!(s.contains("Kea  - reservation aa:bb:cc:00:00:01") && s.contains("DNS  - printer.lan"), "{s}");
        press(&mut f.app, "y");
        assert!(!f.kea.current().contains("printer") && f.names.entries().is_empty());
        assert!(f.app.status.contains("removed"), "{}", f.app.status);
    }

    #[test]
    fn emptying_the_name_in_the_change_wizard_removes_the_name_and_its_dns_entry() {
        let mut f = managed_app("clearname");
        press(&mut f.app, "j");
        press(&mut f.app, "e<C-u><Enter><Enter><Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("DNS  - printer.lan"), "{s}");
        press(&mut f.app, "y");
        assert!(!f.kea.current().contains("printer"), "{}", f.kea.current());
        assert!(f.names.entries().is_empty(), "{:?}", f.names.entries());
    }

    #[test]
    fn set_comment_changes_only_the_comment_and_drops_an_empty_context() {
        let mut extra = serde_json::Map::new();
        set_comment(&mut extra, "Hall printer");
        assert_eq!(serde_json::Value::Object(extra.clone()), serde_json::json!({ "user-context": { "comment": "Hall printer" } }));
        extra.insert("user-context".into(), serde_json::json!({ "comment": "old", "owner": "x" }));
        set_comment(&mut extra, "new");
        assert_eq!(extra["user-context"], serde_json::json!({ "comment": "new", "owner": "x" }));
        set_comment(&mut extra, "");
        assert_eq!(extra["user-context"], serde_json::json!({ "owner": "x" }), "other keys stay");
        extra.insert("user-context".into(), serde_json::json!({ "comment": "only" }));
        set_comment(&mut extra, "");
        assert!(!extra.contains_key("user-context"), "nothing left, nothing written");
        extra.insert("subnet-id".into(), serde_json::json!(4));
        set_comment(&mut extra, "x");
        assert_eq!(extra["subnet-id"], 4, "other fields are untouched");
    }

    #[test]
    fn the_description_is_asked_last_shown_in_the_preview_and_written_as_the_comment() {
        let mut f = managed_app("desc-add");
        press(&mut f.app, "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter>");
        assert!(screen_text(&f.app).contains("Description"), "{}", screen_text(&f.app));
        press(&mut f.app, "Living room TV<Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("\"Living room TV\""), "{s}");
        press(&mut f.app, "y");
        let text = f.kea.current();
        assert!(text.contains("\"user-context\"") && text.contains("\"comment\": \"Living room TV\""), "{text}");
    }

    #[test]
    fn change_offers_the_current_description_and_an_emptied_one_removes_the_comment_but_keeps_other_keys() {
        let mut f = managed_app("desc-change");
        let with_comment = crate::reserve::render(&[crate::kea_conf::Reservation {
            mac: "aa:bb:cc:00:00:01".parse().unwrap(),
            ip: "192.0.2.20".parse().unwrap(),
            hostname: Some("printer".into()),
            extra: serde_json::json!({ "user-context": { "comment": "Hall printer", "owner": "me" } }).as_object().unwrap().clone(),
        }]);
        std::fs::write(&f.managed, with_comment).unwrap();
        let fresh = crate::testutil::reloaded(&f);
        f.app.replace_model(fresh);
        f.app.cursor = f.app.model.visible().iter().position(|d| d.mac.to_string() == "aa:bb:cc:00:00:01").unwrap();
        assert_eq!(f.app.selected().unwrap().description.as_deref(), Some("Hall printer"));
        press(&mut f.app, "e<Enter><Enter>");
        assert!(screen_text(&f.app).contains("> Hall printer_"), "{}", screen_text(&f.app));
        press(&mut f.app, "<C-u><Enter>y");
        let text = f.kea.current();
        assert!(!text.contains("Hall printer") && text.contains("\"owner\": \"me\""), "{text}");
    }

    #[test]
    fn a_description_that_is_too_long_is_refused_in_place() {
        let mut f = managed_app("desc-long");
        press(&mut f.app, "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter>");
        press(&mut f.app, &"x".repeat(121));
        press(&mut f.app, "<Enter>");
        assert!(screen_text(&f.app).contains("at most 120 characters") && matches!(f.app.mode, Mode::Wizard), "{}", screen_text(&f.app));
        assert!(f.kea.calls().is_empty());
    }

    #[test]
    fn esc_cancels_at_every_step_and_changes_nothing() {
        let mut f = managed_app("esc");
        for script in ["a<Esc>", "atv<Enter><Esc>", "atv<Enter>aa:bb:cc:00:00:55<Enter><Esc>", "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter><Esc>", "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter><Enter><Esc>", "jd<Esc>", "jdn"] {
            press(&mut f.app, script);
            assert!(matches!(f.app.mode, Mode::Normal), "{script}");
        }
        assert!(f.kea.calls().is_empty() && f.names.calls().is_empty());
    }

    #[test]
    fn a_failed_names_step_shows_the_rolled_back_message() {
        let mut f = managed_app("namesfail");
        let before = f.kea.current();
        f.names.fail_on("add");
        press(&mut f.app, "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter><Enter>y");
        assert!(f.app.status.contains("undone") && f.app.status.contains("told to fail"), "{}", f.app.status);
        assert_eq!(f.kea.current(), before, "Kea is back as it was");
        assert!(f.app.take_reload());
    }

    #[test]
    fn with_none_the_name_is_kept_as_the_hostname_and_no_dns_line_is_shown() {
        let mut f = managed_app_without_names("none");
        press(&mut f.app, "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter><Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("Kea  + reservation tv") && !s.contains("DNS  "), "no DNS preview line: {s}");
        assert!(s.contains("kept as the reservation's hostname"), "{s}");
        press(&mut f.app, "y");
        assert!(f.kea.current().contains("\"hostname\": \"tv\""));
        assert!(f.names.calls().is_empty());
    }

    #[test]
    fn a_stale_file_at_apply_time_gives_the_refused_message_and_reloads() {
        let mut f = managed_app("stale");
        press(&mut f.app, "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter><Enter>");
        let mut text = std::fs::read_to_string(&f.managed).unwrap();
        text.push('\n');
        std::fs::write(&f.managed, &text).unwrap();
        press(&mut f.app, "y");
        assert!(f.app.status.contains("changed"), "{}", f.app.status);
        assert_eq!(std::fs::read_to_string(&f.managed).unwrap(), text, "nothing was overwritten");
        assert!(f.app.take_reload());
    }

    #[test]
    fn a_subnet_that_is_not_set_up_says_to_run_the_setup_first() {
        let mut f = inline_app("notsetup");
        press(&mut f.app, "a");
        assert!(matches!(f.app.mode, Mode::Normal));
        assert!(f.app.status.contains("setup") && f.app.status.contains('S'), "{}", f.app.status);
    }

    #[test]
    fn the_setup_wizard_explains_in_plain_words_and_shows_the_exact_change_on_d() {
        let mut f = inline_app("setup");
        press(&mut f.app, "S");
        let s = screen_text(&f.app);
        assert!(s.contains("Set up vbsd-devices") && s.contains("subnet 1") && s.contains("1 reservation moves"), "{s}");
        assert!(s.contains("reservations-1.json") && s.contains("What will happen"), "{s}");
        assert!(s.contains("Comments inside") && s.contains("backup"), "it says what is lost and that a backup is kept:\n{s}");
        assert!(s.contains("y  apply") && s.contains("d  show the exact change") && s.contains("Esc  cancel"), "{s}");
        assert!(!s.contains("hw-address") && !s.contains("<?include"), "the raw change is hidden until asked for:\n{s}");
        press(&mut f.app, "d");
        let s = screen_text(&f.app);
        assert!(s.contains("<?include") && s.contains("hw-address"), "d shows the exact change:\n{s}");
        press(&mut f.app, "d");
        assert!(!screen_text(&f.app).contains("hw-address"), "d again hides it");
        assert!(f.kea.calls().is_empty());
        press(&mut f.app, "y");
        let calls = f.kea.calls();
        let main = std::fs::read(&f.conf).unwrap();
        assert_eq!(calls, vec![format!("setup-apply {}", crate::change::sha256_hex(&main))], "the sha of the config the preview was made from");
        assert!(f.app.status.contains("set up"), "{}", f.app.status);
        assert!(f.app.take_reload());
    }

    #[test]
    fn the_setup_wizard_refuses_when_there_is_nothing_to_do() {
        let mut f = managed_app("setupdone");
        press(&mut f.app, "S");
        assert!(matches!(f.app.mode, Mode::Normal));
        assert!(f.app.status.contains("already"), "{}", f.app.status);
    }

    #[test]
    fn the_eject_wizard_shows_the_diff_and_applies_through_the_helper_on_y() {
        let mut f = managed_app("eject");
        press(&mut f.app, "E");
        let s = screen_text(&f.app);
        assert!(s.contains("Eject") && s.contains("nothing else in your config refers to vbsd-devices"), "{s}");
        assert!(s.contains("subnet 1") && s.contains("1 reservation moves back"), "{s}");
        press(&mut f.app, "d");
        assert!(screen_text(&f.app).contains("<?include"), "d shows the include line going away");
        press(&mut f.app, "d");
        press(&mut f.app, "y");
        let main = std::fs::read(&f.conf).unwrap();
        assert_eq!(f.kea.calls(), vec![format!("setup-revert {}", crate::change::sha256_hex(&main))]);
        assert!(f.app.status.contains("ejected") || f.app.status.contains("uninstall"), "{}", f.app.status);
    }

    /// Make the app's model the one the router would send over ssh, then delete the local copies of
    /// the Kea files: whatever the wizards need must come from the model.
    fn as_if_over_ssh(f: &mut crate::testutil::Fakes, remove_managed: bool) {
        use crate::kea_blocks::{render, KeaFile};
        use crate::model::{load_with, RemoteSource};
        use crate::testutil::FakeExec;
        use crate::transport::SshHelper;
        let mut files = vec![KeaFile { path: f.conf.display().to_string(), text: std::fs::read_to_string(&f.conf).unwrap() }];
        if let Ok(t) = std::fs::read_to_string(&f.managed) {
            files.push(KeaFile { path: f.managed.display().to_string(), text: t });
        }
        let h = SshHelper::new(FakeExec::default(), "router.example", "devadmin").unwrap();
        h.exec.answer("show-kea-conf", 0, &render(&files), "");
        h.exec.answer("leases", 0, "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n", "");
        f.app.cfg.kea_conf = f.dir.join("not-on-this-machine.conf");
        f.app.model = load_with(&f.app.cfg, &RemoteSource { ssh: &h }, 1_000_000);
        assert!(f.app.model.conf_error.is_none(), "{:?}", f.app.model.conf_error);
        std::fs::remove_file(&f.conf).unwrap();
        if remove_managed {
            std::fs::remove_file(&f.managed).unwrap();
        }
    }

    #[test]
    fn a_reservation_is_planned_from_the_files_the_router_sent_not_from_local_ones() {
        let mut f = managed_app("over-ssh-add");
        as_if_over_ssh(&mut f, true);
        press(&mut f.app, "atv<Enter>aa:bb:cc:00:00:55<Enter><Enter><Enter>");
        let s = screen_text(&f.app);
        assert!(s.contains("Kea  + reservation tv aa:bb:cc:00:00:55 -> 192.0.2.2"), "{s}");
        assert!(f.kea.calls().is_empty());
    }

    #[test]
    fn the_setup_and_eject_are_planned_from_the_config_the_router_sent() {
        let mut f = inline_app("over-ssh-setup");
        as_if_over_ssh(&mut f, false);
        press(&mut f.app, "S");
        assert!(matches!(f.app.mode, Mode::Wizard), "{}", f.app.status);
        let s = screen_text(&f.app);
        assert!(s.contains("reservations-1.json"), "{s}");
        press(&mut f.app, "<Esc>");
        press(&mut f.app, "E");
        assert!(f.app.status.contains("nothing to eject"), "the router's config has no include: {}", f.app.status);
    }

    #[test]
    fn eject_with_nothing_to_eject_says_so() {
        let mut f = inline_app("ejectnone");
        press(&mut f.app, "E");
        assert!(matches!(f.app.mode, Mode::Normal));
        assert!(f.app.status.contains("nothing"), "{}", f.app.status);
    }

    #[test]
    fn a_failed_setup_shows_the_helpers_words() {
        let mut f = inline_app("setupfail");
        f.kea.fail_setup();
        press(&mut f.app, "Sy");
        assert!(f.app.status.contains("refused"), "{}", f.app.status);
    }

    #[test]
    fn read_only_apps_start_no_wizard() {
        let (cfg, model) = crate::testutil::sample_parts("ro-wizard");
        let mut app = crate::app::App::new(model, cfg, false);
        press(&mut app, "aSE");
        assert!(matches!(app.mode, Mode::Normal));
        assert!(app.status.contains("read-only"), "{}", app.status);
    }
}
