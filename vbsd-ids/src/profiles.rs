//! What the Profiles screen shows and the steps of adding a profile. Pure: no I/O.

use crate::cards::is_vlan;
use crate::networks::Net;
use crate::nics::{Detected, Kind};
use crate::profile::{self, MemFacts, Profile};

/// The stock instance (the one the machine already runs, managed on the cards screen).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stock {
    pub running: bool,
    pub cards: Vec<String>,
    pub rss_kib: Option<u64>,
}

/// What the machine says.
#[derive(Debug, Clone)]
pub struct Input {
    pub profiles: Vec<Profile>,
    pub stock: Stock,
    /// The resident size (KiB) of every running Suricata process.
    pub rss_all: Vec<u64>,
    pub mem: MemFacts,
    pub detected: Vec<Detected>,
}

#[derive(Debug, Clone)]
pub struct View {
    pub input: Input,
    /// 0 is the stock instance, then the profiles in name order.
    pub selected: usize,
}

impl View {
    #[must_use]
    pub fn new(mut input: Input) -> View {
        input.profiles.sort_by(|a, b| a.name.cmp(&b.name));
        View { input, selected: 0 }
    }

    #[must_use]
    #[allow(clippy::len_without_is_empty)] // never empty: the stock row is always there
    pub fn len(&self) -> usize {
        1 + self.input.profiles.len()
    }

    pub fn move_by(&mut self, delta: isize) {
        self.selected = self.selected.saturating_add_signed(delta).min(self.len() - 1);
    }

    /// The highlighted profile; None on the stock row.
    #[must_use]
    pub fn current(&self) -> Option<&Profile> {
        self.selected.checked_sub(1).and_then(|i| self.input.profiles.get(i))
    }

    #[must_use]
    pub fn available(&self) -> u64 {
        profile::available(&self.input.mem)
    }

    /// The warning before one more instance is started (None when it fits).
    #[must_use]
    pub fn memory_warning(&self) -> Option<String> {
        let (need, measured) = profile::need(&self.input.rss_all);
        profile::memory_warning(need, measured, self.available(), self.input.mem.swap_used)
    }

    /// Cards already watched by the stock instance or by a profile other than `except`.
    #[must_use]
    pub fn taken(&self, except: Option<&str>) -> Vec<(String, Vec<String>)> {
        let mut v = vec![("the stock instance".to_string(), self.input.stock.cards.clone())];
        for p in self.input.profiles.iter().filter(|p| Some(p.name.as_str()) != except) {
            v.push((format!("the profile {}", p.name), p.cards.clone()));
        }
        v
    }
}

/// One card the new profile may watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub name: String,
    pub what: String,
    pub want: bool,
    /// Why it cannot be chosen (a trunk, or already watched).
    pub blocked: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Wizard {
    pub name: String,
    pub rows: Vec<Choice>,
    pub selected: usize,
}

impl Wizard {
    #[must_use]
    pub fn new(name: &str, view: &View) -> Wizard {
        let taken = view.taken(None);
        let names: Vec<&str> = view.input.detected.iter().map(|d| d.name.as_str()).collect();
        let rows = view
            .input
            .detected
            .iter()
            .filter(|d| d.kind == Kind::Physical || is_vlan(&d.name))
            .map(|d| {
                let trunk = d.kind == Kind::Physical && names.iter().any(|n| n.strip_prefix(d.name.as_str()).is_some_and(|r| r.starts_with('.') && is_vlan(n)));
                let blocked = if trunk {
                    Some("a trunk carries other networks' traffic: use its VLAN cards".to_string())
                } else {
                    taken.iter().find(|(_, c)| c.contains(&d.name)).map(|(who, _)| format!("already watched by {who}"))
                };
                let what = d.hardware.clone().unwrap_or_else(|| if is_vlan(&d.name) { "VLAN".into() } else { "virtual interface".into() });
                Choice { name: d.name.clone(), what, want: false, blocked }
            })
            .collect();
        Wizard { name: name.to_string(), rows, selected: 0 }
    }

    pub fn move_by(&mut self, delta: isize) {
        let n = self.rows.len();
        if n > 0 {
            self.selected = self.selected.saturating_add_signed(delta).min(n - 1);
        }
    }

    /// # Errors
    /// A sentence: the card cannot be chosen.
    pub fn toggle(&mut self) -> Result<(), String> {
        let Some(r) = self.rows.get_mut(self.selected) else { return Ok(()) };
        if let (false, Some(why)) = (r.want, &r.blocked) {
            return Err(format!("{} cannot be chosen: {why}", r.name));
        }
        r.want = !r.want;
        Ok(())
    }

    #[must_use]
    pub fn cards(&self) -> Vec<String> {
        self.rows.iter().filter(|r| r.want).map(|r| r.name.clone()).collect()
    }

    /// The networks of the chosen cards: what the profile calls home.
    #[must_use]
    pub fn home(&self, nets: &[Net]) -> Vec<String> {
        let want = self.cards();
        nets.iter().filter(|n| want.contains(&n.card)).map(|n| n.cidr.clone()).collect()
    }
}

/// A name typed so far is acceptable to finish with.
#[must_use]
pub fn name_problem(name: &str, existing: &[Profile]) -> Option<String> {
    if !profile::valid_name(name) {
        return Some("a name is a lowercase letter, then lowercase letters and digits, at most 16 (not default)".into());
    }
    if existing.iter().any(|p| p.name == name) {
        return Some(format!("there is already a profile {name}"));
    }
    if existing.len() >= profile::MAX_PROFILES {
        return Some(format!("there are already {} profiles", profile::MAX_PROFILES));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det(name: &str, kind: Kind) -> Detected {
        Detected { name: name.into(), kind, hardware: (kind == Kind::Physical).then(|| "Intel I350".to_string()), bus: None, mac: None, up: true, link: true, speed: None, addrs: vec![], default_route: false, dhcp: false }
    }

    fn input() -> Input {
        Input {
            profiles: vec![Profile { name: "iot".into(), cards: vec!["igb2.30".into()], home: vec!["198.51.100.0/24".into()], running: true, rss_kib: Some(600_000) }],
            stock: Stock { running: true, cards: vec!["igb0".into()], rss_kib: Some(610_000) },
            rss_all: vec![610_000, 600_000],
            mem: MemFacts { ram: 4096 * profile::MB, page: 4096, free_pages: 50_000, inactive_pages: 50_000, ..Default::default() },
            detected: vec![det("igb0", Kind::Physical), det("igb2", Kind::Physical), det("igb2.30", Kind::Virtual), det("igb2.40", Kind::Virtual), det("lo0", Kind::Virtual)],
        }
    }

    #[test]
    fn rows_are_the_stock_instance_then_the_profiles() {
        let mut v = View::new(input());
        assert_eq!(v.len(), 2);
        assert!(v.current().is_none());
        v.move_by(5);
        assert_eq!(v.current().unwrap().name, "iot");
    }

    #[test]
    fn the_wizard_blocks_a_trunk_and_cards_that_are_already_watched() {
        let v = View::new(input());
        let mut w = Wizard::new("guests", &v);
        let names: Vec<&str> = w.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["igb0", "igb2", "igb2.30", "igb2.40"], "loopback is not offered");
        assert!(w.rows[0].blocked.as_ref().unwrap().contains("the stock instance"));
        assert!(w.rows[1].blocked.as_ref().unwrap().contains("trunk"));
        assert!(w.rows[2].blocked.as_ref().unwrap().contains("the profile iot"));
        assert!(w.rows[3].blocked.is_none());
        w.selected = 1;
        assert!(w.toggle().unwrap_err().contains("trunk"));
        w.selected = 3;
        w.toggle().unwrap();
        assert_eq!(w.cards(), ["igb2.40"]);
        w.toggle().unwrap();
        assert!(w.cards().is_empty());
    }

    #[test]
    fn a_profiles_home_is_the_networks_of_its_cards() {
        let v = View::new(input());
        let mut w = Wizard::new("guests", &v);
        w.selected = 3;
        w.toggle().unwrap();
        let nets = vec![Net { card: "igb2.40".into(), cidr: "203.0.113.0/24".into() }, Net { card: "igb0".into(), cidr: "192.0.2.0/24".into() }];
        assert_eq!(w.home(&nets), ["203.0.113.0/24"]);
        assert!(w.home(&[]).is_empty());
    }

    #[test]
    fn names_are_checked_as_typed() {
        let v = View::new(input());
        assert!(name_problem("guests", &v.input.profiles).is_none());
        assert!(name_problem("iot", &v.input.profiles).unwrap().contains("already"));
        assert!(name_problem("Bad-name", &v.input.profiles).unwrap().contains("lowercase"));
    }

    #[test]
    fn the_memory_warning_uses_the_largest_running_instance() {
        let v = View::new(input());
        // available: (100000 pages * 4096 = 390 MB) - 409 MB margin -> 0
        let w = v.memory_warning().unwrap();
        assert!(w.contains("needs about 595 MB") && w.contains("largest running"), "{w}");
        let mut roomy = input();
        roomy.mem.free_pages = 1_000_000;
        assert!(View::new(roomy).memory_warning().is_none());
    }
}
