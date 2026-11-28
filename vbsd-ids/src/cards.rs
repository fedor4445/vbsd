//! The Cards screen's data: the machine's network cards, which of them Suricata captures on, and the
//! list the person is putting together. Pure: reading the machine and writing the change happen
//! elsewhere (`local.rs`, `capture_admin.rs`).
//!
//! Rules that are decided here:
//! * a **trunk** (a card that carries VLANs) is never offered for capture: its traffic is every VLAN's
//!   traffic, so capturing it costs routed throughput and shows each packet twice when its VLAN cards are
//!   watched as well. A trunk that is already watched can be switched off, not on;
//! * a card named in the list but not on this machine can only be removed;
//! * at least one card must stay.

use crate::capture::Place;
use crate::nics::{Detected, Kind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub hardware: String,
    pub link: String,
    pub role: &'static str,
    /// The card carries VLANs (cards named `NAME.nn` exist).
    pub trunk: bool,
    /// Named in the list but not found on this machine.
    pub missing: bool,
    /// Watched now (what the files say).
    pub was: bool,
    /// Watched after the change being put together.
    pub want: bool,
}

/// What the screen needs from the machine.
#[derive(Debug, Clone)]
pub struct Input {
    pub place: Result<(Place, Vec<String>), String>,
    pub detected: Vec<Detected>,
    /// Is Suricata running right now? `None` when that could not be told.
    pub running: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct CardsView {
    pub place: Result<Place, String>,
    pub rows: Vec<Row>,
    pub selected: usize,
    pub running: Option<bool>,
}

pub fn is_vlan(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(p, n)| !p.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

impl CardsView {
    #[must_use]
    pub fn new(input: &Input) -> CardsView {
        let (place, watched) = match &input.place {
            Ok((p, w)) => (Ok(p.clone()), w.clone()),
            Err(e) => (Err(e.clone()), Vec::new()),
        };
        let proposals = crate::nics::propose(&input.detected);
        let role = |name: &str| match proposals.iter().find(|p| p.name == name).map(|p| p.role) {
            Some(crate::nics::Role::Wan) => "WAN",
            Some(crate::nics::Role::Lan) => "LAN",
            _ => "",
        };
        let names: Vec<&str> = input.detected.iter().map(|d| d.name.as_str()).collect();
        let trunk = |name: &str| names.iter().any(|n| n.strip_prefix(name).is_some_and(|rest| rest.starts_with('.') && is_vlan(n)));
        let mut rows: Vec<Row> = input
            .detected
            .iter()
            .filter(|d| d.kind == Kind::Physical || is_vlan(&d.name) || watched.contains(&d.name))
            .map(|d| Row {
                name: d.name.clone(),
                hardware: d.hardware.clone().unwrap_or_else(|| match (d.kind, is_vlan(&d.name)) {
                    (_, true) => "VLAN".to_string(),
                    (Kind::Physical, false) => "network card".to_string(),
                    (Kind::Virtual, false) => "virtual interface".to_string(),
                }),
                link: if d.link { d.speed.clone().unwrap_or_else(|| "link up".to_string()) } else { "no cable".to_string() },
                role: role(&d.name),
                trunk: d.kind == Kind::Physical && trunk(&d.name),
                missing: false,
                was: watched.contains(&d.name),
                want: watched.contains(&d.name),
            })
            .collect();
        for w in &watched {
            if !rows.iter().any(|r| &r.name == w) {
                rows.push(Row { name: w.clone(), hardware: "not on this machine".into(), link: String::new(), role: "", trunk: false, missing: true, was: true, want: true });
            }
        }
        CardsView { place, rows, selected: 0, running: input.running }
    }

    pub fn move_by(&mut self, delta: isize) {
        let n = self.rows.len();
        if n > 0 {
            self.selected = self.selected.saturating_add_signed(delta).min(n - 1);
        }
    }

    /// Switch the highlighted card. `Err` is the reason it cannot be switched.
    ///
    /// # Errors
    /// A sentence: a trunk is never switched on, and the last card cannot be switched off.
    pub fn toggle(&mut self) -> Result<(), String> {
        let wanted = self.rows.iter().filter(|r| r.want).count();
        let Some(r) = self.rows.get_mut(self.selected) else { return Ok(()) };
        if r.want {
            if wanted == 1 {
                return Err("at least one card must stay: with none, Suricata would watch nothing".into());
            }
            r.want = false;
        } else if r.trunk {
            return Err(format!("{} carries VLANs: capture its VLAN cards instead (a trunk carries every network's traffic, which costs routed throughput and shows packets twice)", r.name));
        } else if r.missing {
            return Err(format!("{} is not on this machine", r.name));
        } else {
            r.want = true;
        }
        Ok(())
    }

    #[must_use]
    pub fn changed(&self) -> bool {
        self.rows.iter().any(|r| r.was != r.want)
    }

    /// The cards the list should hold after the change, in screen order.
    #[must_use]
    pub fn wanted(&self) -> Vec<String> {
        self.rows.iter().filter(|r| r.want).map(|r| r.name.clone()).collect()
    }

    /// `+igb3 -igb2.40` for the confirm text.
    #[must_use]
    pub fn diff(&self) -> String {
        let mut parts: Vec<String> = self.rows.iter().filter(|r| r.want && !r.was).map(|r| format!("+{}", r.name)).collect();
        parts.extend(self.rows.iter().filter(|r| !r.want && r.was).map(|r| format!("-{}", r.name)));
        parts.join(" ")
    }

    /// Plain-words warnings about the list as it would be.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        for r in self.rows.iter().filter(|r| r.want) {
            if r.missing {
                w.push(format!("{} is in the list but not on this machine: Suricata cannot capture on it.", r.name));
            }
            if r.trunk {
                w.push(format!("{} carries VLANs: its traffic is every VLAN's traffic.", r.name));
            }
            if !r.missing && r.link == "no cable" && !is_vlan(&r.name) {
                w.push(format!("{} has no cable plugged in right now.", r.name));
            }
        }
        for r in self.rows.iter().filter(|r| r.want && is_vlan(&r.name)) {
            let parent = r.name.rsplit_once('.').map_or("", |(p, _)| p);
            if self.rows.iter().any(|p| p.want && p.name == parent) {
                w.push(format!("{} and its VLAN {} are both watched: every packet of {} would be seen twice.", parent, r.name, r.name));
            }
        }
        w
    }

    /// Where the list is kept, in words.
    #[must_use]
    pub fn place_text(&self) -> String {
        match &self.place {
            Ok(Place::Rc) => "suricata_interface in /etc/rc.conf (the start script gives each word to Suricata as --pcap=CARD)".to_string(),
            Ok(Place::Yaml(s)) => format!("the {s}: section of suricata.yaml"),
            Err(e) => format!("not known: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(name: &str, kind: Kind, link: bool) -> Detected {
        Detected {
            name: name.into(),
            kind,
            hardware: (kind == Kind::Physical).then(|| "Intel I350".to_string()),
            bus: None,
            mac: None,
            up: true,
            link,
            speed: link.then(|| "1 Gb/s".to_string()),
            addrs: vec![],
            default_route: false,
            dhcp: false,
        }
    }

    fn input(watched: &[&str]) -> Input {
        Input {
            place: Ok((Place::Rc, watched.iter().map(|s| (*s).to_string()).collect())),
            detected: vec![
                card("igb0", Kind::Physical, true),
                card("igb2", Kind::Physical, true),
                card("igb2.10", Kind::Virtual, true),
                card("igb2.40", Kind::Virtual, true),
                card("igb3", Kind::Physical, false),
                card("lo0", Kind::Virtual, true),
                card("wg0", Kind::Virtual, true),
            ],
            running: Some(true),
        }
    }

    fn row<'a>(v: &'a CardsView, n: &str) -> &'a Row {
        v.rows.iter().find(|r| r.name == n).unwrap()
    }

    #[test]
    fn cards_and_vlans_are_rows_and_tunnels_and_loopback_are_not() {
        let v = CardsView::new(&input(&["igb0"]));
        let names: Vec<&str> = v.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["igb0", "igb2", "igb2.10", "igb2.40", "igb3"]);
        assert!(row(&v, "igb0").was && !row(&v, "igb2.10").was);
        assert!(row(&v, "igb2").trunk && !row(&v, "igb0").trunk && !row(&v, "igb2.10").trunk);
    }

    #[test]
    fn a_trunk_cannot_be_switched_on_but_a_watched_trunk_can_be_switched_off() {
        let mut v = CardsView::new(&input(&["igb0", "igb2"]));
        v.selected = 1;
        assert!(row(&v, "igb2").want);
        v.toggle().unwrap();
        assert!(!row(&v, "igb2").want);
        let e = v.toggle().unwrap_err();
        assert!(e.contains("carries VLANs") && e.contains("capture its VLAN cards instead"), "{e}");
        assert!(!row(&v, "igb2").want);
    }

    #[test]
    fn the_last_card_cannot_be_switched_off() {
        let mut v = CardsView::new(&input(&["igb0"]));
        let e = v.toggle().unwrap_err();
        assert!(e.contains("at least one card must stay"), "{e}");
        assert_eq!(v.wanted(), ["igb0"]);
    }

    #[test]
    fn switching_cards_builds_the_list_and_the_diff() {
        let mut v = CardsView::new(&input(&["igb0"]));
        assert!(!v.changed() && v.diff().is_empty());
        v.selected = 2; // igb2.10
        v.toggle().unwrap();
        v.selected = 3; // igb2.40
        v.toggle().unwrap();
        v.selected = 0;
        v.toggle().unwrap(); // igb0 off
        assert!(v.changed());
        assert_eq!(v.wanted(), ["igb2.10", "igb2.40"]);
        assert_eq!(v.diff(), "+igb2.10 +igb2.40 -igb0");
        v.selected = 0;
        v.toggle().unwrap(); // back on
        v.selected = 2;
        v.toggle().unwrap();
        v.selected = 3;
        v.toggle().unwrap();
        assert!(!v.changed(), "putting everything back is no change");
    }

    #[test]
    fn a_watched_virtual_interface_is_listed_as_present_and_an_unwatched_one_is_not_offered() {
        let mut i = input(&["igb0", "epair0a"]);
        i.detected.push(card("epair0a", Kind::Virtual, true));
        let v = CardsView::new(&i);
        let r = row(&v, "epair0a");
        assert!(!r.missing && r.want && r.hardware == "virtual interface", "{r:?}");
        assert!(v.rows.iter().all(|r| r.name != "wg0" && r.name != "lo0"), "tunnels and loopback stay out unless watched");
    }

    #[test]
    fn a_card_in_the_list_that_is_not_on_the_machine_is_a_row_that_can_only_be_removed() {
        let mut v = CardsView::new(&input(&["igb0", "igb9"]));
        let r = row(&v, "igb9");
        assert!(r.missing && r.want && r.hardware == "not on this machine");
        assert!(v.warnings().iter().any(|w| w.contains("igb9 is in the list but not on this machine")));
        v.selected = v.rows.iter().position(|r| r.name == "igb9").unwrap();
        v.toggle().unwrap();
        assert!(v.toggle().unwrap_err().contains("not on this machine"));
        assert_eq!(v.wanted(), ["igb0"]);
    }

    #[test]
    fn warnings_name_a_trunk_an_unplugged_card_and_a_card_with_its_own_vlan() {
        let mut v = CardsView::new(&input(&["igb0", "igb2", "igb2.40", "igb3"]));
        let w = v.warnings().join("\n");
        assert!(w.contains("igb2 carries VLANs"), "{w}");
        assert!(w.contains("igb3 has no cable"), "{w}");
        assert!(w.contains("igb2 and its VLAN igb2.40 are both watched"), "{w}");
        v.selected = 1;
        v.toggle().unwrap();
        v.selected = 4;
        v.toggle().unwrap();
        assert!(v.warnings().is_empty(), "{:?}", v.warnings());
    }

    #[test]
    fn an_unknown_place_is_shown_with_its_reason_and_the_rows_are_still_listed() {
        let mut i = input(&[]);
        i.place = Err("no capture cards are named anywhere".into());
        let v = CardsView::new(&i);
        assert!(v.place_text().contains("not known: no capture cards"));
        assert_eq!(v.rows.len(), 5);
        assert!(v.rows.iter().all(|r| !r.was));
    }

    #[test]
    fn the_place_is_said_in_words() {
        let mut i = input(&["igb0"]);
        assert!(CardsView::new(&i).place_text().contains("suricata_interface in /etc/rc.conf"));
        i.place = Ok((Place::Yaml("pcap"), vec!["igb0".into()]));
        assert!(CardsView::new(&i).place_text().contains("the pcap: section of suricata.yaml"));
    }

    #[test]
    fn moving_stays_inside_the_list() {
        let mut v = CardsView::new(&input(&["igb0"]));
        v.move_by(-1);
        assert_eq!(v.selected, 0);
        v.move_by(99);
        assert_eq!(v.selected, 4);
    }
}
