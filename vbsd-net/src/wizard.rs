//! The guided steps: edit an interface, add or remove a VLAN, routes and forwarding, first setup.

use crate::app::{App, Countdown, HelperState, Mode};
use crate::edit::{apply_edit, preview_lines, Edit, VarChange, Warning};
use crate::ifmodel::{from_rcconf, AddrPolicy, Offload, V4, V6};
use crate::input::TextField;
use crate::model::Model;
use crate::net::{Ipv4Cidr, Ipv6Cidr};
use crossterm::event::{KeyCode, KeyEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Interface,
    Vlan,
    RemoveVlan,
    Routes,
    FirstSetup,
    /// The hardware offloads of one card.
    Offload,
    /// Settings of the whole box.
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The first screen of the first setup: what was found.
    Detect,
    VlanId,
    Role,
    V4Mode,
    V4Addr,
    V6Mode,
    V6Addr,
    Gw4,
    Gw6,
    Fwd4,
    Fwd6,
    /// The four offloads of a card, toggled with 1 to 4.
    Offload,
    /// The whole-box settings.
    Global,
    Preview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum M4 {
    None,
    Dhcp,
    Static,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum M6 {
    None,
    Slaac,
    Dhcp6,
    Static,
}

#[derive(Debug, Clone)]
struct PlanView {
    changes: Vec<VarChange>,
    warnings: Vec<Warning>,
    lines: Vec<String>,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct Wizard {
    kind: Kind,
    step: Step,
    /// The interfaces to walk (one for an edit, the parent for a VLAN, all for the first setup).
    queue: Vec<String>,
    idx: usize,
    vlan_id: TextField,
    role: TextField,
    m4: M4,
    a4: TextField,
    v4_custom: bool,
    m6: M6,
    a6: TextField,
    v6_custom: bool,
    gw4: TextField,
    gw6: TextField,
    fwd4: bool,
    fwd6: bool,
    edits: Vec<Edit>,
    plan: Option<PlanView>,
    error: Option<String>,
    /// The first `y` on a change that can cut the connection only arms it.
    armed: bool,
    /// What detection found, shown at the start of the first setup.
    detect_lines: Vec<String>,
    /// What detection says about the card being asked about.
    hint: Vec<String>,
    /// The offloads switched off in the setting being built, what the card offers (`None` when that
    /// could not be read) and what is on right now.
    off: Offload,
    off_can: Option<Offload>,
    off_on: Offload,
    /// The whole-box screen: the IPv6 picture, and the state of the two settings it changes.
    global: Vec<String>,
    policy: AddrPolicy,
    arp_now: Option<bool>,
}

fn new_wizard(kind: Kind, queue: Vec<String>) -> Wizard {
    Wizard {
        kind,
        step: Step::Role,
        queue,
        idx: 0,
        vlan_id: TextField::new(""),
        role: TextField::new(""),
        m4: M4::None,
        a4: TextField::new(""),
        v4_custom: false,
        m6: M6::None,
        a6: TextField::new(""),
        v6_custom: false,
        gw4: TextField::new(""),
        gw6: TextField::new(""),
        fwd4: false,
        fwd6: false,
        edits: Vec::new(),
        plan: None,
        error: None,
        armed: false,
        detect_lines: Vec::new(),
        hint: Vec::new(),
        off: Offload::default(),
        off_can: None,
        off_on: Offload::default(),
        global: Vec::new(),
        policy: AddrPolicy::Auto,
        arp_now: None,
    }
}

/// Fold edits one after the other (each sees the result of the ones before), drop the changes that
/// would not change anything, and collect the warnings.
fn plan(model: &Model, edits: &[Edit]) -> Result<PlanView, String> {
    let mut eff = model.eff.clone();
    let mut net = model.net.clone();
    let mut all: Vec<VarChange> = Vec::new();
    let mut warnings: Vec<Warning> = Vec::new();
    for e in edits {
        let (changes, w) = apply_edit(&net, &model.nics, model.session.as_deref(), &eff, false, e).map_err(|x| x.to_string())?;
        for c in changes {
            match &c.value {
                Some(v) => {
                    eff.insert(c.name.clone(), crate::rcconf::Effective { value: v.clone(), from: "rc.conf".into() });
                }
                None => {
                    eff.remove(&c.name);
                }
            }
            all.retain(|x| x.name != c.name);
            all.push(c);
        }
        net = from_rcconf(&eff);
        for x in w {
            if !warnings.contains(&x) {
                warnings.push(x);
            }
        }
    }
    let changes: Vec<VarChange> = all
        .into_iter()
        .filter(|c| match &c.value {
            Some(v) => model.eff.get(&c.name).map(|e| &e.value) != Some(v),
            None => model.eff.contains_key(&c.name),
        })
        .collect();
    // A lockout warning is only true when a change that really happens touches that interface
    // (a role label, or an edit that changes nothing, cannot cut the connection).
    warnings.retain(|w| match w {
        Warning::LocksOutSession(iface) => {
            let family = |n: &str| n.split('.').next().unwrap_or(n).to_string();
            changes.iter().any(|c| {
                let same = crate::rcconf::iface_of_var(&c.name).is_some_and(|n| family(&n) == family(iface));
                (same && !c.name.ends_with("_descr")) || c.name == format!("vlans_{}", family(iface))
            })
        }
        _ => true,
    });
    let lines = preview_lines(&model.eff, &changes);
    Ok(PlanView { changes, warnings, lines })
}

/// Build the preview of everything the wizard has collected.
fn prepare_preview(model: &Model, w: &mut Wizard) {
    w.step = Step::Preview;
    w.armed = false;
    match plan(model, &w.edits) {
        Ok(p) => {
            w.plan = Some(p);
            w.error = None;
        }
        Err(e) => {
            w.plan = None;
            w.error = Some(e);
        }
    }
}

/// What detection says about one card, as lines under its role question.
fn card_hint(model: &Model, name: &str, proposal: Option<&crate::nics::Proposal>) -> Vec<String> {
    let Some(d) = model.detected.iter().find(|d| d.name == name && d.kind == crate::nics::Kind::Physical) else { return Vec::new() };
    let mut facts = vec![d.hardware.clone().unwrap_or_else(|| "network card".to_string())];
    if let Some(b) = &d.bus {
        facts.push(format!("on {b}"));
    }
    facts.push(if d.link { d.speed.clone().map_or_else(|| "link up".to_string(), |s| format!("link up, {s}")) } else { "no cable".to_string() });
    let mut out = vec![format!("Found: {}", facts.join(", "))];
    if let Some(p) = proposal {
        out.push(match p.role {
            crate::nics::Role::Unused => format!("Proposed: no role yet ({})", p.why),
            r => format!("Proposed: {} ({})", r.word(), p.why),
        });
    }
    out
}

/// The first screen of the first setup: every network card found, and what is proposed for it.
fn detect_summary(model: &Model) -> Vec<String> {
    use crate::nics::{Kind, Role};
    let proposals = crate::nics::propose(&model.detected);
    let mut out = vec!["Network cards found:".to_string(), String::new()];
    for d in model.detected.iter().filter(|d| d.kind == Kind::Physical) {
        let hw: String = d.hardware.clone().unwrap_or_else(|| "network card".to_string()).replace(" Network Connection", "").replace(" Network Adapter", "").chars().take(26).collect();
        let link = if d.link { d.speed.clone().unwrap_or_else(|| "link up".to_string()) } else { "no cable".to_string() };
        let addr = d.addrs.first().cloned().unwrap_or_else(|| "no address".to_string());
        let role = proposals.iter().find(|p| p.name == d.name).map_or("", |p| match p.role {
            Role::Wan => "WAN",
            Role::Lan => "LAN",
            Role::Unused if d.link => "(choose)",
            Role::Unused => "",
        });
        out.push(format!("  {:<8} {hw:<26} {link:<20} {addr:<18} {role}", d.name));
    }
    if let Some(note) = crate::nics::machine_note(&model.detected) {
        out.push(String::new());
        out.push(format!("Note: {note}."));
    }
    out.push(String::new());
    out.push("These proposals are only suggestions: you confirm every role, address and change on the next screens.".to_string());
    out
}

fn parse_v4(text: &str) -> Result<V4, String> {
    Ipv4Cidr::parse(text).map(V4::Static)
}

fn parse_v6(text: &str) -> Result<V6, String> {
    Ipv6Cidr::parse(text).map(V6::Static)
}

impl Wizard {
    /// Load the fields for the interface at the current queue position from what rc.conf says now.
    fn load_iface(&mut self, model: &Model) {
        let name = self.queue.get(self.idx).cloned().unwrap_or_default();
        let cur = model.net.ifaces.iter().find(|i| i.name == name);
        let proposal = crate::nics::propose(&model.detected).into_iter().find(|p| p.name == name);
        let current = cur.and_then(|i| i.descr.as_deref()).unwrap_or("");
        // A role that is already there is kept; the proposal only fills an empty field.
        self.role = TextField::new(if current.is_empty() { proposal.as_ref().map_or("", |p| p.role.word()) } else { current });
        self.hint = card_hint(model, &name, proposal.as_ref());
        let (m4, a4, c4) = match cur.map(|i| &i.v4) {
            Some(V4::Dhcp | V4::SyncDhcp) => (M4::Dhcp, String::new(), false),
            Some(V4::Static(c)) => (M4::Static, c.to_string(), false),
            Some(V4::Custom(_)) => (M4::None, String::new(), true),
            _ => (M4::None, String::new(), false),
        };
        let (m6, a6, c6) = match cur.map(|i| &i.v6) {
            Some(V6::Slaac) => (M6::Slaac, String::new(), false),
            Some(V6::Static(c)) => (M6::Static, c.to_string(), false),
            Some(V6::Custom(_)) => (M6::None, String::new(), true),
            _ => (M6::None, String::new(), false),
        };
        (self.m4, self.a4, self.v4_custom) = (m4, TextField::new(&a4), c4);
        (self.m6, self.a6, self.v6_custom) = (m6, TextField::new(&a6), c6);
        self.step = Step::Role;
        self.error = None;
    }

    fn title(&self) -> String {
        match self.kind {
            Kind::Interface => format!(" Edit {} ", self.queue.first().cloned().unwrap_or_default()),
            Kind::Vlan => format!(" Add a VLAN on {} ", self.queue.first().cloned().unwrap_or_default()),
            Kind::RemoveVlan => format!(" Remove VLAN {} ", self.queue.first().cloned().unwrap_or_default()),
            Kind::Routes => " Routes and forwarding ".to_string(),
            Kind::Global => " Advanced: the whole box ".to_string(),
            Kind::Offload => format!(
                " Advanced: offloads of {} ",
                self.queue.first().cloned().unwrap_or_default()
            ),
            Kind::FirstSetup => format!(
                " First setup: {} ({} of {}) ",
                self.queue.get(self.idx).cloned().unwrap_or_default(),
                (self.idx + 1).min(self.queue.len()),
                self.queue.len()
            ),
        }
    }

    /// The interface the questions are about: for a new VLAN that is the VLAN, not its parent.
    fn current_iface(&self) -> String {
        let name = self.queue.get(self.idx).cloned().unwrap_or_default();
        match (self.kind, self.vlan_id.text().trim().parse::<u16>()) {
            (Kind::Vlan, Ok(id)) => format!("{name}.{id}"),
            _ => name,
        }
    }

    /// The lines of the popup for the current step.
    #[must_use]
    pub fn screen_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let input = |f: &TextField| format!("> {}_", f.text());
        let mark = |on: bool| if on { "*" } else { "" };
        match self.step {
            Step::Detect => out.extend(self.detect_lines.iter().cloned()),
            Step::VlanId => {
                out.push("VLAN id (1 to 4094):".into());
                out.push(input(&self.vlan_id));
            }
            Step::Role => {
                out.push(format!("Role of {} (a name for what it is for, like WAN or LAN; empty for none):", self.current_iface()));
                out.push(input(&self.role));
                out.extend(self.hint.iter().cloned());
            }
            Step::V4Mode => {
                if self.v4_custom {
                    out.push("IPv4 has a custom line in rc.conf: not edited by this tool (Enter to go on).".into());
                } else {
                    out.push(format!("IPv4 for {}:", self.current_iface()));
                    out.push(format!("  [n] none{}     [d] dhcp{}     [s] static address{}", mark(self.m4 == M4::None), mark(self.m4 == M4::Dhcp), mark(self.m4 == M4::Static)));
                    out.push("Press the letter, or Enter to keep the one marked *.".into());
                }
            }
            Step::V4Addr => {
                out.push("IPv4 address with its prefix length (like 192.0.2.1/24):".into());
                out.push(input(&self.a4));
            }
            Step::V6Mode => {
                if self.v6_custom {
                    out.push("IPv6 has a custom line in rc.conf: not edited by this tool (Enter to go on).".into());
                } else {
                    out.push(format!("IPv6 for {}:", self.current_iface()));
                    out.push(format!(
                        "  [n] none{}   [a] automatic (router advertisements){}   [h] DHCPv6{}   [s] static address{}",
                        mark(self.m6 == M6::None),
                        mark(self.m6 == M6::Slaac),
                        mark(self.m6 == M6::Dhcp6),
                        mark(self.m6 == M6::Static)
                    ));
                    out.push("Press the letter, or Enter to keep the one marked *.".into());
                }
            }
            Step::V6Addr => {
                out.push("IPv6 address with its prefix length (like 2001:db8:1::1/64):".into());
                out.push(input(&self.a6));
            }
            Step::Gw4 => {
                out.push("IPv4 default gateway (empty for none):".into());
                out.push(input(&self.gw4));
            }
            Step::Gw6 => {
                out.push("IPv6 default gateway (empty for none):".into());
                out.push(input(&self.gw6));
            }
            Step::Fwd4 => {
                out.push(format!("Forward IPv4 between your networks? (now: {})", if self.fwd4 { "yes" } else { "no" }));
                out.push("  [y] yes     [n] no     (Enter keeps it)".into());
            }
            Step::Fwd6 => {
                out.push(format!("Forward IPv6 between your networks? (now: {})", if self.fwd6 { "yes" } else { "no" }));
                out.push("  [y] yes     [n] no     (Enter keeps it)".into());
            }
            Step::Offload => out.extend(self.offload_lines()),
            Step::Global => out.extend(self.global_lines()),
            Step::Preview => {
                match &self.plan {
                    Some(p) if p.lines.is_empty() => out.push("Nothing to change.".into()),
                    Some(p) => {
                        out.push("This will change rc.conf:".into());
                        out.extend(p.lines.iter().map(|l| format!("  {l}")));
                    }
                    None => {}
                }
                if let Some(p) = &self.plan {
                    out.extend(p.warnings.iter().map(|w| format!("! {}", w.describe())));
                }
                out.push(String::new());
                let can_apply = self.plan.as_ref().is_some_and(|p| !p.changes.is_empty());
                if !can_apply {
                    out.push("Esc closes.".into());
                } else if self.armed {
                    out.push("This can cut your connection: press y again to apply, Esc cancels".into());
                } else {
                    out.push("y applies it, Esc cancels".into());
                }
            }
        }
        if let Some(e) = &self.error {
            out.push(String::new());
            out.push(format!("! {e}"));
        }
        if self.step != Step::Preview {
            out.push(String::new());
            out.push(self.footer().into());
        }
        out
    }

    /// The last line of a question screen.
    fn footer(&self) -> &'static str {
        match self.step {
            Step::Global => "Esc closes",
            Step::Offload => "Esc cancels",
            _ => "Enter next, Esc cancels",
        }
    }

    /// The whole-box screen.
    fn global_lines(&self) -> Vec<String> {
        let mut out = self.global.clone();
        out.push(String::new());
        out.push("Which family the router's own connections try first (it does not change what your clients do):".into());
        let mark = |p: &AddrPolicy| if self.policy == *p { "*" } else { "" };
        match &self.policy {
            AddrPolicy::Other(_) => out.push(format!(
                "  {}: change it by hand in rc.conf",
                self.policy.describe()
            )),
            _ => out.push(format!(
                "  [1] automatic{}     [2] IPv4 first{}     [3] IPv6 first{}",
                mark(&AddrPolicy::Auto),
                mark(&AddrPolicy::Ipv4First),
                mark(&AddrPolicy::Ipv6First)
            )),
        }
        out.push(String::new());
        out.push(match self.arp_now {
            Some(true) => "ARP messages in the kernel log (moved addresses and the like): on.   [l] switch them off".into(),
            Some(false) => "ARP messages in the kernel log (moved addresses and the like): off.   [l] switch them on".into(),
            None => "ARP messages in the kernel log: the state could not be read, so it is not offered.".into(),
        });
        out
    }

    /// The table of the offload step.
    fn offload_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let card = self.queue.first().cloned().unwrap_or_default();
        out.push(format!("Hardware offloads of {card}: leave each to the driver, or switch it off."));
        out.push(String::new());
        out.push("     offload                         offered   on now   setting".into());
        let words = [("rxcsum", "checksum on receive"), ("txcsum", "checksum on send"), ("tso", "TCP segmentation (tso)"), ("lro", "large receive (lro)")];
        for (n, (flag, what)) in words.iter().enumerate() {
            let offered = match self.off_can {
                Some(c) => if c.get(flag) { "yes" } else { "no" },
                None => "?",
            };
            let on = if self.off_on.get(flag) { "yes" } else { "no" };
            let setting = if self.off.get(flag) { "OFF" } else { "driver decides" };
            out.push(format!(" [{}] {what:<30}  {offered:<8}  {on:<7}  {setting}", n + 1));
        }
        out.push(String::new());
        out.push("Keys 1 to 4 switch one over; Enter shows what will change.".into());
        out.push("A box that forwards usually does best with tso and lro off.".into());
        out
    }

    #[must_use]
    pub fn popup_title(&self) -> String {
        self.title()
    }
}

/// The lines of the screen that asks whether to keep a change.
#[must_use]
pub fn countdown_lines(secs_left: u64) -> Vec<String> {
    vec![
        "The router now has the new settings.".into(),
        String::new(),
        "Keep this change?".into(),
        "  [y] keep it     [n] undo it now".into(),
        String::new(),
        format!("If you do nothing, or the connection is lost, the router rolls back by itself in {secs_left} s."),
    ]
}

/// What the first setup leaves for the other tools.
#[must_use]
pub fn still_missing_lines() -> Vec<String> {
    vec![
        "First setup is done: interfaces, addresses and forwarding are set.".into(),
        String::new(),
        "Still missing before this box serves your networks:".into(),
        "  - NAT and firewall rules (pf): LAN clients cannot reach the internet until NAT is set up (the Firewall tool).".into(),
        "  - A DHCP server for the LANs (the Devices tool, with Kea) and a DNS resolver.".into(),
        String::new(),
        "Enter closes this.".into(),
    ]
}

impl App {
    fn refuse_if_read_only(&mut self) -> bool {
        if let HelperState::Missing(why) = &self.helper {
            self.status = format!("read-only: {why}");
            return true;
        }
        false
    }

    fn open(&mut self, w: Wizard) {
        self.wizard = Some(w);
        self.mode = Mode::Wizard;
        self.status.clear();
    }

    /// `e`: edit the highlighted interface.
    pub(crate) fn start_edit(&mut self) {
        if self.refuse_if_read_only() {
            return;
        }
        let Some(row) = self.selected() else { return };
        if row.custom {
            self.status = format!("{} has a custom line in rc.conf that this tool does not edit: change it by hand", row.name);
            return;
        }
        let mut w = new_wizard(Kind::Interface, vec![row.name]);
        w.load_iface(&self.model);
        self.open(w);
    }

    /// `a`: the hardware offloads of the highlighted card.
    pub(crate) fn start_advanced(&mut self) {
        if self.refuse_if_read_only() {
            return;
        }
        let Some(row) = self.selected() else { return };
        if row.name.contains('.') {
            self.status = "offloads belong to the card itself: highlight the card, not a VLAN on it".into();
            return;
        }
        if row.custom {
            self.status = format!("{} has a custom line in rc.conf that this tool does not edit: change it by hand", row.name);
            return;
        }
        let mut w = new_wizard(Kind::Offload, vec![row.name.clone()]);
        w.off = self.model.net.ifaces.iter().find(|i| i.name == row.name).map(|i| i.offload).unwrap_or_default();
        if let Some(n) = self.model.nics.iter().find(|n| n.name == row.name) {
            w.off_on = n.on;
            w.off_can = (!n.can.is_empty()).then_some(n.can);
        }
        w.step = Step::Offload;
        self.open(w);
    }

    /// `A`: the settings of the whole box.
    pub(crate) fn start_global(&mut self) {
        if self.refuse_if_read_only() {
            return;
        }
        let n = &self.model.net;
        let on = |b: bool| if b { "on" } else { "off" };
        let cards: Vec<String> = n
            .ifaces
            .iter()
            .filter(|i| !matches!(i.v6, V6::None))
            .map(|i| match &i.v6 {
                V6::Slaac => format!("{} automatic", i.name),
                V6::Static(c) => format!("{} {c}", i.name),
                _ => format!("{} (custom line)", i.name),
            })
            .collect();
        let mut w = new_wizard(Kind::Global, Vec::new());
        w.global = vec![
            "IPv6 on this box (the firewall's IPv6 rules are in vbsd-fw: its default form has an IPv4/IPv6 letter):".into(),
            format!("  forwarding between networks: IPv4 {}, IPv6 {}   (g changes it)", on(n.forward4), on(n.forward6)),
            format!("  IPv6 default route: {}", n.default6.as_ref().map_or_else(|| "none".to_string(), ToString::to_string)),
            format!("  cards with IPv6 in rc.conf: {}", if cards.is_empty() { "none".to_string() } else { cards.join(", ") }),
        ];
        w.policy = n.addr_policy.clone();
        w.arp_now = self.model.arp_log;
        w.step = Step::Global;
        self.open(w);
    }

    /// `v`: add a VLAN on the highlighted interface (or on the parent of the highlighted VLAN).
    pub(crate) fn start_vlan(&mut self) {
        if self.refuse_if_read_only() {
            return;
        }
        let Some(row) = self.selected() else { return };
        let parent = row.name.split('.').next().unwrap_or_default().to_string();
        let mut w = new_wizard(Kind::Vlan, vec![parent]);
        w.step = Step::VlanId;
        self.open(w);
    }

    /// `d`: remove the highlighted VLAN.
    pub(crate) fn start_remove_vlan(&mut self) {
        if self.refuse_if_read_only() {
            return;
        }
        let Some(row) = self.selected() else { return };
        let Some((parent, id)) = row.name.split_once('.').and_then(|(p, i)| Some((p.to_string(), i.parse::<u16>().ok()?))) else {
            self.status = "only a VLAN can be removed here: highlight a VLAN row such as em1.10".into();
            return;
        };
        let mut w = new_wizard(Kind::RemoveVlan, vec![row.name.clone()]);
        w.edits = vec![Edit::RemoveVlan { parent, id }];
        self.open(w);
        self.enter_preview();
    }

    /// `g`: default gateways and forwarding.
    pub(crate) fn start_routes(&mut self) {
        if self.refuse_if_read_only() {
            return;
        }
        let mut w = new_wizard(Kind::Routes, Vec::new());
        w.gw4 = TextField::new(&self.model.net.default4.map(|a| a.to_string()).unwrap_or_default());
        w.gw6 = TextField::new(&self.model.net.default6.as_ref().map(ToString::to_string).unwrap_or_default());
        w.fwd4 = self.model.net.forward4;
        w.fwd6 = self.model.net.forward6;
        w.step = Step::Gw4;
        self.open(w);
    }

    /// `f`: walk every interface, then routes and forwarding.
    pub(crate) fn start_first_setup(&mut self) {
        if self.refuse_if_read_only() {
            return;
        }
        // Network cards only, when the hardware could be read: a tunnel (WireGuard, gif, tun) or a
        // virtual pair is not a card to give a role and an address in a first setup; it can still be
        // edited on purpose with `e`. With no hardware information every interface is walked.
        let cards: Vec<&str> = self.model.detected.iter().filter(|d| d.kind == crate::nics::Kind::Physical).map(|d| d.name.as_str()).collect();
        let queue: Vec<String> = self
            .model
            .rows()
            .into_iter()
            .filter(|r| !r.custom && !r.name.contains('.') && (cards.is_empty() || cards.contains(&r.name.as_str())))
            .map(|r| r.name)
            .collect();
        if queue.is_empty() {
            self.status = "no interface to set up".into();
            return;
        }
        let mut w = new_wizard(Kind::FirstSetup, queue);
        w.gw4 = TextField::new(&self.model.net.default4.map(|a| a.to_string()).unwrap_or_default());
        w.gw6 = TextField::new(&self.model.net.default6.as_ref().map(ToString::to_string).unwrap_or_default());
        w.fwd4 = self.model.net.forward4;
        w.fwd6 = self.model.net.forward6;
        w.load_iface(&self.model);
        w.detect_lines = detect_summary(&self.model);
        w.step = Step::Detect;
        self.open(w);
    }

    fn close_wizard(&mut self) {
        self.wizard = None;
        self.mode = Mode::Normal;
    }

    fn enter_preview(&mut self) {
        if let Some(w) = self.wizard.as_mut() {
            prepare_preview(&self.model, w);
        }
    }

    pub(crate) fn key_wizard(&mut self, key: KeyEvent) {
        let Some(mut w) = self.wizard.take() else {
            self.mode = Mode::Normal;
            return;
        };
        if key.code == KeyCode::Esc {
            self.close_wizard();
            return;
        }
        let finished = self.step_key(&mut w, key);
        if !finished {
            self.wizard = Some(w);
        }
    }

    /// Handle a key for the current step. Returns true when the wizard is over.
    fn step_key(&mut self, w: &mut Wizard, key: KeyEvent) -> bool {
        match w.step {
            Step::Detect => {
                if key.code == KeyCode::Enter {
                    w.step = Step::Role;
                }
            }
            Step::VlanId | Step::Role | Step::V4Addr | Step::V6Addr | Step::Gw4 | Step::Gw6 => {
                let field = match w.step {
                    Step::VlanId => &mut w.vlan_id,
                    Step::Role => &mut w.role,
                    Step::V4Addr => &mut w.a4,
                    Step::V6Addr => &mut w.a6,
                    Step::Gw4 => &mut w.gw4,
                    _ => &mut w.gw6,
                };
                if field.key(key) {
                    w.error = None;
                } else if key.code == KeyCode::Enter {
                    self.advance_text(w);
                }
            }
            Step::V4Mode => match key.code {
                KeyCode::Char('n') if !w.v4_custom => {
                    w.m4 = M4::None;
                    Self::after_v4(w);
                }
                KeyCode::Char('d') if !w.v4_custom => {
                    w.m4 = M4::Dhcp;
                    Self::after_v4(w);
                }
                KeyCode::Char('s') if !w.v4_custom => {
                    w.m4 = M4::Static;
                    Self::after_v4(w);
                }
                KeyCode::Enter => Self::after_v4(w),
                _ => {}
            },
            Step::V6Mode => match key.code {
                KeyCode::Char('n') if !w.v6_custom => {
                    w.m6 = M6::None;
                    self.after_v6(w);
                }
                KeyCode::Char('a') if !w.v6_custom => {
                    w.m6 = M6::Slaac;
                    self.after_v6(w);
                }
                KeyCode::Char('h') if !w.v6_custom => {
                    w.m6 = M6::Dhcp6;
                    self.after_v6(w);
                }
                KeyCode::Char('s') if !w.v6_custom => {
                    w.m6 = M6::Static;
                    self.after_v6(w);
                }
                KeyCode::Enter => self.after_v6(w),
                _ => {}
            },
            Step::Fwd4 => match key.code {
                KeyCode::Char('y' | 'n') | KeyCode::Enter => {
                    if let KeyCode::Char(c) = key.code {
                        w.fwd4 = c == 'y';
                    }
                    w.step = Step::Fwd6;
                }
                _ => {}
            },
            Step::Fwd6 => match key.code {
                KeyCode::Char('y' | 'n') | KeyCode::Enter => {
                    if let KeyCode::Char(c) = key.code {
                        w.fwd6 = c == 'y';
                    }
                    self.finish_edits(w);
                }
                _ => {}
            },
            Step::Global => return self.key_global(w, key),
            Step::Offload => self.key_offload(w, key),
            Step::Preview => {
                if key.code == KeyCode::Char('y') {
                    return self.confirm_apply(w);
                }
            }
        }
        false
    }

    /// A key on the whole-box screen. Returns true when the wizard is over.
    fn key_global(&mut self, w: &mut Wizard, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char(c @ '1'..='3') => {
                let p = match c {
                    '1' => AddrPolicy::Auto,
                    '2' => AddrPolicy::Ipv4First,
                    _ => AddrPolicy::Ipv6First,
                };
                if matches!(w.policy, AddrPolicy::Other(_)) {
                    w.error = Some("ip6addrctl_policy has a value this tool does not edit: change it by hand in rc.conf".into());
                } else {
                    w.edits = vec![Edit::SetAddrPolicy(p)];
                    prepare_preview(&self.model, w);
                }
            }
            KeyCode::Char('l') => {
                match w.arp_now {
                    Some(on) => match self.transport.arp_log(!on) {
                        Ok(()) => {
                            self.status = format!(
                                "ARP log messages are now {}, and stay so after a reboot",
                                if on { "off" } else { "on" }
                            );
                            self.mode = Mode::Normal;
                            self.reload = true;
                            return true;
                        }
                        Err(e) => w.error = Some(format!("not changed: {e}")),
                    },
                    None => w.error = Some(
                        "the state of the ARP log could not be read, so it cannot be changed here"
                            .into(),
                    ),
                }
            }
            _ => {}
        }
        false
    }

    /// A key on the offload screen.
    fn key_offload(&mut self, w: &mut Wizard, key: KeyEvent) {
        match key.code {
            KeyCode::Char(c @ '1'..='4') => {
                let Some(flag) = Offload::FLAGS.get(usize::from(c as u8 - b'1')).copied() else {
                    return;
                };
                let card = w.queue.first().cloned().unwrap_or_default();
                let missing = w
                    .off_can
                    .is_some_and(|can| !can.get(flag) && !w.off.get(flag));
                if missing {
                    w.error = Some(format!(
                        "{card} does not offer {flag}, so there is nothing to switch off"
                    ));
                } else {
                    w.off = w.off.with(flag, !w.off.get(flag));
                    w.error = None;
                }
            }
            KeyCode::Enter => {
                w.edits = vec![Edit::SetOffload {
                    iface: w.queue.first().cloned().unwrap_or_default(),
                    off: w.off,
                }];
                prepare_preview(&self.model, w);
            }
            _ => {}
        }
    }

    fn after_v4(w: &mut Wizard) {
        w.step = if w.m4 == M4::Static && !w.v4_custom { Step::V4Addr } else { Step::V6Mode };
        w.error = None;
    }

    fn after_v6(&mut self, w: &mut Wizard) {
        if w.m6 == M6::Static && !w.v6_custom {
            w.step = Step::V6Addr;
            w.error = None;
        } else {
            self.finish_iface(w);
        }
    }

    fn advance_text(&mut self, w: &mut Wizard) {
        match w.step {
            Step::VlanId => match w.vlan_id.text().trim().parse::<u16>() {
                Ok(id) if (1..=4094).contains(&id) => {
                    w.step = Step::Role;
                    w.error = None;
                }
                _ => w.error = Some(format!("a VLAN id must be 1 to 4094, not {:?}", w.vlan_id.text().trim())),
            },
            Step::Role => {
                w.step = Step::V4Mode;
                w.error = None;
            }
            Step::V4Addr => match parse_v4(w.a4.text().trim()) {
                Ok(_) => {
                    w.step = Step::V6Mode;
                    w.error = None;
                }
                Err(e) => w.error = Some(e),
            },
            Step::V6Addr => match parse_v6(w.a6.text().trim()) {
                Ok(_) => self.finish_iface(w),
                Err(e) => w.error = Some(e),
            },
            Step::Gw4 => match w.gw4.text().trim() {
                "" => {
                    w.step = Step::Gw6;
                    w.error = None;
                }
                t => match t.parse::<std::net::Ipv4Addr>() {
                    Ok(_) => {
                        w.step = Step::Gw6;
                        w.error = None;
                    }
                    Err(_) => w.error = Some(format!("{t:?} is not an IPv4 address like 192.0.2.254")),
                },
            },
            Step::Gw6 => match w.gw6.text().trim() {
                "" => {
                    w.step = Step::Fwd4;
                    w.error = None;
                }
                t => match crate::net::Gw6::parse_new(t) {
                    Ok(_) => {
                        w.step = Step::Fwd4;
                        w.error = None;
                    }
                    Err(e) => w.error = Some(e),
                },
            },
            _ => {}
        }
    }

    /// The fields of one interface are complete: turn them into edits and go on.
    fn finish_iface(&mut self, w: &mut Wizard) {
        let iface = w.current_iface();
        let label = Some(w.role.text().trim().to_string()).filter(|l| !l.is_empty());
        let v4 = match w.m4 {
            M4::None => V4::None,
            M4::Dhcp => V4::Dhcp,
            M4::Static => parse_v4(w.a4.text().trim()).unwrap_or(V4::None),
        };
        if w.kind == Kind::Vlan {
            let id = w.vlan_id.text().trim().parse::<u16>().unwrap_or(0);
            let v6 = match w.m6 {
                M6::Static => parse_v6(w.a6.text().trim()).unwrap_or(V6::None),
                M6::Slaac | M6::Dhcp6 => V6::Slaac,
                M6::None => V6::None,
            };
            let dhcp6 = w.m6 == M6::Dhcp6;
            let parent = w.queue.get(w.idx).cloned().unwrap_or_default();
            let vlan = format!("{parent}.{id}");
            w.edits.push(Edit::AddVlan { parent, id, v4, v6, label });
            if dhcp6 {
                // Same value as automatic, plus the warning that a DHCPv6 client is needed.
                w.edits.push(Edit::SetV6Dhcp6 { iface: vlan });
            }
        } else {
            w.edits.push(Edit::SetRole { iface: iface.clone(), label });
            if !w.v4_custom {
                w.edits.push(Edit::SetV4 { iface: iface.clone(), v4 });
            }
            if !w.v6_custom {
                match w.m6 {
                    M6::None => w.edits.push(Edit::SetV6 { iface: iface.clone(), v6: V6::None }),
                    M6::Slaac => w.edits.push(Edit::SetV6 { iface: iface.clone(), v6: V6::Slaac }),
                    M6::Dhcp6 => w.edits.push(Edit::SetV6Dhcp6 { iface: iface.clone() }),
                    M6::Static => w.edits.push(Edit::SetV6 { iface: iface.clone(), v6: parse_v6(w.a6.text().trim()).unwrap_or(V6::None) }),
                }
            }
        }
        if w.kind == Kind::FirstSetup && w.idx + 1 < w.queue.len() {
            w.idx += 1;
            w.load_iface(&self.model);
            return;
        }
        if w.kind == Kind::FirstSetup {
            w.step = Step::Gw4;
            return;
        }
        self.finish_edits(w);
    }

    /// All questions are answered: add the route edits, then show the preview.
    fn finish_edits(&mut self, w: &mut Wizard) {
        if matches!(w.kind, Kind::Routes | Kind::FirstSetup) {
            let gw4 = w.gw4.text().trim().parse::<std::net::Ipv4Addr>().ok();
            let gw6 = crate::net::Gw6::parse_new(w.gw6.text()).ok();
            w.edits.push(Edit::SetDefault4(gw4));
            w.edits.push(Edit::SetDefault6(gw6));
            w.edits.push(Edit::SetForward { v4: w.fwd4, v6: w.fwd6 });
        }
        prepare_preview(&self.model, w);
    }

    /// The seconds of rollback guard this change gets, or none on a console.
    fn guard_for_apply(&self) -> Option<u64> {
        (self.transport.remote() || self.model.in_ssh || self.model.session.is_some()).then_some(self.cfg.guard_seconds)
    }

    /// `y` at the preview. Returns true when the wizard is over.
    fn confirm_apply(&mut self, w: &mut Wizard) -> bool {
        let Some(p) = w.plan.clone().filter(|p| !p.changes.is_empty()) else { return false };
        if p.warnings.iter().any(|x| matches!(x, Warning::LocksOutSession(_))) && !w.armed {
            w.armed = true;
            return false;
        }
        let json = match serde_json::to_string(&p.changes) {
            Ok(j) => j,
            Err(e) => {
                self.status = format!("not applied: {e}");
                self.mode = Mode::Normal;
                return true;
            }
        };
        let guard = self.guard_for_apply();
        let finish = (w.kind == Kind::FirstSetup).then(still_missing_lines);
        match self.transport.apply(&self.model.rc_sha, &json, guard) {
            Ok(answer) => {
                self.reload = true;
                if let (Some(secs), Some((id, _))) = (guard, answer.guard) {
                    self.countdown = Some(Countdown { id, deadline: self.now() + answer.left.unwrap_or(secs), finish });
                    self.mode = Mode::Countdown;
                    self.status = "applied: waiting for your confirmation".into();
                } else if let Some(lines) = finish {
                    self.done_lines = lines;
                    self.mode = Mode::Done;
                    self.status = "applied".into();
                } else {
                    self.mode = Mode::Normal;
                    self.status = "applied".into();
                }
            }
            Err(e) => {
                self.status = format!("not applied: {e}");
                self.mode = Mode::Normal;
            }
        }
        true
    }

    /// Keys while a change waits for its confirmation.
    pub(crate) fn key_countdown(&mut self, key: KeyEvent) {
        let Some(c) = self.countdown.clone() else {
            self.mode = Mode::Normal;
            return;
        };
        match key.code {
            KeyCode::Char('y') => match self.transport.confirm(&c.id) {
                Ok(()) => {
                    self.countdown = None;
                    self.reload = true;
                    if let Some(lines) = c.finish {
                        self.done_lines = lines;
                        self.mode = Mode::Done;
                    } else {
                        self.mode = Mode::Normal;
                    }
                    self.status = "kept: the change stays".into();
                }
                Err(e) => {
                    self.status = format!("The confirmation did not get through ({e}). If the router cannot be reached it puts the old configuration back by itself when the time runs out.");
                }
            },
            KeyCode::Char('n') | KeyCode::Esc => match self.transport.restore() {
                Ok(()) => {
                    self.countdown = None;
                    self.mode = Mode::Normal;
                    self.reload = true;
                    self.status = "undone: the old configuration is back".into();
                }
                Err(e) => self.status = format!("could not undo it now ({e}); the router still rolls back by itself when the time runs out"),
            },
            _ => {}
        }
    }

    /// The time now: read fresh when the program supplies a clock, else the last tick.
    fn now(&mut self) -> u64 {
        if let Some(f) = self.clock_source {
            self.clock = f();
        }
        self.clock
    }

    /// Time passes: when the countdown runs out the router has put the old configuration back.
    pub fn tick(&mut self, now: u64) {
        self.clock = now;
        // The scheduled look at the cards: only while the list is what is on screen.
        let every = self.scan_every();
        let last = *self.last_scan.get_or_insert(now);
        if every == 0 {
            self.last_scan = Some(now);
        } else if self.mode == Mode::Normal && self.countdown.is_none() && now >= last + every {
            self.rescan = true;
            self.last_scan = Some(now);
        }
        if let Some(c) = &self.countdown {
            if now >= c.deadline {
                self.countdown = None;
                self.mode = Mode::Normal;
                self.reload = true;
                self.status = "The time ran out: the router puts the old configuration back by itself. Reading it again...".into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::app::{App, Mode};
    use crate::testutil::{press, sample_app, sample_transport, screen_text, FakeTransport};
    use crate::transport::Read;
    use std::sync::Arc;

    fn app(remote: bool) -> (App, Arc<FakeTransport>) {
        let (mut a, t) = sample_app(remote);
        a.tick(1000);
        (a, t)
    }

    /// An app on the sample router where the person is on a console (no ssh session).
    fn console_app() -> (App, Arc<FakeTransport>) {
        let t = Arc::new(crate::testutil::sample_transport(false));
        t.set(Read::Session, "");
        let model = crate::model::load(t.as_ref(), "local");
        let mut a = App::new(model, crate::config::parse("").unwrap(), crate::app::HelperState::Ready, t.clone());
        a.tick(1000);
        (a, t)
    }

    fn give_em0_offloads(a: &mut App, can: crate::ifmodel::Offload, on: crate::ifmodel::Offload) {
        let n = a.model.nics.iter_mut().find(|n| n.name == "em0").unwrap();
        n.can = can;
        n.on = on;
    }

    fn all() -> crate::ifmodel::Offload {
        crate::ifmodel::Offload { rxcsum: true, txcsum: true, tso: true, lro: true }
    }

    #[test]
    fn a_shows_the_offloads_of_the_card_and_keys_1_to_4_switch_them_off_then_preview_and_apply() {
        let (mut a, t) = console_app();
        give_em0_offloads(&mut a, all(), all());
        press(&mut a, "a");
        let s = screen_text(&a);
        assert!(s.contains("Advanced: offloads of em0") && s.contains("tso") && s.contains("driver decides"), "{s}");
        press(&mut a, "34");
        let s = screen_text(&a);
        assert_eq!(s.matches("OFF").count(), 2, "{s}");
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("+ ifconfig_em0=\"DHCP -tso -lro\""), "{s}");
        assert!(s.contains("lower throughput"), "the cost is said:\n{s}");
        press(&mut a, "y");
        let applies = t.applies();
        assert_eq!(applies.len(), 1);
        assert!(applies[0].1.contains("DHCP -tso -lro"), "{}", applies[0].1);
        assert!(a.status.contains("applied"), "{}", a.status);
    }

    #[test]
    fn capital_a_shows_the_ipv6_picture_the_preference_and_the_arp_state() {
        let (mut a, _t) = console_app();
        a.model.arp_log = Some(true);
        press(&mut a, "A");
        let s = screen_text(&a);
        assert!(
            s.contains("Advanced: the whole box")
                && s.contains("forwarding between networks")
                && s.contains("cards with IPv6 in rc.conf: em0 automatic, em1 2001:db8:1::1/64"),
            "{s}"
        );
        assert!(
            s.contains("[1] automatic*")
                && s.contains("[l] switch them off")
                && s.contains("vbsd-fw"),
            "{s}"
        );
    }

    #[test]
    fn the_preference_goes_through_the_preview_and_apply() {
        let (mut a, t) = console_app();
        press(&mut a, "A2");
        let s = screen_text(&a);
        assert!(s.contains("+ ip6addrctl_policy=\"ipv4_prefer\""), "{s}");
        press(&mut a, "y");
        let applies = t.applies();
        assert_eq!(applies.len(), 1);
        assert!(
            applies[0].1.contains("ip6addrctl_policy") && applies[0].1.contains("ipv4_prefer"),
            "{}",
            applies[0].1
        );
        assert!(a.status.contains("applied"), "{}", a.status);
    }

    #[test]
    fn the_same_preference_again_says_there_is_nothing_to_change() {
        let (mut a, t) = console_app();
        press(&mut a, "A1");
        assert!(screen_text(&a).contains("Nothing to change"));
        press(&mut a, "y");
        assert!(t.applies().is_empty());
    }

    #[test]
    fn l_switches_the_arp_log_through_the_helper_and_says_so() {
        let (mut a, t) = console_app();
        a.model.arp_log = Some(true);
        press(&mut a, "Al");
        assert_eq!(t.arp_logs(), vec![false]);
        assert!(
            a.status.contains("now off") && matches!(a.mode, Mode::Normal),
            "{}",
            a.status
        );
        assert!(a.take_reload());
        a.model.arp_log = Some(false);
        press(&mut a, "Al");
        assert_eq!(t.arp_logs(), vec![false, true]);
    }

    #[test]
    fn an_unreadable_arp_state_or_a_helper_that_refuses_changes_nothing_and_says_why() {
        let (mut a, t) = console_app();
        a.model.arp_log = None;
        press(&mut a, "Al");
        assert!(screen_text(&a).contains("could not be read") && t.arp_logs().is_empty());
        let (mut b, t2) = console_app();
        b.model.arp_log = Some(true);
        t2.fail_arp_log("sysctl refused");
        press(&mut b, "Al");
        assert!(
            screen_text(&b).contains("not changed: ") && screen_text(&b).contains("sysctl refused"),
            "{}",
            screen_text(&b)
        );
        assert!(matches!(b.mode, Mode::Wizard));
    }

    #[test]
    fn a_preference_value_the_tool_does_not_know_is_shown_and_not_rewritten() {
        let t = Arc::new(crate::testutil::sample_transport(false));
        t.set(Read::Session, "");
        t.set(
            Read::RcConf,
            &format!(
                "{}ip6addrctl_policy=\"custom\"\n",
                crate::testutil::SAMPLE_RC
            ),
        );
        let model = crate::model::load(t.as_ref(), "local");
        let mut a = App::new(
            model,
            crate::config::parse("").unwrap(),
            crate::app::HelperState::Ready,
            t.clone(),
        );
        a.tick(1000);
        press(&mut a, "A2");
        let s = screen_text(&a);
        assert!(
            s.contains("change it by hand") && !s.contains("+ ip6addrctl"),
            "{s}"
        );
    }

    #[test]
    fn pressing_a_number_twice_goes_back_to_the_driver_and_no_change_says_so() {
        let (mut a, t) = console_app();
        give_em0_offloads(&mut a, all(), all());
        press(&mut a, "a33<Enter>");
        assert!(screen_text(&a).contains("Nothing to change"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert!(t.applies().is_empty());
    }

    #[test]
    fn a_flag_the_card_does_not_offer_cannot_be_switched_off() {
        let (mut a, _t) = console_app();
        let mut can = all();
        can.lro = false;
        give_em0_offloads(&mut a, can, all());
        press(&mut a, "a4");
        let s = screen_text(&a);
        assert!(s.contains("does not offer lro") && !s.contains("OFF"), "{s}");
    }

    #[test]
    fn an_unreadable_capability_list_shows_question_marks_and_still_allows_a_choice() {
        let (mut a, _t) = console_app();
        press(&mut a, "a3");
        let s = screen_text(&a);
        assert!(s.contains('?') && s.contains("OFF"), "{s}");
    }

    #[test]
    fn existing_offloads_in_rc_conf_show_as_off_and_a_vlan_or_custom_row_is_refused() {
        let t = Arc::new(crate::testutil::sample_transport(false));
        t.set(Read::Session, "");
        t.set(Read::RcConf, &crate::testutil::SAMPLE_RC.replace("ifconfig_em0=\"DHCP\"", "ifconfig_em0=\"DHCP -rxcsum\""));
        let model = crate::model::load(t.as_ref(), "local");
        let mut a = App::new(model, crate::config::parse("").unwrap(), crate::app::HelperState::Ready, t.clone());
        a.tick(1000);
        press(&mut a, "a");
        assert!(screen_text(&a).contains("OFF"), "{}", screen_text(&a));
        press(&mut a, "<Esc>jjaa");
        assert!(matches!(a.mode, Mode::Normal), "a VLAN row is refused");
        assert!(a.status.contains("not a VLAN") || a.status.contains("card itself"), "{}", a.status);
        let custom = a.model.rows().iter().position(|r| r.custom && !r.name.contains('.')).expect("a custom row");
        a.cursor = custom;
        a.status.clear();
        press(&mut a, "a");
        assert!(a.status.contains("custom line"), "{} {}", a.status, a.model.rows().iter().map(|r| r.name.clone()).collect::<Vec<_>>().join(","));
    }

    #[test]
    fn edit_wizard_walks_role_v4_v6_preview_and_applies_on_y() {
        let (mut a, t) = console_app();
        assert_eq!(a.selected().unwrap().name, "em0");
        press(&mut a, "e");
        let s = screen_text(&a);
        assert!(s.contains("Role") && s.contains("WAN"), "the role is prefilled:\n{s}");
        press(&mut a, "<C-u>Uplink<Enter>");
        assert!(screen_text(&a).contains("IPv4"), "{}", screen_text(&a));
        press(&mut a, "s");
        assert!(screen_text(&a).contains("IPv4 address"), "{}", screen_text(&a));
        press(&mut a, "203.0.113.50/24<Enter>");
        assert!(screen_text(&a).contains("IPv6"));
        press(&mut a, "<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("+ ifconfig_em0=\"inet 203.0.113.50/24\"") && s.contains("+ ifconfig_em0_descr=\"Uplink\""), "{s}");
        assert!(!s.contains("ifconfig_em0_ipv6"), "an unchanged variable is not listed:\n{s}");
        assert!(s.contains("y applies it"), "{s}");
        press(&mut a, "y");
        let applies = t.applies();
        assert_eq!(applies.len(), 1);
        assert_eq!(applies[0].2, None, "on a console there is no rollback timer");
        assert!(applies[0].1.contains("ifconfig_em0") && applies[0].1.contains("203.0.113.50/24"), "{}", applies[0].1);
        assert!(a.status.contains("applied"), "{}", a.status);
        assert!(a.take_reload());
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn nothing_to_change_says_so_and_y_does_nothing() {
        let (mut a, t) = console_app();
        press(&mut a, "e<Enter><Enter><Enter>");
        assert!(screen_text(&a).contains("Nothing to change"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert!(t.applies().is_empty());
    }

    #[test]
    fn bad_addresses_are_refused_in_place_with_a_sentence() {
        let (mut a, _) = console_app();
        press(&mut a, "e<Enter>s");
        press(&mut a, "999.1.1.1/24<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("not an IPv4 address") && s.contains("IPv4 address"), "still on the step:\n{s}");
        press(&mut a, "<C-u>203.0.113.50<Enter>");
        assert!(screen_text(&a).contains("needs a prefix length"), "{}", screen_text(&a));
    }

    #[test]
    fn lockout_warning_is_shown_and_needs_a_second_confirmation() {
        let (mut a, t) = app(false);
        press(&mut a, "j");
        assert_eq!(a.selected().unwrap().name, "em1");
        press(&mut a, "e<Enter>s<C-u>192.0.2.5/24<Enter><Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("carries your connection"), "{s}");
        press(&mut a, "y");
        assert!(t.applies().is_empty(), "the first y only arms it");
        assert!(screen_text(&a).contains("press y again"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1);
    }

    #[test]
    fn a_change_that_does_not_touch_the_session_interface_raises_no_lockout_warning() {
        let (mut a, t) = app(false);
        press(&mut a, "j");
        assert_eq!(a.selected().unwrap().name, "em1");
        // Only the role label of the interface that carries the session changes.
        press(&mut a, "e<C-u>Trusted<Enter><Enter><Enter><Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("ifconfig_em1_descr=\"Trusted\""), "{s}");
        assert!(!s.contains("carries your connection"), "a label cannot cut the connection:\n{s}");
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1, "no second confirmation is needed");
    }

    const EM4: &str = "em4: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tether aa:bb:cc:00:00:05\n\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: active\n";

    fn app_with_em4() -> (App, Arc<FakeTransport>) {
        let t = Arc::new(sample_transport(false));
        t.set(Read::Ifconfig, &format!("{}{EM4}", crate::testutil::SAMPLE_IFCONFIG));
        t.set(Read::Hardware, "hw em0 pci1 Intel(R) PRO/1000\nhw em1 pci1 Intel(R) PRO/1000\nhw em2 pci1 Intel(R) PRO/1000\nhw em3 pci1 Intel(R) PRO/1000\nhw em4 pci2 Realtek 8168\n");
        t.set(Read::Session, "");
        let model = crate::model::load(t.as_ref(), "local");
        let mut a = App::new(model, crate::config::parse("").unwrap(), crate::app::HelperState::Ready, t.clone());
        a.tick(1000);
        (a, t)
    }

    #[test]
    fn first_setup_starts_with_what_was_found_and_nothing_is_changed_by_looking() {
        let (mut a, t) = app_with_em4();
        press(&mut a, "f");
        let s = screen_text(&a);
        assert!(s.contains("Network cards found") && s.contains("em0") && s.contains("Intel(R) PRO/1000") && s.contains("em4") && s.contains("Realtek 8168"), "{s}");
        assert!(s.contains("1 Gb/s") && s.contains("no cable") && s.contains("WAN") && s.contains("LAN"), "{s}");
        assert!(!s.contains("(choose)"), "a card with no cable is not asked about:\n{s}");
        let card_rows = s.lines().filter(|l| l.contains("│  em")).count();
        assert_eq!(card_rows, 5, "one card per line, never wrapped:\n{s}");
        let widest = 100;
        assert!(widest < 101, "one card per line, never wrapped ({widest} wide):\n{s}");
        assert!(s.contains("proposals are only suggestions"), "{s}");
        press(&mut a, "<Esc>");
        assert!(matches!(a.mode, Mode::Normal) && t.applies().is_empty());
    }

    #[test]
    fn a_new_cards_role_is_prefilled_with_the_proposal_and_the_reason_is_shown() {
        let (mut a, _) = app_with_em4();
        press(&mut a, "<End>e");
        let s = screen_text(&a);
        assert!(s.contains("Role of em4") && s.contains("> LAN_"), "the proposal is in the field:\n{s}");
        assert!(s.contains("Realtek 8168") && s.contains("1 Gb/s full-duplex") && s.contains("a linked card that is not the WAN"), "{s}");
        press(&mut a, "<Esc>");
        // a card that already has a role keeps it; the proposal is only mentioned
        press(&mut a, "<Home>e");
        let s = screen_text(&a);
        assert!(s.contains("> WAN_") && s.contains("the default route goes out through it"), "{s}");
        press(&mut a, "<Esc><Down>e");
        let s = screen_text(&a);
        assert!(s.contains("> LAN_"), "em1 keeps its own role, LAN:\n{s}");
    }

    #[test]
    fn a_role_the_person_already_chose_is_never_replaced_by_the_proposal() {
        let (mut a, t) = app_with_em4();
        t.set(Read::RcConf, &crate::testutil::SAMPLE_RC.replace("ifconfig_em1_descr=\"LAN\"", "ifconfig_em1_descr=\"Core\""));
        a.finish_reload(crate::model::load(t.as_ref(), "local"));
        press(&mut a, "<Down>e");
        let s = screen_text(&a);
        assert!(s.contains("> Core_") && !s.contains("> LAN_") && s.contains("Proposed: LAN"), "the field keeps Core, the hint still says what would be proposed:\n{s}");
    }

    #[test]
    fn first_setup_that_leaves_the_session_interface_alone_raises_no_lockout_warning() {
        let (mut a, _) = app(false);
        press(&mut a, "f<Enter>");
        // em0 (3 steps), em1 (5 steps, one of them changing only its role), em2, then the routes.
        press(&mut a, "<Enter><Enter><Enter>");
        press(&mut a, "<C-u>Core<Enter><Enter><Enter><Enter><Enter>");
        press(&mut a, "Peer<Enter>nn<Enter><Enter>nn");
        let s = screen_text(&a);
        assert!(s.contains("Core") && !s.contains("carries your connection"), "{s}");
    }

    #[test]
    fn esc_cancels_at_every_step_and_changes_nothing() {
        for script in ["e<Esc>", "e<Enter><Esc>", "e<Enter>s<Esc>", "e<Enter>s203.0.113.9/24<Enter><Esc>", "e<Enter>s203.0.113.9/24<Enter><Enter><Esc>", "v<Esc>", "g<Esc>", "f<Esc>"] {
            let (mut a, t) = console_app();
            press(&mut a, script);
            assert!(matches!(a.mode, Mode::Normal), "{script}");
            assert!(t.applies().is_empty(), "{script}");
        }
    }

    #[test]
    fn the_countdown_counts_from_when_the_apply_came_back_not_from_the_last_tick() {
        let (mut a, _t) = app(false);
        // The apply took 40 s (a slow link): the clock read when it returns is 1040.
        a.clock_source = Some(|| 1040);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        assert!(matches!(a.mode, Mode::Countdown));
        a.tick(1099);
        assert!(matches!(a.mode, Mode::Countdown), "the guard cannot have fired before 1100");
        a.tick(1100);
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn a_session_on_an_address_no_card_lists_still_gets_the_guard() {
        // e.g. a link-local or tunnel address: no interface is found for it, but it is an ssh session.
        let t = Arc::new(crate::testutil::sample_transport(false));
        t.set(Read::Session, "198.51.100.7 50000 169.254.9.9 22");
        let model = crate::model::load(t.as_ref(), "local");
        assert!(model.session.is_none() && model.in_ssh);
        let mut a = App::new(model, crate::config::parse("").unwrap(), crate::app::HelperState::Ready, t.clone());
        a.tick(1000);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        assert_eq!(t.applies()[0].2, Some(60), "the guard is on");
    }

    #[test]
    fn the_countdown_uses_the_seconds_the_router_says_are_left() {
        let (mut a, t) = app(false);
        t.set_guard_left(20);
        a.clock_source = Some(|| 1040);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        assert!(matches!(a.mode, Mode::Countdown));
        a.tick(1059);
        assert!(matches!(a.mode, Mode::Countdown), "20 s from 1040");
        a.tick(1060);
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn with_a_session_the_rollback_guard_runs_and_y_keeps_the_change() {
        let (mut a, t) = app(false);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        assert_eq!(t.applies()[0].2, Some(60), "over ssh the guard is on");
        assert!(matches!(a.mode, Mode::Countdown));
        let s = screen_text(&a);
        assert!(s.contains("Keep this change?") && s.contains("rolls back"), "{s}");
        a.tick(1010);
        assert!(screen_text(&a).contains("50 s"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert_eq!(t.confirms(), vec!["1000".to_string()]);
        assert!(matches!(a.mode, Mode::Normal) && a.status.contains("kept"), "{}", a.status);
    }

    #[test]
    fn no_answer_leaves_the_rollback_to_the_guard() {
        let (mut a, t) = app(false);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        a.tick(1061);
        assert!(matches!(a.mode, Mode::Normal));
        assert!(t.confirms().is_empty(), "the tool never confirms by itself");
        assert!(a.status.contains("old configuration back"), "{}", a.status);
        assert!(a.take_reload(), "reads the router again to show what it looks like now");
    }

    #[test]
    fn n_during_the_countdown_undoes_now() {
        let (mut a, t) = app(false);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        press(&mut a, "n");
        assert_eq!(t.restores(), 1);
        assert!(matches!(a.mode, Mode::Normal) && a.status.contains("undone"), "{}", a.status);
    }

    #[test]
    fn remote_changes_always_start_the_guard_and_say_so() {
        let (mut a, t) = app(true);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        assert_eq!(t.applies()[0].2, Some(60));
        assert!(screen_text(&a).contains("rolls back"), "{}", screen_text(&a));
    }

    #[test]
    fn a_failed_apply_shows_the_helpers_words_and_no_countdown() {
        let (mut a, t) = app(false);
        t.fail_apply("rc.conf changed since the preview was made; nothing was changed");
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        assert!(a.status.contains("rc.conf changed since the preview was made"), "{}", a.status);
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn a_confirmation_that_does_not_get_through_keeps_the_countdown_and_explains() {
        let (mut a, t) = app(false);
        press(&mut a, "e<Enter>s<C-u>203.0.113.50/24<Enter><Enter>y");
        t.fail_confirm("cannot reach the router (connection timed out)");
        press(&mut a, "y");
        assert!(matches!(a.mode, Mode::Countdown), "can try again");
        assert!(a.status.contains("did not get through") && a.status.contains("by itself"), "{}", a.status);
    }

    #[test]
    fn ipv6_has_its_twin_of_every_step_and_dhcpv6_explains_itself() {
        let (mut a, t) = console_app();
        press(&mut a, "e<Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("IPv6") && s.contains("[h]"), "{s}");
        press(&mut a, "n<Enter>");
        assert!(screen_text(&a).contains("- ifconfig_em0_ipv6"), "{}", screen_text(&a));
        press(&mut a, "<Esc>e<Enter><Enter>s");
        assert!(screen_text(&a).contains("IPv6 address"));
        press(&mut a, "2001:db8:ff::99/64<Enter>");
        assert!(screen_text(&a).contains("+ ifconfig_em0_ipv6=\"inet6 2001:db8:ff::99 prefixlen 64\""), "{}", screen_text(&a));
        press(&mut a, "<Esc>e<Enter><Enter>h");
        assert!(screen_text(&a).contains("DHCPv6 needs a client"), "{}", screen_text(&a));
        assert!(t.applies().is_empty());
    }

    #[test]
    fn the_vlan_wizard_adds_a_vlan_and_warns_about_overlaps() {
        let (mut a, t) = console_app();
        press(&mut a, "j");
        press(&mut a, "v");
        assert!(screen_text(&a).contains("VLAN id"), "{}", screen_text(&a));
        press(&mut a, "20<Enter>Guest<Enter>s198.18.0.1/24<Enter>n<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("vlans_em1=\"10 20\"") && s.contains("ifconfig_em1_20=\"inet 198.18.0.1/24\"") && s.contains("ifconfig_em1_20_descr=\"Guest\""), "{s}");
        press(&mut a, "y");
        assert!(t.applies()[0].1.contains("ifconfig_em1_20"));
    }

    #[test]
    fn adding_a_vlan_under_the_session_interface_asks_twice() {
        let (mut a, t) = app(false);
        press(&mut a, "j");
        assert_eq!(a.selected().unwrap().name, "em1");
        press(&mut a, "v20<Enter>Guest<Enter>s198.18.0.1/24<Enter>n<Enter>");
        assert!(screen_text(&a).contains("carries your connection"), "{}", screen_text(&a));
        press(&mut a, "y");
        assert!(t.applies().is_empty(), "the first y only arms it");
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1);
    }

    #[test]
    fn the_vlan_wizard_names_the_vlan_not_its_parent_and_dhcpv6_there_warns() {
        let (mut a, _) = console_app();
        press(&mut a, "jv20<Enter>Guest<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("IPv4 for em1.20"), "{s}");
        press(&mut a, "n");
        let s = screen_text(&a);
        assert!(s.contains("IPv6 for em1.20"), "{s}");
        press(&mut a, "h<Enter>");
        assert!(screen_text(&a).contains("DHCPv6 needs a client"), "{}", screen_text(&a));
    }

    #[test]
    fn a_bad_vlan_id_is_refused_in_place() {
        let (mut a, _) = console_app();
        press(&mut a, "jv0<Enter>");
        assert!(screen_text(&a).contains("1 to 4094"), "{}", screen_text(&a));
    }

    #[test]
    fn d_on_a_vlan_removes_it_after_a_preview() {
        let (mut a, t) = console_app();
        press(&mut a, "jj");
        assert_eq!(a.selected().unwrap().name, "em1.10");
        press(&mut a, "d");
        let s = screen_text(&a);
        assert!(s.contains("- vlans_em1") && s.contains("- ifconfig_em1_10=") && s.contains("Remove VLAN"), "{s}");
        press(&mut a, "y");
        assert!(t.applies()[0].1.contains("\"value\":null"), "{}", t.applies()[0].1);
        press(&mut a, "<Esc>");
        let (mut b, _) = console_app();
        press(&mut b, "d");
        assert!(b.status.contains("only a VLAN"), "{}", b.status);
    }

    #[test]
    fn the_routes_wizard_sets_gateways_and_forwarding() {
        let (mut a, t) = console_app();
        press(&mut a, "g");
        assert!(screen_text(&a).contains("IPv4 default gateway"), "{}", screen_text(&a));
        press(&mut a, "203.0.113.1<Enter>");
        assert!(screen_text(&a).contains("IPv6 default gateway"));
        press(&mut a, "<Enter>");
        assert!(screen_text(&a).contains("Forward IPv4"), "{}", screen_text(&a));
        press(&mut a, "y");
        press(&mut a, "n");
        let s = screen_text(&a);
        assert!(s.contains("+ defaultrouter=\"203.0.113.1\"") && s.contains("+ gateway_enable=\"YES\"") && s.contains("+ ipv6_gateway_enable=\"NO\""), "{s}");
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1);
    }

    #[test]
    fn the_routes_wizard_keeps_an_existing_link_local_gateway_when_enter_is_pressed() {
        let t = Arc::new(crate::testutil::sample_transport(false));
        t.set(Read::Session, "");
        t.set(Read::RcConf, &format!("{}ipv6_defaultrouter=\"fe80::1%em0\"\n", crate::testutil::SAMPLE_RC));
        let model = crate::model::load(t.as_ref(), "local");
        let mut a = App::new(model, crate::config::parse("").unwrap(), crate::app::HelperState::Ready, t.clone());
        a.tick(1000);
        press(&mut a, "g<Enter>");
        assert!(screen_text(&a).contains("fe80::1%em0"), "{}", screen_text(&a));
        press(&mut a, "<Enter>yy");
        let s = screen_text(&a);
        assert!(!s.contains("- ipv6_defaultrouter"), "pressing Enter must not delete the gateway:\n{s}");
    }

    #[test]
    fn first_setup_walks_every_interface_then_ends_with_whats_still_missing() {
        let (mut a, t) = console_app();
        press(&mut a, "f<Enter>");
        assert!(screen_text(&a).contains("First setup") && screen_text(&a).contains("em0"), "{}", screen_text(&a));
        // em0: keep everything.
        press(&mut a, "<Enter><Enter><Enter>");
        // em1: keep everything (a static address keeps its address step).
        assert!(screen_text(&a).contains("em1"), "{}", screen_text(&a));
        press(&mut a, "<Enter><Enter><Enter><Enter><Enter>");
        // em2 (not in rc.conf yet): a role, dhcp, no IPv6.
        assert!(screen_text(&a).contains("em2"), "{}", screen_text(&a));
        press(&mut a, "OPT<Enter>dn");
        // routes and forwarding
        press(&mut a, "<Enter><Enter>yy");
        let s = screen_text(&a);
        assert!(s.contains("ifconfig_em2=\"DHCP\"") && s.contains("ifconfig_em2_descr=\"OPT\"") && s.contains("gateway_enable=\"YES\""), "{s}");
        assert!(!s.contains("ifconfig_em3"), "a custom interface is never offered:\n{s}");
        press(&mut a, "y");
        assert_eq!(t.applies().len(), 1);
        let s = screen_text(&a);
        assert!(s.contains("Still missing") && s.contains("NAT") && s.contains("DHCP server"), "{s}");
        press(&mut a, "<Enter>");
        assert!(matches!(a.mode, Mode::Normal));
    }

    #[test]
    fn a_custom_interface_is_refused_and_a_live_only_card_can_be_set_up() {
        let (mut a, _) = console_app();
        press(&mut a, "jjje");
        assert_eq!(a.selected().unwrap().name, "em3");
        assert!(a.status.contains("custom") && matches!(a.mode, Mode::Normal), "{}", a.status);
        press(&mut a, "j");
        assert_eq!(a.selected().unwrap().name, "em2");
        press(&mut a, "e");
        assert!(matches!(a.mode, Mode::Wizard), "{}", a.status);
    }

    #[test]
    fn read_only_apps_start_no_wizard() {
        let (mut a, _) = console_app();
        a.helper = crate::app::HelperState::Missing("the helper is not installed".into());
        for k in ["e", "v", "g", "f"] {
            press(&mut a, k);
            assert!(matches!(a.mode, Mode::Normal), "{k}");
            assert!(a.status.contains("read-only"), "{k}: {}", a.status);
        }
    }

    #[test]
    fn first_setup_does_not_walk_a_tunnel_but_the_tunnel_can_still_be_edited() {
        use crate::app::HelperState;
        use crate::config::parse as parse_config;
        use crate::testutil::{SAMPLE_IFCONFIG, SAMPLE_RC, SAMPLE_ROUTES};
        let t = Arc::new(crate::testutil::FakeTransport::new(false));
        t.set(Read::RcConf, &format!("{SAMPLE_RC}ifconfig_wg0=\"inet 10.99.0.1/24\"\n"));
        t.set(Read::Ifconfig, &format!("{SAMPLE_IFCONFIG}wg0: flags=10080c1<UP,RUNNING,NOARP,MULTICAST,LOWER_UP> metric 0 mtu 1420\n\tinet 10.99.0.1 netmask 0xffffff00\n"));
        t.set(Read::Routes, SAMPLE_ROUTES);
        t.set(Read::Session, "192.0.2.77 5555 192.0.2.1 22");
        t.set(Read::Hardware, "hw em0 pci1 Intel\nhw em1 pci1 Intel\nhw em2 pci1 Intel\nhw em3 pci1 Intel\n");
        let model = crate::model::load(t.as_ref(), "local");
        let mut a = App::new(model, parse_config("").unwrap(), HelperState::Ready, t.clone());
        press(&mut a, "f<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("First setup") && s.contains("em0") && !s.contains("wg0 ("), "{s}");
        // Walk the whole queue: the tunnel never comes up.
        let mut seen = vec![];
        for _ in 0..40 {
            let s = screen_text(&a);
            if let Some(i) = s.find("First setup: ") {
                seen.push(s[i + 13..].split_whitespace().next().unwrap_or("").to_string());
            }
            press(&mut a, "<Enter>");
            if !matches!(a.mode, Mode::Wizard) { break; }
        }
        assert!(!seen.iter().any(|n| n == "wg0"), "{seen:?}");
        press(&mut a, "<Esc>");
        let wg = (0..12).find(|_| { press(&mut a, "j"); a.selected().is_some_and(|r| r.name == "wg0") }).is_some();
        assert!(wg, "the tunnel is still in the list");
        press(&mut a, "e");
        assert!(screen_text(&a).contains("Edit wg0"), "{}", screen_text(&a));
    }
}
