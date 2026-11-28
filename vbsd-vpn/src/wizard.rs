//! The wizards: questions one at a time, a preview of exactly what changes, and the apply.

use crate::app::{App, Countdown, Mode};
use crate::edit::{apply_edit, suggest_allowed, ConfigOp, Edit, RcAddr, RcOp, StartIfOp, WgState, Warning};
use crate::input::TextField;
use crate::model::{Iface, Model, PeerRow};
use crate::wgconf::{parse_cidr, parse_endpoint, valid_iface, valid_name, valid_pubkey, Cidr, WgFile};
use crossterm::event::{KeyCode, KeyEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    AddInterface,
    SetAddress,
    RemoveInterface,
    AddPeer,
    EditPeer,
    RemovePeer,
    TogglePeer,
}

type Check = fn(&str) -> Result<(), String>;

#[derive(Debug, Clone)]
struct Field {
    label: String,
    help: String,
    /// Letters to press instead of typing (empty: a text field).
    choices: Vec<(char, &'static str)>,
    text: TextField,
    picked: Option<char>,
    optional: bool,
    check: Option<Check>,
}

impl Field {
    fn text(label: &str, help: &str, prefill: &str, optional: bool, check: Check) -> Self {
        Field { label: label.into(), help: help.into(), choices: Vec::new(), text: TextField::new(prefill), picked: None, optional, check: Some(check) }
    }

    fn choice(label: &str, choices: &[(char, &'static str)]) -> Self {
        Field { label: label.into(), help: String::new(), choices: choices.to_vec(), text: TextField::default(), picked: None, optional: false, check: None }
    }

    fn value(&self) -> String {
        if self.choices.is_empty() {
            self.text.text().trim().to_string()
        } else {
            self.picked.map(String::from).unwrap_or_default()
        }
    }
}

fn check_iface(v: &str) -> Result<(), String> {
    if valid_iface(v) {
        Ok(())
    } else {
        Err(format!("{v:?} is not a WireGuard interface name: wg0 to wg99"))
    }
}

fn check_port(v: &str) -> Result<(), String> {
    v.parse::<u16>().ok().filter(|p| *p != 0 && v.chars().all(|c| c.is_ascii_digit())).map(|_| ()).ok_or_else(|| format!("{v:?} is not a port from 1 to 65535"))
}

fn check_v4(v: &str) -> Result<(), String> {
    parse_cidr(v).ok().filter(|c| c.is_v4() && c.prefix >= 1).map(|_| ()).ok_or_else(|| format!("{v:?} is not an IPv4 address with a prefix, like 10.77.0.1/24"))
}

fn check_v6(v: &str) -> Result<(), String> {
    parse_cidr(v).ok().filter(|c| !c.is_v4() && c.prefix >= 1).map(|_| ()).ok_or_else(|| format!("{v:?} is not an IPv6 address with a prefix, like fd00:77::1/64"))
}

fn check_name(v: &str) -> Result<(), String> {
    if valid_name(v) {
        Ok(())
    } else {
        Err(format!("{v:?} is not an acceptable name: 1 to 64 letters, digits, spaces, dots, dashes, underscores"))
    }
}

fn check_key(v: &str) -> Result<(), String> {
    if valid_pubkey(v) {
        Ok(())
    } else {
        Err("a public key is 44 characters of base64 ending in =, as the device's WireGuard app shows it".to_string())
    }
}

fn check_allowed(v: &str) -> Result<(), String> {
    let list: Vec<&str> = v.split(',').map(str::trim).collect();
    if list.is_empty() || list.len() > 32 {
        return Err("give 1 to 32 addresses, separated by commas".into());
    }
    list.iter().try_for_each(|c| parse_cidr(c).map(|_| ()))
}

fn check_endpoint(v: &str) -> Result<(), String> {
    parse_endpoint(v).map(|_| ())
}

fn check_keepalive(v: &str) -> Result<(), String> {
    check_port(v).map_err(|_| format!("{v:?} is not a number of seconds from 1 to 65535"))
}

/// What a finished wizard would do: the edits, the lines of the preview and the warnings.
#[derive(Debug, Clone)]
pub struct Plan {
    edits: Vec<Edit>,
    lines: Vec<String>,
    warnings: Vec<Warning>,
    needs_guard: bool,
}

pub struct Wizard {
    kind: Kind,
    iface: String,
    /// The public key of the peer an edit, a removal or a toggle is about.
    peer: Option<String>,
    fields: Vec<Field>,
    step: usize,
    pub error: Option<String>,
    plan: Option<Plan>,
    previewing: bool,
    /// The first `y` on a warning that can lock the person out.
    armed: bool,
}

const YESNO: [(char, &str); 2] = [('n', "no"), ('y', "yes")];

fn cidr_text(a: RcAddr) -> String {
    match a {
        RcAddr::Set(c) => c.to_string(),
        _ => String::new(),
    }
}

/// A private tunnel network no interface of the router is using: 10.77.0.1/24, 10.77.1.1/24, ...
fn suggest_v4(model: &Model) -> String {
    let used: Vec<Cidr> = model.nics.iter().flat_map(|n| n.addrs.iter().copied()).collect();
    (77..=250u32)
        .map(|n| format!("10.{n}.0.1/24"))
        .find(|c| parse_cidr(c).is_ok_and(|c| !used.iter().any(|u| u.overlaps(&c))))
        .unwrap_or_else(|| "10.77.0.1/24".to_string())
}

fn fields_for(kind: Kind, model: &Model, iface: Option<&Iface>, peer: Option<&PeerRow>) -> Vec<Field> {
    let help_name = "letters, digits, space . - _";
    match kind {
        Kind::AddInterface => vec![
            Field::text("Name of the new interface", "wg0 to wg99", &model.free_iface_name(), false, check_iface),
            Field::text("Listen port (udp) the peers connect to", "the router's firewall must let it in", &model.free_port().to_string(), false, check_port),
            Field::text("IPv4 address of the tunnel (empty for none)", "an unused private network, like 10.77.0.1/24", &suggest_v4(model), true, check_v4),
            Field::text("IPv6 address of the tunnel (empty for none)", "like fd00:77::1/64", "", true, check_v6),
            Field::text("What it is for (optional)", help_name, "", true, check_name),
        ],
        Kind::SetAddress => {
            let (v4, v6) = iface.map(|i| (cidr_text(i.state.v4), cidr_text(i.state.v6))).unwrap_or_default();
            vec![
                Field::text("IPv4 address of the tunnel (empty for none)", "like 10.77.0.1/24", &v4, true, check_v4),
                Field::text("IPv6 address of the tunnel (empty for none)", "like fd00:77::1/64", &v6, true, check_v6),
            ]
        }
        Kind::AddPeer => {
            let sugg = iface.map(|i| suggest_allowed(&i.state)).unwrap_or_default();
            vec![
                Field::text("Name of the device (optional)", help_name, "", true, check_name),
                Field::text("Its public key (paste it)", "the device's WireGuard app shows it; never its private key", "", false, check_key),
                Field::text("Addresses this device gets (comma separated)", "the next free ones are filled in", &sugg.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "), false, check_allowed),
                Field::text("Where the router reaches it (optional)", "only for a site-to-site link: an IP address and port, like 192.0.2.9:51820", "", true, check_endpoint),
                Field::text("Keepalive in seconds (optional)", "25 helps a device behind NAT stay reachable", "", true, check_keepalive),
                Field::choice("Also make a preshared key on the router?", &YESNO),
            ]
        }
        Kind::EditPeer => {
            let p = peer.map(|r| &r.peer);
            vec![
                Field::text("Name of the device (optional)", help_name, p.and_then(|p| p.name.as_deref()).unwrap_or(""), true, check_name),
                Field::text("Addresses this device gets (comma separated)", "", &p.map(|p| p.allowed.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")).unwrap_or_default(), false, check_allowed),
                Field::text("Where the router reaches it (optional)", "an IP address and port", &p.and_then(|p| p.endpoint.as_ref().map(ToString::to_string)).unwrap_or_default(), true, check_endpoint),
                Field::text("Keepalive in seconds (optional)", "", &p.and_then(|p| p.keepalive).map(|k| k.to_string()).unwrap_or_default(), true, check_keepalive),
            ]
        }
        Kind::RemoveInterface | Kind::RemovePeer | Kind::TogglePeer => Vec::new(),
    }
}

fn opt(v: String) -> Option<String> {
    Some(v).filter(|s| !s.is_empty())
}

fn opt_cidr(v: &str) -> Result<Option<Cidr>, String> {
    if v.is_empty() {
        Ok(None)
    } else {
        parse_cidr(v).map(Some)
    }
}

fn allowed_list(v: &str) -> Result<Vec<Cidr>, String> {
    v.split(',').map(|c| parse_cidr(c.trim())).collect()
}

/// A line diff of two texts: `- old` and `+ new` for what differs, nothing for what stays.
fn line_diff(old: &str, new: &str) -> Vec<String> {
    let (old_l, new_l): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    // Longest common subsequence table (one flat vector), then walk it.
    let width = new_l.len() + 1;
    let mut tab = vec![0usize; (old_l.len() + 1) * width];
    let at = |tab: &[usize], i: usize, j: usize| tab.get(i * width + j).copied().unwrap_or(0);
    for (i, x) in old_l.iter().enumerate().rev() {
        for (j, y) in new_l.iter().enumerate().rev() {
            let v = if x == y { at(&tab, i + 1, j + 1) + 1 } else { at(&tab, i + 1, j).max(at(&tab, i, j + 1)) };
            if let Some(cell) = tab.get_mut(i * width + j) {
                *cell = v;
            }
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    let add = |out: &mut Vec<String>, l: &str| {
        if !l.trim().is_empty() {
            out.push(format!("+ {l}"));
        }
    };
    loop {
        match (old_l.get(i), new_l.get(j)) {
            (None, None) => break,
            (Some(x), Some(y)) if x == y => {
                i += 1;
                j += 1;
            }
            (Some(x), Some(y)) => {
                if at(&tab, i, j + 1) >= at(&tab, i + 1, j) {
                    add(&mut out, y);
                    j += 1;
                } else {
                    if !x.trim().is_empty() {
                        out.push(format!("- {x}"));
                    }
                    i += 1;
                }
            }
            (None, Some(y)) => {
                add(&mut out, y);
                j += 1;
            }
            (Some(x), None) => {
                if !x.trim().is_empty() {
                    out.push(format!("- {x}"));
                }
                i += 1;
            }
        }
    }
    out
}

fn config_text(f: &WgFile) -> String {
    f.render_redacted()
}

/// Play the edits on what is on the router now: the preview, and the warnings the change causes.
fn plan(model: &Model, iface: &str, edits: Vec<Edit>) -> Result<Plan, String> {
    let start = model.iface(iface).map_or_else(|| WgState::empty(iface), |i| i.state.clone());
    let mut state = start.clone();
    let mut all: Option<crate::edit::Changes> = None;
    let mut warnings: Vec<Warning> = Vec::new();
    for e in &edits {
        let (ch, w) = apply_edit(&state, &model.live, model.session.as_deref(), e).map_err(|x| x.to_string())?;
        for x in w {
            if !warnings.contains(&x) {
                warnings.push(x);
            }
        }
        state = state.after(&ch);
        all = Some(match all {
            None => ch,
            Some(prev) => prev.then(ch).map_err(|x| x.to_string())?,
        });
    }
    let ch = all.ok_or("there is nothing to change")?;
    let mut lines = Vec::new();
    match &ch.config {
        ConfigOp::Write(f) => {
            lines.push(format!("/usr/local/etc/vbsd-vpn/{iface}.conf  (keys are never shown)"));
            let old = if start.exists { config_text(&start.file) } else { String::new() };
            lines.extend(line_diff(&old, &config_text(f)).into_iter().map(|l| format!("  {l}")));
        }
        ConfigOp::Remove => {
            lines.push(format!("/usr/local/etc/vbsd-vpn/{iface}.conf  is removed, with its keys and peers"));
            lines.extend(config_text(&start.file).lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(|l| format!("  - {l}")));
        }
        ConfigOp::Keep => {}
    }
    match ch.start_if {
        StartIfOp::Write => lines.push(format!("/etc/start_if.{iface}  is written (loads the config at boot)")),
        StartIfOp::Remove => lines.push(format!("/etc/start_if.{iface}  is removed")),
        StartIfOp::Keep => {}
    }
    for op in &ch.rc {
        lines.push(match op {
            RcOp::ClonedAdd(w) => format!("rc.conf: cloned_interfaces gets {w}"),
            RcOp::ClonedRemove(w) => format!("rc.conf: cloned_interfaces loses {w}"),
            RcOp::Set(v, val) => format!("rc.conf: {v}=\"{val}\""),
            RcOp::Unset(v) => format!("rc.conf: {v} is removed"),
        });
    }
    if ch.create {
        lines.push(format!("now: {iface} is created and a new key pair is made on the router (the private key never leaves it)"));
    }
    if ch.destroy {
        lines.push(format!("now: {iface} is destroyed; its tunnel stops"));
    }
    if ch.sync && !ch.create {
        lines.push("now: the peers are reloaded; other peers keep their sessions".to_string());
    }
    if ch.readdress {
        lines.push(format!("now: {iface} gets its new address"));
    }
    let needs_guard = ch.needs_guard;
    Ok(Plan { edits, lines, warnings, needs_guard })
}

impl Wizard {
    fn new(kind: Kind, model: &Model, iface: &str, iface_ref: Option<&Iface>, peer: Option<&PeerRow>) -> Self {
        Wizard { kind, iface: iface.to_string(), peer: peer.map(|p| p.peer.public_key.clone()), fields: fields_for(kind, model, iface_ref, peer), step: 0, error: None, plan: None, previewing: false, armed: false }
    }

    /// A wizard that starts at the preview (remove, enable and disable).
    fn preview_of(kind: Kind, model: &Model, iface: &str, peer: Option<&PeerRow>, edits: Vec<Edit>) -> Self {
        let mut w = Wizard::new(kind, model, iface, None, peer);
        w.show_plan(model, edits);
        w
    }

    fn show_plan(&mut self, model: &Model, edits: Vec<Edit>) {
        self.previewing = true;
        self.armed = false;
        match plan(model, &self.iface, edits) {
            Ok(p) => {
                self.plan = Some(p);
                self.error = None;
            }
            Err(e) => {
                self.plan = None;
                self.error = Some(e);
            }
        }
    }

    #[must_use]
    pub fn popup_title(&self) -> String {
        match self.kind {
            Kind::AddInterface => " Add a tunnel interface ",
            Kind::SetAddress => " Change a tunnel address ",
            Kind::RemoveInterface => " Remove a tunnel interface ",
            Kind::AddPeer => " Add a peer ",
            Kind::EditPeer => " Edit a peer ",
            Kind::RemovePeer => " Remove a peer ",
            Kind::TogglePeer => " Enable or disable a peer ",
        }
        .to_string()
    }

    /// The lines of the popup for the current stage.
    #[must_use]
    pub fn screen_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.previewing {
            if let Some(p) = &self.plan {
                out.push(format!("{} will change like this:", self.iface));
                out.push(String::new());
                out.extend(p.lines.iter().cloned());
                if !p.warnings.is_empty() {
                    out.push(String::new());
                    out.extend(p.warnings.iter().map(|w| format!("! {w}")));
                }
                out.push(String::new());
                if self.armed {
                    out.push("! This can cut your connection. The router rolls back by itself if you do not confirm.  press y again to apply, n to cancel".into());
                } else if p.needs_guard {
                    out.push("[y] apply (you will have to confirm it)     [n] cancel".into());
                } else {
                    out.push("[y] apply     [n] cancel".into());
                }
            } else {
                out.push(self.error.clone().unwrap_or_default());
                out.push(String::new());
                out.push("Esc closes.".into());
            }
            return out;
        }
        let Some(f) = self.fields.get(self.step) else { return out };
        out.push(format!("{}:", f.label));
        if f.choices.is_empty() {
            if !f.help.is_empty() {
                out.push(format!("({})", f.help));
            }
            out.push(format!("> {}_", f.text.text()));
        } else {
            out.push(f.choices.iter().map(|(c, n)| format!("  [{c}] {n}")).collect::<Vec<_>>().join(" "));
            out.push("Press the letter.".into());
        }
        if let Some(e) = &self.error {
            out.push(String::new());
            out.push(format!("! {e}"));
        }
        out.push(String::new());
        out.push("Enter accepts, Esc cancels.".into());
        out
    }

    fn check(&self, step: usize) -> Result<(), String> {
        let Some(f) = self.fields.get(step) else { return Ok(()) };
        let v = f.value();
        if v.is_empty() && f.optional {
            return Ok(());
        }
        match f.check {
            Some(c) => c(&v),
            None => Ok(()),
        }
    }

    /// The edits the answers describe.
    fn edits(&self) -> Result<Vec<Edit>, String> {
        let v = |i: usize| self.fields.get(i).map(Field::value).unwrap_or_default();
        let iface = self.iface.clone();
        let key = self.peer.clone().unwrap_or_default();
        Ok(match self.kind {
            Kind::AddInterface => {
                let port: u16 = v(1).parse().map_err(|_| "not a port".to_string())?;
                vec![Edit::AddInterface { iface: v(0), listen_port: port, v4: opt_cidr(&v(2))?, v6: opt_cidr(&v(3))?, role: opt(v(4)) }]
            }
            Kind::SetAddress => vec![Edit::SetAddress { iface, v4: opt_cidr(&v(0))?, v6: opt_cidr(&v(1))? }],
            Kind::AddPeer => vec![Edit::AddPeer {
                iface,
                public_key: v(1),
                label: opt(v(0)),
                allowed: allowed_list(&v(2))?,
                endpoint: if v(3).is_empty() { None } else { Some(parse_endpoint(&v(3))?) },
                keepalive: if v(4).is_empty() { None } else { Some(v(4).parse().map_err(|_| "not a number of seconds".to_string())?) },
                preshared: v(5) == "y",
            }],
            Kind::EditPeer => vec![Edit::SetPeer {
                iface,
                public_key: key,
                label: opt(v(0)),
                allowed: allowed_list(&v(1))?,
                endpoint: if v(2).is_empty() { None } else { Some(parse_endpoint(&v(2))?) },
                keepalive: if v(3).is_empty() { None } else { Some(v(3).parse().map_err(|_| "not a number of seconds".to_string())?) },
            }],
            Kind::RemoveInterface | Kind::RemovePeer | Kind::TogglePeer => Vec::new(),
        })
    }

    /// Go to the next question; after the last, build the preview.
    fn advance(&mut self, model: &Model) {
        self.error = None;
        let next = self.step + 1;
        if next >= self.fields.len() {
            if self.kind == Kind::AddInterface {
                // The name the person typed is the interface the change is about.
                self.iface = self.fields.first().map(Field::value).unwrap_or_default();
            }
            match self.edits() {
                Ok(e) => self.show_plan(model, e),
                Err(e) => self.error = Some(e),
            }
            return;
        }
        self.step = next;
    }
}

/// Seconds after a countdown ran out before the router is read a second time.
const RECHECK_AFTER: u64 = 3;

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

/// What to paste into the device's WireGuard app. The device's private key is never known here:
/// a placeholder stands where it goes.
#[must_use]
pub fn client_config_lines(iface: &Iface, peer: &PeerRow, router_host: &str) -> Vec<String> {
    let p = &peer.peer;
    let router_key = iface.status.as_ref().map(|s| s.public_key.clone()).filter(|k| !k.is_empty()).unwrap_or_else(|| "(unknown: the interface is not running; start it and open this again)".to_string());
    let own: Vec<String> = p.allowed.iter().filter(|a| a.prefix == if a.is_v4() { 32 } else { 128 }).map(ToString::to_string).collect();
    let nets: Vec<String> = iface.networks().iter().map(ToString::to_string).collect();
    let port = iface.port().map_or("PORT".to_string(), |p| p.to_string());
    let mut out = vec![
        "Put this in the WireGuard app on the device. The device made its own private key;".into(),
        "paste that key where the placeholder is. It is never sent to this router or shown here.".into(),
        String::new(),
        "----- copy from here -----".into(),
        "[Interface]".into(),
        "PrivateKey = <paste the private key the device made>".into(),
        format!("Address = {}", if own.is_empty() { "<an address inside the tunnel network>".to_string() } else { own.join(", ") }),
        String::new(),
        "[Peer]".into(),
        format!("PublicKey = {router_key}"),
        format!("Endpoint = {router_host}:{port}"),
        format!("AllowedIPs = {}", if nets.is_empty() { "<the networks to reach through the tunnel>".to_string() } else { nets.join(", ") }),
    ];
    if let Some(k) = p.keepalive {
        out.push(format!("PersistentKeepalive = {k}"));
    }
    if p.preshared.is_some() {
        out.push("PresharedKey = <this peer has one; it stays on the router: read it as root from the config file and paste it here>".into());
    }
    out.push("----- to here -----".into());
    out.push(String::new());
    out.push("AllowedIPs above lists the tunnel network only; add your home networks (like 192.0.2.0/24) to reach them through the tunnel.".into());
    if router_host.contains("ROUTER") {
        out.push("Replace the Endpoint host with the address or name your router can be reached at from outside.".into());
    }
    out
}

impl App {
    fn begin(&mut self, w: Wizard) {
        self.wizard = Some(w);
        self.mode = Mode::Wizard;
    }

    pub(crate) fn start_add_iface(&mut self) {
        let w = Wizard::new(Kind::AddInterface, &self.model, "", None, None);
        self.begin(w);
    }

    pub(crate) fn start_set_address(&mut self) {
        let Some(i) = self.editable_selected() else { return };
        if i.state.v4 == RcAddr::Foreign || i.state.v6 == RcAddr::Foreign {
            self.status = format!("the address settings of {} in rc.conf are not in the form vbsd-vpn writes; change them by hand", i.name);
            return;
        }
        let w = Wizard::new(Kind::SetAddress, &self.model, &i.name, Some(&i), None);
        self.begin(w);
    }

    pub(crate) fn start_remove_iface(&mut self) {
        let Some(i) = self.editable_selected() else { return };
        let w = Wizard::preview_of(Kind::RemoveInterface, &self.model, &i.name, None, vec![Edit::RemoveInterface { iface: i.name.clone() }]);
        self.begin(w);
    }

    pub(crate) fn start_add_peer(&mut self) {
        let Some(i) = self.editable_selected() else { return };
        let w = Wizard::new(Kind::AddPeer, &self.model, &i.name, Some(&i), None);
        self.begin(w);
    }

    fn peer_wizard(&mut self, kind: Kind) {
        let Some(i) = self.editable_selected() else { return };
        let Some(row) = self.selected_peer() else {
            self.status = "there is no peer selected".into();
            return;
        };
        let key = row.peer.public_key.clone();
        let w = match kind {
            Kind::EditPeer => Wizard::new(kind, &self.model, &i.name, Some(&i), Some(&row)),
            Kind::RemovePeer => Wizard::preview_of(kind, &self.model, &i.name, Some(&row), vec![Edit::RemovePeer { iface: i.name.clone(), public_key: key }]),
            _ => {
                let e = if row.peer.disabled { Edit::EnablePeer { iface: i.name.clone(), public_key: key } } else { Edit::DisablePeer { iface: i.name.clone(), public_key: key } };
                Wizard::preview_of(kind, &self.model, &i.name, Some(&row), vec![e])
            }
        };
        self.begin(w);
    }

    pub(crate) fn start_edit_peer(&mut self) {
        self.peer_wizard(Kind::EditPeer);
    }

    pub(crate) fn start_remove_peer(&mut self) {
        self.peer_wizard(Kind::RemovePeer);
    }

    pub(crate) fn start_toggle_peer(&mut self) {
        self.peer_wizard(Kind::TogglePeer);
    }

    pub(crate) fn show_client_config(&mut self) {
        let (Some(i), Some(row)) = (self.viewed().cloned(), self.selected_peer()) else { return };
        let host = if self.model.remote { self.model.label.clone() } else { "YOUR-ROUTER-ADDRESS".to_string() };
        let title = format!(" Client config for {} ", row.peer.name.clone().unwrap_or_else(|| "a device".to_string()));
        let lines = client_config_lines(&i, &row, &host);
        self.open_text(&title, lines);
    }

    pub(crate) fn key_wizard(&mut self, key: KeyEvent) {
        let Some(mut w) = self.wizard.take() else {
            self.mode = Mode::Normal;
            return;
        };
        if key.code == KeyCode::Esc {
            self.mode = if self.viewing.is_some() { Mode::Peers } else { Mode::Normal };
            return;
        }
        if w.previewing {
            match key.code {
                KeyCode::Char('y') if w.plan.is_some() => {
                    if self.confirm_apply(&mut w) {
                        return;
                    }
                }
                KeyCode::Char('n') => {
                    self.mode = if self.viewing.is_some() { Mode::Peers } else { Mode::Normal };
                    return;
                }
                _ => {}
            }
            self.wizard = Some(w);
            return;
        }
        let step = w.step;
        let is_choice = w.fields.get(step).is_some_and(|f| !f.choices.is_empty());
        if is_choice {
            if let KeyCode::Char(c) = key.code {
                if w.fields.get(step).is_some_and(|f| f.choices.iter().any(|(k, _)| *k == c)) {
                    if let Some(f) = w.fields.get_mut(step) {
                        f.picked = Some(c);
                    }
                    w.advance(&self.model);
                }
            }
        } else if let Some(f) = w.fields.get_mut(step) {
            if !f.text.key(key) && key.code == KeyCode::Enter {
                match w.check(step) {
                    Ok(()) => w.advance(&self.model),
                    Err(e) => w.error = Some(e),
                }
            }
        }
        self.wizard = Some(w);
    }

    /// `y` at the preview. Returns true when the wizard is over.
    fn confirm_apply(&mut self, w: &mut Wizard) -> bool {
        let Some(p) = w.plan.clone() else { return false };
        if p.warnings.iter().any(Warning::lockout) && !w.armed {
            w.armed = true;
            return false;
        }
        let back = if self.viewing.is_some() { Mode::Peers } else { Mode::Normal };
        let json = match serde_json::to_string(&p.edits) {
            Ok(j) => j,
            Err(e) => {
                self.status = format!("not applied: {e}");
                self.mode = back;
                return true;
            }
        };
        let sha = self.model.iface(&w.iface).map_or_else(|| crate::change::sha256_hex(b""), |i| i.sha.clone());
        let guard = p.needs_guard.then_some(self.cfg.guard_seconds);
        match self.transport.apply(&sha, &json, guard) {
            Ok(answer) => {
                self.reload = true;
                if let (Some(secs), Some((id, _))) = (guard, answer.guard) {
                    self.countdown = Some(Countdown { id, deadline: self.now() + answer.left.unwrap_or(secs) });
                    self.mode = Mode::Countdown;
                    self.status = "applied: waiting for your confirmation".into();
                } else {
                    self.mode = back;
                    self.status = "applied".into();
                }
            }
            Err(e) => {
                self.status = format!("not applied: {e}");
                self.mode = back;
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
        let back = self.back_mode();
        match key.code {
            KeyCode::Char('y') => match self.transport.confirm(&c.id) {
                Ok(()) => {
                    self.countdown = None;
                    self.reload = true;
                    self.mode = back;
                    self.status = "kept: the change stays".into();
                }
                Err(e) => {
                    self.status = format!("The confirmation did not get through ({e}). If the router cannot be reached it puts the old settings back by itself when the time runs out.");
                }
            },
            KeyCode::Char('n') | KeyCode::Esc => match self.transport.restore() {
                Ok(()) => {
                    self.countdown = None;
                    self.mode = back;
                    self.reload = true;
                    self.status = "undone: the old settings are back".into();
                }
                Err(e) => self.status = format!("could not undo it now ({e}); the router still rolls back by itself when the time runs out"),
            },
            _ => {}
        }
    }

    /// The time now: read fresh when the program supplies a clock, else the last tick.
    pub(crate) fn now(&mut self) -> u64 {
        if let Some(f) = self.clock_source {
            self.clock = f();
        }
        self.clock
    }

    /// Time passes: when the countdown runs out the router has put the old settings back.
    pub fn tick(&mut self, now: u64) {
        self.clock = now;
        if let Some(c) = &self.countdown {
            if now >= c.deadline {
                self.countdown = None;
                self.mode = self.back_mode();
                self.reload = true;
                self.recheck_at = Some(now + RECHECK_AFTER);
                self.status = "The time ran out: the router puts the old settings back by itself. Reading it again...".into();
            }
        }
        if self.recheck_at.is_some_and(|t| now >= t) {
            self.recheck_at = None;
            self.reload = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{press, sample_app, screen_text, sample_transport, app_on, FakeTransport, K1, K2, K3};
    use crate::transport::Read;
    use std::sync::Arc;

    fn on_wg9_peers() -> (App, Arc<FakeTransport>) {
        let (mut a, t) = sample_app(false);
        press(&mut a, "jj<Enter>");
        assert_eq!(a.viewing.as_deref(), Some("wg9"));
        (a, t)
    }

    /// The session arrives through the tunnel being edited.
    fn on_tunnel_session() -> (App, Arc<FakeTransport>) {
        let t = Arc::new(sample_transport(true));
        t.set(Read::Session, "10.77.0.2 5555 10.77.0.1 22");
        let (mut a, t) = app_on(t, "router.example");
        press(&mut a, "jj<Enter>");
        (a, t)
    }

    #[test]
    fn adding_an_interface_asks_five_questions_previews_and_sends_one_edit() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "a");
        let s = screen_text(&a);
        assert!(a.mode == Mode::Wizard && s.contains("Add a tunnel interface") && s.contains("> wg0_"), "{s}");
        press(&mut a, "<Enter>");
        assert!(screen_text(&a).contains("> 51822_"), "the next free port is filled in");
        press(&mut a, "<Enter>");
        assert!(screen_text(&a).contains("> 10.78.0.1/24_"), "a private network no interface uses");
        press(&mut a, "<Enter><Enter>");
        press(&mut a, "Home<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("wg0 will change like this") && s.contains("+ [Interface]") && s.contains("+ PrivateKey = (hidden)") && s.contains("+ ListenPort = 51822"), "{s}");
        assert!(s.contains("rc.conf: cloned_interfaces gets wg0") && s.contains("rc.conf: ifconfig_wg0=\"inet 10.78.0.1/24\"") && s.contains("rc.conf: ifconfig_wg0_descr=\"Home\""), "{s}");
        assert!(s.contains("/etc/start_if.wg0  is written") && s.contains("a new key pair is made on the router"), "{s}");
        assert!(s.contains("! the firewall is on: make sure it lets udp port 51822 in"), "{s}");
        assert!(s.contains("[y] apply     [n] cancel"));
        press(&mut a, "y");
        let applies = t.applies();
        assert_eq!(applies.len(), 1);
        assert_eq!(applies[0].0, crate::change::sha256_hex(b""), "a new interface starts from no file");
        assert_eq!(applies[0].1, r#"[{"op":"add_interface","iface":"wg0","listen_port":51822,"v4":"10.78.0.1/24","v6":null,"role":"Home"}]"#);
        assert_eq!(applies[0].2, None, "no guard: the session does not use this tunnel");
        assert!(a.status == "applied" && a.mode == Mode::Normal && a.take_reload());
        assert!(!applies[0].1.contains("PrivateKey"), "no key travels");
    }

    #[test]
    fn answers_are_checked_one_step_at_a_time() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "a<C-u>wg100<Enter>");
        assert!(screen_text(&a).contains("is not a WireGuard interface name") && screen_text(&a).contains("> wg100_"));
        press(&mut a, "<C-u>wg4<Enter><C-u>0<Enter>");
        assert!(screen_text(&a).contains("is not a port from 1 to 65535"));
        press(&mut a, "<C-u>70000<Enter>");
        assert!(screen_text(&a).contains("is not a port"));
        press(&mut a, "<C-u>51900<Enter><C-u>fd00:77::1/64<Enter>");
        assert!(screen_text(&a).contains("is not an IPv4 address"));
        press(&mut a, "<C-u>10.99.0.1/33<Enter>");
        assert!(screen_text(&a).contains("is not an IPv4 address"));
        press(&mut a, "<C-u>10.99.0.1/24<Enter>10.99.0.1/24<Enter>");
        assert!(screen_text(&a).contains("is not an IPv6 address"));
        press(&mut a, "<C-u><Enter>a[Peer]<Enter>");
        assert!(screen_text(&a).contains("is not an acceptable name"), "{}", screen_text(&a));
        assert!(t.applies().is_empty());
    }

    #[test]
    fn a_tunnel_with_no_address_is_refused_in_the_preview_with_a_sentence() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "a<Enter><Enter><C-u><Enter><Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("needs an IPv4 or IPv6 address") && s.contains("Esc closes"), "{s}");
        press(&mut a, "y");
        assert!(t.applies().is_empty());
    }

    #[test]
    fn a_new_interface_over_someone_elses_start_if_is_refused_in_the_preview() {
        let t = sample_transport(false);
        t.set(Read::VpnConf, &format!("{}@@ wg5 sha256={} start_if=foreign conf=absent\n", crate::testutil::SAMPLE_CONF, "0".repeat(64)));
        let (mut a, t) = app_on(Arc::new(t), "local");
        press(&mut a, "a<C-u>wg5<Enter><Enter><Enter><Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("/etc/start_if.wg5 exists and vbsd-vpn did not write it") && s.contains("Esc closes"), "{s}");
        press(&mut a, "y");
        assert!(t.applies().is_empty());
    }

    #[test]
    fn escape_at_every_step_changes_nothing() {
        for steps in 0..6 {
            let (mut a, t) = sample_app(false);
            press(&mut a, "a");
            for _ in 0..steps {
                press(&mut a, "<Enter>");
            }
            press(&mut a, "<Esc>");
            assert_eq!(a.mode, Mode::Normal, "{steps}");
            assert!(t.applies().is_empty() && a.wizard.is_none());
        }
        let (mut a, t) = on_wg9_peers();
        for steps in 0..6 {
            press(&mut a, "a");
            for _ in 0..steps {
                press(&mut a, "<Enter>");
            }
            press(&mut a, "<Esc>");
            assert_eq!(a.mode, Mode::Peers, "{steps}");
        }
        assert!(t.applies().is_empty());
    }

    #[test]
    fn adding_a_peer_fills_in_the_next_free_addresses_and_shows_the_change() {
        let (mut a, t) = on_wg9_peers();
        press(&mut a, "aTablet<Enter>");
        press(&mut a, K3);
        press(&mut a, "<Enter>");
        assert!(screen_text(&a).contains("> 10.77.0.4/32, fd00:77::3/128_"), "{}", screen_text(&a));
        press(&mut a, "<Enter><Enter>25<Enter>");
        assert!(screen_text(&a).contains("preshared key"));
        press(&mut a, "n");
        let s = screen_text(&a);
        assert!(s.contains("+ # name: Tablet") && s.contains(&format!("+ PublicKey = {K3}")) && s.contains("+ AllowedIPs = 10.77.0.4/32, fd00:77::3/128") && s.contains("+ PersistentKeepalive = 25"), "{s}");
        assert!(s.contains("now: the peers are reloaded; other peers keep their sessions"), "{s}");
        press(&mut a, "y");
        let ap = t.applies();
        assert_eq!(ap[0].0, "9".repeat(64), "the hash of the config it was previewed from");
        assert_eq!(ap[0].1, format!(r#"[{{"op":"add_peer","iface":"wg9","public_key":"{K3}","label":"Tablet","allowed":["10.77.0.4/32","fd00:77::3/128"],"endpoint":null,"keepalive":25,"preshared":false}}]"#));
        assert_eq!(a.mode, Mode::Peers);
    }

    #[test]
    fn a_preshared_key_is_asked_for_by_name_and_never_shown() {
        let (mut a, t) = on_wg9_peers();
        press(&mut a, "a<Enter>");
        press(&mut a, K3);
        press(&mut a, "<Enter><Enter><Enter><Enter>y");
        let s = screen_text(&a);
        assert!(s.contains("+ PresharedKey = (hidden)"), "the preview names the key line but never a key: {s}");
        press(&mut a, "y");
        assert!(t.applies()[0].1.contains(r#""preshared":true"#));
    }

    #[test]
    fn a_bad_key_a_duplicate_or_a_hostile_name_does_not_get_through() {
        let (mut a, t) = on_wg9_peers();
        press(&mut a, "a<Enter>notakey<Enter>");
        assert!(screen_text(&a).contains("44 characters of base64"), "{}", screen_text(&a));
        press(&mut a, "<C-u>");
        press(&mut a, K1);
        press(&mut a, "<Enter><C-u>10.77.0.9/32<Enter><Enter><Enter>n");
        let s = screen_text(&a);
        assert!(s.contains("already a peer"), "{s}");
        press(&mut a, "y");
        assert!(t.applies().is_empty());
        press(&mut a, "<Esc>a<C-u>x]\n<Enter>");
        assert!(screen_text(&a).contains("is not an acceptable name"));
    }

    #[test]
    fn overlapping_addresses_and_an_exit_node_are_warned_about() {
        let (mut a, _) = on_wg9_peers();
        press(&mut a, "a<Enter>");
        press(&mut a, K3);
        press(&mut a, "<Enter><C-u>10.77.0.2/32, 0.0.0.0/0<Enter><Enter><Enter>n");
        let s = screen_text(&a);
        assert!(s.contains("overlap") && s.contains("all addresses (0.0.0.0/0 or ::/0)"), "{s}");
        assert!(s.contains("IPv4 forwarding is off"), "forwarding is not enabled in the sample rc.conf: {s}");
    }

    #[test]
    fn disable_and_enable_a_peer_are_one_keystroke_and_a_preview() {
        let (mut a, t) = on_wg9_peers();
        press(&mut a, "d");
        let s = screen_text(&a);
        assert!(s.contains("+ # disabled") && s.contains("+ #~ [Peer]") && s.contains("- [Peer]"), "{s}");
        press(&mut a, "y");
        assert!(t.applies()[0].1.contains(r#""op":"disable_peer""#));
        press(&mut a, "j");
        press(&mut a, "d");
        press(&mut a, "y");
        assert!(t.applies()[1].1.contains(r#""op":"enable_peer""#) && t.applies()[1].1.contains(K2));
    }

    #[test]
    fn removing_a_peer_shows_what_goes() {
        let (mut a, t) = on_wg9_peers();
        press(&mut a, "x");
        let s = screen_text(&a);
        assert!(s.contains("- # name: Phone") && s.contains(&format!("- PublicKey = {K1}")), "{s}");
        press(&mut a, "n");
        assert!(t.applies().is_empty() && a.mode == Mode::Peers);
        press(&mut a, "xy");
        assert!(t.applies()[0].1.contains(r#""op":"remove_peer""#));
    }

    #[test]
    fn editing_a_peer_starts_from_what_it_has() {
        let (mut a, t) = on_wg9_peers();
        press(&mut a, "e");
        assert!(screen_text(&a).contains("> Phone_"));
        press(&mut a, "<Enter>");
        assert!(screen_text(&a).contains("> 10.77.0.2/32, fd00:77::2/128_"));
        press(&mut a, "<Enter><Enter>");
        assert!(screen_text(&a).contains("> 25_"));
        press(&mut a, "<C-u>30<Enter>");
        let s = screen_text(&a);
        assert!(s.contains("- PersistentKeepalive = 25") && s.contains("+ PersistentKeepalive = 30"), "{s}");
        press(&mut a, "y");
        assert!(t.applies()[0].1.contains(r#""op":"set_peer""#) && t.applies()[0].1.contains(r#""keepalive":30"#));
    }

    #[test]
    fn changing_an_address_is_previewed_with_the_rc_lines() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "jje");
        assert!(screen_text(&a).contains("> 10.77.0.1/24_"));
        press(&mut a, "<C-u>10.78.0.1/24<Enter><Enter>");
        let s = screen_text(&a);
        assert!(s.contains("rc.conf: ifconfig_wg9=\"inet 10.78.0.1/24\"") && s.contains("now: wg9 gets its new address"), "{s}");
        press(&mut a, "y");
        assert!(t.applies()[0].1.contains(r#""op":"set_address""#));
    }

    #[test]
    fn removing_an_interface_says_everything_that_goes_and_what_stays() {
        let (mut a, t) = sample_app(false);
        press(&mut a, "jjx");
        let s = screen_text(&a);
        assert!(s.contains("is removed, with its keys and peers") && s.contains("/etc/start_if.wg9  is removed") && s.contains("rc.conf: cloned_interfaces loses wg9") && s.contains("wg9 is destroyed; its tunnel stops"), "{s}");
        assert!(s.contains("- PrivateKey = (hidden)"), "{s}");
        press(&mut a, "y");
        assert!(t.applies()[0].1.contains(r#""op":"remove_interface""#));
    }

    #[test]
    fn a_change_through_the_session_interface_needs_a_second_y_and_a_guard() {
        let (mut a, t) = on_tunnel_session();
        press(&mut a, "x");
        let s = screen_text(&a);
        assert!(s.contains("! this session arrives through wg9") || s.contains("this session arrives through wg9"), "{s}");
        assert!(s.contains("apply (you will have to confirm it)"), "{s}");
        press(&mut a, "y");
        assert!(t.applies().is_empty(), "the first y only arms");
        assert!(screen_text(&a).contains("This can cut your connection"));
        press(&mut a, "y");
        let ap = t.applies();
        assert_eq!(ap.len(), 1);
        assert_eq!(ap[0].2, Some(60));
        assert_eq!(a.mode, Mode::Countdown);
        assert!(screen_text(&a).contains("rolls back by itself in 60 s"));
    }

    #[test]
    fn the_countdown_counts_from_what_the_router_says_is_left() {
        let (mut a, t) = on_tunnel_session();
        t.set_guard_left(35);
        press(&mut a, "xyy");
        assert_eq!(a.countdown.as_ref().unwrap().deadline, 1035);
        assert!(screen_text(&a).contains("in 35 s"), "{}", screen_text(&a));
    }

    #[test]
    fn keep_undo_and_running_out_of_time() {
        let (mut a, t) = on_tunnel_session();
        press(&mut a, "xyy");
        press(&mut a, "y");
        assert_eq!((t.confirms(), a.status.as_str(), a.mode), (vec!["1000".to_string()], "kept: the change stays", Mode::Peers));
        let (mut a, t) = on_tunnel_session();
        press(&mut a, "xyyn");
        assert_eq!((t.restores(), a.status.as_str()), (1, "undone: the old settings are back"));
        let (mut a, t) = on_tunnel_session();
        press(&mut a, "xyy");
        a.tick(1061);
        assert!(a.countdown.is_none() && a.mode == Mode::Peers && a.status.contains("The time ran out") && a.take_reload());
        a.tick(1062);
        assert!(!a.take_reload(), "not yet");
        a.tick(1064);
        assert!(a.take_reload(), "read again after the router's own rollback had time to finish");
        a.tick(1070);
        assert!(!a.take_reload(), "only once");
        assert!(t.confirms().is_empty());
    }

    #[test]
    fn a_failed_confirmation_says_the_router_rolls_back_by_itself() {
        let (mut a, t) = on_tunnel_session();
        t.fail_confirm("connection timed out");
        press(&mut a, "xyyy");
        assert!(a.countdown.is_some() && a.mode == Mode::Countdown);
        assert!(a.status.contains("timed out") && a.status.contains("by itself"), "{}", a.status);
    }

    #[test]
    fn a_refused_apply_is_shown_in_the_helpers_words() {
        let (mut a, t) = on_wg9_peers();
        t.fail_apply("the config changed since the preview was made");
        press(&mut a, "xy");
        assert_eq!(a.status, "not applied: the config changed since the preview was made");
        assert_eq!(a.mode, Mode::Peers);
        assert!(a.countdown.is_none());
    }

    #[test]
    fn the_client_config_has_a_placeholder_for_the_private_key_and_no_key_of_ours() {
        let (mut a, _) = on_wg9_peers();
        press(&mut a, "c");
        let s = screen_text(&a);
        assert!(a.mode == Mode::Text && s.contains("Client config for Phone"), "{s}");
        for want in ["PrivateKey = <paste the private key the device made>", "Address = 10.77.0.2/32, fd00:77::2/128", "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "Endpoint = YOUR-ROUTER-ADDRESS:51820", "AllowedIPs = 10.77.0.0/24, fd00:77::/64", "PersistentKeepalive = 25"] {
            assert!(s.contains(want), "{want} missing in:\n{s}");
        }
        press(&mut a, "q");
        assert_eq!(a.mode, Mode::Peers);
    }

    #[test]
    fn a_remote_client_config_names_the_router_and_a_preshared_key_stays_on_the_router() {
        let t = Arc::new(sample_transport(true));
        t.set(Read::VpnConf, &crate::testutil::SAMPLE_CONF.replace("AllowedIPs = 10.77.0.2/32, fd00:77::2/128\n", "PresharedKey = (hidden)\nAllowedIPs = 10.77.0.2/32, fd00:77::2/128\n"));
        let (mut a, _) = app_on(t, "router.example");
        press(&mut a, "jj<Enter>c");
        let s = screen_text(&a);
        assert!(s.contains("Endpoint = router.example:51820") && s.contains("PresharedKey = <this peer has one; it stays on the router"), "{s}");
        assert!(!s.contains("(hidden)"));
    }

    #[test]
    fn the_client_config_of_a_stopped_interface_says_the_key_is_unknown() {
        let t = sample_transport(false);
        t.set(Read::Wg, "");
        let (mut a, _) = app_on(Arc::new(t), "local");
        press(&mut a, "jj<Enter>c");
        assert!(screen_text(&a).contains("PublicKey = (unknown: the interface is not running"));
    }

    #[test]
    fn line_diff_shows_only_what_differs() {
        assert_eq!(line_diff("a\nb\nc\n", "a\nc\nd\n"), ["- b", "+ d"]);
        assert!(line_diff("a\n", "a\n").is_empty());
        assert_eq!(line_diff("", "x\n\ny\n"), ["+ x", "+ y"]);
    }

    #[test]
    fn hostile_text_typed_into_any_field_never_reaches_a_request() {
        let (mut a, t) = on_wg9_peers();
        for hostile in ["x\u{0}y", "a b", "-oProxy", &"z".repeat(300)] {
            press(&mut a, "a");
            press(&mut a, "<Enter>");
            press(&mut a, hostile);
            press(&mut a, "<Enter><Esc>");
        }
        assert!(t.applies().is_empty());
        assert_eq!(a.mode, Mode::Peers);
    }
}
