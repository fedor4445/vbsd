//! Drawing the screen.

use crate::app::{App, HelperState, Mode};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

fn tint(color: bool, c: Color) -> Style {
    if color {
        Style::default().fg(c)
    } else {
        Style::default()
    }
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

/// How many screen rows a line takes when it is wrapped at words into `width` columns (a long
/// word is cut). Slightly generous on purpose: it decides what must be scrolled into view.
fn wrapped_rows(line: &str, width: usize) -> usize {
    let width = width.max(1);
    let mut rows = 1;
    let mut used = 0;
    for word in line.split(' ') {
        let len = word.chars().count();
        let need = if used == 0 { len } else { used + 1 + len };
        if need <= width {
            used = need;
        } else if len <= width {
            rows += 1;
            used = len;
        } else {
            let extra = usize::from(used > 0);
            rows += extra + (len - 1) / width;
            used = len - ((len - 1) / width) * width;
        }
    }
    rows
}

/// The height a bordered popup needs for `lines` at `width` (borders included) and how many rows to
/// scroll when the screen is too small, so the end of the text is the part that stays visible.
fn fit_popup(lines: &[String], width: u16, screen_height: u16) -> (u16, u16) {
    let inner = usize::from(width.saturating_sub(2)).max(1);
    let rows: usize = lines.iter().map(|l| wrapped_rows(l, inner)).sum();
    let wanted = u16::try_from(rows + 2).unwrap_or(u16::MAX).max(8);
    let height = wanted.min(screen_height);
    (height, wanted - height)
}

const KEYS_IFACES: &str = "j/k move  Enter peers  i info  a add interface  e address  x remove  w config  s status  r reload  ? help  q quit";
const KEYS_TS: &str = "j/k move  e service on  x service off  l log in  p settings  u connect  d disconnect  r reload  t tunnels  ? help";
const KEYS_PEERS: &str = "j/k move  Enter detail  a add peer  e edit  d disable/enable  x remove  c client config  w config  s status  Esc back  ? help";

pub fn draw(frame: &mut Frame, app: &App, color: bool) {
    let area = frame.area();
    let width = usize::from(area.width);
    let to_u16 = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
    let notes: Vec<String> = app.model.notes.clone();
    let note_rows: usize = notes.iter().map(|n| wrapped_rows(n, width)).sum();
    let status_rows = wrapped_rows(&app.status, width).max(1);
    let keys = if app.ts_ui.active {
        KEYS_TS
    } else if app.viewing.is_some() {
        KEYS_PEERS
    } else {
        KEYS_IFACES
    };
    let footer = match &app.helper {
        HelperState::Ready => keys.to_string(),
        HelperState::Missing(why) => format!("{keys}  |  read-only: {why}"),
    };
    let footer_rows = wrapped_rows(&footer, width).max(1);
    let info = if app.ts_ui.active { String::new() } else { info_line(app) };
    let info_rows = wrapped_rows(&info, width).max(1);
    let [header, body, info_area, notes_area, status, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(to_u16(info_rows)),
        Constraint::Length(to_u16(note_rows)),
        Constraint::Length(to_u16(status_rows)),
        Constraint::Length(to_u16(footer_rows)),
    ])
    .areas(area);

    let m = &app.model;
    let (on, total) = m.peer_count();
    let session = m.session.as_deref().map_or_else(String::new, |s| format!("  |  your session arrives on {s}"));
    let title = if app.ts_ui.active {
        format!("vbsd-vpn  |  {}  |  Tailscale{session}", m.label)
    } else {
        match app.viewed() {
        Some(i) => format!("vbsd-vpn  |  {}  |  {} {}{session}", m.label, i.name, i.role().unwrap_or("")),
        None => format!("vbsd-vpn  |  {}  |  {} interface{}, {on} of {total} peers enabled{session}", m.label, m.ifaces.len(), if m.ifaces.len() == 1 { "" } else { "s" }),
        }
    };
    frame.render_widget(Paragraph::new(title).style(Style::default().add_modifier(Modifier::BOLD)), header);
    if app.ts_ui.active {
        draw_ts(frame, body, app);
    } else if app.viewing.is_some() {
        draw_peers(frame, body, app);
    } else {
        draw_ifaces(frame, body, app);
    }
    frame.render_widget(Paragraph::new(info).style(Style::default().add_modifier(Modifier::DIM)).wrap(Wrap { trim: false }), info_area);
    if !notes.is_empty() {
        let lines: Vec<Line> = notes.into_iter().map(|n| Line::styled(n, tint(color, Color::Red))).collect();
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), notes_area);
    }
    frame.render_widget(Paragraph::new(app.status.clone()).wrap(Wrap { trim: false }), status);
    frame.render_widget(Paragraph::new(footer).style(Style::default().add_modifier(Modifier::DIM)).wrap(Wrap { trim: false }), foot);
    match app.mode {
        Mode::Normal | Mode::Peers | Mode::Ts => {}
        Mode::TsWizard => {
            if let Some(w) = &app.ts_ui.wizard {
                draw_popup(frame, area, &w.popup_title(), &w.screen_lines(), 100);
            }
        }
        Mode::Detail => draw_popup(frame, area, if app.viewing.is_some() { " Peer " } else { " Interface " }, &app.detail_lines(), 100),
        Mode::Help => draw_popup(frame, area, " Keys ", &help_lines(), 84),
        Mode::Wizard => {
            if let Some(w) = &app.wizard {
                draw_popup(frame, area, &w.popup_title(), &w.screen_lines(), 110);
            }
        }
        Mode::Countdown => {
            let left = app.countdown.as_ref().map_or(0, |c| c.deadline.saturating_sub(app.clock));
            draw_popup(frame, area, " Keep this change? ", &crate::wizard::countdown_lines(left), 96);
        }
        Mode::Text => {
            if let Some(t) = &app.text {
                // The popup is as tall as the whole text needs, whatever the scroll: only the text moves.
                draw_scrolled_popup(frame, area, &t.title, &t.lines, t.scroll, 108);
            }
        }
    }
}

/// One line under the list: why the highlighted interface cannot be edited, or a caution.
fn info_line(app: &App) -> String {
    let i = if app.viewing.is_some() { app.viewed() } else { app.selected() };
    let Some(i) = i else { return String::new() };
    match (i.read_only_reason(), i.caution()) {
        (Some(r), _) => format!("{} is read-only: {r}.", i.name),
        (None, Some(c)) => format!("Note: {c}."),
        (None, None) => String::new(),
    }
}

fn draw_ts(frame: &mut Frame, area: Rect, app: &App) {
    let Some(v) = app.model.ts.as_ref() else { return };
    let summary = crate::tsui::summary_lines(v);
    let top = u16::try_from(summary.len()).unwrap_or(2).saturating_add(1).min(area.height.saturating_sub(3));
    let [head, list] = Layout::vertical([Constraint::Length(top), Constraint::Min(1)]).areas(area);
    frame.render_widget(Paragraph::new(summary.into_iter().map(Line::from).collect::<Vec<_>>()).wrap(Wrap { trim: false }), head);
    let header = Row::new(["Device", "State", "Role", "Addresses"].map(Cell::from)).style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = v
        .status
        .peers
        .iter()
        .map(|p| {
            let role = match (p.exit_node, p.exit_node_option) {
                (true, _) => "exit node in use",
                (false, true) => "can be an exit node",
                _ => "",
            };
            Row::new([p.name.clone(), if p.online { "online".to_string() } else { "offline".to_string() }, role.to_string(), p.addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")])
        })
        .collect();
    let table = Table::new(rows, [Constraint::Length(24), Constraint::Length(9), Constraint::Length(20), Constraint::Min(10)]).header(header).row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = TableState::default().with_selected(Some(app.ts_ui.cursor));
    frame.render_stateful_widget(table, list, &mut state);
}

fn draw_ifaces(frame: &mut Frame, area: Rect, app: &App) {
    let header = Row::new(["Interface", "For", "Address", "Port", "Peers", "State"].map(Cell::from)).style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .model
        .ifaces
        .iter()
        .map(|i| {
            let peers = &i.state.file.peers;
            let on = peers.iter().filter(|p| !p.disabled).count();
            let state = match (i.read_only_reason().is_some(), i.up()) {
                (true, true) => "up, read-only",
                (true, false) => "down, read-only",
                (false, true) => "up",
                (false, false) => "not running",
            };
            Row::new([
                Cell::from(i.name.clone()),
                Cell::from(i.role().unwrap_or("").to_string()),
                Cell::from(i.addresses().join(", ")),
                Cell::from(i.port().map_or(String::new(), |p| p.to_string())),
                Cell::from(format!("{on}/{}", peers.len())),
                Cell::from(state),
            ])
        })
        .collect();
    let widths = [Constraint::Length(10), Constraint::Length(14), Constraint::Length(36), Constraint::Length(6), Constraint::Length(7), Constraint::Min(12)];
    let table = Table::new(rows, widths).header(header).row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = TableState::default().with_selected(if app.model.ifaces.is_empty() { None } else { Some(app.cursor) });
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_peers(frame: &mut Frame, area: Rect, app: &App) {
    let Some(i) = app.viewed() else { return };
    let peers = i.peers();
    let header = Row::new(["Name", "Key", "Addresses", "Handshake", "Transfer", "State"].map(Cell::from)).style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = peers
        .iter()
        .map(|r| {
            let p = &r.peer;
            let (hs, tr) = match &r.live {
                Some(l) => (crate::app::age(l.handshake, app.clock), format!("{} in, {} out", crate::app::bytes(l.rx), crate::app::bytes(l.tx))),
                None => ("-".to_string(), "-".to_string()),
            };
            Row::new([
                Cell::from(p.name.clone().unwrap_or_default()),
                Cell::from(crate::app::short_key(&p.public_key)),
                Cell::from(p.allowed.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")),
                Cell::from(hs),
                Cell::from(tr),
                Cell::from(if p.disabled { "disabled" } else { "enabled" }),
            ])
        })
        .collect();
    let widths = [Constraint::Length(14), Constraint::Length(12), Constraint::Length(28), Constraint::Length(14), Constraint::Length(22), Constraint::Min(8)];
    let table = Table::new(rows, widths).header(header).row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = TableState::default().with_selected(if peers.is_empty() { None } else { Some(app.peer_cursor) });
    frame.render_stateful_widget(table, area, &mut state);
}

fn help_lines() -> Vec<String> {
    [
        "j / k, arrows   move up and down            Home / End   first / last",
        "Enter           open the interface's peers / a peer's details",
        "i               details of the highlighted interface",
        "a               add an interface (in the list) or a peer (in the peers)",
        "e               change an interface's address, or edit a peer",
        "d               disable or enable a peer (it stays in the config)",
        "x               remove the highlighted interface or peer",
        "c               a client config to paste into a device's WireGuard app",
        "w               show the config file (keys are always hidden)",
        "s               show the running status of the interface",
        "r               read everything again",
        "Esc             back from the peers; closes a popup",
        "?               this help        q  quit (closes a popup first)",
        "",
        "Keys are made on the router; a private key is never shown or sent.",
        "Esc closes this help.",
    ]
    .iter()
    .map(|l| (*l).to_string())
    .collect()
}

/// A popup sized for all of `lines`, showing them from line `from`. A popup that is sized for what
/// is left would shrink with every line scrolled away.
fn draw_scrolled_popup(frame: &mut Frame, area: Rect, title: &str, lines: &[String], from: usize, width: u16) {
    let width = width.min(area.width);
    let (height, _) = fit_popup(lines, width, area.height);
    let shown: Vec<String> = lines.iter().skip(from).cloned().collect();
    let (_, auto) = fit_popup(&shown, width, area.height);
    let rect = centered(area, width, height);
    frame.render_widget(Clear, rect);
    let text: Vec<Line> = shown.iter().map(|l| Line::from(l.clone())).collect();
    frame.render_widget(Paragraph::new(text).block(Block::bordered().title(title.to_string())).wrap(Wrap { trim: false }).scroll((auto, 0)), rect);
}

fn draw_popup(frame: &mut Frame, area: Rect, title: &str, lines: &[String], width: u16) {
    let width = width.min(area.width);
    let (height, scroll) = fit_popup(lines, width, area.height);
    let rect = centered(area, width, height);
    frame.render_widget(Clear, rect);
    let text: Vec<Line> = lines.iter().map(|l| Line::from(l.clone())).collect();
    frame.render_widget(Paragraph::new(text).block(Block::bordered().title(title.to_string())).wrap(Wrap { trim: false }).scroll((scroll, 0)), rect);
}

#[cfg(test)]
mod tests {
    use crate::testutil::{press, sample_app, sample_transport, screen_text};
    use crate::transport::Read;

    #[test]
    fn the_list_shows_each_interface_with_role_address_port_peers_and_state() {
        let (a, _) = sample_app(false);
        let s = screen_text(&a);
        for want in ["Interface", "For", "Address", "Port", "Peers", "State", "wg9", "Road", "10.77.0.1/24, fd00:77::1/64", "51820", "1/2", "up", "wg1", "down, read-only", "wg7", "up, read-only"] {
            assert!(s.contains(want), "{want} missing in:\n{s}");
        }
        assert!(s.contains("3 interfaces, 1 of 2 peers enabled") && s.contains("session arrives on vtnet1"), "{s}");
    }

    #[test]
    fn the_peers_show_name_short_key_addresses_handshake_transfer_and_state() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jj<Enter>");
        let s = screen_text(&a);
        for want in ["Name", "Key", "Addresses", "Handshake", "Transfer", "State", "Phone", "AAAAAAAA...", "10.77.0.2/32, fd00:77::2/128", "5 s ago", "124 B in, 392 B out", "enabled", "Laptop", "disabled", "wg9 Road"] {
            assert!(s.contains(want), "{want} missing in:\n{s}");
        }
        assert!(!s.contains(crate::testutil::K1), "only a short key is shown in the table");
    }

    #[test]
    fn a_peer_that_never_connected_shows_dashes() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jj<Enter>j");
        let row = screen_text(&a).lines().find(|l| l.contains("Laptop")).unwrap().to_string();
        assert!(row.contains("BBBBBBBB...") && row.contains(" - ") && row.contains("disabled"), "{row}");
    }

    #[test]
    fn a_failing_source_is_stated_and_the_rest_is_still_shown() {
        let t = sample_transport(false);
        t.fail(Read::Wg, "wg failed: boom");
        let a = crate::app::App::new(crate::model::load(&t, "local"), crate::config::parse("").unwrap(), crate::app::HelperState::Ready, std::sync::Arc::new(t));
        let s = screen_text(&a);
        assert!(s.contains("boom") && s.contains("wg9"), "{s}");
    }

    #[test]
    fn a_long_status_message_wraps_so_its_ending_is_never_lost() {
        let (mut a, _) = sample_app(false);
        a.status = "the change could not be applied (the helper said something very long indeed about why this did not work); the old settings were put back as they were, nothing changed".into();
        let s = screen_text(&a);
        assert!(s.contains("nothing changed"), "{s}");
        assert!(s.contains("Interface") && s.contains("j/k move"), "the list and the footer are still there");
    }

    #[test]
    fn a_router_with_no_tunnels_still_draws_and_says_how_to_start() {
        let t = sample_transport(false);
        t.set(Read::VpnConf, "");
        t.set(Read::Wg, "");
        t.set(Read::RcConf, "");
        let a = crate::app::App::new(crate::model::load(&t, "local"), crate::config::parse("").unwrap(), crate::app::HelperState::Ready, std::sync::Arc::new(t));
        let s = screen_text(&a);
        assert!(s.contains("0 interfaces") && s.contains("Interface") && s.contains("a add interface"), "{s}");
    }

    #[test]
    fn nothing_on_screen_ever_holds_a_key() {
        let (mut a, _) = sample_app(false);
        let mut all = screen_text(&a);
        for keys in ["jji", "<Esc><Enter>", "w", "<Esc>s", "<Esc>c", "<Esc>"] {
            press(&mut a, keys);
            all.push_str(&screen_text(&a));
        }
        let private_like = ["yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "PrivateKey = yAnz"];
        assert!(private_like.iter().all(|k| !all.contains(k)));
        assert!(!all.contains("PrivateKey = AAAA"), "{all}");
    }

    /// Rows between the popup's top and bottom border on the screen.
    fn popup_rows(screen: &str) -> usize {
        let lines: Vec<&str> = screen.lines().collect();
        let top = lines.iter().position(|l| l.contains('┌')).unwrap_or(0);
        let bottom = lines.iter().position(|l| l.contains('└')).unwrap_or(0);
        bottom.saturating_sub(top) + 1
    }

    #[test]
    fn scrolling_a_text_view_moves_the_text_and_never_shrinks_the_popup() {
        let (mut a, _) = sample_app(false);
        press(&mut a, "jjw");
        let before = screen_text(&a);
        let rows = popup_rows(&before);
        let first = before.lines().find(|l| l.contains("│")).unwrap_or_default().to_string();
        for _ in 0..3 {
            press(&mut a, "j");
        }
        let after = screen_text(&a);
        assert_eq!(popup_rows(&after), rows, "the popup keeps its size while the text moves:\n{after}");
        assert_ne!(after.lines().find(|l| l.contains("│")).unwrap_or_default(), first, "the first visible line changed:\n{after}");
        press(&mut a, "<End>");
        assert_eq!(popup_rows(&screen_text(&a)), rows, "also at the end");
    }
}
