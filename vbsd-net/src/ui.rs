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

const KEYS: &str = "j/k move  Enter detail  e edit  a advanced  A box settings  v add vlan  d remove vlan  g routes  f first setup  r reload  ? help  q quit";

pub fn draw(frame: &mut Frame, app: &App, color: bool) {
    let area = frame.area();
    let width = usize::from(area.width);
    let notes: Vec<String> = app.model.notes.clone();
    let note_rows: usize = notes.iter().map(|n| wrapped_rows(n, width)).sum();
    let status_rows = wrapped_rows(&app.status, width).max(1);
    let footer = match &app.helper {
        HelperState::Ready => KEYS.to_string(),
        HelperState::Missing(why) => format!("{KEYS}  |  read-only: {why}"),
    };
    let footer_rows = wrapped_rows(&footer, width).max(1);
    let to_u16 = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
    let [header, body, notes_area, status, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(to_u16(note_rows)),
        Constraint::Length(to_u16(status_rows)),
        Constraint::Length(to_u16(footer_rows)),
    ])
    .areas(area);

    let m = &app.model;
    let rows = m.rows();
    frame.render_widget(Paragraph::new(format!("vbsd-net  |  {}  |  {} interfaces", m.label, rows.len())).style(Style::default().add_modifier(Modifier::BOLD)), header);
    draw_list(frame, body, app);
    if !notes.is_empty() {
        let lines: Vec<Line> = notes.into_iter().map(|n| Line::styled(n, tint(color, Color::Red))).collect();
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), notes_area);
    }
    frame.render_widget(Paragraph::new(app.status.clone()).wrap(Wrap { trim: false }), status);
    frame.render_widget(Paragraph::new(footer).style(Style::default().add_modifier(Modifier::DIM)).wrap(Wrap { trim: false }), foot);
    match app.mode {
        Mode::Normal => {}
        Mode::Detail => draw_popup(frame, area, " Interface ", &app.detail_lines(), 80),
        Mode::Help => draw_popup(frame, area, " Keys ", &help_lines(), 78),
        Mode::Wizard => {
            if let Some(w) = &app.wizard {
                draw_popup(frame, area, &w.popup_title(), &w.screen_lines(), 96);
            }
        }
        Mode::Countdown => {
            let left = app.countdown.as_ref().map_or(0, |c| c.deadline.saturating_sub(app.clock));
            draw_popup(frame, area, " Keep this change? ", &crate::wizard::countdown_lines(left), 96);
        }
        Mode::Done => draw_popup(frame, area, " Done ", &app.done_lines, 100),
    }
}

fn draw_list(frame: &mut Frame, area: Rect, app: &App) {
    let rows = app.model.rows();
    let header = Row::new(["Interface", "Role", "IPv4", "IPv6", "Link", "Note"].map(Cell::from)).style(Style::default().add_modifier(Modifier::BOLD));
    let table_rows: Vec<Row> = rows
        .iter()
        .map(|r| {
            let note = if r.custom {
                "read-only (custom line)"
            } else if r.live_only && app.new_cards.contains(&r.name) {
                "new card, not set up (f)"
            } else if r.live_only {
                "not in rc.conf"
            } else if app.model.session.as_deref() == Some(r.name.as_str()) {
                "your connection"
            } else {
                ""
            };
            Row::new([Cell::from(r.name.clone()), Cell::from(r.role.clone()), Cell::from(r.v4.clone()), Cell::from(r.v6.clone()), Cell::from(r.link.clone()), Cell::from(note)])
        })
        .collect();
    let widths = [Constraint::Length(12), Constraint::Length(8), Constraint::Length(24), Constraint::Length(30), Constraint::Length(11), Constraint::Min(15)];
    let table = Table::new(table_rows, widths).header(header).row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = TableState::default().with_selected(if rows.is_empty() { None } else { Some(app.cursor) });
    frame.render_stateful_widget(table, area, &mut state);
}

fn help_lines() -> Vec<String> {
    [
        "j / k, arrows   move up and down",
        "Home / End      first / last row",
        "Enter           details of the highlighted interface",
        "e               edit it: role, IPv4, IPv6 (needs the helper)",
        "a               advanced: hardware offloads of the card (checksum, tso, lro)",
        "A               settings of the whole box: IPv6 picture, address preference, ARP log",
        "v               add a VLAN on it",
        "d               remove the highlighted VLAN",
        "g               default gateways and forwarding",
        "f               first setup: walk every interface, then routes",
        "r               read everything again",
        "?               this help",
        "q  quit (closes a popup first)",
        "",
        "Esc closes this help.",
    ]
    .iter()
    .map(|l| (*l).to_string())
    .collect()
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
    use crate::testutil::{sample_app, sample_transport, screen_text};
    use crate::transport::Read;

    #[test]
    fn the_list_shows_role_v4_v6_and_link_for_every_nic() {
        let (a, _) = sample_app(false);
        let s = screen_text(&a);
        for want in ["Interface", "Role", "IPv4", "IPv6", "Link", "em0", "WAN", "dhcp (203.0.113.10/24)", "slaac (2001:db8:ff::10/64)", "em1", "LAN", "192.0.2.1/24", "2001:db8:1::1/64", "em2", "no carrier", "up"] {
            assert!(s.contains(want), "{want} missing in:\n{s}");
        }
    }

    #[test]
    fn vlans_show_under_their_parent_with_their_role() {
        let (a, _) = sample_app(false);
        let s = screen_text(&a);
        let lines: Vec<&str> = s.lines().collect();
        let em1 = lines.iter().position(|l| l.starts_with("em1 ")).unwrap();
        assert!(lines[em1 + 1].contains("em1.10") && lines[em1 + 1].contains("IoT"), "{s}");
    }

    #[test]
    fn custom_live_only_and_session_rows_are_marked() {
        let (a, _) = sample_app(false);
        let s = screen_text(&a);
        let line = |name: &str| s.lines().find(|l| l.starts_with(name)).unwrap_or_default().to_string();
        assert!(line("em3 ").contains("read-only"), "{s}");
        assert!(line("em2 ").contains("not in rc.conf"), "{s}");
        assert!(line("em1 ").contains("your connection"), "{s}");
    }

    #[test]
    fn the_header_says_where_the_tool_is_looking() {
        let (a, _) = sample_app(false);
        assert!(screen_text(&a).lines().next().unwrap().contains("local"));
        let (r, _) = sample_app(true);
        assert!(screen_text(&r).lines().next().unwrap().contains("router.example"));
    }

    #[test]
    fn a_failing_source_is_stated_and_the_rest_is_still_shown() {
        let t = sample_transport(false);
        t.fail(Read::Ifconfig, "ifconfig failed: boom");
        let model = crate::model::load(&t, "local");
        let cfg = crate::config::parse("").unwrap();
        let a = crate::app::App::new(model, cfg, crate::app::HelperState::Ready, std::sync::Arc::new(t));
        let s = screen_text(&a);
        assert!(s.contains("boom") && s.contains("em0"), "{s}");
    }

    #[test]
    fn a_long_status_message_wraps_so_its_ending_is_never_lost() {
        let (mut a, _) = sample_app(false);
        a.status = "the change could not be applied (the helper said something very long indeed about why this did not work); rc.conf was put back as it was, nothing changed".into();
        let s = screen_text(&a);
        assert!(s.contains("nothing changed"), "{s}");
        assert!(s.contains("Interface") && s.contains("j/k move"), "the list and the footer are still there");
    }

    #[test]
    fn a_short_status_takes_one_line_and_the_footer_follows() {
        let (mut a, _) = sample_app(false);
        a.status = "ok".into();
        let s = screen_text(&a);
        let lines: Vec<&str> = s.lines().collect();
        let row = lines.iter().position(|l| l.trim() == "ok").unwrap();
        assert!(lines[row + 1].contains("j/k move"), "{s}");
    }
}
