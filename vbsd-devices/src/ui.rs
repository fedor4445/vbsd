//! Drawing the screen.

use crate::app::{App, Mode};
use crate::devices::{Device, How};
use crate::model::Availability;
use crate::wizard::Wizard;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

fn tint(color: bool, c: Color) -> Style {
    if color {
        Style::default().fg(c)
    } else {
        Style::default()
    }
}

fn how_text(h: How) -> &'static str {
    match h {
        How::Reserved => "reserved",
        How::Lease => "lease",
        How::Static => "static",
    }
}

fn seen_text(d: &Device, now: u64) -> String {
    if d.in_arp_now {
        return "now".into();
    }
    match d.last_seen {
        None => "-".into(),
        Some(t) => {
            let secs = now.saturating_sub(t);
            if secs < 3_600 {
                format!("{} min", (secs / 60).max(1))
            } else if secs < 86_400 {
                format!("{} h", secs / 3_600)
            } else {
                format!("{} d", secs / 86_400)
            }
        }
    }
}

fn ips_text(d: &Device) -> String {
    d.ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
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
            // A word longer than a row fills whole rows.
            let extra = usize::from(used > 0);
            rows += extra + (len - 1) / width;
            used = len - ((len - 1) / width) * width;
        }
    }
    rows
}

/// The height a bordered popup needs for `lines` at `width` (borders included) and how many rows
/// to scroll when the screen is too small, so the end of the text (the question being asked)
/// is always the part that stays visible.
fn fit_popup(lines: &[String], width: u16, screen_height: u16) -> (u16, u16) {
    let inner = usize::from(width.saturating_sub(2)).max(1);
    let rows: usize = lines.iter().map(|l| wrapped_rows(l, inner)).sum();
    let wanted = u16::try_from(rows + 2).unwrap_or(u16::MAX).max(8);
    let height = wanted.min(screen_height);
    (height, wanted - height)
}

const KEYS_RW: &str = "j/k move  / filter  Tab subnet  Enter detail  a add  p pin  e change  d remove  w wake  t tidy  r reload  ? help  q quit";
const KEYS_RO: &str = "j/k move  / filter  Tab subnet  Enter detail  t tidy  r reload  ? help  q quit  |  read-only: the helper is not installed";

pub fn draw(frame: &mut Frame, app: &App, color: bool) {
    let status_line = status_spans(app, color);
    let width = usize::from(frame.area().width.max(1));
    let chars: usize = status_line.iter().map(|s| s.content.chars().count()).sum();
    let status_height = u16::try_from(chars.div_ceil(width).clamp(1, 4)).unwrap_or(1);
    let [header, body, status, footer] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(3), Constraint::Length(status_height), Constraint::Length(1)]).areas(frame.area());
    draw_header(frame, header, app);
    match app.mode {
        Mode::Tidy => draw_tidy(frame, body, app),
        _ => draw_list(frame, body, app),
    }
    frame.render_widget(Paragraph::new(Line::from(status_line)).wrap(Wrap { trim: false }), status);
    draw_footer(frame, footer, app);
    match app.mode {
        Mode::Detail => draw_detail(frame, body, app),
        Mode::Help => draw_help(frame, body),
        Mode::Wizard => draw_wizard(frame, body, app, color),
        Mode::Wake => draw_wake(frame, body, app),
        _ => {}
    }
}

fn draw_wake(frame: &mut Frame, area: Rect, app: &App) {
    let Some(a) = &app.wake else { return };
    let lines = vec![
        Line::styled(format!("Wake {}?", a.name), Style::default().add_modifier(Modifier::BOLD)),
        Line::from(""),
        Line::from(format!("MAC     {}", a.mac)),
        Line::from(format!("Sends   one wake-up packet on {}, out of the router's own address there", if a.subnet_label == format!("subnet {}", a.subnet_id) { a.subnet_label.clone() } else { format!("{} (subnet {})", a.subnet_label, a.subnet_id) })),
        Line::from(""),
        Line::from("The tool cannot tell whether the device wakes up: it has to be set up for it"),
        Line::from("(a setting of its BIOS and network card)."),
        Line::from(""),
        Line::styled("y sends it, Esc cancels", Style::default().add_modifier(Modifier::DIM)),
    ];
    let rect = centered(area, 96, 13);
    frame.render_widget(Clear, rect);
    frame.render_widget(Paragraph::new(lines).block(Block::bordered().title(" Wake a device ")).wrap(Wrap { trim: false }), rect);
}

fn draw_wizard(frame: &mut Frame, area: Rect, app: &App, color: bool) {
    let (title, lines) = match &app.wizard {
        Some(Wizard::Job(w)) => (format!(" {} ", w.verb_title()), w.screen_lines(app.names.kind())),
        Some(Wizard::Setup(w)) => (if w.revert { " Eject ".to_string() } else { " Setup ".to_string() }, w.screen_lines()),
        None => return,
    };
    let width = 104.min(area.width);
    let (height, scroll) = fit_popup(&lines, width, area.height);
    let lines: Vec<Line> = lines
        .into_iter()
        .map(|l| if l.starts_with("! ") { Line::styled(l, tint(color, Color::Yellow)) } else { Line::from(l) })
        .collect();
    let rect = centered(area, width, height);
    frame.render_widget(Clear, rect);
    frame.render_widget(Paragraph::new(lines).block(Block::bordered().title(title)).wrap(Wrap { trim: false }).scroll((scroll, 0)), rect);
}

/// "pool 192.0.2.100 - 192.0.2.199" (several pools joined by commas), or "no pool" for a subnet that only has reservations.
fn pools_text(app: &App, id: u32) -> String {
    let pools: Vec<String> = app.model.conf.as_ref().and_then(|c| c.subnets.iter().find(|s| s.id == id)).map(|s| s.pools.iter().map(|(a, b)| format!("{a} - {b}")).collect()).unwrap_or_default();
    if pools.is_empty() { "no pool".to_string() } else { format!("pool {}", pools.join(", ")) }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let m = &app.model;
    let subnet = m.subnet_filter.map_or_else(|| "all subnets".to_string(), |id| app.cfg.label(id));
    let mut text = format!("vbsd-devices  |  {subnet}  |  {} of {} devices", m.visible().len(), m.devices.len());
    if let Some(id) = m.subnet_filter {
        text.push_str(&format!("  |  {}", pools_text(app, id)));
    }
    if !m.text_filter.is_empty() {
        text.push_str(&format!("  |  filter: {}", m.text_filter));
    }
    if m.names_kind != "none" {
        text.push_str(&format!("  |  names: {}", m.names_kind));
    }
    frame.render_widget(Paragraph::new(text).style(Style::default().add_modifier(Modifier::BOLD)), area);
}

fn draw_list(frame: &mut Frame, area: Rect, app: &App) {
    let visible = app.model.visible();
    let header = Row::new(["Name", "FQDN", "IP", "MAC", "How", "Seen", "Description"].map(Cell::from)).style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = visible
        .iter()
        .map(|d| {
            Row::new([
                Cell::from(d.name.clone().unwrap_or_else(|| "(unnamed)".into())),
                Cell::from(d.fqdn.clone().unwrap_or_default()),
                Cell::from(ips_text(d)),
                Cell::from(d.mac.to_string()),
                Cell::from(how_text(d.how)),
                Cell::from(seen_text(d, app.model.now)),
                Cell::from(d.description.clone().unwrap_or_default()),
            ])
        })
        .collect();
    let widths = [Constraint::Length(16), Constraint::Length(22), Constraint::Min(15), Constraint::Length(18), Constraint::Length(9), Constraint::Length(7), Constraint::Min(12)];
    let table = Table::new(rows, widths).header(header).row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = TableState::default().with_selected(if visible.is_empty() { None } else { Some(app.cursor) });
    frame.render_stateful_widget(table, area, &mut state);
}

/// What the status bar says: problems with the sources (in red when colour is allowed), then the
/// message from the last key or job. It wraps, so a long sentence is never cut off.
fn status_spans(app: &App, color: bool) -> Vec<Span<'static>> {
    let m = &app.model;
    let mut spans: Vec<Span> = Vec::new();
    let mut problem = |text: String| {
        if !spans.is_empty() {
            spans.push(Span::raw("  |  "));
        }
        spans.push(Span::styled(text, tint(color, Color::Red)));
    };
    if let Some(e) = &m.conf_error {
        problem(e.clone());
    }
    if let Availability::Unavailable(e) = &m.leases_state {
        problem(format!("leases unavailable: {e}"));
    }
    if let Availability::Unavailable(e) = &m.names_state {
        problem(format!("names unavailable: {e}"));
    }
    if !app.status.is_empty() {
        if !spans.is_empty() {
            spans.push(Span::raw("  |  "));
        }
        spans.push(Span::raw(app.status.clone()));
    }
    spans
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let text = match &app.mode {
        Mode::Filter { field, .. } => format!("/{}_   (Enter keeps the filter, Esc cancels)", field.text()),
        _ if app.can_write => KEYS_RW.to_string(),
        _ => KEYS_RO.to_string(),
    };
    frame.render_widget(Paragraph::new(text).style(Style::default().add_modifier(Modifier::DIM)), area);
}

fn draw_tidy(frame: &mut Frame, area: Rect, app: &App) {
    let block = Block::bordered().title(" Tidy-up ");
    if app.model.problems.is_empty() {
        frame.render_widget(Paragraph::new("No problems found.").block(block), area);
        return;
    }
    let texts: Vec<String> = app.model.problems.iter().map(crate::tidy::Problem::describe).collect();
    // Scroll so the highlighted problem is the last thing that has to fit.
    let inner = usize::from(area.width.saturating_sub(2)).max(1);
    let rows_to_cursor: usize = texts.iter().take(app.tidy_cursor + 1).map(|t| wrapped_rows(t, inner)).sum();
    let scroll = u16::try_from(rows_to_cursor.saturating_sub(usize::from(area.height.saturating_sub(2)))).unwrap_or(u16::MAX);
    let lines: Vec<Line> = texts
        .into_iter()
        .enumerate()
        .map(|(i, t)| {
            let style = if i == app.tidy_cursor { Style::default().add_modifier(Modifier::REVERSED) } else { Style::default() };
            Line::styled(t, style)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }).scroll((scroll, 0)), area);
}

fn draw_detail(frame: &mut Frame, area: Rect, app: &App) {
    let Some(d) = app.selected() else { return };
    let yes = |b: bool| if b { "yes" } else { "no" };
    let subnet = d.subnet_id.map_or_else(|| "unknown".to_string(), |id| app.cfg.label(id));
    let lines = vec![
        Line::styled(d.name.clone().unwrap_or_else(|| "(unnamed)".into()), Style::default().add_modifier(Modifier::BOLD)),
        Line::from(format!("MAC: {}", d.mac)),
        Line::from(format!("FQDN: {}", d.fqdn.as_deref().unwrap_or("-"))),
        Line::from(format!("Addresses: {}", ips_text(d))),
        Line::from(format!("Description: {}", d.description.as_deref().unwrap_or("-"))),
        Line::from(format!("Subnet: {subnet}{}", d.subnet_id.map_or_else(String::new, |id| format!(" ({})", pools_text(app, id))))),
        Line::from(format!("How it got its address: {}", how_text(d.how))),
        Line::from(format!("Kea reservation: {}", yes(d.in_reservations))),
        Line::from(format!("on the network now: {}", yes(d.in_arp_now))),
        Line::from(format!("DNS name: {}", yes(d.has_dns_name))),
        Line::from(format!("Last seen: {}", seen_text(d, app.model.now))),
        Line::from(""),
        Line::styled("Esc closes", Style::default().add_modifier(Modifier::DIM)),
    ];
    let rect = centered(area, 70, 16);
    frame.render_widget(Clear, rect);
    frame.render_widget(Paragraph::new(lines).block(Block::bordered().title(" Device ")), rect);
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let lines: Vec<Line> = [
        "j / k, arrows   move up and down",
        "g / G           first / last row",
        "/               filter by name, full name, MAC, address or description (Enter keeps it, Esc cancels)",
        "Tab             next subnet (then all subnets again)",
        "Enter           details of the highlighted device",
        "a               add a device (needs the helper)",
        "p               pin: make a seen device a reservation",
        "e               change the highlighted device",
        "d               remove the highlighted device",
        "w               wake it: send a wake-up (Wake-on-LAN) packet (needs the helper)",
        "t               tidy-up: problems found in your setup",
        "r               read everything again",
        "q               quit (closes a popup first)",
        "",
        "Esc closes this help.",
    ]
    .iter()
    .map(|l| Line::from(*l))
    .collect();
    let rect = centered(area, 78, 19);
    frame.render_widget(Clear, rect);
    frame.render_widget(Paragraph::new(lines).block(Block::bordered().title(" Keys ")), rect);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::App;
    use crate::model::Availability;
    use crate::testutil::sample_parts;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::style::Color;
    use ratatui::Terminal;

    fn app(tag: &str, can_write: bool) -> App {
        let (cfg, model) = sample_parts(tag);
        App::new(model, cfg, can_write)
    }

    fn render(a: &App, color: bool) -> ratatui::buffer::Buffer {
        let mut t = Terminal::new(TestBackend::new(110, 30)).unwrap();
        t.draw(|f| draw(f, a, color)).unwrap();
        t.backend().buffer().clone()
    }

    fn text(buf: &ratatui::buffer::Buffer) -> String {
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn screen(a: &App) -> String {
        text(&render(a, false))
    }

    fn key(a: &mut App, code: KeyCode) {
        a.key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    #[test]
    fn list_shows_name_ip_mac_how_seen_columns() {
        let s = screen(&app("cols", true));
        for word in ["Name", "IP", "MAC", "How", "Seen", "printer", "192.0.2.20", "aa:bb:cc:00:00:01", "reserved", "static", "now", "(unnamed)"] {
            assert!(s.contains(word), "missing {word}:\n{s}");
        }
    }

    #[test]
    fn the_header_names_the_subnet_filter_and_counts() {
        let mut a = app("header", true);
        assert!(screen(&a).contains("all subnets") && screen(&a).contains("3 of 3"), "{}", screen(&a));
        key(&mut a, KeyCode::Tab);
        key(&mut a, KeyCode::Tab);
        assert!(screen(&a).contains("Guests") && screen(&a).contains("1 of 3"), "{}", screen(&a));
        a.model.text_filter = "xyz".into();
        assert!(screen(&a).contains("filter: xyz"));
    }

    #[test]
    fn the_pool_range_is_shown_for_a_chosen_subnet_and_in_the_detail() {
        let mut a = app("pool", true);
        a.model.conf.as_mut().unwrap().subnets[0].pools = vec![("192.0.2.100".parse().unwrap(), "192.0.2.199".parse().unwrap())];
        assert!(!screen(&a).contains("pool"), "all subnets: no pool in the header\n{}", screen(&a));
        key(&mut a, KeyCode::Tab);
        assert!(screen(&a).contains("pool 192.0.2.100 - 192.0.2.199"), "{}", screen(&a));
        key(&mut a, KeyCode::Enter);
        assert!(screen(&a).matches("pool 192.0.2.100 - 192.0.2.199").count() >= 2, "detail too:\n{}", screen(&a));
        a.model.conf.as_mut().unwrap().subnets[0].pools.clear();
        assert!(screen(&a).contains("no pool"));
    }

    #[test]
    fn an_unavailable_names_backend_is_stated_and_names_none_says_nothing() {
        let mut a = app("names", true);
        assert!(!screen(&a).contains("names:"), "names = none is not a problem: {}", screen(&a));
        assert!(!screen(&a).contains("DNS"));
        a.model.names_kind = "adguard".into();
        a.model.names_state = Availability::Unavailable("cannot reach the names server: connection refused".into());
        assert!(screen(&a).contains("names unavailable") && screen(&a).contains("connection refused"), "{}", screen(&a));
    }

    #[test]
    fn a_kea_config_that_cannot_be_read_is_stated() {
        let mut a = app("conferr", true);
        a.model.conf_error = Some("cannot read the Kea config /x/kea.conf: no such file".into());
        assert!(screen(&a).contains("cannot read the Kea config"), "{}", screen(&a));
    }

    #[test]
    fn detail_shows_every_ip_and_source() {
        let mut a = app("detail", true);
        key(&mut a, KeyCode::Down);
        key(&mut a, KeyCode::Enter);
        let s = screen(&a);
        for word in ["printer", "192.0.2.20", "aa:bb:cc:00:00:01", "Kea reservation: yes", "on the network now: yes", "DNS name: no"] {
            assert!(s.contains(word), "missing {word}:\n{s}");
        }
    }

    #[test]
    fn tidy_view_lists_problems_in_words() {
        let mut a = app("tidy", true);
        key(&mut a, KeyCode::Char('t'));
        assert!(screen(&a).contains("No problems found"), "{}", screen(&a));
        a.model.problems = vec![crate::tidy::Problem::InPool { mac: "aa:bb:cc:00:00:01".parse().unwrap(), ip: "192.0.2.150".parse().unwrap() }];
        assert!(screen(&a).contains("inside the dynamic pool"), "{}", screen(&a));
    }

    #[test]
    fn a_long_problem_wraps_instead_of_being_cut_off_at_the_edge() {
        let mut a = app("wrap", true);
        key(&mut a, KeyCode::Char('t'));
        a.model.problems = vec![crate::tidy::Problem::InPool { mac: "aa:bb:cc:00:00:01".parse().unwrap(), ip: "192.0.2.150".parse().unwrap() }];
        let s = screen(&a);
        assert!(s.contains("to another device first"), "the end of the sentence must be visible:\n{s}");
    }

    #[test]
    fn wrapped_rows_counts_word_wrapped_rows() {
        assert_eq!(wrapped_rows("", 10), 1);
        assert_eq!(wrapped_rows("aaa bbb", 10), 1);
        assert_eq!(wrapped_rows("aaaaaa bbbbbb", 10), 2);
        assert_eq!(wrapped_rows(&"x".repeat(25), 10), 3);
    }

    #[test]
    fn a_popup_that_is_too_tall_scrolls_to_keep_its_last_line_visible() {
        let few: Vec<String> = vec!["one".into(), "two".into()];
        assert_eq!(fit_popup(&few, 104, 30), (8, 0), "small text, small popup");
        let many: Vec<String> = (0..40).map(|i| format!("line {i}")).collect();
        let (height, scroll) = fit_popup(&many, 104, 20);
        assert_eq!((height, scroll), (20, 42 - 20));
    }

    #[test]
    fn the_tidy_list_scrolls_to_the_highlighted_problem() {
        let mut a = app("tidyscroll", true);
        a.model.problems = (1..=60u8).map(|n| crate::tidy::Problem::DuplicateIp(std::net::Ipv4Addr::new(192, 0, 2, n))).collect();
        a.tidy_cursor = 59;
        a.mode = crate::app::Mode::Tidy;
        let s = screen(&a);
        assert!(s.contains("192.0.2.60"), "the highlighted problem must be on screen:\n{s}");
    }

    #[test]
    fn long_lines_in_the_job_popup_wrap_too() {
        let mut f = crate::testutil::managed_app("wrap-popup");
        crate::testutil::press(&mut f.app, "G");
        crate::testutil::press(&mut f.app, "p<Enter><Enter><Enter>");
        let s = crate::testutil::screen_text(&f.app);
        assert!(s.contains("to another device first"), "{s}");
    }

    #[test]
    fn the_list_has_full_name_and_description_columns() {
        let mut f = crate::testutil::managed_app("cols");
        let with_comment = crate::reserve::render(&[crate::kea_conf::Reservation {
            mac: "aa:bb:cc:00:00:01".parse().unwrap(),
            ip: "192.0.2.20".parse().unwrap(),
            hostname: Some("printer".into()),
            extra: serde_json::json!({ "user-context": { "comment": "Hall printer" } }).as_object().unwrap().clone(),
        }]);
        std::fs::write(&f.managed, with_comment).unwrap();
        let fresh = crate::testutil::reloaded(&f);
        f.app.replace_model(fresh);
        let s = crate::testutil::screen_text(&f.app);
        let header = s.lines().find(|l| l.contains("Name")).unwrap();
        assert!(header.contains("FQDN") && header.contains("Description"), "{header}");
        let row = s.lines().find(|l| l.contains("printer")).unwrap();
        assert!(row.contains("printer.lan") && row.contains("Hall printer"), "{row}");
        crate::testutil::press(&mut f.app, "/hall<Enter>");
        assert_eq!(f.app.model.visible().len(), 1, "the filter looks in the description");
        crate::testutil::press(&mut f.app, "/<C-u>printer.lan<Enter>");
        assert_eq!(f.app.model.visible().len(), 1, "and in the full name");
    }

    #[test]
    fn a_long_status_message_wraps_so_its_ending_is_never_lost() {
        let mut a = app("longstatus", true);
        a.status = "the name could not be saved (cannot reach the names server: io: Connection refused (os error 61)); the reservation was undone, nothing changed".into();
        let s = screen(&a);
        assert!(s.contains("was undone, nothing changed"), "the ending of the message must be on screen:\n{s}");
        assert!(s.contains("Name") && s.contains("j/k move"), "the list and the footer are still there");
    }

    #[test]
    fn a_short_status_still_takes_one_line() {
        let mut a = app("shortstatus", true);
        a.status = "added tv".into();
        let s = screen(&a);
        let lines: Vec<&str> = s.lines().collect();
        let status_row = lines.iter().position(|l| l.contains("added tv")).unwrap();
        assert!(lines.get(status_row + 1).is_some_and(|l| l.contains("j/k move")), "the footer follows directly:\n{s}");
    }

    #[test]
    fn help_lists_every_key() {
        let mut a = app("help", true);
        key(&mut a, KeyCode::Char('?'));
        let s = screen(&a);
        for word in ["j / k", "g / G", "/", "Tab", "Enter", "a ", "p ", "e ", "d ", "t ", "r ", "q "] {
            assert!(s.contains(word), "help should mention {word:?}:\n{s}");
        }
    }

    #[test]
    fn read_only_without_the_helper_hides_change_keys_and_says_why() {
        let ro = screen(&app("ro", false));
        assert!(ro.contains("read-only") && !ro.contains("a add"), "{ro}");
        let rw = screen(&app("rw", true));
        assert!(rw.contains("a add") && rw.contains("p pin") && !rw.contains("read-only"), "{rw}");
    }

    #[test]
    fn colour_is_used_for_problems_only_and_never_without_permission() {
        let mut a = app("colour", true);
        a.model.conf_error = Some("cannot read the Kea config".into());
        let plain = render(&a, false);
        for y in 0..plain.area.height {
            for x in 0..plain.area.width {
                let c = &plain[(x, y)];
                assert!(c.fg == Color::Reset && c.bg == Color::Reset, "colour at {x},{y} with colour off");
            }
        }
        let coloured = render(&a, true);
        let any = (0..coloured.area.height).any(|y| (0..coloured.area.width).any(|x| coloured[(x, y)].fg == Color::Red));
        assert!(any, "an error is drawn in red when colour is allowed");
    }

    #[test]
    fn the_selected_row_is_marked_without_colour() {
        let a = app("sel", true);
        let b = render(&a, false);
        let reversed = (0..b.area.height).any(|y| (0..b.area.width).any(|x| b[(x, y)].modifier.contains(ratatui::style::Modifier::REVERSED)));
        assert!(reversed, "the highlighted row must show even on a terminal without colour");
    }
}
