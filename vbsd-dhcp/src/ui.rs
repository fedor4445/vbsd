//! Drawing the screen.

use crate::app::{App, Form, Mode, Preview};
use crate::edit::{Section, SECTIONS};
use crate::model::usage;
use crate::setup::SetupState;
use crate::edit::show_lifetime;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

fn tint(color: bool, c: Color) -> Style {
    if color {
        Style::default().fg(c)
    } else {
        Style::default()
    }
}

fn bold() -> Style {
    Style::default().add_modifier(Modifier::BOLD)
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

/// How many screen rows a line takes when wrapped at words into `width` columns (a long word is
/// cut). Slightly generous on purpose: it decides how tall a popup must be.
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
            rows += usize::from(used > 0) + (len - 1) / width;
            used = len - ((len - 1) / width) * width;
        }
    }
    rows
}

/// A bordered popup sized from the whole text (never from what is scrolled into view, so it does
/// not shrink as the person scrolls) and clipped to the screen.
fn popup(frame: &mut Frame, title: &str, lines: Vec<Line<'static>>, plain: &[String], width: u16, scroll: u16, color: bool) {
    let area = frame.area();
    let w = width.min(area.width.saturating_sub(2)).max(20);
    let inner = usize::from(w.saturating_sub(2)).max(1);
    let rows: usize = plain.iter().map(|l| wrapped_rows(l, inner)).sum();
    let h = u16::try_from(rows + 2).unwrap_or(u16::MAX).min(area.height.saturating_sub(2)).max(5);
    let rect = centered(area, w, h);
    frame.render_widget(Clear, rect);
    let block = Block::bordered().title(format!(" {title} ")).border_style(tint(color, Color::Cyan));
    frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }).scroll((scroll, 0)), rect);
}

pub fn draw(frame: &mut Frame, app: &App, color: bool) {
    let warnings = app.warnings_now();
    let warn_rows = if app.section == Section::Overview { 0 } else { u16::try_from(warnings.len().min(3)).unwrap_or(3) };
    let [header, tabs, body, warn, note, footer] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Min(3), Constraint::Length(warn_rows), Constraint::Length(1), Constraint::Length(1)]).areas(frame.area());
    frame.render_widget(Paragraph::new(Line::from(vec![Span::styled(" vbsd-dhcp ", bold()), Span::raw(format!(" DHCP server on {}", app.place))])), header);
    draw_tabs(frame, tabs, app, color);
    if app.section == Section::Overview {
        draw_overview(frame, body, app, &warnings, color);
    } else {
        draw_list(frame, body, app, color);
        let lines: Vec<Line> = warnings.iter().take(3).map(|w| Line::from(Span::styled(format!(" ! {w}"), tint(color, Color::Yellow)))).collect();
        frame.render_widget(Paragraph::new(lines), warn);
    }
    if let Some(n) = &app.note {
        frame.render_widget(Paragraph::new(Span::styled(format!(" {n}"), tint(color, Color::Yellow))), note);
    }
    frame.render_widget(Paragraph::new(Span::styled(footer_text(app), Style::default().add_modifier(Modifier::DIM))), footer);
    draw_popup(frame, app, color);
}

fn draw_tabs(frame: &mut Frame, area: Rect, app: &App, color: bool) {
    let mut spans = vec![Span::raw(" ")];
    for (i, s) in SECTIONS.iter().enumerate() {
        let text = format!(" {} {} ", i + 1, s.title());
        let style = if *s == app.section { bold().add_modifier(Modifier::REVERSED) } else { tint(color, Color::Cyan) };
        spans.push(Span::styled(text, style));
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn footer_text(app: &App) -> String {
    match &app.mode {
        Mode::Form(_) => " Tab next  Shift-Tab back  Ctrl-U clear a field  Enter continue  Esc cancel".to_string(),
        Mode::Preview(_) => " y save  n cancel  j/k scroll".to_string(),
        Mode::Working(_) => " working...".to_string(),
        Mode::Message(_) | Mode::Help => " any key continues".to_string(),
        Mode::ConfirmUndo(_) => " y put it back  any other key cancels".to_string(),
        Mode::Browse => {
            let keys = match (app.section, &app.model.setup) {
                (Section::Overview, SetupState::Needed) => "S set up".to_string(),
                (Section::Overview, SetupState::Done) => "E eject".to_string(),
                (Section::Overview, SetupState::Unsupported(_)) => String::new(),
                (Section::Subnets, _) => "a add  e edit  d remove".to_string(),
                (Section::Listening, _) => "a add  d remove".to_string(),
            };
            let ro = if app.can_edit_subnets() || app.model.setup == SetupState::Needed { "" } else { "  (read-only)" };
            format!(" j/k move  Tab section  {keys}  u undo  ? help  q quit{ro}")
        }
    }
}

fn pools_summary(s: &crate::subnets::Subnet4) -> String {
    s.pools.iter().map(|p| format!("{} - {}", p.start, p.end)).collect::<Vec<_>>().join(", ")
}

fn list_ips(a: &[std::net::Ipv4Addr]) -> String {
    a.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn draw_overview(frame: &mut Frame, area: Rect, app: &App, warnings: &[String], color: bool) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(" Kea DHCPv4", bold())));
    if let Some(e) = &app.model.fatal {
        lines.push(Line::from(Span::styled(format!("   cannot read it: {e}"), tint(color, Color::Red))));
    } else {
        lines.push(Line::from(format!("   listens on {}", if app.model.interfaces.is_empty() { "no interface".to_string() } else { app.model.interfaces.join(", ") })));
        lines.push(Line::from(match &app.model.setup {
            SetupState::Done => "   subnets: managed by vbsd-dhcp (press E to hand them back)".to_string(),
            SetupState::Needed => "   subnets: written in your Kea config (press S to let vbsd-dhcp manage them)".to_string(),
            SetupState::Unsupported(w) => format!("   subnets: not manageable ({w})"),
        }));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(" Subnets", bold())));
    match &app.model.subnets {
        Ok(list) if list.is_empty() => lines.push(Line::from("   none yet")),
        Ok(list) => {
            for s in list {
                let u = usage(s, &app.model.leases);
                let pool = if u.size == 0 { "no pool".to_string() } else { format!("{} of {} addresses in use ({}%)", u.used, u.size, u.percent()) };
                lines.push(Line::from(format!("   {:<18} {}", s.subnet, pool)));
            }
        }
        Err(e) => lines.push(Line::from(Span::styled(format!("   not read: {e}"), tint(color, Color::Red)))),
    }
    if !warnings.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(" Worth a look", bold())));
        for w in warnings {
            lines.push(Line::from(Span::styled(format!("   ! {w}"), tint(color, Color::Yellow))));
        }
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn empty_text(section: Section) -> &'static str {
    match section {
        Section::Subnets => "No subnets yet. Press a to serve one.",
        Section::Listening => "Kea listens on no interface. Press a to add one.",
        Section::Overview => "",
    }
}

fn draw_list(frame: &mut Frame, area: Rect, app: &App, color: bool) {
    if let Err(e) = &app.model.subnets {
        if app.section == Section::Subnets {
            frame.render_widget(Paragraph::new(format!(" Cannot show the subnets: {e}")).wrap(Wrap { trim: false }), area);
            return;
        }
    }
    let rows: Vec<Vec<String>> = match app.section {
        Section::Subnets => app
            .subnets()
            .iter()
            .map(|s| {
                let u = usage(s, &app.model.leases);
                vec![
                    s.id.to_string(),
                    s.subnet.clone(),
                    if s.pools.is_empty() { "no pool".to_string() } else { pools_summary(s) },
                    format!("router {}", if s.routers.is_empty() { "-".to_string() } else { list_ips(&s.routers) }),
                    if u.size == 0 { String::new() } else { format!("{}% used", u.percent()) },
                    show_lifetime(s.lifetime),
                ]
            })
            .collect(),
        Section::Listening => app.model.interfaces.iter().map(|i| vec![i.clone(), app.model.addrs.iter().filter(|a| a.iface == *i).map(|a| format!("{}/{}", a.addr, a.prefix)).collect::<Vec<_>>().join(", ")]).collect(),
        Section::Overview => Vec::new(),
    };
    if rows.is_empty() {
        frame.render_widget(Paragraph::new(format!(" {}", empty_text(app.section))).wrap(Wrap { trim: false }), area);
        return;
    }
    let ncols = rows.iter().map(Vec::len).max().unwrap_or(1);
    let widths: Vec<Constraint> = (0..ncols)
        .map(|i| {
            if i + 1 == ncols {
                Constraint::Min(6)
            } else {
                let longest = rows.iter().filter_map(|r| r.get(i)).map(|c| c.chars().count()).max().unwrap_or(4);
                Constraint::Length(u16::try_from(longest.clamp(2, 64)).unwrap_or(64))
            }
        })
        .collect();
    let table = Table::new(rows.iter().map(|c| Row::new(c.clone())).collect::<Vec<_>>(), widths).row_highlight_style(tint(color, Color::Cyan).add_modifier(Modifier::REVERSED)).column_spacing(2);
    let mut state = TableState::default().with_selected(Some(app.sel()));
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_popup(frame: &mut Frame, app: &App, color: bool) {
    match &app.mode {
        Mode::Browse => {}
        Mode::Form(f) => draw_form(frame, f, color),
        Mode::Preview(p) => draw_preview(frame, p, color),
        Mode::Working(m) => {
            let text = format!("{m}...");
            popup(frame, "Working", vec![Line::from(text.clone())], &[text], 50, 0, color);
        }
        Mode::Message(m) => {
            let plain = vec![m.clone(), String::new(), "Press any key.".to_string()];
            popup(frame, "vbsd-dhcp", plain.iter().map(|l| Line::from(l.clone())).collect(), &plain, 70, 0, color);
        }
        Mode::ConfirmUndo(subnets) => {
            let what = if *subnets { "the subnet list" } else { "the Kea config (the setup or the interface list)" };
            let plain = vec![format!("Put {what} back to what it was before the last change made with this tool?"), String::new(), "y to put it back, any other key to cancel.".to_string()];
            popup(frame, "Undo", plain.iter().map(|l| Line::from(l.clone())).collect(), &plain, 64, 0, color);
        }
        Mode::Help => draw_help(frame, color),
    }
}

fn draw_form(frame: &mut Frame, f: &Form, color: bool) {
    let mut lines: Vec<Line> = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    for (i, fld) in f.spec.fields.iter().enumerate() {
        let on = i == f.focus;
        let value = f.inputs.get(i).map_or("", |t| t.text());
        let shown = if on { format!("{value}_") } else { value.to_string() };
        let label = format!("{:<13}", fld.label);
        plain.push(format!("  {label}{shown}"));
        lines.push(Line::from(vec![
            Span::styled(if on { "> " } else { "  " }, tint(color, Color::Cyan)),
            Span::styled(label, bold()),
            Span::styled(shown, if on { tint(color, Color::Cyan) } else { Style::default() }),
        ]));
        plain.push(format!("    {}", fld.hint));
        lines.push(Line::from(Span::styled(format!("    {}", fld.hint), Style::default().add_modifier(Modifier::DIM))));
    }
    if let Some(e) = &f.error {
        lines.push(Line::raw(""));
        plain.push(String::new());
        lines.push(Line::from(Span::styled(e.clone(), tint(color, Color::Red))));
        plain.push(e.clone());
    }
    popup(frame, &f.spec.title, lines, &plain, 84, 0, color);
}

fn draw_preview(frame: &mut Frame, p: &Preview, color: bool) {
    let mut lines: Vec<Line> = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    let head = format!("{}: this is what changes in the file.", p.what);
    lines.push(Line::from(Span::styled(head.clone(), bold())));
    plain.push(head);
    lines.push(Line::raw(""));
    plain.push(String::new());
    if p.diff.is_empty() {
        lines.push(Line::from("(no difference)"));
        plain.push("(no difference)".to_string());
    }
    for l in &p.diff {
        let style = if l.starts_with('+') { tint(color, Color::Green) } else { tint(color, Color::Red) };
        lines.push(Line::from(Span::styled(l.replace('\t', "    "), style)));
        plain.push(l.replace('\t', "    "));
    }
    for n in &p.notes {
        lines.push(Line::raw(""));
        plain.push(String::new());
        lines.push(Line::from(n.clone()));
        plain.push(n.clone());
    }
    for w in &p.warnings {
        lines.push(Line::raw(""));
        plain.push(String::new());
        lines.push(Line::from(Span::styled(format!("! {w}"), tint(color, Color::Yellow))));
        plain.push(format!("! {w}"));
    }
    lines.push(Line::raw(""));
    plain.push(String::new());
    let ask = "It is checked with Kea's own checker first, backed up, loaded, and put back if Kea refuses it. y to save, n to cancel.".to_string();
    lines.push(Line::from(ask.clone()));
    plain.push(ask);
    popup(frame, "Save this?", lines, &plain, 96, u16::try_from(p.scroll).unwrap_or(u16::MAX), color);
}

fn draw_help(frame: &mut Frame, color: bool) {
    let plain: Vec<String> = [
        "vbsd-dhcp sets up the DHCP server (Kea) on a FreeBSD router.",
        "",
        "Tab / Shift-Tab or 1-3   change section",
        "j / k, g / G             move, first / last row",
        "a  add   e or Enter  change a subnet   d  remove",
        "S  set up (the first time)   E  eject (hand the subnets back)",
        "u  undo the last change   r  read the router again",
        "",
        "Every change is shown as a preview first, checked by Kea's own checker,",
        "backed up, loaded, and put back if Kea refuses it. Reservations (made",
        "with vbsd-devices or by hand) are never touched. After E you can remove",
        "the tool and your Kea config is a plain Kea config.",
    ]
    .map(String::from)
    .to_vec();
    popup(frame, "Help", plain.iter().map(|l| Line::from(l.clone())).collect(), &plain, 78, 0, color);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{app_with, MAIN_DONE, MAIN_INLINE};
    use crate::subnets::{self, Pool, Subnet4};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn screen(app: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app, false)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>().trim_end().to_string()).collect::<Vec<_>>().join("\n")
    }

    fn key(app: &mut App, c: char) {
        app.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
    }

    fn file() -> String {
        let mut a = Subnet4::new(1, "192.0.2.0/24");
        a.pools.push(Pool { start: "192.0.2.100".parse().unwrap(), end: "192.0.2.199".parse().unwrap(), extra: serde_json::Map::new() });
        a.routers = vec!["192.0.2.1".parse().unwrap()];
        a.dns = vec!["192.0.2.1".parse().unwrap()];
        a.lifetime = Some(3600);
        subnets::render(&[a])
    }

    #[test]
    fn the_overview_says_how_kea_is_set_up() {
        let a = app_with(MAIN_DONE, Some(&file()));
        let s = screen(&a, 110, 24);
        for w in ["DHCP server on this router", "1 Overview", "listens on em0", "managed by vbsd-dhcp", "192.0.2.0/24", "0 of 100 addresses in use (0%)", "E eject"] {
            assert!(s.contains(w), "{w} missing from:\n{s}");
        }
    }

    #[test]
    fn before_the_setup_the_overview_nudges_and_the_footer_says_s() {
        let a = app_with(MAIN_INLINE, None);
        let s = screen(&a, 140, 24);
        assert!(s.contains("press S to let vbsd-dhcp manage them") && s.contains("S set up") && s.contains("Worth a look"), "{s}");
    }

    #[test]
    fn the_subnet_list_shows_pools_router_use_and_lease_time() {
        let mut a = app_with(MAIN_DONE, Some(&file()));
        key(&mut a, '2');
        let s = screen(&a, 120, 24);
        assert!(s.contains("192.0.2.0/24") && s.contains("192.0.2.100 - 192.0.2.199") && s.contains("router 192.0.2.1") && s.contains("0% used") && s.contains("1h"), "{s}");
        assert!(s.contains("a add  e edit  d remove"));
    }

    #[test]
    fn the_listening_list_shows_the_interface_addresses_and_an_empty_one_says_what_to_do() {
        let mut a = app_with(MAIN_DONE, Some(&file()));
        key(&mut a, '3');
        assert!(screen(&a, 100, 20).contains("em0") && screen(&a, 100, 20).contains("192.0.2.1/24"));
        let empty = MAIN_DONE.replace("[ \"em0\" ]", "[ ]");
        let mut a = app_with(&empty, Some(&file()));
        key(&mut a, '3');
        let s = screen(&a, 100, 20);
        assert!(s.contains("Kea listens on no interface. Press a to add one."), "{s}");
        assert!(s.contains("! Kea listens on no interface, so it answers nobody"), "{s}");
    }

    #[test]
    fn a_form_shows_its_fields_hints_and_the_error() {
        let mut a = app_with(MAIN_DONE, Some(&file()));
        key(&mut a, '2');
        key(&mut a, 'e');
        let s = screen(&a, 110, 30);
        for w in ["Change subnet 1", "Network", "Pools", "Router", "DNS servers", "Lease time", "1h", "like 192.0.2.0/24"] {
            assert!(s.contains(w), "{w} missing from:\n{s}");
        }
        a.key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        a.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for c in "bad".chars() {
            key(&mut a, c);
        }
        for _ in 0..8 {
            a.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        }
        assert!(screen(&a, 110, 30).contains("is not a pool"), "{}", screen(&a, 110, 30));
    }

    #[test]
    fn the_preview_shows_the_diff_the_notes_and_the_question() {
        let mut a = app_with(MAIN_INLINE, None);
        key(&mut a, 'S');
        let s = screen(&a, 120, 34);
        assert!(s.contains("Save this?") && s.contains("Set up vbsd-dhcp") && s.contains("Comments written inside the subnet list are lost") && s.contains("y to save, n to cancel"), "{s}");
    }

    #[test]
    fn a_long_preview_keeps_its_size_while_scrolling() {
        let mut list = Vec::new();
        for i in 1..=12u32 {
            let mut s = Subnet4::new(i, &format!("10.{i}.0.0/24"));
            s.routers = vec![format!("10.{i}.0.1").parse().unwrap()];
            list.push(s);
        }
        let mut a = app_with(MAIN_DONE, Some(&subnets::render(&list)));
        key(&mut a, '2');
        key(&mut a, 'd');
        let before = screen(&a, 100, 20);
        for _ in 0..6 {
            key(&mut a, 'j');
        }
        let after = screen(&a, 100, 20);
        let height = |s: &str| s.lines().filter(|l| l.contains('│') || l.contains('┌') || l.contains('└')).count();
        assert_eq!(height(&before), height(&after), "the popup must not shrink:\n{after}");
        assert_ne!(before, after, "it scrolled");
    }

    #[test]
    fn read_only_is_said_in_the_footer_and_an_unsupported_config_is_explained() {
        let shared = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ ] }, \"shared-networks\": [ { \"name\": \"x\" } ], \"subnet4\": [ ] } }";
        let mut a = app_with(shared, None);
        let s = screen(&a, 140, 14);
        assert!(s.contains("(read-only)") && s.contains("not manageable") && s.contains("shared networks"), "{s}");
        key(&mut a, '2');
        assert!(screen(&a, 140, 14).contains("Cannot show the subnets"), "{}", screen(&a, 140, 14));
    }

    #[test]
    fn it_fits_a_small_terminal_without_panicking() {
        let mut a = app_with(MAIN_DONE, Some(&file()));
        for c in ['1', '2', '3'] {
            key(&mut a, c);
            let _ = screen(&a, 40, 10);
            let _ = screen(&a, 20, 6);
        }
        key(&mut a, '?');
        let _ = screen(&a, 30, 8);
        key(&mut a, 'x');
        key(&mut a, '2');
        key(&mut a, 'e');
        let _ = screen(&a, 30, 8);
    }
}
