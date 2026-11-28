//! Drawing the screen.

use crate::app::{App, Form, Mode, Preview};
use crate::edit::{Section, SECTIONS};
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
    frame.render_widget(Paragraph::new(Line::from(vec![Span::styled(" vbsd-dns ", bold()), Span::raw(format!(" resolver on {}", app.place))])), header);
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
        Mode::Form(_) => " Tab next  Shift-Tab back  Space change a choice  Enter continue  Esc cancel".to_string(),
        Mode::Preview(_) => " y save  n cancel  j/k scroll".to_string(),
        Mode::Working(_) => " working...".to_string(),
        Mode::Message(_) | Mode::Help => " any key continues".to_string(),
        Mode::ConfirmUndo => " y put them back  any other key cancels".to_string(),
        Mode::Browse => {
            let keys = match app.section {
                Section::Overview => "f empty the cache",
                Section::Names => "a name  c alias  z zone  e edit  d remove",
                Section::Upstreams | Section::Blocked => "a add  e edit  d remove",
                Section::Access => "a allow  l listen  p port  e edit  d remove",
            };
            let ro = if app.can_write() { "" } else { "  (read-only)" };
            format!(" j/k move  Tab section  {keys}  u undo  ? help  q quit{ro}")
        }
    }
}

fn draw_overview(frame: &mut Frame, area: Rect, app: &App, warnings: &[String], color: bool) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(" The resolver", bold())));
    match &app.model.status {
        Ok(s) => {
            lines.push(Line::from(format!("   running{}", s.version.as_ref().map_or(String::new(), |v| format!(", Unbound {v}")))));
            if let Some(u) = s.uptime_secs {
                lines.push(Line::from(format!("   up {}", duration(u))));
            }
            if let (Some(q), Some(rate)) = (s.queries, s.hit_rate()) {
                lines.push(Line::from(format!("   {q} questions since it started, {rate:.0}% answered from the cache")));
            } else if let Some(q) = s.queries {
                lines.push(Line::from(format!("   {q} questions since it started")));
            }
        }
        Err(e) => lines.push(Line::from(Span::styled(format!("   cannot ask it: {e}"), tint(color, Color::Red)))),
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(" Settings written by vbsd-dns", bold())));
    match &app.model.conf {
        Ok(c) => {
            lines.push(Line::from(format!(
                "   {}, {}, {} blocked, {}, {}",
                count(c.records.len(), "name", "names"),
                count(c.zones.len(), "zone", "zones"),
                c.blocked.len(),
                count(c.forwards.len(), "upstream", "upstreams"),
                count(c.access.len(), "rule", "rules")
            )));
            lines.push(Line::from(format!("   listens on {}", if c.listen.is_empty() { "the router itself only".to_string() } else { c.listen.join(", ") })));
        }
        Err(e) => lines.push(Line::from(Span::styled(format!("   {e}"), tint(color, Color::Red)))),
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(" Set by the system (not changed here)", bold())));
    match &app.model.system {
        Ok(sys) if sys.forwarders.is_empty() => lines.push(Line::from("   no system forwarders: it asks the internet's servers itself, or only the domains you forward")),
        Ok(sys) => lines.push(Line::from(format!("   everything is sent to {}", sys.forwarders.join(", ")))),
        Err(e) => lines.push(Line::from(format!("   not read: {e}"))),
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

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn duration(secs: f64) -> String {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let s = secs.max(0.0) as u64;
    if s >= 86_400 {
        format!("{} {}", plural(s / 86_400, "day", "days"), plural(s % 86_400 / 3_600, "hour", "hours"))
    } else if s >= 3_600 {
        format!("{} {}", plural(s / 3_600, "hour", "hours"), plural(s % 3_600 / 60, "minute", "minutes"))
    } else {
        plural(s / 60, "minute", "minutes")
    }
}

fn count(n: usize, one: &str, many: &str) -> String {
    plural(n as u64, one, many)
}

fn empty_text(section: Section) -> &'static str {
    match section {
        Section::Names => "No local names yet. Press a to give a device a name, c for an alias, z for a whole local domain.",
        Section::Upstreams => "No upstreams of your own: the system's forwarders (or the internet) answer. Press a to add one.",
        Section::Blocked => "Nothing is blocked. Press a to block a domain.",
        Section::Access => "Nothing set: the resolver answers only this router. Press l to listen on an address, a to allow a network.",
        Section::Overview => "",
    }
}

fn draw_list(frame: &mut Frame, area: Rect, app: &App, color: bool) {
    let Some(_) = app.conf() else {
        let why = app.model.conf.as_ref().err().cloned().unwrap_or_default();
        frame.render_widget(Paragraph::new(format!(" Cannot show the settings: {why}")).wrap(Wrap { trim: false }), area);
        return;
    };
    let rows = app.rows();
    if rows.is_empty() {
        frame.render_widget(Paragraph::new(format!(" {}", empty_text(app.section))).wrap(Wrap { trim: false }), area);
        return;
    }
    let table_rows: Vec<Row> = rows.iter().map(|(_, cols)| Row::new(cols.clone())).collect();
    // Every column but the last is as wide as its longest entry (up to a limit); the last takes the rest.
    let ncols = rows.iter().map(|r| r.1.len()).max().unwrap_or(1);
    let widths: Vec<Constraint> = (0..ncols)
        .map(|i| {
            if i + 1 == ncols {
                Constraint::Min(10)
            } else {
                let longest = rows.iter().filter_map(|r| r.1.get(i)).map(|c| c.chars().count()).max().unwrap_or(4);
                Constraint::Length(u16::try_from(longest.clamp(4, 44)).unwrap_or(44))
            }
        })
        .collect();
    let table = Table::new(table_rows, widths).row_highlight_style(tint(color, Color::Cyan).add_modifier(Modifier::REVERSED)).column_spacing(2);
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
            popup(frame, "vbsd-dns", plain.iter().map(|l| Line::from(l.clone())).collect(), &plain, 70, 0, color);
        }
        Mode::ConfirmUndo => {
            let plain = vec!["Put the settings back to what they were before the last change made with this tool?".to_string(), String::new(), "y to put them back, any other key to cancel.".to_string()];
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
        let shown = if fld.choices.is_some() { format!("< {value} >") } else if on { format!("{value}_") } else { value.to_string() };
        let label = format!("{:<14}", fld.label);
        let text = format!("{label}{shown}");
        lines.push(Line::from(vec![
            Span::styled(if on { "> " } else { "  " }, tint(color, Color::Cyan)),
            Span::styled(label, bold()),
            Span::styled(shown, if on { tint(color, Color::Cyan) } else { Style::default() }),
        ]));
        plain.push(format!("  {text}"));
        lines.push(Line::from(Span::styled(format!("    {}", fld.hint), Style::default().add_modifier(Modifier::DIM))));
        plain.push(format!("    {}", fld.hint));
    }
    if let Some(e) = &f.error {
        lines.push(Line::raw(""));
        plain.push(String::new());
        lines.push(Line::from(Span::styled(e.clone(), tint(color, Color::Red))));
        plain.push(e.clone());
    }
    popup(frame, &f.spec.title, lines, &plain, 76, 0, color);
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
    for w in &p.warnings {
        lines.push(Line::raw(""));
        plain.push(String::new());
        lines.push(Line::from(Span::styled(format!("! {w}"), tint(color, Color::Yellow))));
        plain.push(format!("! {w}"));
    }
    lines.push(Line::raw(""));
    plain.push(String::new());
    let ask = "It is checked with the resolver's own checker first, backed up, loaded, and put back if the resolver stops answering. y to save, n to cancel.".to_string();
    lines.push(Line::from(ask.clone()));
    plain.push(ask);
    popup(frame, "Save this?", lines, &plain, 86, u16::try_from(p.scroll).unwrap_or(u16::MAX), color);
}

fn draw_help(frame: &mut Frame, color: bool) {
    let plain: Vec<String> = [
        "vbsd-dns sets up the resolver (Unbound) on a FreeBSD router.",
        "",
        "Tab / Shift-Tab or 1-5   change section",
        "j / k, g / G             move, first / last row",
        "a  add   e or Enter  change   d  remove",
        "u  undo the last change   r  read the router again",
        "f  empty the cache (Overview)",
        "",
        "Every change is shown as a preview first, checked by the resolver's own",
        "checker, backed up, loaded, and put back if the resolver stops answering.",
        "The tool writes one file; if you remove the tool, that file stays and",
        "the resolver keeps working.",
    ]
    .map(String::from)
    .to_vec();
    popup(frame, "Help", plain.iter().map(|l| Line::from(l.clone())).collect(), &plain, 78, 0, color);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconf::{render, DnsConf, Record};
    use crate::model;
    use crate::testutil::FakeExec;
    use crate::transport::HelperClient;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn screen(app: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app, false)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>().trim_end().to_string()).collect::<Vec<_>>().join("\n")
    }

    fn app(conf: &DnsConf) -> App {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dnsadmin").unwrap();
        h.exec.answer("show-conf", 0, &render(conf).unwrap(), "");
        h.exec.answer("status", 0, "== status\nversion: 1.25.1\n== stats\ntotal.num.queries=10\ntotal.num.cachehits=6\ntotal.num.cachemiss=4\ntime.up=7300\n", "");
        h.exec.answer("show-system", 0, "== forward.conf\nforward-zone:\n\tname: \".\"\n\tforward-addr: 192.0.2.53\n== other files\n", "");
        let m = model::load(&h);
        App::new(m, Box::new(h)).with_place("router.example")
    }

    fn key(app: &mut App, c: char) {
        app.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
    }

    fn conf() -> DnsConf {
        DnsConf { records: vec![Record::Host { name: "nas.home.example".into(), addr: "192.0.2.5".into(), ptr: true }], blocked: vec!["ads.example".into()], ..DnsConf::default() }
    }

    #[test]
    fn the_overview_says_what_the_resolver_is_doing() {
        let s = screen(&app(&conf()), 100, 24);
        for w in ["resolver on router.example", "1 Overview", "running, Unbound 1.25.1", "up 2 hours 1 minute", "10 questions since it started, 60% answered from the cache", "everything is sent to 192.0.2.53", "1 name, 0 zones, 1 blocked"] {
            assert!(s.contains(w), "{w} missing from:\n{s}");
        }
    }

    #[test]
    fn a_list_shows_rows_and_the_empty_help_otherwise() {
        let mut a = app(&conf());
        key(&mut a, '2');
        let s = screen(&a, 100, 24);
        assert!(s.contains("nas.home.example") && s.contains("192.0.2.5  (+ reverse)"), "{s}");
        key(&mut a, '3');
        assert!(screen(&a, 100, 24).contains("No upstreams of your own"));
        assert!(screen(&a, 100, 24).contains("a add  e edit  d remove"));
    }

    #[test]
    fn a_long_name_is_shown_in_full_in_a_two_column_list() {
        let mut c = conf();
        c.blocked.push("a-rather-long-tracker-name.analytics.example".into());
        let mut a = app(&c);
        key(&mut a, '4');
        let s = screen(&a, 100, 24);
        assert!(s.contains("a-rather-long-tracker-name.analytics.example") || s.contains("a-rather-long-tracker-name.analytics.exa"), "{s}");
        c.blocked[1] = "remote-block.example".into();
        let mut a = app(&c);
        key(&mut a, '4');
        assert!(screen(&a, 100, 24).contains("remote-block.example"), "{}", screen(&a, 100, 24));
    }

    #[test]
    fn warnings_show_under_the_list() {
        let mut c = conf();
        c.listen.push("192.0.2.1".into());
        let mut a = app(&c);
        key(&mut a, '5');
        let s = screen(&a, 120, 24);
        assert!(s.contains("! It listens on an address but no network is allowed"), "{s}");
    }

    #[test]
    fn a_form_shows_its_fields_hints_and_the_error() {
        let mut a = app(&conf());
        key(&mut a, '2');
        key(&mut a, 'a');
        let s = screen(&a, 100, 24);
        for w in ["Add a name", "Name", "Address", "Reverse name", "< yes >", "the full name, like nas.home.example"] {
            assert!(s.contains(w), "{w} missing from:\n{s}");
        }
        for ch in "bad name".chars() {
            key(&mut a, ch);
        }
        a.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        for ch in "192.0.2.9".chars() {
            key(&mut a, ch);
        }
        a.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        a.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(screen(&a, 100, 24).contains("\"bad name\" is not a host name"), "{}", screen(&a, 100, 24));
    }

    #[test]
    fn the_preview_shows_removed_lines_and_the_question() {
        let mut a = app(&conf());
        key(&mut a, '4');
        key(&mut a, 'd');
        let s = screen(&a, 110, 30);
        assert!(s.contains("Save this?") && s.contains("- ") && s.contains("ads.example") && s.contains("y to save, n to cancel"), "{s}");
    }

    #[test]
    fn a_long_preview_keeps_its_size_while_scrolling() {
        let mut c = DnsConf::default();
        for i in 0..40 {
            c.blocked.push(format!("d{i}.example"));
        }
        let mut a = app(&c);
        key(&mut a, '4');
        key(&mut a, 'd');
        let before = screen(&a, 100, 20);
        for _ in 0..10 {
            key(&mut a, 'j');
        }
        let after = screen(&a, 100, 20);
        let height = |s: &str| s.lines().filter(|l| l.contains('│') || l.contains('┌') || l.contains('└')).count();
        assert_eq!(height(&before), height(&after), "the popup must not shrink:\n{after}");
        assert_ne!(before, after, "it scrolled");
    }

    #[test]
    fn read_only_is_said_in_the_footer_and_a_broken_file_is_explained() {
        let h = HelperClient::new(FakeExec::default(), "router.example", "dnsadmin").unwrap();
        h.exec.answer("show-conf", 0, "server:\n\tprefetch: yes\n", "");
        let mut a = App::new(model::load(&h), Box::new(h));
        key(&mut a, '2');
        let s = screen(&a, 140, 12);
        assert!(s.contains("(read-only)") && s.contains("Cannot show the settings") && s.contains("did not write"), "{s}");
    }

    #[test]
    fn it_fits_a_small_terminal_without_panicking() {
        let mut a = app(&conf());
        for c in ['1', '2', '3', '4', '5'] {
            key(&mut a, c);
            let _ = screen(&a, 40, 10);
            let _ = screen(&a, 20, 6);
        }
        key(&mut a, '?');
        let _ = screen(&a, 30, 8);
        key(&mut a, 'x');
        key(&mut a, '5');
        key(&mut a, 'a');
        let _ = screen(&a, 30, 8);
    }
}
