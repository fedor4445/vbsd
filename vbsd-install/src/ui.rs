//! Drawing the screens. Plain: bold blue headings, a reversed cursor row, red for what stops a run.

use crate::app::{App, Confirm, Mode, Row, Screen};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

fn heading(s: &str) -> Span<'static> {
    Span::styled(s.to_string(), Style::new().add_modifier(Modifier::BOLD).fg(Color::Blue))
}

fn state_text(r: &Row) -> String {
    match (&r.detected.installed, &r.detected.version) {
        (false, _) => "not installed".to_string(),
        (true, Some(v)) => format!("installed {v}"),
        (true, None) => "installed".to_string(),
    }
}

/// The lines about the highlighted tool: why, needs, adds, removing.
fn detail_lines(r: &Row, width: usize) -> Vec<Line<'static>> {
    let mut out = vec![Line::from(vec![heading(&format!("vbsd-{}", r.tool.key)), Span::raw(format!("   {}", state_text(r)))])];
    if let Some(w) = &r.why {
        for (name, text) in [("Why:", &w.why), ("Needs:", &w.needs), ("Adds:", &w.adds), ("Removing:", &w.removing)] {
            for (n, part) in wrap_words(text, width.saturating_sub(10).max(10)).into_iter().enumerate() {
                let head = if n == 0 { format!("{name:<10}") } else { " ".repeat(10) };
                out.push(Line::from(vec![heading(&head), Span::raw(part)]));
            }
        }
    } else {
        out.push(Line::from(r.tool.blurb.to_string()));
        out.push(Line::from("The longer description (what it needs, what it adds, what removing leaves) comes with the tool's sources, which are not on this machine yet. Nothing is downloaded until you confirm on the last screen."));
    }
    out
}

fn footer(app: &App) -> &'static str {
    match app.screen {
        Screen::List => "Space choose  Enter details  i install  x remove  d download  h health  s start  q quit",
        Screen::Detail => "Esc back",
        Screen::Confirm => match app.confirm.as_ref() {
            Some(c) if !c.problems.is_empty() => "n back (this cannot run until the problem above is fixed)",
            _ => "y run these   n back",
        },
        Screen::Health => "r read again   Enter start the tool   Esc back",
        Screen::Result => "any key: back to the list   q quit",
    }
}

pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    let rows = u16::try_from(list_lines(app, usize::from(area.width)).len()).unwrap_or(7);
    let chunks = Layout::vertical([Constraint::Length(2), Constraint::Length(rows + 1), Constraint::Min(2), Constraint::Length(3)]).split(area);
    let [top, list, body, foot] = [chunks.first(), chunks.get(1), chunks.get(2), chunks.get(3)].map(|c| c.copied().unwrap_or_default());
    match app.screen {
        Screen::List => {
            f.render_widget(Paragraph::new(vec![Line::from(vec![heading("vbsd-install"), Span::raw("   nothing is installed until you confirm   (* = installed)")])]).wrap(Wrap { trim: true }), top);
            draw_list(f, app, list);
            let hi = app.rows.get(app.cursor).map(|r| detail_lines(r, usize::from(area.width))).unwrap_or_default();
            f.render_widget(Paragraph::new(Text::from(hi)).wrap(Wrap { trim: false }), body);
        }
        Screen::Detail => {
            let all = Rect { x: area.x, y: area.y, width: area.width, height: area.height.saturating_sub(3) };
            let hi = app.rows.get(app.cursor).map(|r| detail_lines(r, usize::from(area.width))).unwrap_or_default();
            f.render_widget(Paragraph::new(Text::from(hi)).wrap(Wrap { trim: false }), all);
        }
        Screen::Confirm => {
            let all = Rect { x: area.x, y: area.y, width: area.width, height: area.height.saturating_sub(3) };
            f.render_widget(Paragraph::new(confirm_text(app.confirm.as_ref(), app.setup.env.privilege)).wrap(Wrap { trim: false }), all);
        }
        Screen::Health => {
            let all = Rect { x: area.x, y: area.y, width: area.width, height: area.height.saturating_sub(3) };
            f.render_widget(Paragraph::new(health_text(app, usize::from(area.width))).wrap(Wrap { trim: false }), all);
        }
        Screen::Result => {
            let all = Rect { x: area.x, y: area.y, width: area.width, height: area.height.saturating_sub(3) };
            f.render_widget(Paragraph::new(result_text(app)).wrap(Wrap { trim: false }), all);
        }
    }
    let notice = app.notice.clone().unwrap_or_default();
    let foot_text = Text::from(vec![Line::from(Span::styled(notice, Style::new().fg(Color::Yellow))), Line::from(footer(app))]);
    let foot_area = Rect { x: area.x, y: area.y + area.height.saturating_sub(foot.height.min(3)), width: area.width, height: foot.height.min(3) };
    f.render_widget(Paragraph::new(foot_text).wrap(Wrap { trim: true }), foot_area);
}

/// The words of `text` in lines of at most `width` characters (a longer word gets a line of its own).
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for w in text.split_whitespace() {
        if !cur.is_empty() && cur.chars().count() + 1 + w.chars().count() > width {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(w);
    }
    lines.push(cur);
    lines
}

/// Width of ` [x] key       ` before the sentence.
const HANG: usize = 17;

/// The rows of the list. A sentence that does not fit goes on indented lines; the line of the
/// highlighted tool is reversed. `*` after the name means installed.
fn list_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for (i, r) in app.rows.iter().enumerate() {
        let mark = if r.selected { "[x]" } else { "[ ]" };
        let star = if r.detected.installed { '*' } else { ' ' };
        let style = if i == app.cursor { Style::new().add_modifier(Modifier::REVERSED) } else { Style::new() };
        for (n, part) in wrap_words(r.tool.blurb, width.saturating_sub(HANG).max(10)).into_iter().enumerate() {
            let text = if n == 0 { format!(" {mark} {:<9}{star} {part}", r.tool.key) } else { format!("{:HANG$}{part}", "") };
            lines.push(Line::from(Span::styled(text, style)));
        }
    }
    lines
}

fn draw_list(f: &mut Frame, app: &App, area: Rect) {
    f.render_widget(Paragraph::new(Text::from(list_lines(app, usize::from(area.width)))), area);
}

fn confirm_text(c: Option<&Confirm>, privilege: &str) -> Text<'static> {
    let Some(c) = c else { return Text::default() };
    let mut lines = vec![
        Line::from(heading(match c.mode { Mode::Remove => "Last step: these will be removed", Mode::Install => "Last step: these will be installed", Mode::Download => "Last step: the sources of these will be downloaded" })),
        Line::from("Nothing has run yet."),
    ];
    lines.extend(c.plan_text.lines().map(|l| Line::from(l.to_string())));
    if c.mode == Mode::Install {
        lines.push(Line::from(format!("The builds run as you. Only each tool's own install step runs as root, through {privilege}; the screen is handed to the commands while they run.")));
    }
    for p in &c.problems {
        lines.push(Line::from(Span::styled(format!("Cannot run: {p}"), Style::new().fg(Color::Red))));
    }
    for n in &c.notes {
        lines.push(Line::from(Span::styled(format!("Note: {n}"), Style::new().fg(Color::Yellow))));
    }
    Text::from(lines)
}

fn health_text(app: &App, width: usize) -> Text<'static> {
    use crate::health::Level;
    let mut lines = vec![Line::from(heading("Health")), Line::from("What each installed tool says about itself. Read-only; nothing here changes anything."), Line::from("")];
    let Some(h) = &app.health else {
        lines.push(Line::from("Asking the installed tools ..."));
        return Text::from(lines);
    };
    if h.is_empty() {
        lines.push(Line::from("No vbsd- tool is installed on this machine."));
    }
    for (i, x) in h.iter().enumerate() {
        let (word, colour) = match x.level {
            Level::Ok => ("ok", Color::Green),
            Level::Down => ("down", Color::Red),
            Level::Attention => ("look", Color::Yellow),
            Level::Failing => ("failing", Color::Red),
            Level::TimedOut => ("no answer", Color::Red),
            Level::Missing => ("missing", Color::DarkGray),
        };
        let cur = if i == app.health_cursor { Modifier::REVERSED } else { Modifier::empty() };
        let head = format!(" {word:<10}");
        for (n, part) in wrap_words(&x.line, width.saturating_sub(head.len()).max(10)).into_iter().enumerate() {
            let lead = if n == 0 { head.clone() } else { " ".repeat(head.len()) };
            lines.push(Line::from(vec![Span::styled(lead, Style::new().fg(colour).add_modifier(cur)), Span::styled(part, Style::new().add_modifier(cur))]));
        }
        if let Some(v) = &x.version_note {
            lines.push(Line::from(Span::styled(format!("{:11}{v}", ""), Style::new().fg(Color::Yellow))));
        }
    }
    Text::from(lines)
}

fn result_text(app: &App) -> Text<'static> {
    let mut lines = vec![Line::from(heading(match app.last_mode { Mode::Remove => "Removal finished", Mode::Install => "Install finished", Mode::Download => "Download finished" })), Line::from("")];
    for r in &app.results {
        if r.ok {
            lines.push(Line::from(Span::styled(format!("  done      vbsd-{}", r.tool), Style::new().fg(Color::Green))));
        } else {
            lines.push(Line::from(Span::styled(format!("  not done  vbsd-{}   {}", r.tool, r.note), Style::new().fg(Color::Red))));
        }
    }
    if app.last_mode == Mode::Install && app.results.iter().any(|r| r.ok) {
        lines.push(Line::from(""));
        lines.push(Line::from(format!("Next: run a tool as {}, for example  vbsd-net --local  (each tool's README.txt explains remote use).", app.setup.account)));
    }
    Text::from(lines)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::app::tests::{app, press};
    use crate::run::ToolResult;
    use crossterm::event::KeyCode;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn screen(a: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, a)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>().trim_end().to_string()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn the_first_screen_names_every_tool_and_chooses_none() {
        let s = screen(&app(), 100, 24);
        for k in ["net", "fw", "vpn", "dhcp", "dns", "devices", "ids"] {
            assert!(s.contains(&format!("[ ] {k}")), "{s}");
        }
        for l in s.lines() {
            assert!(l.chars().count() <= 100);
        }
        assert!(!s.contains("[x]"));
        assert!(s.contains("nothing is installed until you confirm"));
        assert!(s.contains("Space choose"));
    }

    #[test]
    fn the_highlighted_tool_shows_its_why_when_the_sources_are_there() {
        let s = screen(&app(), 100, 24);
        assert!(s.contains("Why:"), "{s}");
        assert!(s.contains("Removing:"));
        let mut a = app();
        press(&mut a, KeyCode::Down);
        let s = screen(&a, 100, 24);
        assert!(s.contains("not on this machine yet"), "{s}");
    }

    #[test]
    fn a_chosen_tool_is_marked() {
        let mut a = app();
        press(&mut a, KeyCode::Char(' '));
        assert!(screen(&a, 100, 24).contains("[x] net"));
    }

    #[test]
    fn the_last_screen_shows_the_plan_and_the_two_keys() {
        let mut a = app();
        press(&mut a, KeyCode::Char(' '));
        press(&mut a, KeyCode::Char('i'));
        let s = screen(&a, 100, 24);
        assert!(s.contains("Nothing has run yet."), "{s}");
        assert!(s.contains("vbsd-net: cargo build --release --locked"));
        assert!(s.contains("y run these   n back"));
    }

    #[test]
    fn the_result_screen_says_what_was_done_and_what_was_not() {
        let mut a = app();
        a.finish(vec![ToolResult { tool: "net", ok: true, note: String::new() }, ToolResult { tool: "fw", ok: false, note: "cannot fetch vbsd-fw".into() }], &[]);
        let s = screen(&a, 100, 24);
        assert!(s.contains("done      vbsd-net"), "{s}");
        assert!(s.contains("not done  vbsd-fw   cannot fetch vbsd-fw"));
    }

    #[test]
    fn every_screen_draws_on_a_small_terminal_without_failing() {
        for (w, h) in [(80, 24), (60, 16), (40, 12), (20, 6), (1, 1)] {
            let mut a = app();
            screen(&a, w, h);
            press(&mut a, KeyCode::Enter);
            screen(&a, w, h);
            press(&mut a, KeyCode::Esc);
            press(&mut a, KeyCode::Char(' '));
            press(&mut a, KeyCode::Char('i'));
            screen(&a, w, h);
            a.finish(vec![], &[]);
            screen(&a, w, h);
            press(&mut a, KeyCode::Char('x'));
            press(&mut a, KeyCode::Char('h'));
            screen(&a, w, h);
        }
    }

    #[test]
    fn no_sentence_is_cut_off_at_80_columns() {
        let s = screen(&app(), 80, 24);
        for tail in ["domains", "networks", "routes", "(* = installed)"] {
            assert!(s.contains(tail), "{tail}: {s}");
        }
    }

    #[test]
    fn the_keys_line_fits_an_80_column_terminal() {
        let s = screen(&app(), 80, 24);
        assert!(s.contains("q quit"), "{s}");
    }

    #[test]
    fn the_health_screen_shows_each_outcome_in_words() {
        use crate::health::{Health, Level};
        let mut a = app();
        press(&mut a, KeyCode::Char('h'));
        assert!(screen(&a, 80, 24).contains("Asking the installed tools"));
        let mk = |tool, level, line: &str| Health { tool, level, line: line.into(), version_note: None };
        a.set_health(vec![
            mk("net", Level::Ok, "vbsd-net: 1 up"),
            mk("fw", Level::Down, "vbsd-fw: pf not running"),
            mk("ids", Level::Failing, "exited with 3"),
            mk("dns", Level::TimedOut, "did not answer in time"),
        ]);
        let s = screen(&a, 80, 24);
        for w in ["ok ", "down", "failing", "no answer", "pf not running"] {
            assert!(s.contains(w), "{w}: {s}");
        }
        a.set_health(vec![]);
        assert!(screen(&a, 80, 24).contains("No vbsd- tool is installed"));
    }

    #[test]
    fn a_long_why_line_continues_under_its_text_not_under_its_heading() {
        let s = screen(&app(), 40, 30);
        let line = s.lines().find(|l| l.contains("Needs:")).unwrap();
        assert!(line.starts_with("Needs:"));
        assert!(s.lines().any(|l| l.starts_with("          ") && l.trim().len() > 3), "{s}");
    }
}
