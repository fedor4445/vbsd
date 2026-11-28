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

const KEYS: &str = "j/k move  Enter detail  Tab card  a add  x remove  K/J move rule  p place a block  T test a packet  X drop states  w pf.conf  s loaded rules  r reload  ? help  q quit";

pub fn draw(frame: &mut Frame, app: &App, color: bool) {
    let area = frame.area();
    let width = usize::from(area.width);
    let to_u16 = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
    let notes: Vec<String> = app.model.notes.clone();
    let note_rows: usize = notes.iter().map(|n| wrapped_rows(n, width)).sum();
    let mut blocks = app.block_lines();
    if let Some(card) = &app.filter {
        blocks.push(app.defaults_line(card));
    }
    let block_rows: usize = blocks.iter().map(|n| wrapped_rows(n, width)).sum();
    let status_rows = wrapped_rows(&app.status, width).max(1);
    let footer = match &app.helper {
        HelperState::Ready => KEYS.to_string(),
        HelperState::Missing(why) => format!("{KEYS}  |  read-only: {why}"),
    };
    let footer_rows = wrapped_rows(&footer, width).max(1);
    let [header, blocks_area, body, notes_area, status, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(to_u16(block_rows)),
        Constraint::Min(3),
        Constraint::Length(to_u16(note_rows)),
        Constraint::Length(to_u16(status_rows)),
        Constraint::Length(to_u16(footer_rows)),
    ])
    .areas(area);

    let m = &app.model;
    let pf = match (m.pf_running(), m.pf_boot()) {
        (true, true) => "pf: running, enabled at boot",
        (true, false) => "pf: running, NOT enabled at boot",
        (false, true) => "pf: not running, enabled at boot",
        (false, false) => "pf: not running, not enabled at boot",
    };
    let session = m.session.as_deref().map_or_else(String::new, |s| format!("  |  your session arrives on {s}"));
    frame.render_widget(Paragraph::new(format!("vbsd-fw  |  {}  |  {pf}{session}", m.label)).style(Style::default().add_modifier(Modifier::BOLD)), header);
    let block_text: Vec<Line> = blocks.into_iter().map(|l| Line::styled(l, Style::default().add_modifier(Modifier::DIM))).collect();
    frame.render_widget(Paragraph::new(block_text).wrap(Wrap { trim: false }), blocks_area);
    draw_list(frame, body, app);
    if !notes.is_empty() {
        let lines: Vec<Line> = notes.into_iter().map(|n| Line::styled(n, tint(color, Color::Red))).collect();
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), notes_area);
    }
    frame.render_widget(Paragraph::new(app.status.clone()).wrap(Wrap { trim: false }), status);
    frame.render_widget(Paragraph::new(footer).style(Style::default().add_modifier(Modifier::DIM)).wrap(Wrap { trim: false }), foot);
    match app.mode {
        Mode::Normal => {}
        Mode::Detail => draw_popup(frame, area, " Rule ", &app.detail_lines(), 100),
        Mode::Help => draw_popup(frame, area, " Keys ", &help_lines(), 78),
        Mode::Menu => draw_popup(frame, area, " Add ", &crate::wizard::menu_lines(), 88),
        Mode::Wizard => {
            if let Some(w) = &app.wizard {
                draw_popup(frame, area, &w.popup_title(), &w.screen_lines(&app.model), 110);
            }
        }
        Mode::Countdown => {
            let left = app.countdown.as_ref().map_or(0, |c| c.deadline.saturating_sub(app.clock));
            draw_popup(frame, area, " Keep this change? ", &crate::wizard::countdown_lines(left), 96);
        }
        Mode::ResetStates => draw_popup(frame, area, " Drop all states ", &app.reset_lines(), 90),
        Mode::Packet => {
            if let Some(f) = &app.packet {
                let facts = crate::packet::Facts::from_detected(&app.model.detected);
                draw_popup(frame, area, " What happens to this packet? ", &f.lines(&app.model.pf_text, &facts, app.model.pf_running()), 108);
            }
        }
        Mode::Text => {
            if let Some(t) = &app.text {
                // The popup is as tall as the whole text needs, whatever the scroll: only the text moves.
                draw_scrolled_popup(frame, area, &t.title, &t.lines, t.scroll, 108);
            }
        }
    }
}

fn draw_list(frame: &mut Frame, area: Rect, app: &App) {
    let rows = app.rows();
    let header = Row::new(["Block", "Rule", "Note"].map(Cell::from)).style(Style::default().add_modifier(Modifier::BOLD));
    let table_rows: Vec<Row> = rows.iter().map(|r| Row::new([Cell::from(r.block.to_string()), Cell::from(r.rule.summary()), Cell::from(r.rule.note().unwrap_or_default().to_string())])).collect();
    let widths = [Constraint::Length(8), Constraint::Percentage(65), Constraint::Min(10)];
    let table = Table::new(table_rows, widths).header(header).row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = TableState::default().with_selected(if rows.is_empty() { None } else { Some(app.cursor) });
    frame.render_stateful_widget(table, area, &mut state);
}

fn help_lines() -> Vec<String> {
    [
        "j / k, arrows   move up and down",
        "Home / End      first / last rule",
        "Enter           details of the highlighted rule",
        "Tab / Shift-Tab show the rules about one card only (with its defaults), then the next card, then all",
        "a               add NAT, a port forward, a default, an allow rule or a rule between networks",
        "x               remove the highlighted rule (a forward takes its pass rule along)",
        "K / J           move the rule up / down inside its block",
        "p               place a block in pf.conf (the first time)",
        "T               test a packet: which line of pf.conf decides what happens to it (changes nothing)",
        "w               show pf.conf with line numbers",
        "s               show the rules that are loaded now, and pf's status",
        "X               drop every pf state (open connections end; the rules are not changed)",
        "r               read everything again",
        "?               this help",
        "q  quit (closes a popup first)",
        "",
        "Only the lines between the `# vbsd-fw begin/end` markers are ever changed.",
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
    use crate::testutil::press;
    use crate::testutil::{sample_app, sample_transport, screen_text};
    use crate::transport::Read;

    #[test]
    fn the_list_shows_every_rule_in_words_with_its_block_and_note() {
        let (a, _) = sample_app(false);
        let s = screen_text(&a);
        for want in ["Block", "Rule", "Note", "nat", "NAT 192.0.2.0/24 out through em0", "LAN", "rdr", "forward tcp 8080 on em0 to 192.0.2.10:80", "filter", "allow ssh in on em1 (IPv4)", "block in on em1 (IPv4)"] {
            assert!(s.contains(want), "{want} missing in:\n{s}");
        }
    }

    #[test]
    fn the_header_says_where_pf_stands_and_which_interface_the_session_uses() {
        let (a, _) = sample_app(false);
        let first = screen_text(&a).lines().next().unwrap().to_string();
        assert!(first.contains("local") && first.contains("pf: running, enabled at boot") && first.contains("session arrives on em1"), "{first}");
        let t = sample_transport(true);
        t.set(Read::PfEnable, "NO\n");
        t.set(Read::PfInfo, "Status: Disabled\n");
        let m = crate::model::load(&t, "router.example");
        let a = crate::app::App::new(m, crate::config::parse("").unwrap(), crate::app::HelperState::Ready, std::sync::Arc::new(t));
        let first = screen_text(&a).lines().next().unwrap().to_string();
        assert!(first.contains("router.example") && first.contains("not running, not enabled at boot"), "{first}");
    }

    #[test]
    fn each_block_says_how_many_rules_it_has_or_why_it_is_not_editable() {
        let (a, _) = sample_app(false);
        let s = screen_text(&a);
        assert!(s.contains("nat: 1 rule") && s.contains("rdr: 1 rule") && s.contains("filter: 3 rules"), "{s}");
        let t = sample_transport(false);
        t.set(Read::PfConf, "# vbsd-fw begin nat\nnat on em0 from any to any -> (em0)\n# vbsd-fw end nat\n");
        let a = crate::app::App::new(crate::model::load(&t, "local"), crate::config::parse("").unwrap(), crate::app::HelperState::Ready, std::sync::Arc::new(t));
        let s = screen_text(&a);
        assert!(s.contains("nat: read-only") && s.contains("rdr: not placed in pf.conf yet (press p)"), "{s}");
    }

    #[test]
    fn a_failing_source_is_stated_and_the_rest_is_still_shown() {
        let t = sample_transport(false);
        t.fail(Read::PfRules, "pfctl failed: boom");
        let a = crate::app::App::new(crate::model::load(&t, "local"), crate::config::parse("").unwrap(), crate::app::HelperState::Ready, std::sync::Arc::new(t));
        let s = screen_text(&a);
        assert!(s.contains("boom") && s.contains("NAT 192.0.2.0/24"), "{s}");
    }

    #[test]
    fn a_long_status_message_wraps_so_its_ending_is_never_lost() {
        let (mut a, _) = sample_app(false);
        a.status = "the change could not be applied (the helper said something very long indeed about why this did not work); pf.conf was put back as it was, nothing changed".into();
        let s = screen_text(&a);
        assert!(s.contains("nothing changed"), "{s}");
        assert!(s.contains("Block") && s.contains("j/k move"), "the list and the footer are still there");
    }

    #[test]
    fn an_empty_rule_list_still_draws() {
        let t = sample_transport(false);
        t.set(Read::PfConf, "");
        let a = crate::app::App::new(crate::model::load(&t, "local"), crate::config::parse("").unwrap(), crate::app::HelperState::Ready, std::sync::Arc::new(t));
        let s = screen_text(&a);
        assert!(s.contains("nat: not placed") && s.contains("Block"), "{s}");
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
        press(&mut a, "w");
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
