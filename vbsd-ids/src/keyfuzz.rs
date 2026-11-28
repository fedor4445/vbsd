//! Random key presses and random terminal sizes: no screen may panic, whatever is pressed and however
//! small the terminal is. (The helper side has its own hostile-input tests in `fuzz.rs`.)

use crate::testutil::{alert, app, app_local_with};
use crate::source::Range;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64).max(1)).unwrap_or(0)
    }
}

const SIZES: [(u16, u16); 9] = [(1, 1), (2, 2), (10, 3), (20, 6), (40, 12), (60, 16), (80, 24), (110, 30), (220, 60)];
const CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 /?.-_:,=@#+*%$\u{e9}\u{65e5}\u{202e}\u{1f600}";

fn random_key(r: &mut Rng) -> KeyEvent {
    let none = KeyModifiers::NONE;
    match r.below(20) {
        0..=9 => KeyEvent::new(KeyCode::Char(CHARS.chars().nth(r.below(CHARS.chars().count())).unwrap_or('a')), none),
        10 | 11 => KeyEvent::new(KeyCode::Enter, none),
        12 => KeyEvent::new(KeyCode::Esc, none),
        13 => KeyEvent::new(KeyCode::Tab, none),
        14 => KeyEvent::new(KeyCode::Backspace, none),
        15 => KeyEvent::new(KeyCode::Up, none),
        16 => KeyEvent::new(KeyCode::Down, none),
        17 => KeyEvent::new([KeyCode::Left, KeyCode::Right, KeyCode::Home, KeyCode::End][r.below(4)], none),
        18 => KeyEvent::new([KeyCode::PageUp, KeyCode::PageDown, KeyCode::Delete, KeyCode::BackTab][r.below(4)], none),
        _ => KeyEvent::new(KeyCode::Char(['u', 'w', 'a', 'e'][r.below(4)]), KeyModifiers::CONTROL),
    }
}

/// A day of alerts with different shapes: long signatures, hidden-text characters, no sid.
fn alerts() -> Vec<crate::alert::Alert> {
    let sigs = ["ET SCAN Nmap", "ET POLICY curl user agent", "GPL ICMP_INFO PING", "x", "a\u{202e}b very long signature text that goes on and on and on and on and on and on and on and on and on"];
    (0..40).map(|i| alert(&format!("2026-11-24T10:{:02}:00.000000+0000", i % 60), sigs[i % sigs.len()], if i % 3 == 0 { "blocked" } else { "allowed" }, if i % 2 == 0 { Some("2") } else { None })).collect()
}

#[test]
fn no_key_sequence_and_no_terminal_size_makes_a_screen_panic() {
    // These screens start `sudo` and `ssh` themselves and save settings under HOME, so the sweep only
    // runs where that cannot reach anything real: no `sudo` or `ssh` on PATH and a scratch HOME.
    //   T=$(mktemp -d); cargo test --no-run   # note the printed vbsd_ids-... test binary
    //   env -i HOME=$T PATH=/var/empty KEYFUZZ_ROUNDS=300 target/debug/deps/vbsd_ids-HASH keyfuzz
    let on_path = |name: &str| std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).exists()));
    if on_path("sudo") || on_path("ssh") {
        eprintln!("keyfuzz skipped: sudo or ssh is on PATH (see the comment in this test)");
        return;
    }
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    // KEYFUZZ_ROUNDS=2000 for a longer sweep.
    let rounds: u64 = std::env::var("KEYFUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(150);
    for seed in 0..rounds {
        let mut a = if seed % 2 == 0 { app(alerts()) } else { app_local_with(vec![(Range::Today, alerts())], None) };
        for _ in 0..70 {
            let k = random_key(&mut r);
            crate::input::handle_key(&mut a, k);
            let (w, h) = SIZES[r.below(SIZES.len())];
            let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
            t.draw(|f| crate::ui::draw(f, &a)).unwrap();
        }
    }
}
