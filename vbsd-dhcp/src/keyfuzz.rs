//! Random key presses and random terminal sizes: no screen may panic, whatever is pressed and however
//! small the terminal is. (The helper side has its own hostile-input tests in `fuzz.rs`.)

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

#[test]
fn no_key_sequence_and_no_terminal_size_makes_a_screen_panic() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    // KEYFUZZ_ROUNDS=2000 cargo test keyfuzz   runs a longer sweep.
    let rounds: u64 = std::env::var("KEYFUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(150);
    for seed in 0..rounds {
        let mut app = if seed % 2 == 0 { crate::app::tests::app_with(crate::app::tests::MAIN_DONE, Some(&crate::app::tests::subnet_file())) } else { crate::app::tests::app_with(crate::app::tests::MAIN_INLINE, None) };
        for _ in 0..70 {
            let k = random_key(&mut r);
            app.key(k);
            let (w, h) = SIZES[r.below(SIZES.len())];
            let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
            t.draw(|f| crate::ui::draw(f, &app, r.below(2) == 0)).unwrap();
        }
    }
}
