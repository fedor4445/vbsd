//! A one-line text field for the filter and the wizards.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextField {
    text: String,
}

impl TextField {
    /// The longest text a field holds.
    pub const MAX_LEN: usize = 200;

    #[must_use]
    pub fn new(text: &str) -> Self {
        TextField { text: text.chars().take(Self::MAX_LEN).collect() }
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Handle an editing key (a character, backspace, Ctrl-U). Returns false for any other key,
    /// which is the caller's to handle (Enter, Esc, Tab, arrows, other Ctrl keys).
    pub fn key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.text.clear();
                true
            }
            KeyCode::Char(c) if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                if self.text.chars().count() < Self::MAX_LEN {
                    self.text.push(c);
                }
                true
            }
            KeyCode::Backspace => {
                self.text.pop();
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn typing_and_backspace_edit_the_text() {
        let mut f = TextField::default();
        for c in "ab".chars() {
            assert!(f.key(key(KeyCode::Char(c))));
        }
        assert_eq!(f.text(), "ab");
        assert!(f.key(key(KeyCode::Backspace)));
        assert_eq!(f.text(), "a");
        assert!(f.key(key(KeyCode::Backspace)) && f.key(key(KeyCode::Backspace)), "backspace on empty is harmless");
        assert_eq!(f.text(), "");
    }

    #[test]
    fn control_u_clears_and_other_control_keys_are_not_typed() {
        let mut f = TextField::new("hello");
        assert!(!f.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)), "ctrl-c is not text");
        assert_eq!(f.text(), "hello");
        assert!(f.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL)));
        assert_eq!(f.text(), "");
    }

    #[test]
    fn keys_that_are_not_editing_are_left_to_the_caller() {
        let mut f = TextField::new("x");
        for code in [KeyCode::Enter, KeyCode::Esc, KeyCode::Tab, KeyCode::Up] {
            assert!(!f.key(key(code)), "{code:?}");
        }
        assert_eq!(f.text(), "x");
    }

    #[test]
    fn unicode_and_a_length_limit_are_respected() {
        let mut f = TextField::new("");
        f.key(key(KeyCode::Char('é')));
        f.key(key(KeyCode::Backspace));
        assert_eq!(f.text(), "", "backspace removes a whole character");
        for _ in 0..300 {
            f.key(key(KeyCode::Char('a')));
        }
        assert_eq!(f.text().chars().count(), TextField::MAX_LEN);
    }
}
