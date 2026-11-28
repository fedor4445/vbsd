//! The form of the packet test (key `T`): where the packet arrives, what it is, where it comes from and
//! goes to. The answer is worked out again after every key, so there is nothing to press.

use crate::input::TextField;
use crate::packet::{evaluate, Facts, Packet, Pro};
use crossterm::event::{KeyCode, KeyEvent};
use std::net::IpAddr;

pub const FIELDS: usize = 7;
const PROTOS: [&str; 3] = ["tcp", "udp", "ping"];

pub struct PacketForm {
    pub field: usize,
    cards: Vec<String>,
    arrive: usize,
    pro: usize,
    pub src: TextField,
    pub dst: TextField,
    pub dport: TextField,
    pub sport: TextField,
    /// 0 is "worked out from the addresses", then the cards.
    out: usize,
}

impl PacketForm {
    #[must_use]
    pub fn new(cards: Vec<String>, start: Option<&str>) -> PacketForm {
        let arrive = start.and_then(|s| cards.iter().position(|c| c == s)).unwrap_or(0);
        PacketForm { field: 2, cards, arrive, pro: 0, src: TextField::default(), dst: TextField::default(), dport: TextField::default(), sport: TextField::default(), out: 0 }
    }

    fn is_choice(&self) -> bool {
        matches!(self.field, 0 | 1 | 6)
    }

    /// The port fields mean nothing for a ping.
    fn ports_apply(&self) -> bool {
        self.pro != 2
    }

    /// A key; true when the form should close.
    pub fn key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Esc => return true,
            KeyCode::Char('q') if self.is_choice() => return true,
            KeyCode::Tab | KeyCode::Down => self.field = self.next_field(true),
            KeyCode::BackTab | KeyCode::Up => self.field = self.next_field(false),
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if self.is_choice() => {
                let forward = key.code != KeyCode::Left;
                self.cycle(forward);
            }
            KeyCode::Char(c) => {
                let ok = match self.field {
                    2 | 3 => c.is_ascii_hexdigit() || c == '.' || c == ':',
                    4 | 5 => c.is_ascii_digit(),
                    _ => false,
                };
                if ok {
                    self.text_mut().key(key);
                }
            }
            KeyCode::Backspace if !self.is_choice() => {
                self.text_mut().key(key);
            }
            _ => {}
        }
        false
    }

    fn next_field(&self, forward: bool) -> usize {
        let mut f = self.field;
        for _ in 0..FIELDS {
            f = if forward { (f + 1) % FIELDS } else { (f + FIELDS - 1) % FIELDS };
            if self.ports_apply() || !matches!(f, 4 | 5) {
                return f;
            }
        }
        self.field
    }

    fn text_mut(&mut self) -> &mut TextField {
        match self.field {
            2 => &mut self.src,
            3 => &mut self.dst,
            4 => &mut self.dport,
            _ => &mut self.sport,
        }
    }

    fn cycle(&mut self, forward: bool) {
        let step = |v: usize, n: usize| if forward { (v + 1) % n } else { (v + n - 1) % n };
        match self.field {
            0 if !self.cards.is_empty() => self.arrive = step(self.arrive, self.cards.len()),
            1 => self.pro = step(self.pro, PROTOS.len()),
            6 => self.out = step(self.out, self.cards.len() + 1),
            _ => {}
        }
    }

    /// The packet the form describes, or a sentence about what is missing or wrong.
    ///
    /// # Errors
    /// A sentence in plain words.
    pub fn packet(&self) -> Result<Packet, String> {
        let arrive = self.cards.get(self.arrive).cloned().ok_or("there is no card to arrive on")?;
        let addr = |t: &str, what: &str| -> Result<IpAddr, String> {
            if t.is_empty() {
                return Err(format!("type the address {what}"));
            }
            t.parse().map_err(|_| format!("{t:?} is not an IPv4 or IPv6 address"))
        };
        let src = addr(self.src.text(), "it comes from")?;
        let dst = addr(self.dst.text(), "it goes to")?;
        if src.is_ipv4() != dst.is_ipv4() {
            return Err("From and To must both be IPv4 or both IPv6".into());
        }
        let pro = match self.pro {
            0 => Pro::Tcp,
            1 => Pro::Udp,
            _ if src.is_ipv4() => Pro::Icmp,
            _ => Pro::Icmp6,
        };
        let port = |t: &str| -> Result<Option<u16>, String> {
            if t.is_empty() {
                return Ok(None);
            }
            t.parse::<u16>().ok().filter(|p| *p > 0).map(Some).ok_or_else(|| format!("{t:?} is not a port (1 to 65535)"))
        };
        let (dport, sport) = if pro.has_ports() { (port(self.dport.text())?, port(self.sport.text())?) } else { (None, None) };
        if pro.has_ports() && dport.is_none() {
            return Err("type the port it goes to".into());
        }
        let out = (self.out > 0).then(|| self.cards.get(self.out - 1).cloned()).flatten();
        Ok(Packet { arrive, out, src, dst, pro, sport, dport, icmp_type: (!pro.has_ports()).then(|| "echoreq".to_string()) })
    }

    /// The form and the answer, as lines of text.
    #[must_use]
    pub fn lines(&self, pf_text: &str, facts: &Facts, pf_running: bool) -> Vec<String> {
        let mark = |i: usize| if self.field == i { ">" } else { " " };
        let text = |t: &TextField, on: bool| format!("[{}{}]", t.text(), if on { "_" } else { "" });
        let card = |i: usize| self.cards.get(i).map_or("(none)", String::as_str);
        let mut v = vec![
            format!("{} Arrives on     < {} >", mark(0), card(self.arrive)),
            format!("{} Protocol       < {} >", mark(1), PROTOS.get(self.pro).copied().unwrap_or("tcp")),
            format!("{} From           {}", mark(2), text(&self.src, self.field == 2)),
            format!("{} To             {}", mark(3), text(&self.dst, self.field == 3)),
        ];
        if self.ports_apply() {
            v.push(format!("{} To port        {}", mark(4), text(&self.dport, self.field == 4)));
            v.push(format!("{} From port      {}   (leave empty if you do not know it)", mark(5), text(&self.sport, self.field == 5)));
        }
        let leaves = if self.out == 0 { "worked out from the addresses".to_string() } else { card(self.out - 1).to_string() };
        v.push(format!("{} Leaves through < {} >", mark(6), leaves));
        v.push(String::new());
        match self.packet() {
            Err(why) => v.push(why),
            Ok(p) => {
                if !pf_running {
                    v.push("pf is not running now, so nothing is filtered at the moment; this is what the file says once it is on.".into());
                }
                v.extend(evaluate(pf_text, &p, facts).lines());
            }
        }
        v.push(String::new());
        v.push("Tab / arrows move   Left / Right change a choice   Esc closes   nothing here changes the router".into());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    fn k(f: &mut PacketForm, code: KeyCode) -> bool {
        f.key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn typ(f: &mut PacketForm, s: &str) {
        for c in s.chars() {
            k(f, KeyCode::Char(c));
        }
    }

    fn form() -> PacketForm {
        PacketForm::new(vec!["em0".into(), "em1".into()], Some("em1"))
    }

    #[test]
    fn it_starts_on_the_session_card_and_asks_for_what_is_missing() {
        let f = form();
        assert_eq!(f.packet().unwrap_err(), "type the address it comes from");
        assert!(f.lines("", &Facts::default(), true).iter().any(|l| l.contains("Arrives on") && l.contains("em1")));
    }

    #[test]
    fn typing_fills_the_fields_and_the_answer_follows() {
        let mut f = form();
        typ(&mut f, "192.0.2.77");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "192.0.2.1");
        assert_eq!(f.packet().unwrap_err(), "type the port it goes to");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "22");
        let p = f.packet().unwrap();
        assert_eq!((p.arrive.as_str(), p.pro, p.dport), ("em1", Pro::Tcp, Some(22)));
        let facts = Facts { cards: vec![("em1".into(), vec![("192.0.2.1".parse().unwrap(), 24)])], default_out: None };
        let l = f.lines("pass in quick on em1 inet proto tcp from any to (em1) port 22\n", &facts, true).join("\n");
        assert!(l.contains("PASSES by line 1"), "{l}");
    }

    #[test]
    fn only_address_and_port_characters_are_typed_and_mixed_families_are_refused() {
        let mut f = form();
        typ(&mut f, "x1.2.3.4 ;");
        assert_eq!(f.src.text(), "1.2.3.4", "hex digits, dots and colons only: 'x', space and ';' are ignored");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "2001:db8::1");
        let e = f.packet().unwrap_err();
        assert!(e.contains("must both be IPv4"), "{e}");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "99999");
        assert!(f.packet().is_err());
    }

    #[test]
    fn a_ping_has_no_ports_and_the_choices_cycle() {
        let mut f = form();
        k(&mut f, KeyCode::Up);
        k(&mut f, KeyCode::Up);
        assert_eq!(f.field, 0);
        k(&mut f, KeyCode::Right);
        assert_eq!(f.packet().unwrap_err(), "type the address it comes from");
        assert_eq!(f.cards[f.arrive], "em0");
        k(&mut f, KeyCode::Tab);
        k(&mut f, KeyCode::Char(' '));
        k(&mut f, KeyCode::Char(' '));
        assert_eq!(PROTOS[f.pro], "ping");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "192.0.2.77");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "192.0.2.1");
        let p = f.packet().unwrap();
        assert_eq!((p.pro, p.dport, p.icmp_type.as_deref()), (Pro::Icmp, None, Some("echoreq")));
        k(&mut f, KeyCode::Tab);
        assert_eq!(f.field, 6, "the port fields are skipped for a ping");
        let s = f.lines("", &Facts::default(), true).join("\n");
        assert!(!s.contains("To port"), "{s}");
    }

    #[test]
    fn it_says_when_pf_is_not_running() {
        let mut f = form();
        typ(&mut f, "192.0.2.77");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "192.0.2.1");
        k(&mut f, KeyCode::Tab);
        typ(&mut f, "22");
        assert!(f.lines("", &Facts::default(), false).iter().any(|l| l.contains("pf is not running now")));
        assert!(!f.lines("", &Facts::default(), true).iter().any(|l| l.contains("pf is not running now")));
    }

    #[test]
    fn backspace_on_a_choice_does_not_touch_a_text_field() {
        let mut f = form();
        f.field = 5;
        typ(&mut f, "5000");
        for choice in [0, 1, 6] {
            f.field = choice;
            k(&mut f, KeyCode::Backspace);
            assert_eq!(f.sport.text(), "5000", "the source port is left alone on field {choice}");
        }
        f.field = 5;
        k(&mut f, KeyCode::Backspace);
        assert_eq!(f.sport.text(), "500", "on its own field it still edits");
    }

    #[test]
    fn esc_closes_and_q_closes_only_on_a_choice() {
        let mut f = form();
        assert!(!k(&mut f, KeyCode::Char('q')), "q is not a character of an address, but it does not close while typing");
        assert!(k(&mut f, KeyCode::Esc));
        let mut f = form();
        f.field = 0;
        assert!(k(&mut f, KeyCode::Char('q')));
    }
}
