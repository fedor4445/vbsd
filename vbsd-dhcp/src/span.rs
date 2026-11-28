//! Finding a value inside a Kea config as it is written, comments and include lines included, so
//! one value can be replaced and every other byte of the file stays exactly as it was.

/// The byte range `start..end` of a value in the text.
pub type Span = (usize, usize);

struct Scan<'a> {
    text: &'a str,
    pos: usize,
}

impl Scan<'_> {
    fn rest(&self) -> &str {
        self.text.get(self.pos..).unwrap_or("")
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    /// Skip whitespace and comments (`#`, `//`, `/* */`).
    fn skip_blank(&mut self) -> Result<(), String> {
        loop {
            let (blank, comment) = {
                let r = self.rest();
                let t = r.trim_start();
                let comment = if t.starts_with('#') || t.starts_with("//") {
                    Some(t.find('\n').unwrap_or(t.len()))
                } else if t.starts_with("/*") {
                    Some(t.find("*/").ok_or("a comment is not closed")? + 2)
                } else {
                    None
                };
                (r.len() - t.len(), comment)
            };
            self.pos += blank;
            match comment {
                Some(n) => self.pos += n,
                None => return Ok(()),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        let r = self.rest();
        let mut out = String::new();
        let mut chars = r.char_indices();
        chars.next();
        let mut escaped = false;
        for (i, c) in chars {
            if escaped {
                out.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                self.pos += i + 1;
                return Ok(out);
            } else {
                out.push(c);
            }
        }
        Err("a string is not closed".to_string())
    }

    /// The end of the value that starts here.
    fn value(&mut self) -> Result<(), String> {
        self.skip_blank()?;
        match self.peek() {
            Some('{') => self.container('}'),
            Some('[') => self.container(']'),
            Some('"') => self.string().map(|_| ()),
            Some('<') if self.rest().starts_with("<?include") => {
                let end = self.rest().find("?>").ok_or("an include directive is not closed")?;
                self.pos += end + 2;
                Ok(())
            }
            Some(_) => {
                let r = self.rest();
                let len = r.find(|c: char| c == ',' || c == '}' || c == ']' || c.is_whitespace()).unwrap_or(r.len());
                if len == 0 {
                    return Err(format!("unexpected character at byte {}", self.pos));
                }
                self.pos += len;
                Ok(())
            }
            None => Err("the text ends where a value was expected".to_string()),
        }
    }

    fn container(&mut self, close: char) -> Result<(), String> {
        self.pos += 1;
        loop {
            self.skip_blank()?;
            match self.peek() {
                Some(c) if c == close => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(',') => self.pos += 1,
                Some(_) => {
                    if close == '}' {
                        self.skip_blank()?;
                        self.string()?;
                        self.skip_blank()?;
                        if self.peek() != Some(':') {
                            return Err(format!("a colon was expected at byte {}", self.pos));
                        }
                        self.pos += 1;
                    }
                    self.value()?;
                }
                None => return Err("the text ends inside an object or list".to_string()),
            }
        }
    }

    /// The members of the object that starts here: key and value range.
    fn members(&mut self) -> Result<Vec<(String, Span)>, String> {
        self.skip_blank()?;
        if self.peek() != Some('{') {
            return Err("an object was expected".to_string());
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            self.skip_blank()?;
            match self.peek() {
                Some('}') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(',') => self.pos += 1,
                Some('"') => {
                    let key = self.string()?;
                    self.skip_blank()?;
                    if self.peek() != Some(':') {
                        return Err(format!("a colon was expected at byte {}", self.pos));
                    }
                    self.pos += 1;
                    self.skip_blank()?;
                    let start = self.pos;
                    self.value()?;
                    out.push((key, (start, self.pos)));
                }
                _ => return Err(format!("unexpected text at byte {}", self.pos)),
            }
        }
    }
}

/// Where the value at `path` (object keys from the top) is in `text`.
///
/// # Errors
/// A sentence when the text cannot be read, or a key on the path is missing.
pub fn find(text: &str, path: &[&str]) -> Result<Span, String> {
    let mut span = (0, text.len());
    for (i, key) in path.iter().enumerate() {
        let mut reader = Scan { text, pos: span.0 };
        let members = reader.members().map_err(|e| format!("cannot read the config: {e}"))?;
        span = members
            .into_iter()
            .find(|(k, _)| k == key)
            .map(|(_, s)| s)
            .ok_or_else(|| format!("the config has no \"{}\"", path.get(..=i).unwrap_or(path).join("\" / \"")))?;
    }
    Ok(span)
}

/// An interface list as the config writes it: `[ "em0", "em1" ]`.
#[must_use]
pub fn interface_list(names: &[String]) -> String {
    format!("[ {} ]", names.iter().map(|n| serde_json::to_string(n).unwrap_or_default()).collect::<Vec<_>>().join(", ")).replace("[  ]", "[ ]")
}

/// `text` with the bytes in `span` replaced.
#[must_use]
pub fn replace(text: &str, span: Span, with: &str) -> String {
    let mut s = String::with_capacity(text.len() + with.len());
    s.push_str(text.get(..span.0).unwrap_or(""));
    s.push_str(with);
    s.push_str(text.get(span.1..).unwrap_or(""));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "// top\n{ \"Dhcp4\": { # c\n  \"interfaces-config\": { \"interfaces\": [ \"em0\", /* x */ \"em1\" ] },\n  \"subnet4\": [ { \"id\": 1, \"subnet\": \"192.0.2.0/24\",\n     \"reservations\": <?include \"/x/r-1.json\"?> } ],\n  \"valid-lifetime\": 4000, \"flag\": true, \"n\": null }\n}\n";

    fn at(path: &[&str]) -> String {
        let s = find(CONF, path).unwrap();
        CONF[s.0..s.1].to_string()
    }

    #[test]
    fn finds_values_of_every_kind_by_path() {
        assert_eq!(at(&["Dhcp4", "interfaces-config", "interfaces"]), "[ \"em0\", /* x */ \"em1\" ]");
        assert!(at(&["Dhcp4", "subnet4"]).starts_with("[ { \"id\": 1") && at(&["Dhcp4", "subnet4"]).ends_with("} ]"));
        assert_eq!(at(&["Dhcp4", "valid-lifetime"]), "4000");
        assert_eq!(at(&["Dhcp4", "flag"]), "true");
        assert_eq!(at(&["Dhcp4", "n"]), "null");
        assert_eq!(at(&["Dhcp4", "interfaces-config"]), "{ \"interfaces\": [ \"em0\", /* x */ \"em1\" ] }");
    }

    #[test]
    fn an_include_in_value_position_is_one_value() {
        let inc = "{ \"Dhcp4\": { \"subnet4\": <?include \"/x/subnets.json\"?>, \"a\": 1 } }";
        let s = find(inc, &["Dhcp4", "subnet4"]).unwrap();
        assert_eq!(&inc[s.0..s.1], "<?include \"/x/subnets.json\"?>");
        let a = find(inc, &["Dhcp4", "a"]).unwrap();
        assert_eq!(&inc[a.0..a.1], "1");
    }

    #[test]
    fn a_comment_that_looks_like_config_is_not_config() {
        let t = "{ \"Dhcp4\": { // \"subnet4\": [ 1 ]\n \"subnet4\": [ 2 ] } }";
        let s = find(t, &["Dhcp4", "subnet4"]).unwrap();
        assert_eq!(&t[s.0..s.1], "[ 2 ]");
        let t = "{ \"Dhcp4\": { \"s\": \"a ] } \\\" b\", \"subnet4\": [ 3 ] } }";
        let s = find(t, &["Dhcp4", "subnet4"]).unwrap();
        assert_eq!(&t[s.0..s.1], "[ 3 ]");
    }

    #[test]
    fn a_missing_key_names_the_path_that_was_followed() {
        let e = find(CONF, &["Dhcp4", "nope"]).unwrap_err();
        assert!(e.contains("Dhcp4") && e.contains("nope"), "{e}");
        assert!(find("{ \"a\": [ ", &["a"]).is_err());
        assert!(find("[1]", &["a"]).unwrap_err().contains("object"));
        assert!(find("{ \"a\" 1 }", &["a"]).is_err());
    }

    #[test]
    fn replacing_a_value_leaves_every_other_byte_alone() {
        let s = find(CONF, &["Dhcp4", "interfaces-config", "interfaces"]).unwrap();
        let new = replace(CONF, s, "[ \"em2\" ]");
        assert_eq!(new, CONF.replace("[ \"em0\", /* x */ \"em1\" ]", "[ \"em2\" ]"));
        let back = find(&new, &["Dhcp4", "interfaces-config", "interfaces"]).unwrap();
        assert_eq!(&new[back.0..back.1], "[ \"em2\" ]");
    }

    #[test]
    fn interface_lists_are_written_the_way_the_config_writes_them() {
        assert_eq!(interface_list(&["em0".to_string(), "em1".to_string()]), "[ \"em0\", \"em1\" ]");
        assert_eq!(interface_list(&[]), "[ ]");
        assert_eq!(interface_list(&["a\"b".to_string()]), "[ \"a\\\"b\" ]");
    }

    #[test]
    fn the_real_sample_config_is_readable() {
        let sample = "{ \"Dhcp4\": { \"interfaces-config\": { \"interfaces\": [ ] }, \"subnet4\": [ ] } }";
        assert_eq!(&sample[find(sample, &["Dhcp4", "interfaces-config", "interfaces"]).unwrap().0..][..3], "[ ]");
        assert_eq!(find("{}", &[]).unwrap(), (0, 2));
    }
}
