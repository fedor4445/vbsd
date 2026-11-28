//! How the helper hands the Kea config and the files it includes to a TUI that may run on another
//! machine: one block per file, `@@ file BYTES PATH`, then exactly BYTES bytes of text, then a
//! newline. The length makes any file content safe, including text that looks like a header.

/// One file of the Kea config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeaFile {
    /// The path as the config writes it (the main file's own path for the first block).
    pub path: String,
    pub text: String,
}

/// The text for a list of files.
#[must_use]
pub fn render(files: &[KeaFile]) -> String {
    let mut out = String::new();
    for f in files {
        out.push_str(&format!("@@ file {} {}\n{}\n", f.text.len(), f.path, f.text));
    }
    out
}

/// Read the blocks back.
///
/// # Errors
/// A sentence when the text is not in the block format or is cut short.
pub fn parse(text: &str) -> Result<Vec<KeaFile>, String> {
    let mut files = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (head, after) = rest.split_once('\n').ok_or("the Kea config answer is cut short")?;
        let head = head.strip_prefix("@@ file ").ok_or("the Kea config answer is not in the expected form")?;
        let (len, path) = head.split_once(' ').ok_or("a file header in the Kea config answer is malformed")?;
        let len: usize = len.parse().map_err(|_| "a file length in the Kea config answer is not a number")?;
        let body = after.get(..len).ok_or("the Kea config answer is cut short")?;
        let tail = after.get(len..).ok_or("the Kea config answer is cut short")?;
        rest = tail.strip_prefix('\n').ok_or("the Kea config answer is cut short")?;
        files.push(KeaFile { path: path.to_string(), text: body.to_string() });
    }
    if files.is_empty() {
        return Err("the Kea config answer is empty".to_string());
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(path: &str, text: &str) -> KeaFile {
        KeaFile { path: path.to_string(), text: text.to_string() }
    }

    #[test]
    fn files_round_trip_even_when_their_text_looks_like_a_header() {
        let files = vec![f("/etc/kea/kea-dhcp4.conf", "{ }\n"), f("reservations-1.json", "@@ file 3 evil\n[]"), f("/x/é.json", "é\n\n"), f("empty.json", "")];
        assert_eq!(parse(&render(&files)).unwrap(), files);
    }

    #[test]
    fn a_truncated_or_malformed_answer_is_refused_in_words() {
        let good = render(&[f("a.json", "hello")]);
        for bad in [
            "",
            "garbage",
            "@@ file x a.json\nhello\n",
            "@@ file 99 a.json\nhello\n",
            "@@ file 5 a.json\nhello",
            "@@ file 5 a.json\nhelloX",
            "@@ file 5\nhello\n",
            &good[..good.len() - 3],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_length_that_cuts_a_character_in_half_is_refused_not_a_panic() {
        assert!(parse("@@ file 1 a.json\né\n").is_err());
    }
}
