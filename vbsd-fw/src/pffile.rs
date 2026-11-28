//! The pf.conf file model: three marker-fenced blocks the tool owns, and everything else, which is
//! never touched.
//!
//! Markers are exactly `# vbsd-fw begin <block>` and `# vbsd-fw end <block>` on a line of their own.
//! A block can be edited only when every line in it is one the tool itself would write; any broken
//! marker makes the whole file read-only.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockName {
    Nat,
    Rdr,
    Filter,
}

impl BlockName {
    pub const ALL: [BlockName; 3] = [BlockName::Nat, BlockName::Rdr, BlockName::Filter];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            BlockName::Nat => "nat",
            BlockName::Rdr => "rdr",
            BlockName::Filter => "filter",
        }
    }

    fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.name() == s)
    }

    fn index(self) -> usize {
        match self {
            BlockName::Nat => 0,
            BlockName::Rdr => 1,
            BlockName::Filter => 2,
        }
    }
}

impl fmt::Display for BlockName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockState {
    /// No markers for this block yet.
    Missing,
    /// The lines between the markers (without line endings); all of them are the tool's own.
    Present(Vec<String>),
    /// Markers exist but the block cannot be edited; the sentence says why.
    Hand(String),
}

#[derive(Debug, Clone)]
pub struct PfFile {
    /// Every line with its own ending kept.
    lines: Vec<String>,
    blocks: [BlockState; 3],
    /// Line indexes of the begin and end markers, per block.
    spans: [Option<(usize, usize)>; 3],
    problem: Option<String>,
}

fn text_of(line: &str) -> &str {
    line.trim_end_matches(['\r', '\n'])
}

fn ending_of(line: &str) -> &str {
    &line[text_of(line).len()..]
}

/// Read a pf.conf. `canonical` says whether a line is one the tool would write for that block.
#[must_use]
pub fn parse(text: &str, canonical: &dyn Fn(BlockName, &str) -> bool) -> PfFile {
    let lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    let mut spans: [Option<(usize, usize)>; 3] = [None; 3];
    let mut problem: Option<String> = None;
    let mut open: Option<(BlockName, usize)> = None;
    let fail = |m: String, problem: &mut Option<String>| {
        problem.get_or_insert(m);
    };
    for (i, raw) in lines.iter().enumerate() {
        let t = text_of(raw);
        let (is_begin, rest) = if let Some(r) = t.strip_prefix("# vbsd-fw begin ") {
            (true, r)
        } else if let Some(r) = t.strip_prefix("# vbsd-fw end ") {
            (false, r)
        } else {
            continue;
        };
        let Some(name) = BlockName::from_name(rest) else {
            fail(format!("line {}: unknown block {rest:?} in a vbsd-fw marker", i + 1), &mut problem);
            continue;
        };
        if i > 0 && lines.get(i - 1).is_some_and(|p| text_of(p).ends_with('\\')) {
            fail(format!("line {}: a marker follows a line ending in a continuation (\\)", i + 1), &mut problem);
            continue;
        }
        match (is_begin, open) {
            (true, Some((outer, _))) => fail(format!("line {}: begin {name} is inside the {outer} block", i + 1), &mut problem),
            (true, None) => {
                if spans.get(name.index()).is_some_and(Option::is_some) {
                    fail(format!("line {}: the {name} block appears twice", i + 1), &mut problem);
                }
                open = Some((name, i));
            }
            (false, None) => fail(format!("line {}: end {name} without a begin", i + 1), &mut problem),
            (false, Some((o, b))) if o == name => {
                if let Some(slot) = spans.get_mut(name.index()) {
                    slot.get_or_insert((b, i));
                }
                open = None;
            }
            (false, Some((o, _))) => fail(format!("line {}: end {name} does not match begin {o}", i + 1), &mut problem),
        }
    }
    if let Some((name, b)) = open {
        fail(format!("line {}: the {name} block is never closed", b + 1), &mut problem);
    }
    let blocks = if let Some(p) = &problem {
        [BlockState::Hand(p.clone()), BlockState::Hand(p.clone()), BlockState::Hand(p.clone())]
    } else {
        BlockName::ALL.map(|name| match spans.get(name.index()).copied().flatten() {
            None => BlockState::Missing,
            Some((b, e)) => {
                let mut body = Vec::new();
                for (k, raw) in lines.iter().enumerate().take(e).skip(b + 1) {
                    let l = text_of(raw);
                    if !canonical(name, l) {
                        return BlockState::Hand(format!("line {} is not one vbsd-fw wrote: edit it by hand, or remove it", k + 1));
                    }
                    body.push(l.to_string());
                }
                BlockState::Present(body)
            }
        })
    };
    PfFile { lines, blocks, spans, problem }
}

impl PfFile {
    /// Why the whole file is read-only, if it is.
    #[must_use]
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    #[must_use]
    pub fn block(&self, name: BlockName) -> &BlockState {
        self.blocks.get(name.index()).unwrap_or(&BlockState::Missing)
    }

    /// The whole file with the bodies of the given blocks replaced; every other byte is kept.
    ///
    /// # Errors
    /// A sentence when the file or a named block cannot be edited.
    pub fn render(&self, edits: &[(BlockName, Vec<String>)]) -> Result<String, String> {
        if let Some(p) = &self.problem {
            return Err(format!("pf.conf has a problem with its vbsd-fw markers: {p}"));
        }
        for (name, _) in edits {
            match self.block(*name) {
                BlockState::Present(_) => {}
                BlockState::Missing => return Err(format!("the {name} block is not in pf.conf yet: place it first")),
                BlockState::Hand(why) => return Err(format!("the {name} block cannot be edited: {why}")),
            }
        }
        let mut out = String::new();
        let mut i = 0;
        while i < self.lines.len() {
            let edit = edits.iter().find(|(name, _)| self.spans.get(name.index()).copied().flatten().is_some_and(|(b, _)| b == i));
            let span = edit.and_then(|(name, new)| self.spans.get(name.index()).copied().flatten().map(|(b, e)| (b, e, new, *name)));
            match span {
                Some((b, e, new, name)) if !matches!(self.block(name), BlockState::Present(old) if old == new) => {
                    let eol = self.lines.get(b).map_or("\n", |l| ending_of(l));
                    out.push_str(self.lines.get(b).map_or("", String::as_str));
                    for l in new {
                        out.push_str(l);
                        out.push_str(eol);
                    }
                    i = e;
                }
                _ => {
                    out.push_str(self.lines.get(i).map_or("", String::as_str));
                    i += 1;
                }
            }
        }
        Ok(out)
    }

    /// The whole file with an empty block added before line `before_line` (0 is the very top,
    /// the number of lines is the very end).
    ///
    /// # Errors
    /// A sentence when the file has a marker problem, the block is already there, or the line is
    /// past the end.
    pub fn place(&self, name: BlockName, before_line: usize) -> Result<String, String> {
        if let Some(p) = &self.problem {
            return Err(format!("pf.conf has a problem with its vbsd-fw markers: {p}"));
        }
        if !matches!(self.block(name), BlockState::Missing) {
            return Err(format!("the {name} block is already in pf.conf"));
        }
        if before_line > self.lines.len() {
            return Err(format!("pf.conf has only {} lines", self.lines.len()));
        }
        if before_line > 0 && self.lines.get(before_line - 1).is_some_and(|l| text_of(l).ends_with('\\')) {
            return Err(format!("line {before_line} continues onto the next line: a block cannot be placed inside a continued rule"));
        }
        let eol = self.lines.first().map_or("\n", |l| ending_of(l)).to_string();
        let eol = if eol.is_empty() { "\n".to_string() } else { eol };
        let mut out = String::new();
        for (i, l) in self.lines.iter().enumerate() {
            if i == before_line {
                out.push_str(&format!("# vbsd-fw begin {name}{eol}# vbsd-fw end {name}{eol}"));
            }
            out.push_str(l);
        }
        if before_line == self.lines.len() {
            if self.lines.last().is_some_and(|l| ending_of(l).is_empty()) {
                out.push_str(&eol);
            }
            out.push_str(&format!("# vbsd-fw begin {name}{eol}# vbsd-fw end {name}{eol}"));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(_: BlockName, l: &str) -> bool {
        l.starts_with("match ") || l.starts_with("pass ") || l.starts_with("block ")
    }

    const FULL: &str = "ext = \"em0\"\n# vbsd-fw begin nat\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\n# vbsd-fw end nat\nset skip on lo0\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\ntable <x> { 192.0.2.9 }\n# vbsd-fw begin filter\npass out on em1 all\nblock in on em1 all\n# vbsd-fw end filter\n";

    /// Strip the bodies of all three blocks: what is left is "outside the markers".
    fn outside(text: &str) -> String {
        let mut out = String::new();
        let mut inside = false;
        for l in text.split_inclusive('\n') {
            let t = l.trim_end_matches(['\r', '\n']);
            if t.starts_with("# vbsd-fw begin ") {
                inside = true;
                out.push_str(l);
            } else if t.starts_with("# vbsd-fw end ") {
                inside = false;
                out.push_str(l);
            } else if !inside {
                out.push_str(l);
            }
        }
        out
    }

    /// Files the tool did not write, in odd but plausible shapes.
    fn corpus() -> Vec<String> {
        let body = "# vbsd-fw begin nat\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\n# vbsd-fw end nat\n";
        let rest = "# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw begin filter\n# vbsd-fw end filter\n";
        let mut v = vec![FULL.to_string(), format!("{body}{rest}")];
        v.push(format!("{body}{rest}").replace('\n', "\r\n"));
        v.push(format!("{body}{rest}").trim_end().to_string());
        v.push(format!("\tset skip on lo0\t\n{body}{rest}"));
        v.push(format!("pass in on em1 \\\n  proto tcp to port 22\n{body}{rest}"));
        v.push(format!("include \"/etc/pf.extra\"\nanchor \"x/*\"\ntable <a> persist\n{body}{rest}"));
        v.push(format!("# note: # vbsd-fw begin nat is how the tool marks its block\n{body}{rest}"));
        v.push(format!("x = \"# vbsd-fw end nat\"\n{body}{rest}"));
        v.push(format!("{body}\n\n  # a comment\n{rest}"));
        v
    }

    #[test]
    fn rewriting_a_block_with_its_own_lines_is_byte_identical() {
        for text in corpus() {
            let f = parse(&text, &canon);
            assert_eq!(f.problem(), None, "{text:?}");
            let lines = match f.block(BlockName::Nat) {
                BlockState::Present(l) => l.clone(),
                other => panic!("{other:?} in {text:?}"),
            };
            assert_eq!(f.render(&[(BlockName::Nat, lines)]).unwrap(), text);
        }
    }

    #[test]
    fn editing_a_block_changes_only_that_blocks_lines() {
        for text in corpus() {
            let f = parse(&text, &canon);
            let new = vec!["pass out on em9 all".to_string(), "block in on em9 all".to_string()];
            let out = f.render(&[(BlockName::Filter, new.clone())]).unwrap();
            assert_eq!(outside(&out), outside(&text), "{text:?}");
            let again = parse(&out, &canon);
            assert_eq!(again.block(BlockName::Filter), &BlockState::Present(new));
            assert_eq!(again.block(BlockName::Nat), f.block(BlockName::Nat), "the other blocks are untouched");
        }
    }

    #[test]
    fn new_lines_use_the_files_line_ending() {
        let crlf = FULL.replace('\n', "\r\n");
        let out = parse(&crlf, &canon).render(&[(BlockName::Rdr, vec!["pass out all".into()])]).unwrap();
        assert!(out.contains("pass out all\r\n") && !out.replace("\r\n", "").contains('\n'), "{out:?}");
    }

    #[test]
    fn a_missing_block_is_missing_and_a_file_without_markers_is_left_alone() {
        let f = parse("set skip on lo0\npass all\n", &canon);
        assert_eq!(f.problem(), None);
        for b in BlockName::ALL {
            assert_eq!(f.block(b), &BlockState::Missing);
        }
        assert!(f.render(&[(BlockName::Nat, vec!["pass all".into()])]).is_err(), "an edit needs the block to be placed first");
    }

    #[test]
    fn placing_an_empty_block_adds_only_the_two_marker_lines() {
        let text = "set skip on lo0\npass all\n";
        let f = parse(text, &canon);
        let out = f.place(BlockName::Nat, 1).unwrap();
        assert_eq!(out, "set skip on lo0\n# vbsd-fw begin nat\n# vbsd-fw end nat\npass all\n");
        assert_eq!(parse(&out, &canon).block(BlockName::Nat), &BlockState::Present(vec![]));
        let end = f.place(BlockName::Filter, 2).unwrap();
        assert_eq!(end, "set skip on lo0\npass all\n# vbsd-fw begin filter\n# vbsd-fw end filter\n");
        let no_nl = parse("pass all", &canon).place(BlockName::Rdr, 1).unwrap();
        assert_eq!(no_nl, "pass all\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n");
        assert!(f.place(BlockName::Nat, 9).is_err(), "a line past the end");
        assert!(parse(&out, &canon).place(BlockName::Nat, 0).is_err(), "already there");
    }

    #[test]
    fn a_block_is_never_placed_inside_a_continued_line() {
        let text = "pass in on em0 \\\n  proto tcp\npass all\n";
        let f = parse(text, &canon);
        let e = f.place(BlockName::Nat, 1).unwrap_err();
        assert!(e.contains("continu"), "{e}");
        assert!(f.place(BlockName::Nat, 2).is_ok(), "after the continued rule is fine");
        assert!(f.place(BlockName::Nat, 0).is_ok());
    }

    #[test]
    fn broken_markers_make_the_whole_file_read_only_with_a_sentence() {
        let cases = [
            ("# vbsd-fw begin nat\npass all\n", "never closed"),
            ("# vbsd-fw end nat\n", "without a begin"),
            ("# vbsd-fw begin nat\n# vbsd-fw end rdr\n", "does not match"),
            ("# vbsd-fw begin nat\n# vbsd-fw end nat\n# vbsd-fw begin nat\n# vbsd-fw end nat\n", "twice"),
            ("# vbsd-fw begin nat\n# vbsd-fw begin rdr\n# vbsd-fw end rdr\n# vbsd-fw end nat\n", "inside"),
            ("# vbsd-fw begin bogus\n# vbsd-fw end bogus\n", "unknown"),
            ("pass in on em1 \\\n# vbsd-fw begin nat\n# vbsd-fw end nat\n", "continuation"),
        ];
        for (text, word) in cases {
            let f = parse(text, &canon);
            let p = f.problem().unwrap_or_else(|| panic!("no problem for {text:?}"));
            assert!(p.contains(word), "{p} / {word}");
            assert!(f.render(&[(BlockName::Nat, vec![])]).is_err(), "{text:?}");
            assert!(f.place(BlockName::Filter, 0).is_err(), "{text:?}");
            assert!(matches!(f.block(BlockName::Nat), BlockState::Hand(_) | BlockState::Missing), "{text:?}");
        }
    }

    #[test]
    fn a_line_the_tool_would_not_write_makes_its_block_read_only() {
        let text = "# vbsd-fw begin nat\nmatch out on em0 inet from 192.0.2.0/24 to any nat-to (em0)\nrdr on em0 proto tcp to port 80 -> 192.0.2.5\n# vbsd-fw end nat\n";
        let f = parse(text, &canon);
        assert_eq!(f.problem(), None, "the rest of the file is fine");
        match f.block(BlockName::Nat) {
            BlockState::Hand(why) => assert!(why.contains("line 3"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(f.render(&[(BlockName::Nat, vec![])]).is_err(), "never rewritten");
    }
}
