//! The "why" text of a tool: what it is for, what it needs, what it adds, what removing leaves.
//! It lives in the tool's own repo (`contrib/why.txt`) and is read from the sources on this machine;
//! the chooser carries no copy.

use std::io::Read;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Why {
    pub why: String,
    pub needs: String,
    pub adds: String,
    pub removing: String,
}

/// The longest why file read.
const MAX_BYTES: u64 = 8192;

/// Printable text only: a file from fetched sources must not be able to move the cursor or recolour
/// the screen.
#[must_use]
pub fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// The four headed lines (`Why:`, `Needs:`, `Adds:`, `Removing:`). All four must be there.
#[must_use]
pub fn parse(text: &str) -> Option<Why> {
    let (mut why, mut needs, mut adds, mut removing) = (None, None, None, None);
    for line in text.lines() {
        let Some((head, rest)) = line.split_once(':') else { continue };
        let rest = plain(rest.trim());
        match head {
            "Why" => why = Some(rest),
            "Needs" => needs = Some(rest),
            "Adds" => adds = Some(rest),
            "Removing" => removing = Some(rest),
            _ => {}
        }
    }
    Some(Why { why: why?, needs: needs?, adds: adds?, removing: removing? })
}

/// Where the why texts come from. Tests use a fake.
pub trait WhySource {
    fn why(&self, key: &str) -> Option<Why>;
}

/// Reads `contrib/why.txt` from the sources on disk: `FROM/vbsd-KEY` with `--from`, otherwise the
/// folder the installer keeps its sources in.
pub struct DiskWhy {
    pub dir_of: Box<dyn Fn(&str) -> String>,
}

impl WhySource for DiskWhy {
    fn why(&self, key: &str) -> Option<Why> {
        let path = format!("{}/contrib/why.txt", (self.dir_of)(key));
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mut buf = String::new();
        std::fs::File::open(&path).ok()?.take(MAX_BYTES).read_to_string(&mut buf).ok()?;
        parse(&buf)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const GOOD: &str = "Why: Set roles.\nNeeds: nothing.\nAdds: a sudoers file.\nRemoving: leaves rc.conf as it is.\n";

    #[test]
    fn the_four_lines_are_read() {
        let w = parse(GOOD).unwrap();
        assert_eq!(w.why, "Set roles.");
        assert_eq!(w.removing, "leaves rc.conf as it is.");
    }

    #[test]
    fn a_missing_heading_gives_nothing() {
        assert!(parse("Why: x\nNeeds: y\nAdds: z\n").is_none());
    }

    #[test]
    fn escape_codes_in_the_file_are_dropped() {
        let w = parse("Why: a\u{1b}[31mb\nNeeds: n\nAdds: a\nRemoving: r\n").unwrap();
        assert_eq!(w.why, "a[31mb");
    }

    #[test]
    fn disk_source_reads_a_file_and_not_a_link() {
        let d = std::env::temp_dir().join(format!("vbsd-why-{}", std::process::id()));
        let c = d.join("vbsd-net/contrib");
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(c.join("why.txt"), GOOD).unwrap();
        let root = d.to_string_lossy().to_string();
        let src = DiskWhy { dir_of: Box::new(move |k| format!("{root}/vbsd-{k}")) };
        assert!(src.why("net").is_some());
        assert!(src.why("fw").is_none());
        let l = d.join("vbsd-fw/contrib");
        std::fs::create_dir_all(&l).unwrap();
        std::os::unix::fs::symlink(c.join("why.txt"), l.join("why.txt")).unwrap();
        assert!(src.why("fw").is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
