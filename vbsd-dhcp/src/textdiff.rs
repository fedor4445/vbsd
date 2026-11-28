//! A line diff for previews: what goes in (`+`) and what comes out (`-`).

/// Lines that go in and come out between two versions of the file, for the preview.
#[must_use]
#[allow(clippy::indexing_slicing)] // every index is below the lengths the loops stop at
pub fn diff(old: &str, new: &str) -> Vec<String> {
    let o: Vec<&str> = old.lines().collect();
    let n: Vec<&str> = new.lines().collect();
    // Longest common subsequence by lines: the files are short.
    let mut lcs = vec![vec![0usize; n.len() + 1]; o.len() + 1];
    for i in (0..o.len()).rev() {
        for j in (0..n.len()).rev() {
            lcs[i][j] = if o[i] == n[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < o.len() || j < n.len() {
        if i < o.len() && j < n.len() && o[i] == n[j] {
            i += 1;
            j += 1;
        } else if j < n.len() && (i == o.len() || lcs[i][j + 1] >= lcs[i + 1][j]) {
            out.push(format!("+ {}", n[j]));
            j += 1;
        } else {
            out.push(format!("- {}", o[i]));
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_diff_shows_added_and_removed_lines_only() {
        let a = "a\nb\nc\n";
        let b = "a\nc\nd\n";
        assert_eq!(diff(a, b), ["- b", "+ d"]);
        assert!(diff(a, a).is_empty());
        assert_eq!(diff("", "x\n"), ["+ x"]);
    }
}
