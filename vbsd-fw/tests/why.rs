use std::fs;

#[test]
fn the_why_file_has_its_four_headings_and_stays_short() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/why.txt");
    let text = fs::read_to_string(path).expect("contrib/why.txt exists");
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() <= 20, "at most 20 lines");
    for head in ["Why:", "Needs:", "Adds:", "Removing:"] {
        assert_eq!(lines.iter().filter(|l| l.starts_with(head)).count(), 1, "{head} appears once");
    }
    assert!(lines.iter().all(|l| l.len() <= 400));
}
