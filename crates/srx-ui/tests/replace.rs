//! Replace All in an editor document.

use srx_ui::EditorDocument;

#[test]
fn replace_all_replaces_more_matches_than_the_editor_highlights() {
    let dir = std::env::temp_dir().join(format!("srx-ui-replace-all-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    // The editor highlights no more than 256 matches.
    for total in [256, 300] {
        std::fs::write(dir.join("names.txt"), "old\n".repeat(total))
            .unwrap_or_else(|e| panic!("write names.txt: {e}"));
        let mut doc = EditorDocument::open_confined(&dir, "names.txt")
            .unwrap_or_else(|e| panic!("open names.txt: {e}"));
        let count = doc
            .replace_all_matches("old", "new", true, false, false, false, false)
            .unwrap_or_else(|e| panic!("replace all: {e}"));
        assert_eq!(count, total);
        assert_eq!(doc.buffer.to_bytes(), "new\n".repeat(total).as_bytes());
    }

    let _ = std::fs::remove_dir_all(&dir);
}
