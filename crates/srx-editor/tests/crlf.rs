//! Word and line commands in a file with CRLF line endings.

use srx_editor::{
    BufferError, ByteOffset, CharOffset, CursorSelection, MAX_MULTI_CURSOR_LIMIT, MultiCursorState,
    RopeBuffer, TextBuffer, TextEdit,
};

#[test]
fn word_and_line_commands_keep_crlf_as_one_unit() -> Result<(), BufferError> {
    let saved = |text: &str, edits: &[TextEdit]| -> Result<String, BufferError> {
        let mut buf = RopeBuffer::from_str(text);
        buf.apply_batch(buf.rev(), edits)?;
        String::from_utf8(buf.to_bytes()).map_err(|_| BufferError::InvalidBoundary(ByteOffset(0)))
    };
    let caret = |pos: u64| MultiCursorState::new(CursorSelection::caret(CharOffset(pos)));

    // The LF rows are the control: both line endings must give the same text.
    for (text, line2, eol) in [("foo\r\nbar", 5, "\r\n"), ("foo\nbar", 4, "\n")] {
        let buf = RopeBuffer::from_str(text);
        for subword in [false, true] {
            let (back, _) = caret(line2).build_delete_word_edits(&buf, false, subword)?;
            assert_eq!(saved(text, &back)?, "foobar");
            let (fwd, _) = caret(3).build_delete_word_edits(&buf, true, subword)?;
            assert_eq!(saved(text, &fwd)?, "foobar");
        }
        let (bol, _) = caret(line2).build_delete_to_line_boundary_edits(&buf, false)?;
        assert_eq!(saved(text, &bol)?, "foobar");

        let mut word = caret(3);
        assert!(word.move_word(&buf, true, false)?);
        assert_eq!(word.selections[0].head, CharOffset(line2));
        assert!(word.move_word(&buf, false, false)?);
        assert_eq!(word.selections[0].head, CharOffset(3));
        assert!(word.move_subword(&buf, true, false)?);
        assert_eq!(word.selections[0].head, CharOffset(line2));
        assert!(word.move_subword(&buf, false, false)?);
        assert_eq!(word.selections[0].head, CharOffset(3));

        let mut split = MultiCursorState::select_all(&buf);
        split.split_selection_into_lines(&buf, MAX_MULTI_CURSOR_LIMIT)?;
        assert!(split.collapse_selections_to_edge(true));
        let (semi, _) = split.build_insert_edits(&buf, ";", 1)?;
        assert_eq!(saved(text, &semi)?, format!("foo;{eol}bar;"));
    }

    // A caret in `()` must not change how the other caret deletes the line break.
    let pair = "a\r\nb()";
    let carets = MultiCursorState {
        primary: 0,
        selections: vec![
            CursorSelection::caret(CharOffset(3)),
            CursorSelection::caret(CharOffset(5)),
        ],
    };
    let (smart, _) = carets.build_smart_backspace_edits(&RopeBuffer::from_str(pair))?;
    assert_eq!(saved(pair, &smart)?, "ab");
    Ok(())
}
