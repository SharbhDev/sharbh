//! Wrap Paragraph in a text with more than one paragraph.

use srx_editor::{BufferError, ByteOffset, RopeBuffer, TextBuffer, wrap_paragraph_edits};

#[test]
fn wrap_paragraph_keeps_blank_lines_and_final_newline() -> Result<(), BufferError> {
    let wrap = |text: &str, width: usize| -> Result<String, BufferError> {
        let mut buf = RopeBuffer::from_str(text);
        let edits = wrap_paragraph_edits(&buf, ByteOffset(0)..buf.len_bytes(), width)?;
        buf.apply_batch(buf.rev(), &edits)?;
        String::from_utf8(buf.to_bytes()).map_err(|_| BufferError::InvalidBoundary(ByteOffset(0)))
    };
    // One paragraph: joins short lines and breaks long ones.
    assert_eq!(wrap("one two\nthree four", 9)?, "one two\nthree\nfour");
    // Each paragraph wraps on its own.
    assert_eq!(
        wrap("# Title\n\none two\nthree four\n\n\nlast line\n", 14)?,
        "# Title\n\none two three\nfour\n\n\nlast line\n"
    );
    // A text that already fits does not change.
    let fits = "# Title\n\nShort text.\n";
    assert_eq!(wrap(fits, 80)?, fits);
    // CRLF files keep CRLF.
    assert_eq!(wrap("a b\r\nc\r\n\r\nd\r\n", 80)?, "a b c\r\n\r\nd\r\n");
    assert_eq!(wrap("", 80)?, "");
    Ok(())
}
