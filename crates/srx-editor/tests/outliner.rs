//! Integration tests for structural edits in the notes outliner.

use srx_editor::{
    ByteOffset, RopeBuffer, TextBuffer, merge_with_previous_block_edit, parse_outliner,
    split_block_edit,
};

#[test]
fn merge_keeps_the_properties_of_the_previous_block() -> Result<(), Box<dyn std::error::Error>> {
    let merge = |rel: &str, src: &str| -> Result<String, Box<dyn std::error::Error>> {
        let tree = parse_outliner(rel, true, src);
        let edit = merge_with_previous_block_edit(src, &tree, 1).ok_or("merge")?;
        let mut buf = RopeBuffer::from_str(src);
        buf.apply_batch(buf.rev(), &[edit])?;
        Ok(buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?)
    };
    let md = "pages/p.md";
    let org = "pages/p.org";

    assert_eq!(merge(md, "- Alpha\n- Beta\n")?, "- AlphaBeta\n");
    assert_eq!(
        merge(md, "- Alpha\n  id:: u-1\n  collapsed:: true\n- Beta\n- C\n")?,
        "- AlphaBeta\n  id:: u-1\n  collapsed:: true\n- C\n"
    );
    // Each block has properties. The `id::` of the block that stays wins.
    let both = merge(
        md,
        "- Alpha\n  id:: u-1\n- Beta\n  id:: u-2\n  owner:: me\n",
    )?;
    assert_eq!(both, "- AlphaBeta\n  id:: u-1\n  owner:: me\n");
    let tree = parse_outliner(md, true, &both);
    assert_eq!(tree.blocks[0].explicit_uuid.as_deref(), Some("u-1"));

    // Org: the property drawer and the source block stay.
    assert_eq!(
        merge(
            org,
            "* Alpha\n:PROPERTIES:\n:ID: u-1\n:END:\n#+BEGIN_SRC sh\nls\n#+END_SRC\n* Beta\n"
        )?,
        "* AlphaBeta\n:PROPERTIES:\n:ID: u-1\n:END:\n#+BEGIN_SRC sh\nls\n#+END_SRC\n"
    );
    Ok(())
}

#[test]
fn split_leaves_the_properties_on_the_first_block() -> Result<(), Box<dyn std::error::Error>> {
    let split = |rel: &str, src: &str, at: usize| -> Result<String, Box<dyn std::error::Error>> {
        let tree = parse_outliner(rel, true, src);
        let edit = split_block_edit(src, &tree, 0, at).ok_or("split")?;
        let mut buf = RopeBuffer::from_str(src);
        buf.apply_batch(buf.rev(), &[edit])?;
        let out = buf.slice_utf8(ByteOffset(0)..buf.len_bytes())?;
        let new_tree = parse_outliner(rel, true, &out);
        if tree.blocks[0].explicit_uuid.is_some() {
            assert_eq!(
                new_tree.blocks[0].explicit_uuid,
                tree.blocks[0].explicit_uuid
            );
            assert_eq!(new_tree.blocks[1].explicit_uuid, None);
        }
        Ok(out)
    };
    let md = "pages/p.md";

    assert_eq!(
        split(md, "- alpha beta\n- c\n", 6)?,
        "- alpha \n- beta\n- c\n"
    );
    let src = "- alpha beta\n  id:: u-1\n  owner:: me\n- c\n";
    assert_eq!(
        split(md, src, 6)?,
        "- alpha \n  id:: u-1\n  owner:: me\n- beta\n- c\n"
    );
    assert_eq!(
        split(md, src, 10)?,
        "- alpha beta\n  id:: u-1\n  owner:: me\n- \n- c\n"
    );
    assert_eq!(
        split(md, "- alpha beta\n  id:: u-1", 6)?,
        "- alpha \n  id:: u-1\n- beta"
    );
    assert_eq!(
        split(
            "pages/p.org",
            "* alpha beta\n:PROPERTIES:\n:ID: u-1\n:END:\n* c\n",
            6
        )?,
        "* alpha \n:PROPERTIES:\n:ID: u-1\n:END:\n* beta\n* c\n"
    );
    Ok(())
}
