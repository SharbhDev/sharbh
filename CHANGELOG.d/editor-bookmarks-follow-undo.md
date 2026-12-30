section: Fixed

* Shift `EditorSession` bookmarks on `undo` and `redo` with the undone or redone edits, as `apply_edits` does.
* Clamp `EditorSession` marks to the buffer length after `undo` and `redo`.
