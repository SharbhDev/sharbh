section: Fixed
* In the `srx-ui` desktop editor, a file keeps its unsaved edits when you go to a different tab and come back. Before, `srx-ui` read the file from disk again and discarded the edits with no warning.
* A file with no unsaved edits still shows the current content on disk. To discard unsaved edits, use `File: Revert File`.
