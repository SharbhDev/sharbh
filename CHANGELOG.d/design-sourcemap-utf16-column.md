section: Fixed

* Convert the Source Map v3 UTF-16 source column to a char column in `srx-design` `open_source_in_editor`, so the cursor lands on the mapped char.
* Round a column inside a UTF-16 surrogate pair down to its char, and clamp a column past the line end to the line end.
