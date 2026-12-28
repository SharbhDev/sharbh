section: Fixed
* `EditorDocument::save_confined` in `srx-ui` now compares the on-disk BLAKE3 hash with the hash from open before it writes. An explicit desktop save no longer overwrites a file that another process changed after open. The save returns a `save conflict` error and keeps the buffer dirty.
