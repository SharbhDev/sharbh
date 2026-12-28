section: Fixed
* Decode `base_blake3_hex` in `restore_hot_exit` of `srx-ui` so a restored buffer keeps the hash of the text the user edited from. A save after a restore no longer reports a false conflict on an unchanged file. `revert` returns to the base text instead of an empty buffer.
