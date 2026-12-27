section: Fixed
* `srx-flow` now rejects a non-ASCII RFC 3339 timestamp from the `gh` API with an error. Before, `parse_rfc3339_epoch_secs` panicked on a byte-offset slice inside a multibyte character.
