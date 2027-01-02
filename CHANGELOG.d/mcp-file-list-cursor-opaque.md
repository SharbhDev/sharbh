section: Fixed

* `srx.workspace.file_list` now accepts the `next_cursor` that `srxd` returns when a page ends on a name such as `a..b` or `-x`, so the client can reach the later entries.
