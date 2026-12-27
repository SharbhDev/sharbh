section: Fixed
* `srx-sys` now accepts a file directly under the macOS root links `/tmp`, `/var`, and `/etc`. `open_new_private_file`, `remove_regular_file_nofollow`, `AdvisoryFileLock`, and `DeterministicTarArchive` resolve the link to its `/private/...` directory before the `O_NOFOLLOW` parent open, while every user symlink parent stays rejected.
