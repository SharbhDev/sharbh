section: Fixed
* Fail closed in `srx-policy` `is_protected_write_path` on padded transient Git names for human actors. The guard now rejects whitespace at the start or end, control characters, and invisible format characters before the `.git/` allowlist check. The exact `.git/COMMIT_EDITMSG` name stays writable for human actors and blocked for agents.
