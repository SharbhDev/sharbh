section: Fixed
* The `srx-verify` `lane2 --mutation-json` and `--cargo-mutants-json` cache keys now carry a SHA-384 tree digest derived from the report `tree_oid` and `change_id`. Two mutation reports over different trees no longer share one `verify_cache` row, and `--cache-db` keeps both verdicts.
