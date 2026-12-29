section: Fixed
* Make the `srx-policy` roam scrub test assert that `scrub_roam_text` flags the `sk-` token, removes it, and emits `[REDACTED:SRX]`.
* Replace `unwrap_err()` in the roam self-dependency manifest test with a `match` on the `Result`, so `cargo clippy -p srx-policy --all-targets -- -D warnings` passes.
