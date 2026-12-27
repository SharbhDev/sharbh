section: Fixed
* Detect overlap between `owned_globs` segments that hold more than one `*`, a `?`, or a `[set]` in `srx-kernel`. The `V-SWM-05` gate in `validate_manifest`, `PLAN_GLOB_OVERLAP`, and the RCPSP scheduler now rejects or serializes such pairs. Example: `*test*.rs` and `mytestfile.rs` no longer pass in silence.
