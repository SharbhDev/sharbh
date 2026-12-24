section: Fixed
* Keep the session transcript in `srx-agent` when a compaction step fails. `compact_context` now works on a copy and replaces the live transcript only after each CAS and summary step succeeds. A CAS quota error no longer empties the transcript.
