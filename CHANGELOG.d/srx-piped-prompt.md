section: Fixed
* `srx -p` now reads piped text. `cargo test 2>&1 | srx -p "why"` adds the text to the question, and `srx -p -` uses the piped text as the prompt (Refs #2157).
