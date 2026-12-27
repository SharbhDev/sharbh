section: Fixed
* `srx-llm` now applies an HTTP-date `Retry-After` value on `529` responses. The retry delay for that header no longer falls back to one second.
