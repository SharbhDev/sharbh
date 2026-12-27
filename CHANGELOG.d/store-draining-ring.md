section: Fixed
* `srx-store` now writes the provider default `trust_ring` when `set_llm_account_draining` creates the first quota row. A `srx llm pool drain` on a `local` or `ollama` account no longer moves the account from the `local` ring to the `personal` ring.
