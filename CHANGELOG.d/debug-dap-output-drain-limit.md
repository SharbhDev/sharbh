section: Fixed

* Exclude DAP events from the per-request drain limit, so more than `256` output lines no longer fail the next request.
