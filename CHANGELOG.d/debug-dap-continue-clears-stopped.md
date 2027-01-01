section: Fixed

* Clear the stopped thread in `srx-debug` when a `continue` response arrives, so `DapStepResp` no longer reports `paused` while the debuggee runs.
