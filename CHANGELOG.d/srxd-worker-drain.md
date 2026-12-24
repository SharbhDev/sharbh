section: Fixed
* Keep the real exit status of `srxd` worker processes whose stderr exceeds the `64 KiB` capture cap. `run_worker_json` now drains the pipe after the capped read, so the worker no longer receives `SIGPIPE` or `EPIPE`. `srxd` no longer reports a false failure for such a worker. A worker with unbounded stderr now runs until the caller timeout. It no longer stops early on `SIGPIPE`.
