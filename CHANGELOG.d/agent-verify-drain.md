section: Fixed
* Keep the real exit status of `Bucket D` verify commands whose stdout or stderr exceeds the `64 KiB` capture cap in `srx-agent`. The runner now drains the pipe after the capped read, so the child no longer receives `SIGPIPE` or `EPIPE`. A command with unbounded output now runs until the existing `30 s` verify timeout. It no longer stops early on `SIGPIPE`.
