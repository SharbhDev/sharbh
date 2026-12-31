section: Fixed
* `srx-agent` no longer reports a cut or failed model reply as a complete answer. A chunked reply that stops before its end, and the `response.failed` and `error` events of the Responses API, now halt the run with a reason.
