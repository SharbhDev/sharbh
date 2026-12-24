section: Fixed
* Keep an in-flight OAuth token refresh in `srx-llm` when a concurrent request reports a stale `401`. `report_status` no longer resets an `AuthExpired` slot while its refresh is in flight, so the refresh result applies and the single-flight guard (`V-LLM-01`) holds.
