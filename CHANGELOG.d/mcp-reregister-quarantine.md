section: Fixed
* `McpManager::register_managed_server` in `srx-mcp` now reaps each active pool of a re-registered server instead of a `Quarantined` state with no exit. The old grants stay revoked, and the next attach spawns the new configuration.
