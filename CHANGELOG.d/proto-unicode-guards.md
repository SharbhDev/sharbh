section: Fixed
* Route every private invisible-character guard in `srx-proto` (`ipc`, `llm`, `osc`, `ptc`, `report`, `surfaces`, `auth`) through the canonical `srx_proto::unicode` table per ADR-0034. Report titles, plugin push cards, PTC and MCP search requests, IPC socket paths, and account labels now reject every scalar in that table.
