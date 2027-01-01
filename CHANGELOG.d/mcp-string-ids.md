section: Fixed
* `srx mcp serve`, `srx mcp serve-ptc`, and `srx mcp app-control` now answer a request that has a string ID. JSON-RPC permits such an ID, and some MCP clients use it. Before, the answer had the ID `0`, and `app-control` refused most of these requests.
