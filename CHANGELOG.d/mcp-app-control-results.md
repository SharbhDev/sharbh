section: Fixed
* MCP clients can now read the results of `srx mcp app-control`. Each `tools/call` result now has the `content` array that MCP requires. Before, a client that checks the schema, such as the official Python SDK, refused each result.
* A list tool, such as `srx.session.list`, now puts its array in `structuredContent.items`, because MCP requires an object there. `srx mcp listen` already did this.
