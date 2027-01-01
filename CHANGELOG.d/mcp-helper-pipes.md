section: Fixed
* An MCP stdio call no longer waits for a helper process that the server started and that keeps the output pipes open. Before, the call and its timeout took as long as the helper process lived.
