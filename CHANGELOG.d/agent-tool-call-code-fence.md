section: Fixed
* The agent no longer drops a tool call whose arguments contain a Markdown code fence, for example a README with a code block. Before, the file was not written, the other tool calls of the same reply were lost, and the run still reported success.
