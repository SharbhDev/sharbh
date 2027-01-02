section: Fixed
* When a tool call cannot be read, the agent now tells the model so it can send the call again, instead of dropping it without a word (Refs #2134).
* When the whole reply is one tool call that cannot be read or is cut off, the agent retries once, then ends the turn as a failed turn with a clear message, instead of passing the raw text as a success.
* Edits from earlier steps in the same turn still apply.
