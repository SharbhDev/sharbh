section: Fixed
* `run_command` now stops at its time limit when the command leaves a background process that keeps the output open, such as `npm run dev &`. The agent gets the output until then, with a note. Before, the agent waited until that process ended.
