section: Fixed
* Ctrl-C in a chat turn no longer changes your files. Before, `srx` applied the edits that the agent made before the interrupt, without a Quick Check, so the project could stop to compile. Now `srx` saves the edits as a patch, and it prints the path of the patch and the command that applies it.
