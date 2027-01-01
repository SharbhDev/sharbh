section: Fixed
* The worktree diff now shows file names with letters outside ASCII, such as `計画.md`, as they are. Before, it showed them as codes such as `"b/\\350\\250\\210.md"`, and the desktop app could not accept or reject a hunk in such a file.
