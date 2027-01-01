section: Fixed
* `srxd` now makes all checks for a worker before it starts the command. Before, the command started first. A start that an open decision gate refused could run the command for a moment.
