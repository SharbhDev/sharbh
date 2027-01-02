section: Fixed
* `srx daemon stop; srx daemon start` works while an agent runs. The start now waits until the old `srxd` ends, and then it starts the new one. Before, it failed with `srxd did not become ready`, and no daemon was active after that. The same applies to `srx -p` directly after a stop.
