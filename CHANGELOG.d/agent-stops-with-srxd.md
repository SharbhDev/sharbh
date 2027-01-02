section: Fixed
* A running agent turn stops when `srxd` ends, also after `srx daemon stop`, SIGTERM, or SIGKILL. Before, `srx-agent` and its command continued without a daemon and continued to use the model.
* `srxd` now treats SIGTERM like Ctrl-C. It ends its terminal sessions and removes its sockets before it exits. `kill`, `launchd`, and `systemd` send this signal.
