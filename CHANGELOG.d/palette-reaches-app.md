section: Fixed
* `srx palette` and `srx open-link` reach an open app. Before, `srxd` counted the app as closed when the app also listened for quota or chat events, and `srx palette` always printed `Command Palette summon buffered (no active UI subscriber).`
