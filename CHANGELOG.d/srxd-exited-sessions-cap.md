section: Fixed
* `srxd` no longer refuses new sessions and workers after 64 commands. Exited sessions counted toward the limit of 64 live sessions until the daemon restarted. A new session now replaces the oldest exited one.
