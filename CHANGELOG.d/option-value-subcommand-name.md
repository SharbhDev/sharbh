section: Fixed
* `srx --mode plan -p "..."` works. The word after an option is now always the value of that option. Before, `srx` ran the subcommand with that name, so `srx -p review`, `srx -p test`, and `srx -m model -p hi` also failed.
