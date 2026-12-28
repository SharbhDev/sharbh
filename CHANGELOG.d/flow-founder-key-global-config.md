section: Fixed
* Read `user.signingkey` with the user global config in `srx-flow check-commit` and `check-push`. Read `gpg.format` and `commit.gpgsign` with that scope in `doctor`. The founder-key email guard now fires when `~/.gitconfig` holds the founder signing key, and `doctor` no longer prints `<unset>` for a configured key.
