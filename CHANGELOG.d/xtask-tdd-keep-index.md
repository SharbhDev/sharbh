section: Fixed
* `cargo xtask tdd verify-range` no longer overwrites your staged changes. It checked out the merge base through the index of your repository, so the next `git commit` recorded a revert of your branch.
