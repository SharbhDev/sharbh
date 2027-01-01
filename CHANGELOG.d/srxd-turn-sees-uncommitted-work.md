section: Fixed
* A chat turn now sees the files you changed but have not committed, so a follow-up edit to one of them is saved instead of failing.
* Files that look like a secret or are very large stay out of the turn, and the chat tells you which ones.
* A good edit to one file is still saved when another uncommitted file does not build or has a failing test; the turn rechecks the edit against the last commit and says so honestly.
