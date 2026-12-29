section: Fixed

* Make Vim `dj`, `dk`, `dG`, `cj`, `yj`, `>j`, and `<j` in `srx-editor` include the target line when it starts at column `0`.
* Before this fix, the operator dropped the last line of the span, so `dj` at column `0` deleted only one line.
