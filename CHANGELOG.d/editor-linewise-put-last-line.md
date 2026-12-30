section: Fixed

* Make Vim linewise `p` below a last line with no final newline open a new line, as `o` does.
* The keys `yyjp` on `"a\nb"` now give `"a\nb\na"`, not `"a\nba\n"`.
