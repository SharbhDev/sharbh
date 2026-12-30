section: Fixed

* Return the full regex match when a match crosses a `128 KiB` scan window end in `find_regex_in_buffer`, with no clipped part or duplicate tail.
* Give each regex scan window one character of left context, so `\b` and multi-line `^` do not match falsely at a window start.
