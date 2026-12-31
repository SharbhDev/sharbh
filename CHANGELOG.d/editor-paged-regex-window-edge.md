section: Fixed

* Return the full regex match when a match crosses a scan window end in `PagedBuffer::search_regex_streaming`, with no clipped part or duplicate tail.
* Give each paged regex scan window up to `4` bytes of left context, so `\b` and multi-line `^` do not match falsely at a window start.
