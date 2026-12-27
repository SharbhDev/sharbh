section: Fixed
* `BoundedOscParser::scan_stream` in `srx-pty` now ends an OSC at `CAN`, `SUB`, or a bare `ESC`, as the `vte` engine does. An unterminated `OSC 0` title no longer swallows the next `OSC 133` prompt mark. `EscapeGuard::is_blocked_query` now scans the earliest `CSI` introducer, so a C1 `CSI 14/16/18/19/20/21 t` query stays blocked when a 7-bit `CSI` follows it.
