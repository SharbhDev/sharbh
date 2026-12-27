section: Fixed
* Skip wide-char spacer cells in the `srx-pty` VT snapshot and place the cursor with `CUP` after a handover restore. A CJK or emoji row no longer shows a spurious space, and the handover round trip keeps the cursor position (`PTY-10`).
