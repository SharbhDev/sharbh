section: Fixed

* Backspace and Delete at a caret now remove one UAX #29 grapheme cluster, so a CRLF line ending goes as one unit.
* Backspace or Delete on a CRLF file no longer leaves a bare `\r` in the saved bytes.
