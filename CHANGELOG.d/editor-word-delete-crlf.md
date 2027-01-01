section: Fixed
* Word delete, word motion, delete to line start, and split selection into lines now treat a CRLF line ending as one unit. Before, they left a bare `\r` in the file.
