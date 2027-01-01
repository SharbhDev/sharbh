section: Fixed

* Send the `422 Unprocessable Content`, `429 Too Many Requests`, and `501 Not Implemented` reason phrases in `srx-web` status lines.
* Before this fix, the `srx-web` server sent `Internal Server Error` as the reason phrase for these codes.
