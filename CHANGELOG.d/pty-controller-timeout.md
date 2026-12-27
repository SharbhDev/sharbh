section: Fixed
* Keep an idle controller connection open in `srx-pty` after the HMAC handshake. `UnixPtyServer::serve_one_connection` now clears the `5 s` handshake read deadline, so a controller that sends no command for `5 s` no longer loses its connection.
