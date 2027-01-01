section: Fixed

* Read host discovery on the same `srxd` connection in `query_daemon_snapshot`, so one snapshot opens one connection and one handshake.
* Remove the wait for a second handshake, which blocked a peer that serves one connection at a time.
