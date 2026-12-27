section: Fixed
* Keep CRDT tombstones through `LocalCrdtStore::compact` and export them in the shallow snapshot frame in `srx-collab`. A fresh peer now learns each deletion, so a stale replay of the deleted value no longer resurrects the key on that peer (`COL-01`, `CLB-01`).
