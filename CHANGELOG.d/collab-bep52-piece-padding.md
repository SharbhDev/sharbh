section: Fixed

* Fix `BEP 52` Merkle padding for pieces over `16 KiB`: zero leaves fill short last pieces, and zero-subtree roots fill the piece layer.
* Pass `piece_length` to `srx-kernel` helpers, `srx-collab` seeder and verifiers, `srxd` blob checks, and `srx hub webseed-pull`.
