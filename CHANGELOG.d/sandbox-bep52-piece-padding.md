section: Fixed

* Fix `BEP 52` Merkle padding in `srx-sandbox` WebSeed checks. A short last piece now pads to `piece_length / 16 KiB` zero leaves.
* Pad the `BEP 52` piece layer with the root of an all-zero piece subtree, not with 32 zero bytes, when `piece_length` exceeds `16 KiB`.
