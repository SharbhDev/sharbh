section: Fixed

* Pad the `16 KiB` leaf layer of `compute_bep52_merkle_root` to a power of two, so `srx blob fetch` accepts imported pointers.
* The root now uses `16 KiB` blocks for every `piece_length`, as `BEP 52` defines for the `pieces root`.
