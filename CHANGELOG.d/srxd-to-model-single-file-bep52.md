section: Fixed

* Verify a single-file `--to-model` fetch from a `.torrent` against the `BEP 52` `pieces root` of that file.
* Stop the false `PointerEquivocation` error, because the model path now skips the content `BLAKE3` check that `.torrent` and magnet manifests do not pin.
