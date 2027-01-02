section: Fixed

* `DreamLedger::recover` now reads the ledger as bytes, so a crash inside a multi-byte UTF-8 char discards only the torn final line.
