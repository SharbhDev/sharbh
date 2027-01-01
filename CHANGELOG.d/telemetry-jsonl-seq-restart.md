section: Fixed

* Continue the `srx-telemetry` JSONL sequence after the highest `spans-<tag>-NNNN.jsonl` file on disk when a new store flushes for the first time.
* Keep the newest spans after a process restart. The retention prune no longer deletes the file that the new store wrote.
