section: Fixed

* `srx-index map --db` now retires the active chunk of each file before it indexes the new body, so reruns leak no stale text.
* `SqliteSearchIndex::counts` and `srx-index status` now count active chunks only and exclude retired rows.
