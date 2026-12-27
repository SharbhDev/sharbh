section: Fixed
* The `srx-verify` mutation gate now holds a report that leaves mutants unaccounted. A report with `killed_mutants + survived_mutants` below `total_mutants` no longer passes as `Verified` and `ShipEligible`.
