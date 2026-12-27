section: Fixed
* Verify a signed COB chain in `srx-collab` independent of append order. `SignedCobStore::verify_chain` now checks that every parent exists and that parent links form no cycle. A child that arrives before its parent no longer returns `SignatureInvalid`.
