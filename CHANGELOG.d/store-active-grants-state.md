section: Fixed
* `KernelStore::list_active_resource_grants` in `srx-store` now filters on `state IN ('Active','Revoking')` like its sibling grant queries. A released grant with a future `expires_ns` no longer appears in the active list.
