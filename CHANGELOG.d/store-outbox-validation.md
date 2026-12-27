section: Fixed
* Reject an `audit_outbox` row in `srx-store` when `srx-audit.db` would refuse its `actor` or `payload_jcs` at mirror time. The producers now apply the consumer rules, so one bad row no longer stalls the audit relay.
