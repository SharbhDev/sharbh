section: Fixed
* `srx-bots webhook drain` no longer stops when 32 or more large webhooks wait in the mailbox. The response was above the 4 MiB limit, so each run failed at the same place and no webhook was processed. The drain now asks for a smaller batch and continues.
