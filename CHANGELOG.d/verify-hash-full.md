section: Fixed
* Hash every byte of each changed file in the `srx-verify` tree digest. The digest no longer stops at `256 KiB`. Two files that differ only after that point now get different verify cache keys and different cached verdicts. The digest format for files up to `256 KiB` is unchanged. A file above `256 MiB` now fails closed with `InvalidInput` instead of a truncated digest.
