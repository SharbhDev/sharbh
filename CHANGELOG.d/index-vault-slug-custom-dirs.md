section: Fixed
* Strip the configured `pages_directory` and `journals_directory` from vault page slugs in `srx-index`. A vault with custom directories in `.srx/logseq.toml` now indexes `notes/Foo.md` as slug `foo`, not `notes/foo`. Wiki links, backlinks, and graph neighbors in such a vault now resolve to the indexed page instead of an unindexed external target.
