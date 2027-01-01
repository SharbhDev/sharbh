section: Fixed
* The agent can now change files in a project that has a `Makefile` without a `check` target. Earlier the quick check ran `make check`, failed each time, and the correct edit was dropped. The answer now says that no check is known.
