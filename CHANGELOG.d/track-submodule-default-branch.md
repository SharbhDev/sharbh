section: Fixed

* Make `srx-track poll --fetch-submodules` follow the remote default branch in a detached submodule instead of the first `FETCH_HEAD` line.
* Keep a checked-out branch on its `@{upstream}` branch, and fall back to `FETCH_HEAD` and then `HEAD`.
