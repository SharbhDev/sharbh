section: Fixed
* `srx-flow clean-orphans` no longer deletes a Cargo target directory while a build uses it, and the reaper no longer prunes the shared tools target during a build. Cargo holds its lock files in the profile directory, such as `target/debug/`, but the check looked only in `target/`.
