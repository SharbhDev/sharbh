section: Fixed
* Keep Unix `rwx` bits when `NativeCowClone::clone_tree` in `srx-sys` copies a tree, so cloned scripts stay executable. The atomic writer applies the source mode to the temp file before the rename and strips the setuid, setgid, and sticky bits.
