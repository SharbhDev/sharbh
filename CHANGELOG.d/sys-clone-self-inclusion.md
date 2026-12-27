section: Fixed
* Reject a `NativeCowClone::clone_tree` call in `srx-sys` whose destination lies inside its source, or the reverse, before it creates any directory. The old code copied the source into itself until the depth limit of `64` and left nested partial copies behind.
