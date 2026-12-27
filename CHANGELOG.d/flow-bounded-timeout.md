section: Fixed
* `run_command_bounded` in `srx-flow` now returns `TimedOut` at the deadline when a grandchild process keeps the pipes open. Before, the Refinery `step` blocked in the reader threads until the grandchild exited and held the `FlowLock`.
