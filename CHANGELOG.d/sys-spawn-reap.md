section: Fixed
* Reap the OS opener child that `ExternalLauncher::spawn_detached` starts in `srx-sys`. A named reaper thread now waits for the child, so an open or reveal action in `srx-ui` no longer leaves a zombie process.
