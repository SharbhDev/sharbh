//! Parent-death watch for long-lived helper processes that a daemon owns.
//!
//! A `Drop` impl in the parent does not run when a signal kills the parent. So the
//! helper watches its parent and exits by itself.
//!
//! Windows has no parent watch yet. It needs a Job Object with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` that the parent assigns at spawn. That
//! code needs `unsafe`, so it belongs in a `-sys` crate.

/// Command-line flag that names the process a helper must not outlive.
const PARENT_PID_FLAG: &str = "--parent-pid";

/// Time between two parent checks.
#[cfg(unix)]
const PARENT_POLL_PERIOD: std::time::Duration = std::time::Duration::from_millis(250);

/// Returns the arguments that bind a spawned helper to the calling process.
///
/// The list is empty off Unix, because no parent watch exists there.
#[must_use]
pub fn parent_pid_args() -> Vec<String> {
    if cfg!(unix) {
        vec![PARENT_PID_FLAG.to_owned(), std::process::id().to_string()]
    } else {
        Vec::new()
    }
}

/// Removes `--parent-pid <pid>` from `args`, then exits this process when that
/// PID is no longer its parent. Without the flag this does nothing.
///
/// The watch covers a normal exit, a signal, and `SIGKILL` of the parent. It
/// needs no cooperation from the parent and no inherited file descriptor. The
/// exit status is `0` and destructors do not run.
///
/// # Errors
///
/// Returns an error for a bad or repeated flag, if the watch thread does not
/// start, or for the flag off Unix.
pub fn watch_parent_from_args(args: &mut Vec<String>) -> Result<(), String> {
    match take_parent_pid(args)? {
        Some(parent_pid) => exit_with_parent(parent_pid),
        None => Ok(()),
    }
}

/// Reports whether `parent_pid` is no longer the parent of this process.
///
/// A helper that must clean up before it exits polls this. Off Unix it is always `false`.
#[must_use]
pub fn parent_is_gone(parent_pid: u32) -> bool {
    #[cfg(unix)]
    return std::os::unix::process::parent_id() != parent_pid;
    #[cfg(not(unix))]
    {
        let _ = parent_pid;
        false
    }
}

fn take_parent_pid(args: &mut Vec<String>) -> Result<Option<u32>, String> {
    let Some(at) = args.iter().position(|a| a == PARENT_PID_FLAG) else {
        return Ok(None);
    };
    let pid = args
        .get(at + 1)
        .and_then(|raw| raw.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
        .ok_or_else(|| format!("{PARENT_PID_FLAG} needs a process ID above 0"))?;
    args.drain(at..at + 2);
    if args.iter().any(|a| a == PARENT_PID_FLAG) {
        return Err(format!("duplicate {PARENT_PID_FLAG} option"));
    }
    Ok(Some(pid))
}

#[cfg(unix)]
fn exit_with_parent(parent_pid: u32) -> Result<(), String> {
    std::thread::Builder::new()
        .name("srx-parent-watch".to_owned())
        .spawn(move || {
            while !parent_is_gone(parent_pid) {
                std::thread::sleep(PARENT_POLL_PERIOD);
            }
            std::process::exit(0);
        })
        .map(drop)
        .map_err(|e| format!("start parent watch: {e}"))
}

#[cfg(not(unix))]
fn exit_with_parent(_parent_pid: u32) -> Result<(), String> {
    Err(format!("{PARENT_PID_FLAG} requires Unix"))
}

/// Sends `SIGKILL` to the Unix process group identified by `pgid`.
///
/// Precondition: the caller MUST own the target process group (spawned with
/// `CommandExt::process_group(0)`) and MUST invoke this before reaping the leader
/// via `wait()` so the PGID cannot be reused.
///
/// Guards against signalling process groups `0`, `1`, `> i32::MAX`, or the caller's
/// own process group. Best-effort cleanup ignores errors (for example `ESRCH` if
/// the group already exited). No-op off Unix.
pub fn kill_process_group(pgid: u32) {
    #[cfg(unix)]
    {
        let Ok(raw) = i32::try_from(pgid) else {
            return;
        };
        if raw <= 1 {
            return;
        }
        if let Some(pid) = rustix::process::Pid::from_raw(raw) {
            if pid == rustix::process::getpgrp() {
                return;
            }
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parent_pid_args_name_the_calling_process() {
        let out = parent_pid_args();
        if cfg!(unix) {
            assert_eq!(out, [PARENT_PID_FLAG, &std::process::id().to_string()]);
        } else {
            assert!(out.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn parent_is_gone_only_for_another_pid() {
        let parent = std::os::unix::process::parent_id();
        assert!(!parent_is_gone(parent));
        assert!(parent_is_gone(std::process::id()));
    }

    #[test]
    fn take_parent_pid_removes_only_its_own_pair() {
        let mut argv = args(&["serve", "--parent-pid", "4242", "--sock", "/s"]);
        assert_eq!(take_parent_pid(&mut argv), Ok(Some(4242)));
        assert_eq!(argv, args(&["serve", "--sock", "/s"]));

        let mut argv = args(&["serve"]);
        assert_eq!(take_parent_pid(&mut argv), Ok(None));
        assert_eq!(argv, args(&["serve"]));
    }

    #[test]
    fn take_parent_pid_rejects_bad_and_repeated_values() {
        for bad in [
            &["--parent-pid"][..],
            &["--parent-pid", "0"],
            &["--parent-pid", "-1"],
            &["--parent-pid", "abc"],
            &["--parent-pid", "4294967296"],
            &["--parent-pid", "1", "--parent-pid", "2"],
        ] {
            assert!(take_parent_pid(&mut args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn kill_process_group_ignores_reserved_pgids() {
        kill_process_group(0);
        kill_process_group(1);
        kill_process_group((i32::MAX as u32) + 1);
        kill_process_group(u32::MAX);
    }
}
