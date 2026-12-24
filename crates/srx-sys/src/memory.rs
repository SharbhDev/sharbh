//! Safe OS memory-pressure probe and loopback listener-to-PID discovery (`#![forbid(unsafe_code)]`).

use crate::SysError;

#[cfg(any(target_os = "linux", test))]
pub(crate) const MAX_SYSFS_STATE_BYTES: u64 = 4 * 1024;
#[cfg(target_os = "linux")]
const MAX_PROC_MEMINFO_BYTES: u64 = 128 * 1024;
#[cfg(target_os = "linux")]
const MAX_PROC_PRESSURE_BYTES: u64 = 16 * 1024;
#[cfg(target_os = "linux")]
pub(crate) const MAX_PROC_NET_TCP_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_PROC_PID_ENTRIES: usize = 65_536;
#[cfg(target_os = "linux")]
const MAX_PROC_FD_ENTRIES: usize = 4_096;

#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_bounded_proc_text(
    path: &std::path::Path,
    max_bytes: u64,
) -> std::io::Result<String> {
    use std::io::Read as _;

    let file = std::fs::File::open(path)?;
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::with_capacity(usize::try_from(max_bytes.min(8 * 1024)).unwrap_or(0));
    file.take(cap).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds {max_bytes} byte cap", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Raw host/cgroup memory-pressure sample with zero `serde` dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawMemorySample {
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub psi_some_avg10_bps: u16,
    pub cgroup_current_bytes: Option<u64>,
}

/// Platform memory-pressure sampling interface.
pub trait MemoryPressureProbe {
    fn sample(&self) -> Result<RawMemorySample, SysError>;
}

/// Default OS memory-pressure probe (Linux `/proc` + cgroup v2; `Unsupported` elsewhere).
pub struct SystemMemoryProbe;

impl MemoryPressureProbe for SystemMemoryProbe {
    fn sample(&self) -> Result<RawMemorySample, SysError> {
        #[cfg(target_os = "linux")]
        {
            sample_linux()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(SysError::Unsupported(
                "SystemMemoryProbe is only implemented on Linux in srx-sys".into(),
            ))
        }
    }
}

/// Returns total physical memory in bytes on Linux (`Unsupported` elsewhere).
pub fn total_memory_bytes() -> Result<u64, SysError> {
    #[cfg(target_os = "linux")]
    {
        read_meminfo_field_bytes("MemTotal:")
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(SysError::Unsupported(
            "total_memory_bytes is only implemented on Linux in srx-sys".into(),
        ))
    }
}

/// Finds the PID listening on loopback TCP `port` on Linux (`None` elsewhere).
pub fn listener_pid_for_port(port: u16) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let inode = find_linux_listen_inode(port)?;
        find_pid_by_socket_inode(inode)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = port;
        None
    }
}

/// Resolves `/proc/<pid>/exe` on Linux (`None` elsewhere).
pub fn exe_path_for_pid(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

#[cfg(target_os = "linux")]
fn read_meminfo_field_bytes(prefix: &str) -> Result<u64, SysError> {
    let raw = read_bounded_proc_text(
        std::path::Path::new("/proc/meminfo"),
        MAX_PROC_MEMINFO_BYTES,
    )
    .map_err(|e| SysError::Io(format!("read /proc/meminfo: {e}")))?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            let kib: u64 = rest
                .split_whitespace()
                .next()
                .ok_or_else(|| SysError::Io(format!("malformed /proc/meminfo line: {line}")))?
                .parse()
                .map_err(|e| SysError::Io(format!("parse /proc/meminfo {prefix}: {e}")))?;
            return Ok(kib.saturating_mul(1024));
        }
    }
    Err(SysError::Io(format!("missing {prefix} in /proc/meminfo")))
}

#[cfg(target_os = "linux")]
fn read_cgroup_v2_memory() -> Option<(u64, u64)> {
    let max_raw = read_bounded_proc_text(
        std::path::Path::new("/sys/fs/cgroup/memory.max"),
        MAX_SYSFS_STATE_BYTES,
    )
    .ok()?;
    let max_trim = max_raw.trim();
    if max_trim == "max" {
        return None;
    }
    let max_bytes: u64 = max_trim.parse().ok()?;
    let cur_raw = read_bounded_proc_text(
        std::path::Path::new("/sys/fs/cgroup/memory.current"),
        MAX_SYSFS_STATE_BYTES,
    )
    .ok()?;
    let cur_bytes: u64 = cur_raw.trim().parse().ok()?;
    Some((cur_bytes, max_bytes))
}

#[cfg(target_os = "linux")]
fn read_psi_some_avg10_bps() -> u16 {
    let Ok(raw) = read_bounded_proc_text(
        std::path::Path::new("/proc/pressure/memory"),
        MAX_PROC_PRESSURE_BYTES,
    ) else {
        return 0;
    };
    for line in raw.lines() {
        if !line.starts_with("some ") {
            continue;
        }
        for token in line.split_whitespace() {
            if let Some(val) = token.strip_prefix("avg10=")
                && let Ok(pct) = val.parse::<f64>()
            {
                let bps = (pct * 100.0).round().clamp(0.0, f64::from(u16::MAX));
                return bps as u16;
            }
        }
    }
    0
}

#[cfg(target_os = "linux")]
fn sample_linux() -> Result<RawMemorySample, SysError> {
    let host_total = read_meminfo_field_bytes("MemTotal:")?;
    let host_avail = read_meminfo_field_bytes("MemAvailable:")?;
    let (available_bytes, total_bytes, cgroup_current_bytes) =
        if let Some((cur, max)) = read_cgroup_v2_memory() {
            let cg_avail = max.saturating_sub(cur);
            (cg_avail.min(host_avail), max.min(host_total), Some(cur))
        } else {
            (host_avail, host_total, None)
        };
    Ok(RawMemorySample {
        available_bytes,
        total_bytes,
        psi_some_avg10_bps: read_psi_some_avg10_bps(),
        cgroup_current_bytes,
    })
}

#[cfg(target_os = "linux")]
fn find_linux_listen_inode(port: u16) -> Option<u64> {
    let port_hex = format!("{port:04X}");
    let mut wildcard_inode: Option<u64> = None;

    for (path, loopback_hex, any_hex) in [
        ("/proc/net/tcp", "0100007F", "00000000"),
        (
            "/proc/net/tcp6",
            "00000000000000000000000001000000",
            "00000000000000000000000000000000",
        ),
    ] {
        let Ok(content) =
            read_bounded_proc_text(std::path::Path::new(path), MAX_PROC_NET_TCP_BYTES)
        else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" {
                continue;
            }
            let Some((ip_hex, local_port)) = cols[1].split_once(':') else {
                continue;
            };
            if local_port != port_hex {
                continue;
            }
            let Ok(inode) = cols[9].parse::<u64>() else {
                continue;
            };
            if ip_hex == loopback_hex {
                return Some(inode);
            }
            if ip_hex == any_hex && wildcard_inode.is_none() {
                wildcard_inode = Some(inode);
            }
        }
    }
    wildcard_inode
}

#[cfg(target_os = "linux")]
fn find_pid_by_socket_inode(inode: u64) -> Option<u32> {
    let needle = format!("socket:[{inode}]");
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten().take(MAX_PROC_PID_ENTRIES) {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten().take(MAX_PROC_FD_ENTRIES) {
            if let Ok(target) = std::fs::read_link(fd.path())
                && target.to_string_lossy() == needle
            {
                return Some(pid);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bounded_proc_text_enforces_size_cap() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-sys-memory-bounded-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let ok_file = dir.join("ok.txt");
        let big_file = dir.join("big.txt");
        std::fs::write(&ok_file, "MemTotal: 1024 kB\n")
            .unwrap_or_else(|e| panic!("write ok file: {e}"));
        std::fs::write(&big_file, "x".repeat((MAX_SYSFS_STATE_BYTES as usize) + 32))
            .unwrap_or_else(|e| panic!("write big file: {e}"));

        let text = read_bounded_proc_text(&ok_file, MAX_SYSFS_STATE_BYTES)
            .unwrap_or_else(|e| panic!("read ok file: {e}"));
        assert_eq!(text, "MemTotal: 1024 kB\n");
        assert!(read_bounded_proc_text(&big_file, MAX_SYSFS_STATE_BYTES).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
