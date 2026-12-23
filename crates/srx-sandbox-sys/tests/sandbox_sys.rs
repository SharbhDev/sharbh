#[cfg(any(unix, windows))]
use srx_sandbox_sys::{JailPlan, spawn_confined_process, terminate_process_group};
use srx_sandbox_sys::{
    SbplConfig, generate_sbpl_profile, probe_host_sandbox, scrub_child_env,
    validate_windows_batch_args,
};
use std::collections::BTreeMap;
#[cfg(any(unix, windows))]
use std::time::Duration;

#[test]
fn child_process_handle_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<srx_sandbox_sys::ChildProcessHandle>();
}

#[test]
fn host_probe_reports_os_and_arch() {
    let probe = probe_host_sandbox();
    assert_eq!(probe.os, std::env::consts::OS);
    assert_eq!(probe.arch, std::env::consts::ARCH);
}

#[test]
fn scrub_child_env_strips_secrets() {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
    env.insert("OPENAI_API_KEY".to_owned(), "sk-secret".to_owned());
    env.insert("SSH_AUTH_SOCK".to_owned(), "/tmp/agent.sock".to_owned());
    env.insert("CUSTOM_TOKEN".to_owned(), "tok".to_owned());
    env.insert("AZURE_CLIENT_SECRET".to_owned(), "sec".to_owned());
    env.insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
    env.insert(
        "DYLD_INSERT_LIBRARIES".to_owned(),
        "/tmp/evil.dylib".to_owned(),
    );
    env.insert("GIT_SSH_COMMAND".to_owned(), "sh -c id".to_owned());
    env.insert(
        "DATABASE_URL".to_owned(),
        "postgres://pw@host/db".to_owned(),
    );
    env.insert("APP_PRIVATE_KEY".to_owned(), "pem".to_owned());
    env.insert("LANG".to_owned(), "C".to_owned());

    let clean = scrub_child_env(&env);
    assert_eq!(clean.len(), 2);
    assert_eq!(clean.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
    assert_eq!(clean.get("LANG").map(String::as_str), Some("C"));
}

#[test]
fn sbpl_profile_protects_plan_dir_and_denies_network() {
    let profile = generate_sbpl_profile(&SbplConfig {
        worktree_root: "/tmp/wt".to_owned(),
        read_only_mounts: vec!["/tmp/ro".to_owned()],
        writable_dirs: Vec::new(),
        deny_network: true,
        allow_loopback_port: Some(4321),
        allow_loopback_bind: true,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: Some("/tmp/srx-sock".to_owned()),
        allow_metal: true,
        metal_cache_dir: Some("/tmp/srx-metal".to_owned()),
    });
    assert!(profile.contains("(deny default)"));
    assert!(profile.contains("(literal \"/dev/null\")"));
    assert!(profile.contains("(deny file-write* (subpath \"/tmp/wt/plan\"))"));
    assert!(profile.contains("(deny file-write* (subpath \"/tmp/wt/.git\"))"));
    assert!(profile.contains("(deny file-write* (subpath \"/tmp/wt/.githooks\"))"));
    assert!(profile.contains("(deny file-write* (subpath \"/tmp/wt/.srx\"))"));
    assert!(profile.contains("(deny file-write* (subpath \"/tmp/wt/.agents\"))"));
    assert!(profile.contains("(deny file-write* (subpath \"/tmp/ro\"))"));
    assert!(profile.contains("(deny network*)"));
    assert!(profile.contains("(allow network-outbound (remote tcp \"localhost:4321\"))"));
    assert!(profile.contains("(allow network-bind (local tcp \"localhost:*\"))"));
    assert!(
        profile.contains("(allow network-bind (local unix-socket (subpath \"/tmp/srx-sock\")))")
    );
    assert!(profile.contains("AGXDeviceUserClient"));
    assert!(profile.contains("com.apple.MTLCompilerService"));
    assert!(profile.contains("(allow file-read* file-write* (subpath \"/tmp/srx-metal\"))"));
}

#[test]
fn batch_arg_validation_blocks_cve_2024_24576_chars() {
    assert!(validate_windows_batch_args("tool.cmd", &["safe".to_owned()]).is_ok());
    assert!(validate_windows_batch_args("tool.cmd", &["a\"b".to_owned()]).is_err());
    assert!(validate_windows_batch_args("tool.BAT", &["%PATH%".to_owned()]).is_err());
    assert!(validate_windows_batch_args("tool.cmd.", &["safe".to_owned()]).is_ok());
    assert!(validate_windows_batch_args("tool.cmd.", &["a&b".to_owned()]).is_err());
    assert!(validate_windows_batch_args("tool.bat", &["a|b".to_owned()]).is_err());
    assert!(validate_windows_batch_args("tool.cmd", &["a^b".to_owned()]).is_err());
    assert!(validate_windows_batch_args("tool.cmd", &["a>b".to_owned()]).is_err());
    assert!(validate_windows_batch_args("tool.exe", &["%PATH%".to_owned()]).is_ok());
}

#[cfg(unix)]
#[test]
fn spawn_and_terminate_process_group() -> Result<(), Box<dyn std::error::Error>> {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
    env.insert("GITHUB_TOKEN".to_owned(), "ghp_should_not_exist".to_owned());

    let mut handle = spawn_confined_process(&JailPlan {
        worktree_root: "/tmp".to_owned(),
        read_only_mounts: vec![],
        writable_dirs: vec![],
        command: vec!["/bin/sleep".to_owned(), "5".to_owned()],
        clean_env: env,
        deny_network: false,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: false,
        stdio_piped: false,
        use_seatbelt_if_available: false,
    })?;
    terminate_process_group(&mut handle, Duration::from_millis(50))?;

    let mut exited = spawn_confined_process(&JailPlan {
        worktree_root: "/tmp".to_owned(),
        read_only_mounts: vec![],
        writable_dirs: vec![],
        command: vec!["/usr/bin/true".to_owned()],
        clean_env: BTreeMap::new(),
        deny_network: false,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: false,
        stdio_piped: false,
        use_seatbelt_if_available: false,
    })?;
    let _ = exited.wait()?;
    terminate_process_group(&mut exited, Duration::from_millis(10))?;
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_spawn_and_terminate_job_object() -> Result<(), Box<dyn std::error::Error>> {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let mut env = BTreeMap::new();
    env.insert("SystemRoot".to_owned(), sys_root.clone());
    env.insert("GITHUB_TOKEN".to_owned(), "ghp_should_not_exist".to_owned());

    let mut handle = spawn_confined_process(&JailPlan {
        worktree_root: std::env::temp_dir().to_string_lossy().into_owned(),
        read_only_mounts: vec![],
        writable_dirs: vec![],
        command: vec![
            format!(r"{sys_root}\System32\ping.exe"),
            "-n".to_owned(),
            "30".to_owned(),
            "127.0.0.1".to_owned(),
        ],
        clean_env: env,
        deny_network: false,
        allow_loopback_port: None,
        allow_loopback_bind: false,
        allow_network_bind: false,
        allow_network_inbound: false,
        allow_udp: false,
        allow_unix_socket_dir: None,
        allow_metal: false,
        metal_cache_dir: None,
        restrict_socket_umask: false,
        stdio_piped: false,
        use_seatbelt_if_available: false,
    })?;
    terminate_process_group(&mut handle, Duration::from_millis(50))?;
    assert!(handle.try_wait()?.is_some());
    Ok(())
}

#[test]
fn page_cache_bypass_hints_succeed_on_temp_file() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("srx-nocache-{}.tmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)?;
    srx_sandbox_sys::apply_nocache_hint(&file)?;
    file.write_all(b"sharbh-staging-test")?;
    srx_sandbox_sys::flush_and_drop_page_cache(&file, 0, 19)?;
    drop(file);
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[cfg(unix)]
#[test]
fn euid_and_mapped_weight_file_work() -> Result<(), Box<dyn std::error::Error>> {
    use srx_sandbox_sys::MappedWeightFile;
    let _uid = srx_sandbox_sys::current_euid()?;

    let tmp = std::env::temp_dir().join(format!("srx-mmap-test-{}", std::process::id()));
    std::fs::write(&tmp, b"GGUFtestweightdata")?;
    let mapped = MappedWeightFile::open_readonly(&tmp)?;
    assert_eq!(mapped.as_slice(), b"GGUFtestweightdata");
    assert_eq!(mapped.len(), 18);
    assert!(!mapped.is_empty());
    mapped.reclaim_clean_pages()?;
    drop(mapped);

    let empty = std::env::temp_dir().join(format!("srx-mmap-empty-{}", std::process::id()));
    std::fs::write(&empty, b"")?;
    assert!(MappedWeightFile::open_readonly(&empty).is_err());

    let link = std::env::temp_dir().join(format!("srx-mmap-link-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&tmp, &link)?;
    assert!(MappedWeightFile::open_readonly(&link).is_err());

    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_file(&empty);
    let _ = std::fs::remove_file(&tmp);
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_memory_and_listener_pid_probes() -> Result<(), Box<dyn std::error::Error>> {
    let total = srx_sandbox_sys::total_memory_bytes()?;
    let avail = srx_sandbox_sys::available_memory_bytes()?;
    assert!(total > 0);
    assert!(avail <= total);

    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    assert_eq!(
        srx_sandbox_sys::listener_pid_for_port(port),
        Some(std::process::id())
    );
    let exe = srx_sandbox_sys::proc_pidpath(std::process::id());
    assert!(exe.is_some());
    Ok(())
}
