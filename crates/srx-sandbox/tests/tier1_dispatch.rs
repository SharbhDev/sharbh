#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `Tier1DispatchRouter`, honest probes, binary pinning, and CoW writeback (`ADR-0040`).

use sha2::{Digest, Sha256};
use srx_proto::{EgressTier, SandboxTier};
use srx_sandbox::{
    AppleContainerSandboxConfig, LocalSandboxProvider, MandrhRpcSandboxConfig, SandboxBackendKind,
    SandboxError, SandboxHandle, SandboxProvider, SandboxSpec, Tier1DispatchRouter,
    validate_cow_writeback_paths,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("srx-t1-{tag}-{}-{nanos}", std::process::id()))
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sample_spec(worktree: &str, tier: SandboxTier) -> SandboxSpec {
    SandboxSpec {
        session_id: srx_proto::SessionId([1u8; 16]),
        requested_tier: tier,
        egress_tier: EgressTier::AirgapLocal,
        worktree_root: worktree.to_owned(),
        read_only_mounts: Vec::new(),
        command: vec!["true".to_owned()],
        clean_env: BTreeMap::new(),
        wall_timeout: Duration::from_secs(5),
        memory_limit_bytes: 64 * 1024 * 1024,
        cpu_quota_percent: 100,
        max_pids: 16,
        local_ca_bundle_path: None,
        proxy_listen_addr: None,
        writable_dirs: Vec::new(),
        allow_unix_socket_dir: None,
        inherit_handles: Vec::new(),
        allow_debugger: false,
    }
}

#[test]
fn local_provider_and_unconfigured_router_never_advertise_tier1() {
    let local = LocalSandboxProvider::new(false);
    let local_caps = local.probe_capabilities();
    assert_ne!(local_caps.tier, SandboxTier::Tier1MicroVm);
    assert!(!local_caps.memory_fork_verified);

    let router = Tier1DispatchRouter::new(local);
    let router_caps = router.probe_capabilities();
    assert_eq!(router_caps.tier, local_caps.tier);
    assert_eq!(router_caps.backend_kind, local_caps.backend_kind);

    let handle = SandboxHandle {
        instance_id: "h-1".to_owned(),
        tier_used: SandboxTier::Tier2OsSandbox,
        residual_risk_note: None,
    };
    assert!(matches!(
        router.suspend(&handle),
        Err(SandboxError::PlatformMismatch { .. })
    ));
    assert!(matches!(
        router.resume(&handle),
        Err(SandboxError::PlatformMismatch { .. })
    ));
    assert!(matches!(
        router.spawn(&sample_spec("/tmp", SandboxTier::Tier1MicroVm)),
        Err(SandboxError::PlatformMismatch { .. })
    ));
}

#[cfg(unix)]
#[test]
fn mandrh_socket_probe_enforces_mode_0600_symlink_and_prng_flag() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixListener;

    // Keep Unix socket path short for macOS 104-byte sun_path ceiling.
    let sock_dir = PathBuf::from(format!("/tmp/srx-mn-{}", std::process::id()));
    let _ = fs::remove_dir_all(&sock_dir);
    fs::create_dir_all(&sock_dir)?;
    let sock_path = sock_dir.join("rpc.sock");
    let _listener = UnixListener::bind(&sock_path)?;

    // Reject loose 0666 mode.
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666))?;
    let loose_cfg = MandrhRpcSandboxConfig {
        socket_path: sock_path.clone(),
        prng_reseed_verified: false,
    };
    assert!(loose_cfg.probe_socket_ready().is_err());

    // Reject symlink pointing to the socket.
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    let link_path = sock_dir.join("link.sock");
    std::os::unix::fs::symlink(&sock_path, &link_path)?;
    let sym_cfg = MandrhRpcSandboxConfig {
        socket_path: link_path,
        prng_reseed_verified: true,
    };
    assert!(sym_cfg.probe_socket_ready().is_err());

    // Accept real 0600 socket owned by euid; reflect prng_reseed_verified faithfully.
    let unverified = Tier1DispatchRouter::new(LocalSandboxProvider::new(false)).with_mandrh(
        MandrhRpcSandboxConfig {
            socket_path: sock_path.clone(),
            prng_reseed_verified: false,
        },
    );
    let caps_unv = unverified.probe_capabilities();
    assert_eq!(caps_unv.backend_kind, SandboxBackendKind::MandrhFirecracker);
    assert_eq!(caps_unv.tier, SandboxTier::Tier1MicroVm);
    assert!(!caps_unv.memory_fork_verified);

    let verified = Tier1DispatchRouter::new(LocalSandboxProvider::new(false)).with_mandrh(
        MandrhRpcSandboxConfig {
            socket_path: sock_path.clone(),
            prng_reseed_verified: true,
        },
    );
    assert!(verified.probe_capabilities().memory_fork_verified);

    let _ = fs::remove_dir_all(&sock_dir);
    Ok(())
}

#[test]
fn apple_container_binary_pinning_verifies_sha256_and_rejects_tampering() -> TestResult {
    let dir = temp_dir("apple");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;

    let bin_path = dir.join("container");
    let payload = b"#!/bin/sh\necho ok\n";
    fs::write(&bin_path, payload)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755))?;
    }
    let digest = sha256_hex_lower(payload);

    let good = AppleContainerSandboxConfig {
        binary_path: bin_path.clone(),
        expected_sha256_hex: digest.clone(),
    };
    good.verify_pinned_binary()?;

    let router = Tier1DispatchRouter::new(LocalSandboxProvider::new(false))
        .with_apple_container(good.clone());
    let caps = router.probe_capabilities();
    assert_eq!(caps.backend_kind, SandboxBackendKind::AppleContainerization);
    assert_eq!(caps.tier, SandboxTier::Tier1MicroVm);
    assert!(!caps.memory_fork_verified);

    assert!(
        AppleContainerSandboxConfig {
            binary_path: bin_path.clone(),
            expected_sha256_hex: "00".repeat(32),
        }
        .verify_pinned_binary()
        .is_err()
    );
    assert!(
        AppleContainerSandboxConfig {
            binary_path: bin_path.clone(),
            expected_sha256_hex: "ab".repeat(32),
        }
        .verify_pinned_binary()
        .is_err()
    );
    assert!(
        AppleContainerSandboxConfig {
            binary_path: PathBuf::from("relative/container"),
            expected_sha256_hex: digest.clone(),
        }
        .verify_pinned_binary()
        .is_err()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let sym_path = dir.join("container-link");
        std::os::unix::fs::symlink(&bin_path, &sym_path)?;
        assert!(
            AppleContainerSandboxConfig {
                binary_path: sym_path,
                expected_sha256_hex: digest.clone(),
            }
            .verify_pinned_binary()
            .is_err()
        );

        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o777))?;
        assert!(good.verify_pinned_binary().is_err());
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cow_writeback_paths_enforce_root_containment_and_block_symlinks() -> TestResult {
    let dir = temp_dir("wb");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src"))?;
    fs::write(dir.join("src/lib.rs"), b"pub fn ok() {}\n")?;

    let resolved = validate_cow_writeback_paths(&dir, &["src/lib.rs", "src/new.rs"])?;
    assert_eq!(resolved.len(), 2);

    for bad in [
        "../escape.rs",
        "/etc/passwd",
        ".git/config",
        ".githooks/pre-commit",
        ".srx/policy.toml",
    ] {
        assert!(
            validate_cow_writeback_paths(&dir, &[bad]).is_err(),
            "expected rejection for '{bad}'"
        );
    }
    assert!(validate_cow_writeback_paths(&dir, &["src/lib.rs", "src/lib.rs"]).is_err());

    #[cfg(unix)]
    {
        let outside = temp_dir("wb-out");
        fs::create_dir_all(&outside)?;
        let secret = outside.join("secret.txt");
        fs::write(&secret, b"nope")?;
        std::os::unix::fs::symlink(&secret, dir.join("src/link.txt"))?;
        assert!(validate_cow_writeback_paths(&dir, &["src/link.txt"]).is_err());
        let _ = fs::remove_dir_all(&outside);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn tier1_rejects_symlink_ancestors_and_padded_paths() -> TestResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("t1a{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let real = dir.join("r");
        let sub = real.join("s");
        let sym = dir.join("l");
        fs::create_dir_all(&sub)?;
        std::os::unix::fs::symlink(&real, &sym)?;

        let bin = sub.join("bin");
        let bin_bytes = b"tier1-pinned-binary";
        fs::write(&bin, bin_bytes)?;
        let sha = sha256_hex_lower(bin_bytes);
        let sym_bin = sym.join("s").join("bin");
        let padded_bin = PathBuf::from(format!(" {}", bin.display()));
        assert!(
            AppleContainerSandboxConfig {
                binary_path: sym_bin,
                expected_sha256_hex: sha.clone(),
            }
            .verify_pinned_binary()
            .is_err()
        );
        assert!(
            AppleContainerSandboxConfig {
                binary_path: padded_bin,
                expected_sha256_hex: sha,
            }
            .verify_pinned_binary()
            .is_err()
        );

        let sock = sub.join("m.sock");
        let _listener = UnixListener::bind(&sock)?;
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
        assert!(
            MandrhRpcSandboxConfig {
                socket_path: sym.join("s").join("m.sock"),
                prng_reseed_verified: true,
            }
            .probe_socket_ready()
            .is_err()
        );
        assert!(
            MandrhRpcSandboxConfig {
                socket_path: PathBuf::from(format!(" {}", sock.display())),
                prng_reseed_verified: true,
            }
            .probe_socket_ready()
            .is_err()
        );

        assert!(validate_cow_writeback_paths(&sym.join("s"), &["a.rs"]).is_err());
        assert!(
            validate_cow_writeback_paths(&PathBuf::from(format!(" {}", sub.display())), &["a.rs"])
                .is_err()
        );
        assert!(validate_cow_writeback_paths(&sub.join("..").join("s"), &["a.rs"]).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
    Ok(())
}
