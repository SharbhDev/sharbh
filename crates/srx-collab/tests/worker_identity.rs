#![cfg(feature = "collab-live")]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Fail-closed identity validation tests for `srx-collab-worker --iroh-p2p` (`ADR-0040`).

use std::process::Command;

#[test]
fn iroh_p2p_rejects_missing_local_node_id() -> std::io::Result<()> {
    let out = Command::new(env!("CARGO_BIN_EXE_srx-collab-worker"))
        .args(["--stdio-ipc", "--iroh-p2p"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--local-node-id"),
        "expected --local-node-id error, got: {stderr}"
    );
    Ok(())
}

#[test]
fn iroh_p2p_rejects_default_local_node_id() -> std::io::Result<()> {
    let default_hex = "01".repeat(32);
    let out = Command::new(env!("CARGO_BIN_EXE_srx-collab-worker"))
        .args(["--stdio-ipc", "--iroh-p2p", "--local-node-id", &default_hex])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("default"),
        "expected default key rejection, got: {stderr}"
    );
    Ok(())
}

#[test]
fn iroh_p2p_rejects_all_zero_local_node_id() -> std::io::Result<()> {
    let zero_hex = "00".repeat(32);
    let out = Command::new(env!("CARGO_BIN_EXE_srx-collab-worker"))
        .args(["--stdio-ipc", "--iroh-p2p", "--local-node-id", &zero_hex])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    Ok(())
}

#[test]
fn iroh_p2p_requires_stdio_ipc() -> std::io::Result<()> {
    let key_hex = "02".repeat(32);
    let out = Command::new(env!("CARGO_BIN_EXE_srx-collab-worker"))
        .args(["--iroh-p2p", "--local-node-id", &key_hex])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--stdio-ipc"),
        "expected --stdio-ipc error, got: {stderr}"
    );
    Ok(())
}
