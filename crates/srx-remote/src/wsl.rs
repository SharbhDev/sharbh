//! WSL 2 guest relay SHA-256 verification and `vsock` mutual Ed25519/HMAC challenge
//! (`FF-110`, `TC-32`, `specs/compute.md` §6.1).

use crate::{RemoteError, is_bidi_or_invisible, sha256_bytes, validate_cli_identifier};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use srx_proto::Sha256Digest;
use std::path::{Component, PathBuf};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;
const WSL_CHALLENGE_DOMAIN: &[u8] = b"SRX-WSL-VSOCK-V1\0";
/// Maximum permitted WSL 2 guest relay binary size (`128 MiB`).
pub const MAX_WSL_RELAY_BINARY_BYTES: usize = 128 * 1024 * 1024;
/// Maximum permitted byte length for a WSL 2 guest relay binary path.
pub const MAX_WSL_PATH_BYTES: usize = 4_096;
/// Minimum required byte length for the WSL `vsock` mutual-auth HMAC secret.
pub const MIN_WSL_SECRET_BYTES: usize = 16;
const VMADDR_CID_ANY: u32 = u32::MAX;
const VMADDR_PORT_ANY: u32 = u32::MAX;

/// IPC transport binding requested by a WSL 2 guest relay.
/// Only authenticated `Vsock` is accepted; TCP and loopback binds fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WslTransportBinding {
    Vsock { cid: u32, port: u32 },
    TcpLoopback(u16),
    TcpAny(String),
}

impl WslTransportBinding {
    /// Rejects non-`vsock` bindings and zero/wildcard CID/port values.
    pub fn validate_binding(&self) -> Result<(u32, u32), RemoteError> {
        match self {
            Self::Vsock { cid, port }
                if *cid > 0 && *cid != VMADDR_CID_ANY && *port > 0 && *port != VMADDR_PORT_ANY =>
            {
                Ok((*cid, *port))
            }
            Self::Vsock { cid, port } => Err(RemoteError::VsockRequired(format!(
                "invalid vsock cid={cid} port={port}"
            ))),
            Self::TcpLoopback(port) => Err(RemoteError::VsockRequired(format!(
                "unauthenticated TCP loopback :{port} rejected"
            ))),
            Self::TcpAny(addr) => Err(RemoteError::VsockRequired(format!(
                "unauthenticated TCP listener '{addr}' rejected"
            ))),
        }
    }
}

/// Declarative launch descriptor for one WSL 2 distribution guest relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistroSpec {
    pub name: String,
    pub relay_binary_path: PathBuf,
    pub expected_sha256: Sha256Digest,
    pub binding: WslTransportBinding,
    pub run_login_shell_profile: bool,
}

/// Enforces no login shell profiles, `vsock`-only binding, and constant-time SHA-256 verification.
pub fn verify_wsl_launch(
    spec: &WslDistroSpec,
    actual_binary_bytes: &[u8],
) -> Result<(u32, u32), RemoteError> {
    validate_cli_identifier("wsl distro name", &spec.name, 128)?;
    let Some(raw_path) = spec.relay_binary_path.to_str() else {
        return Err(RemoteError::InvalidInput(
            "WSL relay binary path must be valid UTF-8".to_owned(),
        ));
    };
    if raw_path.is_empty()
        || raw_path.len() > MAX_WSL_PATH_BYTES
        || raw_path != raw_path.trim()
        || raw_path == "/"
        || raw_path.ends_with('/')
        || !raw_path.starts_with('/')
        || raw_path.contains("//")
        || raw_path.contains('\\')
        || raw_path
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
        || raw_path.split('/').any(|seg| seg == "." || seg == "..")
        || spec
            .relay_binary_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(RemoteError::InvalidInput(
            "WSL relay binary path must be absolute without parent traversal".to_owned(),
        ));
    }
    if spec.expected_sha256.0 == [0u8; 32] {
        return Err(RemoteError::InvalidInput(
            "expected_sha256 must not be all-zero".to_owned(),
        ));
    }
    if spec.run_login_shell_profile {
        return Err(RemoteError::ShellProfileBlocked);
    }
    let endpoint = spec.binding.validate_binding()?;
    if actual_binary_bytes.is_empty() || actual_binary_bytes.len() > MAX_WSL_RELAY_BINARY_BYTES {
        return Err(RemoteError::DigestMismatch(format!(
            "WSL guest relay binary size must be 1..={MAX_WSL_RELAY_BINARY_BYTES} bytes"
        )));
    }
    let actual_digest = sha256_bytes(actual_binary_bytes);
    if !bool::from(actual_digest.ct_eq(&spec.expected_sha256.0)) {
        return Err(RemoteError::DigestMismatch(format!(
            "WSL guest relay digest mismatch for '{}'",
            spec.name
        )));
    }
    Ok(endpoint)
}

/// Mutual `vsock` authentication challenge issued before relay traffic starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslAuthChallenge {
    pub nonce: [u8; 32],
    pub cid: u32,
    pub port: u32,
}

/// Combined Ed25519 + HMAC-SHA256 response authenticating host and guest endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslAuthResponse {
    pub ed25519_sig: [u8; 64],
    pub hmac_sha256: [u8; 32],
}

fn challenge_bytes(ch: &WslAuthChallenge) -> Vec<u8> {
    let mut buf = Vec::with_capacity(WSL_CHALLENGE_DOMAIN.len() + 40);
    buf.extend_from_slice(WSL_CHALLENGE_DOMAIN);
    buf.extend_from_slice(&ch.nonce);
    buf.extend_from_slice(&ch.cid.to_le_bytes());
    buf.extend_from_slice(&ch.port.to_le_bytes());
    buf
}

fn compute_challenge_hmac(secret: &[u8], msg: &[u8]) -> Result<[u8; 32], RemoteError> {
    if secret.len() < MIN_WSL_SECRET_BYTES {
        return Err(RemoteError::InvalidInput(format!(
            "WSL shared secret must be at least {MIN_WSL_SECRET_BYTES} bytes"
        )));
    }
    if secret.iter().all(|&b| b == 0) {
        return Err(RemoteError::InvalidInput(
            "WSL shared secret must not be all-zero".to_owned(),
        ));
    }
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| RemoteError::InvalidInput("invalid HMAC key".to_owned()))?;
    mac.update(msg);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Produces both Ed25519 signature and HMAC-SHA256 proof for `challenge`.
pub fn sign_wsl_challenge(
    signing_key: &SigningKey,
    shared_secret: &[u8],
    challenge: &WslAuthChallenge,
) -> Result<WslAuthResponse, RemoteError> {
    if challenge.cid == 0
        || challenge.cid == VMADDR_CID_ANY
        || challenge.port == 0
        || challenge.port == VMADDR_PORT_ANY
    {
        return Err(RemoteError::VsockRequired(
            "challenge cid and port must be non-zero and non-wildcard".to_owned(),
        ));
    }
    if challenge.nonce == [0u8; 32] {
        return Err(RemoteError::InvalidInput(
            "WSL auth challenge nonce must not be all-zero".to_owned(),
        ));
    }
    let msg = challenge_bytes(challenge);
    let ed25519_sig = signing_key.sign(&msg).to_bytes();
    let hmac_sha256 = compute_challenge_hmac(shared_secret, &msg)?;
    Ok(WslAuthResponse {
        ed25519_sig,
        hmac_sha256,
    })
}

/// Verifies both Ed25519 signature and constant-time HMAC-SHA256 for `challenge`.
pub fn verify_wsl_challenge(
    verifying_key: &VerifyingKey,
    shared_secret: &[u8],
    challenge: &WslAuthChallenge,
    response: &WslAuthResponse,
) -> Result<(), RemoteError> {
    if challenge.cid == 0
        || challenge.cid == VMADDR_CID_ANY
        || challenge.port == 0
        || challenge.port == VMADDR_PORT_ANY
    {
        return Err(RemoteError::VsockRequired(
            "challenge cid and port must be non-zero and non-wildcard".to_owned(),
        ));
    }
    if challenge.nonce == [0u8; 32] {
        return Err(RemoteError::InvalidInput(
            "WSL auth challenge nonce must not be all-zero".to_owned(),
        ));
    }
    if verifying_key.to_bytes() == [0u8; 32] || verifying_key.is_weak() {
        return Err(RemoteError::SignatureInvalid(
            "WSL verifying key must not be all-zero or weak small-order".to_owned(),
        ));
    }
    let msg = challenge_bytes(challenge);
    let expected_hmac = compute_challenge_hmac(shared_secret, &msg)?;
    if !bool::from(response.hmac_sha256.ct_eq(&expected_hmac)) {
        return Err(RemoteError::SignatureInvalid(
            "WSL vsock HMAC mismatch".to_owned(),
        ));
    }
    let sig = Signature::from_bytes(&response.ed25519_sig);
    verifying_key
        .verify_strict(&msg, &sig)
        .map_err(|_| RemoteError::SignatureInvalid("WSL vsock Ed25519 mismatch".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_wsl_challenge_rejects_weak_identity_ed25519_key() -> Result<(), RemoteError> {
        let sk = SigningKey::from_bytes(&[0x55; 32]);
        let secret = b"wsl-vsock-shared-secret-32-bytes";
        let challenge = WslAuthChallenge {
            nonce: [0x22; 32],
            cid: 2,
            port: 7842,
        };
        let resp = sign_wsl_challenge(&sk, secret, &challenge)?;

        let mut weak_bytes = [0u8; 32];
        weak_bytes[0] = 1;
        let weak_vk = VerifyingKey::from_bytes(&weak_bytes)
            .map_err(|_| RemoteError::SignatureInvalid("identity point decode".to_owned()))?;
        assert!(matches!(
            verify_wsl_challenge(&weak_vk, secret, &challenge, &resp),
            Err(RemoteError::SignatureInvalid(_))
        ));
        Ok(())
    }

    #[test]
    fn verify_wsl_launch_rejects_non_canonical_dot_double_slash_or_untrimmed_paths() {
        let bin = b"relay-binary";
        let digest = Sha256Digest(sha256_bytes(bin));
        for bad in [
            "/usr//bin/srx-relay",
            "/usr/./bin/srx-relay",
            " /usr/bin/srx-relay",
            "/usr/bin/srx-relay ",
            &format!("/{}", "a".repeat(4_097)),
        ] {
            let spec = WslDistroSpec {
                name: "ubuntu".to_owned(),
                relay_binary_path: PathBuf::from(bad),
                expected_sha256: digest,
                binding: WslTransportBinding::Vsock { cid: 2, port: 7842 },
                run_login_shell_profile: false,
            };
            assert!(verify_wsl_launch(&spec, bin).is_err());
        }
    }
}
