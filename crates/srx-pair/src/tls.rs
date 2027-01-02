//! Durable host TLS key, cert, fingerprint pin, and QR payload.

use crate::FINGERPRINT_MISMATCH;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519, SanType};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use srx_proto::{PairingTicket, validate_pair_ticket_v2};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_TLS_PEM_BYTES: u64 = 64 * 1024;
static NEXT_PAIR_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

/// Loaded host certificate and PKCS#8 key.
pub struct HostTlsMaterial {
    pub cert_der: Vec<u8>,
    pub key_pkcs8: Vec<u8>,
    pub cert_sha256: [u8; 32],
}

/// Returns the SHA-256 fingerprint of a DER certificate.
#[must_use]
pub fn cert_sha256(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// Pins `expected` against the host certificate fingerprint.
pub fn pin_fingerprint(expected: &[u8; 32], cert_der: &[u8]) -> Result<(), String> {
    let actual = cert_sha256(cert_der);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected[i] ^ actual[i];
    }
    if diff != 0 {
        return Err(FINGERPRINT_MISMATCH.to_owned());
    }
    Ok(())
}

fn pair_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("pair")
}

fn key_path(state_dir: &Path) -> PathBuf {
    pair_dir(state_dir).join("host.key")
}

fn cert_path(state_dir: &Path) -> PathBuf {
    pair_dir(state_dir).join("host.crt")
}

/// Reads a regular, non-symlink UTF-8 file up to `max_bytes`.
pub fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to read non-regular or symlink file {}.",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Refusing to read non-regular file {}.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != fmeta.dev() || meta.ino() != fmeta.ino() {
            return Err(format!("File {} changed while opening.", path.display()));
        }
    }
    if fmeta.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("Invalid UTF-8 in {}: {e}", path.display()))
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Refusing to use non-directory or symlink path {}.",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .map_err(|err| format!("create dir {}: {err}", dir.display()))?;
        }
        Err(e) => return Err(format!("stat dir {}: {e}", dir.display())),
    }
    let post = fs::symlink_metadata(dir).map_err(|e| format!("stat dir {}: {e}", dir.display()))?;
    if post.file_type().is_symlink() || !post.file_type().is_dir() {
        return Err(format!(
            "Refusing to use non-directory or symlink path {}.",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod dir {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn check_target_not_symlink_or_special(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "Refusing to access non-regular or symlink file {}.",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("Invalid target path {}.", path.display()))?;
    ensure_private_dir(parent)?;
    let _ = check_target_not_symlink_or_special(path)?;
    let seq = NEXT_PAIR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{}.srx-tmp-{}-{seq}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp {}: {e}", tmp_path.display()))?;
    let write_res = (|| -> Result<(), String> {
        file.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
        file.flush()
            .map_err(|e| format!("flush {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {e}", tmp_path.display()))?;
        }
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = check_target_not_symlink_or_special(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

fn decode_pem_block(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem
        .find(&begin)
        .ok_or_else(|| format!("missing {label} PEM header"))?
        + begin.len();
    let stop = pem
        .find(&end)
        .ok_or_else(|| format!("missing {label} PEM footer"))?;
    let body: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    decode_base64(&body)
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64".to_owned()),
        }
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad < 1 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

/// Generates `<state-dir>/pair/host.key` and `host.crt` when they are absent.
pub fn ensure_host_tls(state_dir: &Path) -> Result<HostTlsMaterial, String> {
    let dir = pair_dir(state_dir);
    let key = key_path(state_dir);
    let cert = cert_path(state_dir);
    ensure_private_dir(&dir)?;
    let key_exists = check_target_not_symlink_or_special(&key)?;
    let cert_exists = check_target_not_symlink_or_special(&cert)?;
    if key_exists && cert_exists {
        return load_host_tls(state_dir);
    }
    let key_pair =
        KeyPair::generate_for(&PKCS_ED25519).map_err(|e| format!("generate host key: {e}"))?;
    let mut params =
        CertificateParams::new(Vec::<String>::new()).map_err(|e| format!("cert params: {e}"))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "srx-pair.local");
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(
        "srx-pair.local"
            .try_into()
            .map_err(|e| format!("SAN: {e}"))?,
    )];
    let cert_obj = params
        .self_signed(&key_pair)
        .map_err(|e| format!("self-signed cert: {e}"))?;
    write_private(&key, key_pair.serialize_pem().as_bytes())?;
    write_private(&cert, cert_obj.pem().as_bytes())?;
    load_host_tls(state_dir)
}

/// Loads the durable host key and cert. Fails closed when either file is missing.
pub fn load_host_tls(state_dir: &Path) -> Result<HostTlsMaterial, String> {
    let key_pem = read_regular_utf8_capped(&key_path(state_dir), MAX_TLS_PEM_BYTES)
        .map_err(|e| format!("read host.key: {e}"))?;
    let cert_pem = read_regular_utf8_capped(&cert_path(state_dir), MAX_TLS_PEM_BYTES)
        .map_err(|e| format!("read host.crt: {e}"))?;
    let key_pkcs8 = decode_pem_block(&key_pem, "PRIVATE KEY")
        .or_else(|_| decode_pem_block(&key_pem, "PKCS8 PRIVATE KEY"))?;
    let cert_der = decode_pem_block(&cert_pem, "CERTIFICATE")?;
    let fingerprint = cert_sha256(&cert_der);
    Ok(HostTlsMaterial {
        cert_der,
        key_pkcs8,
        cert_sha256: fingerprint,
    })
}

/// Builds a rustls server config from loaded host material.
pub fn server_config(material: &HostTlsMaterial) -> Result<Arc<ServerConfig>, String> {
    let cert = CertificateDer::from(material.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(material.key_pkcs8.clone()));
    // `deny.toml` pins `ring` over `aws-lc-rs` in default builds.
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| format!("TLS server config: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Builds a rustls client config that pins the host certificate fingerprint.
pub fn client_config(expected: [u8; 32]) -> Result<Arc<ClientConfig>, String> {
    // `deny.toml` pins `ring` over `aws-lc-rs` in default builds.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinVerifier {
        expected,
        algs: provider.signature_verification_algorithms,
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Server name that matches the durable host certificate SAN.
pub fn host_server_name() -> Result<ServerName<'static>, String> {
    ServerName::try_from("srx-pair.local").map_err(|e| format!("server name: {e}"))
}

#[derive(Debug)]
struct PinVerifier {
    expected: [u8; 32],
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        pin_fingerprint(&self.expected, end_entity.as_ref())
            .map_err(|_| Error::General(FINGERPRINT_MISMATCH.to_owned()))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Renders the QR payload for a `v2` ticket and `8`-character short code.
pub fn qr_payload(ticket: &PairingTicket, short_code: &str) -> Result<String, String> {
    validate_pair_ticket_v2(ticket).map_err(str::to_owned)?;
    if short_code.len() != 8 {
        return Err("short code must be 8 Crockford characters.".to_owned());
    }
    let hex: String = ticket
        .cert_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    serde_json::to_string(&serde_json::json!({
        "ticket_version": ticket.ticket_version,
        "ticket_id": ticket.ticket_id,
        "host_node_id": ticket.host_node_id,
        "nonce": ticket.nonce,
        "expires_ns": ticket.expires_ns,
        "cert_sha256": hex,
        "lan_url": ticket.lan_url,
        "short_code": short_code,
    }))
    .map_err(|e| format!("QR payload: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(label: &str) -> Result<PathBuf, String> {
        let seq = NEXT_PAIR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("srx-pair-{label}-{}-{seq}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| format!("clean {}: {e}", dir.display()))?;
        }
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        Ok(dir)
    }

    #[test]
    fn hardening_host_tls_enforces_0600_0700_and_rejects_symlinks_and_oversize()
    -> Result<(), String> {
        let root = unique_test_dir("tls-hardening")?;
        let state_dir = root.join("state");
        let generated = ensure_host_tls(&state_dir)?;
        let loaded = load_host_tls(&state_dir)?;
        assert_eq!(generated.cert_sha256, loaded.cert_sha256);

        let dir = pair_dir(&state_dir);
        let key = key_path(&state_dir);
        let cert = cert_path(&state_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::symlink_metadata(&dir)
                .map_err(|e| format!("stat pair dir: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            let key_mode = fs::symlink_metadata(&key)
                .map_err(|e| format!("stat host.key: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            let cert_mode = fs::symlink_metadata(&cert)
                .map_err(|e| format!("stat host.crt: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(key_mode, 0o600);
            assert_eq!(cert_mode, 0o600);
        }

        // Oversized host.key must fail load_host_tls.
        let file = OpenOptions::new()
            .write(true)
            .open(&key)
            .map_err(|e| format!("open host.key: {e}"))?;
        file.set_len(MAX_TLS_PEM_BYTES + 1)
            .map_err(|e| format!("extend host.key: {e}"))?;
        drop(file);
        assert!(load_host_tls(&state_dir).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sentinel = root.join("sentinel.txt");
            let sentinel_body = "DO-NOT-TOUCH";
            fs::write(&sentinel, sentinel_body).map_err(|e| format!("write sentinel: {e}"))?;
            fs::remove_file(&key).map_err(|e| format!("remove host.key: {e}"))?;
            symlink(&sentinel, &key).map_err(|e| format!("symlink host.key: {e}"))?;

            assert!(load_host_tls(&state_dir).is_err());
            assert!(ensure_host_tls(&state_dir).is_err());
            let after = fs::read_to_string(&sentinel).map_err(|e| format!("read sentinel: {e}"))?;
            assert_eq!(after, sentinel_body);

            let symlinked_state = root.join("symlinked-state");
            let outside_dir = root.join("outside-pair");
            fs::create_dir_all(&symlinked_state)
                .map_err(|e| format!("mkdir symlinked_state: {e}"))?;
            fs::create_dir_all(&outside_dir).map_err(|e| format!("mkdir outside_dir: {e}"))?;
            symlink(&outside_dir, pair_dir(&symlinked_state))
                .map_err(|e| format!("symlink pair dir: {e}"))?;
            assert!(ensure_host_tls(&symlinked_state).is_err());
        }

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
