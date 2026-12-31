#![cfg(feature = "proxy")]
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use srx_sandbox::{
    BEP52_BLOCK_BYTES, HubDownloadPolicy, WebSeedBep52Target, bep52_piece_leaves, bep52_piece_pad,
    compute_bep52_merkle_root_from_pieces, compute_bep52_piece_hash, download_verified_webseed,
};
use std::path::Path;

fn hex(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

#[test]
fn bep52_piece_and_root_merkle_computation() {
    let block1 = vec![0x11u8; BEP52_BLOCK_BYTES];
    let block2 = vec![0x22u8; BEP52_BLOCK_BYTES];
    let mut piece = Vec::with_capacity(BEP52_BLOCK_BYTES * 2);
    piece.extend_from_slice(&block1);
    piece.extend_from_slice(&block2);

    let h1: [u8; 32] = Sha256::digest(&block1).into();
    let h2: [u8; 32] = Sha256::digest(&block2).into();
    let mut pair = Sha256::new();
    pair.update(h1);
    pair.update(h2);
    let expected_piece: [u8; 32] = pair.finalize().into();

    assert_eq!(compute_bep52_piece_hash(&piece, 2), expected_piece);
    assert_eq!(
        compute_bep52_merkle_root_from_pieces(&[expected_piece], &bep52_piece_pad(32 * 1024)),
        expected_piece
    );
    assert_eq!(compute_bep52_piece_hash(&[], 1), [0u8; 32]);
}

#[test]
fn bep52_spec_helpers_match_known_answers() {
    let kib = 1024u32;
    let zero = [0u8; 32];
    let z1 = spec_pair(&zero, &zero);
    assert_eq!(bep52_piece_pad(16 * kib), zero);
    assert_eq!(bep52_piece_pad(32 * kib), z1);
    assert_eq!(bep52_piece_pad(64 * kib), spec_pair(&z1, &z1));
    assert_eq!(bep52_piece_pad(48 * kib), spec_pair(&z1, &z1));
    assert_eq!(bep52_piece_leaves(96 * 1024, 48 * kib), 4);

    // Multi-piece files use `piece_length / 16 KiB` leaves for every piece.
    assert_eq!(bep52_piece_leaves(48 * 1024, 32 * kib), 2);
    assert_eq!(bep52_piece_leaves(96 * 1024, 32 * kib), 2);
    assert_eq!(bep52_piece_leaves(64 * 1024 + 1, 64 * kib), 4);
    // Single-piece files use `next_power_of_two(blocks)` leaves.
    assert_eq!(bep52_piece_leaves(16 * 1024, 32 * kib), 1);
    assert_eq!(bep52_piece_leaves(40 * 1024, 64 * kib), 4);
    assert_eq!(bep52_piece_leaves(32 * 1024, 64 * kib), 2);

    // A one-block piece with two leaves is `H(L, Z)`, not `L`.
    let block = vec![0x5au8; BEP52_BLOCK_BYTES];
    let leaf: [u8; 32] = Sha256::digest(&block).into();
    assert_eq!(compute_bep52_piece_hash(&block, 1), leaf);
    assert_eq!(compute_bep52_piece_hash(&block, 2), spec_pair(&leaf, &zero));
    // Three pieces: the fourth piece-layer slot is the pad, not `Z`.
    let p = [[1u8; 32], [2u8; 32], [3u8; 32]];
    assert_eq!(
        compute_bep52_merkle_root_from_pieces(&p, &bep52_piece_pad(32 * kib)),
        spec_pair(&spec_pair(&p[0], &p[1]), &spec_pair(&p[2], &z1))
    );
}

#[tokio::test]
async fn webseed_rejects_mismatched_merkle_root_before_dialing() {
    let piece = vec![0x42u8; BEP52_BLOCK_BYTES];
    let ph = compute_bep52_piece_hash(&piece, 1);
    let target = WebSeedBep52Target {
        url: "https://example.com/weights.bin".to_owned(),
        expected_bytes: piece.len() as u64,
        piece_length: BEP52_BLOCK_BYTES as u32,
        piece_hashes: vec![hex(&ph)],
        expected_merkle_root: "0".repeat(64),
    };
    let policy = HubDownloadPolicy::default();
    let res = download_verified_webseed(&target, Path::new("/tmp/never.bin"), &policy).await;
    assert!(res.is_err());
}

fn make_tls_pair(
    hosts: Vec<String>,
) -> (
    tokio_rustls::TlsAcceptor,
    std::sync::Arc<rustls::ClientConfig>,
) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::PrivateKeyDer;
    use std::sync::Arc;

    let mut ca_params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|e| panic!("ca params: {e}"));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "srx-webseed-test-ca");
    let ca_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("ca key: {e}"));
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .unwrap_or_else(|e| panic!("ca self_signed: {e}"));
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let srv_params = CertificateParams::new(hosts).unwrap_or_else(|e| panic!("srv params: {e}"));
    let srv_key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("srv key: {e}"));
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .unwrap_or_else(|e| panic!("srv sign: {e}"));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("srv versions: {e}"))
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::try_from(srv_key.serialize_der())
                .unwrap_or_else(|e| panic!("srv der: {e}")),
        )
        .unwrap_or_else(|e| panic!("srv cfg: {e}"));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca_cert.der().clone())
        .unwrap_or_else(|e| panic!("add root: {e}"));
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("cli versions: {e}"))
        .with_root_certificates(roots)
        .with_no_client_auth();

    (
        tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)),
        Arc::new(client_cfg),
    )
}

fn parse_range_header(req: &str) -> Option<(usize, usize)> {
    for line in req.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("range:") {
            let spec = val.trim().strip_prefix("bytes=")?;
            let (s, e) = spec.split_once('-')?;
            return Some((s.parse().ok()?, e.parse().ok()?));
        }
    }
    None
}

async fn spawn_webseed_tls_server(
    acceptor: tokio_rustls::TlsAcceptor,
    payload: Vec<u8>,
    max_conns: usize,
    redirect_first_to: Option<String>,
    seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"));
    let handle = tokio::spawn(async move {
        for idx in 0..max_conns {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut buf = vec![0u8; 8192];
            let n = tls.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            seen.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(raw.clone());

            if idx == 0
                && let Some(ref target) = redirect_first_to
            {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                continue;
            }

            if let Some((start, end)) = parse_range_header(&raw)
                && start < payload.len()
                && end < payload.len()
                && start <= end
            {
                let slice = &payload[start..=end];
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len(),
                    slice.len()
                );
                let _ = tls.write_all(hdr.as_bytes()).await;
                let _ = tls.write_all(slice).await;
            } else {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = tls.write_all(hdr.as_bytes()).await;
                let _ = tls.write_all(&payload).await;
            }
        }
    });
    (addr, handle)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn build_webseed_payload(num_pieces: usize) -> (Vec<u8>, Vec<String>, String) {
    let total = BEP52_BLOCK_BYTES * num_pieces;
    let mut payload = Vec::with_capacity(total);
    for i in 0..total {
        payload.push(((i * 37 + 11) & 0xFF) as u8);
    }
    let piece_bytes: Vec<[u8; 32]> = payload
        .chunks(BEP52_BLOCK_BYTES)
        .map(|piece| compute_bep52_piece_hash(piece, 1))
        .collect();
    let root = compute_bep52_merkle_root_from_pieces(
        &piece_bytes,
        &bep52_piece_pad(BEP52_BLOCK_BYTES as u32),
    );
    let piece_hashes = piece_bytes.iter().map(hex).collect();
    (payload, piece_hashes, hex(&root))
}

fn webseed_temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "srx-webseed-bep52-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn make_rule(host: &str, path_prefix: &str) -> srx_sandbox::PinnedAllowRule {
    srx_sandbox::PinnedAllowRule {
        scheme: "https".to_owned(),
        host: host.to_owned(),
        path_prefix: path_prefix.to_owned(),
        credential_slot: String::new(),
        account_handle_header: None,
        require_cedar_permit: false,
        max_redirects: 5,
    }
}

#[tokio::test]
async fn webseed_live_tls_multi_piece_bep52_merkle_and_atomic_0400() {
    use srx_proto::EgressTier;
    use std::sync::{Arc, Mutex};

    let tmp = webseed_temp_dir("multi-piece");
    let (payload, piece_hashes, root_hex) = build_webseed_payload(4);
    let (acceptor, client_cfg) = make_tls_pair(vec!["cdn.example".to_owned()]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (addr, srv) =
        spawn_webseed_tls_server(acceptor, payload.clone(), 4, None, Arc::clone(&seen)).await;

    let target = WebSeedBep52Target {
        url: "https://cdn.example/models/weights.bin".to_owned(),
        expected_bytes: payload.len() as u64,
        piece_length: BEP52_BLOCK_BYTES as u32,
        piece_hashes,
        expected_merkle_root: root_hex.clone(),
    };
    let policy = HubDownloadPolicy {
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        allowlist: vec![make_rule("cdn.example", "/models/")],
        redirect_host_allowlist: Vec::new(),
        max_redirects: 5,
        auth_bearer: None,
        tls_config: Some(client_cfg),
        tls_addr_override: Some(addr),
    };
    let dest = tmp.join("weights.bin");
    let res = download_verified_webseed(&target, &dest, &policy)
        .await
        .unwrap_or_else(|e| panic!("download_verified_webseed: {e}"));
    let _ = srv.await;

    assert_eq!(res.bytes_written, payload.len() as u64);
    assert_eq!(res.chunks_verified, 4);
    assert_eq!(res.chunks_resumed, 0);
    assert_eq!(res.sha256, root_hex);
    assert_eq!(
        sha256_hex(&std::fs::read(&dest).unwrap_or_default()),
        sha256_hex(&payload)
    );
    assert_eq!(std::fs::read(&dest).ok(), Some(payload));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dest)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o400);
    }
    let reqs = seen.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(reqs.len(), 4);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn webseed_live_tls_resumes_valid_part_and_skips_completed_pieces() {
    use srx_proto::EgressTier;
    use std::sync::{Arc, Mutex};

    let tmp = webseed_temp_dir("resume");
    let (payload, piece_hashes, root_hex) = build_webseed_payload(4);
    let dest = tmp.join("weights.bin");
    let part = tmp.join("weights.bin.part");
    std::fs::write(&part, &payload[..BEP52_BLOCK_BYTES * 2])
        .unwrap_or_else(|e| panic!("write part: {e}"));

    let (acceptor, client_cfg) = make_tls_pair(vec!["cdn.example".to_owned()]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (addr, srv) =
        spawn_webseed_tls_server(acceptor, payload.clone(), 2, None, Arc::clone(&seen)).await;

    let target = WebSeedBep52Target {
        url: "https://cdn.example/models/weights.bin".to_owned(),
        expected_bytes: payload.len() as u64,
        piece_length: BEP52_BLOCK_BYTES as u32,
        piece_hashes,
        expected_merkle_root: root_hex,
    };
    let policy = HubDownloadPolicy {
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        allowlist: vec![make_rule("cdn.example", "/models/")],
        redirect_host_allowlist: Vec::new(),
        max_redirects: 5,
        auth_bearer: None,
        tls_config: Some(client_cfg),
        tls_addr_override: Some(addr),
    };
    let res = download_verified_webseed(&target, &dest, &policy)
        .await
        .unwrap_or_else(|e| panic!("resume webseed: {e}"));
    let _ = srv.await;

    assert_eq!(res.chunks_resumed, 2);
    assert_eq!(res.chunks_verified, 4);
    assert_eq!(std::fs::read(&dest).ok(), Some(payload));
    let reqs = seen.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs[0]
            .to_ascii_lowercase()
            .contains("range: bytes=32768-49151")
    );
    assert!(
        reqs[1]
            .to_ascii_lowercase()
            .contains("range: bytes=49152-65535")
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn webseed_live_tls_rejects_corrupted_piece_before_commit() {
    use srx_proto::EgressTier;
    use std::sync::{Arc, Mutex};

    let tmp = webseed_temp_dir("corrupt");
    let (payload, piece_hashes, root_hex) = build_webseed_payload(4);
    let mut bad_payload = payload.clone();
    bad_payload[BEP52_BLOCK_BYTES * 2 + 10] ^= 0xFF;

    let (acceptor, client_cfg) = make_tls_pair(vec!["cdn.example".to_owned()]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (addr, srv) = spawn_webseed_tls_server(acceptor, bad_payload, 4, None, seen).await;

    let target = WebSeedBep52Target {
        url: "https://cdn.example/models/weights.bin".to_owned(),
        expected_bytes: payload.len() as u64,
        piece_length: BEP52_BLOCK_BYTES as u32,
        piece_hashes,
        expected_merkle_root: root_hex,
    };
    let policy = HubDownloadPolicy {
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        allowlist: vec![make_rule("cdn.example", "/models/")],
        redirect_host_allowlist: Vec::new(),
        max_redirects: 5,
        auth_bearer: None,
        tls_config: Some(client_cfg),
        tls_addr_override: Some(addr),
    };
    let dest = tmp.join("weights.bin");
    let res = download_verified_webseed(&target, &dest, &policy).await;
    srv.abort();
    assert!(res.is_err());
    assert!(!dest.exists(), "corrupt webseed must never commit dest");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn webseed_live_tls_strips_auth_on_cross_origin_redirect_and_blocks_airgap_and_loopback() {
    use srx_proto::EgressTier;
    use srx_sandbox::SandboxError;
    use std::sync::{Arc, Mutex};
    use zeroize::Zeroizing;

    let tmp = webseed_temp_dir("redirect-auth");
    let (payload, piece_hashes, root_hex) = build_webseed_payload(1);
    let (acceptor, client_cfg) =
        make_tls_pair(vec!["hub.example".to_owned(), "cdn.example".to_owned()]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (addr, srv) = spawn_webseed_tls_server(
        acceptor,
        payload.clone(),
        2,
        Some("https://cdn.example/weights.bin".to_owned()),
        Arc::clone(&seen),
    )
    .await;

    let target = WebSeedBep52Target {
        url: "https://hub.example/weights.bin".to_owned(),
        expected_bytes: payload.len() as u64,
        piece_length: BEP52_BLOCK_BYTES as u32,
        piece_hashes: piece_hashes.clone(),
        expected_merkle_root: root_hex.clone(),
    };
    let policy = HubDownloadPolicy {
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        allowlist: vec![make_rule("hub.example", "/weights.bin")],
        redirect_host_allowlist: vec![make_rule("cdn.example", "/weights.bin")],
        max_redirects: 5,
        auth_bearer: Some(Zeroizing::new("secret-webseed-token".to_owned())),
        tls_config: Some(Arc::clone(&client_cfg)),
        tls_addr_override: Some(addr),
    };
    let dest = tmp.join("weights.bin");
    let res = download_verified_webseed(&target, &dest, &policy)
        .await
        .unwrap_or_else(|e| panic!("redirect webseed: {e}"));
    let _ = srv.await;

    assert_eq!(res.redirects_followed, 1);
    assert_eq!(res.final_origin, "https://cdn.example");
    assert_eq!(std::fs::read(&dest).ok(), Some(payload.clone()));
    {
        let reqs = seen.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer secret-webseed-token")
        );
        assert!(
            !reqs[1].to_ascii_lowercase().contains("authorization:"),
            "cross-origin redirect must strip Authorization header"
        );
    }

    // AirgapLocal fails closed with SsrfBlocked("airgap_local_denied").
    let airgap_policy = HubDownloadPolicy {
        egress_tier: EgressTier::AirgapLocal,
        allowlist: vec![make_rule("hub.example", "/weights.bin")],
        ..HubDownloadPolicy::default()
    };
    let airgap_err =
        download_verified_webseed(&target, &tmp.join("airgap.bin"), &airgap_policy).await;
    assert!(matches!(
        airgap_err,
        Err(SandboxError::SsrfBlocked { ref rule, .. }) if rule == "airgap_local_denied"
    ));

    // Loopback target without test override fails closed (SSRF block).
    let loop_target = WebSeedBep52Target {
        url: "https://127.0.0.1:443/weights.bin".to_owned(),
        expected_bytes: payload.len() as u64,
        piece_length: BEP52_BLOCK_BYTES as u32,
        piece_hashes,
        expected_merkle_root: root_hex,
    };
    let loop_policy = HubDownloadPolicy {
        egress_tier: EgressTier::InternetRelay,
        allowlist: vec![make_rule("127.0.0.1", "/weights.bin")],
        ..HubDownloadPolicy::default()
    };
    assert!(
        download_verified_webseed(&loop_target, &tmp.join("loop.bin"), &loop_policy)
            .await
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

fn spec_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

async fn download_webseed_kat(
    label: &str,
    payload: Vec<u8>,
    piece_length: u32,
    piece_hashes: &[[u8; 32]],
    root: &[u8; 32],
) {
    use srx_proto::EgressTier;
    use std::sync::{Arc, Mutex};

    let tmp = webseed_temp_dir(label);
    let (acceptor, client_cfg) = make_tls_pair(vec!["cdn.example".to_owned()]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (addr, srv) = spawn_webseed_tls_server(
        acceptor,
        payload.clone(),
        piece_hashes.len(),
        None,
        Arc::clone(&seen),
    )
    .await;
    let target = WebSeedBep52Target {
        url: "https://cdn.example/models/weights.bin".to_owned(),
        expected_bytes: payload.len() as u64,
        piece_length,
        piece_hashes: piece_hashes.iter().map(hex).collect(),
        expected_merkle_root: hex(root),
    };
    let policy = HubDownloadPolicy {
        egress_tier: EgressTier::InternetRelay,
        allow_lan_rfc1918: false,
        pqc_strict_tls: false,
        allowlist: vec![make_rule("cdn.example", "/models/")],
        redirect_host_allowlist: Vec::new(),
        max_redirects: 5,
        auth_bearer: None,
        tls_config: Some(client_cfg),
        tls_addr_override: Some(addr),
    };
    let dest = tmp.join("weights.bin");
    let res = download_verified_webseed(&target, &dest, &policy).await;
    srv.abort();
    let res = res.unwrap_or_else(|e| panic!("{label}: spec BEP 52 hashes rejected: {e}"));
    assert_eq!(res.chunks_verified, piece_hashes.len(), "{label}");
    assert_eq!(res.sha256, hex(root), "{label}");
    assert_eq!(std::fs::read(&dest).ok(), Some(payload), "{label}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn webseed_bep52_short_last_piece_matches_spec() {
    // BEP 52: leaf hashes past the end of the file are 32 zero bytes, and each
    // piece-layer hash covers exactly `piece_length / 16 KiB` leaves.
    let piece_length = (BEP52_BLOCK_BYTES * 2) as u32;
    let zero = [0u8; 32];
    let block = |i: usize| -> Vec<u8> { vec![(0x30 + i) as u8; BEP52_BLOCK_BYTES] };
    let leaf = |i: usize| -> [u8; 32] { Sha256::digest(block(i)).into() };

    // 48 KiB file, 32 KiB pieces: piece 1 is `H(L2, Z)`, not `L2`.
    let payload: Vec<u8> = (0..3).flat_map(block).collect();
    let p0 = spec_pair(&leaf(0), &leaf(1));
    let p1 = spec_pair(&leaf(2), &zero);
    let root = spec_pair(&p0, &p1);
    download_webseed_kat("kat-48k", payload, piece_length, &[p0, p1], &root).await;

    // Three full 32 KiB pieces: the piece-layer pad is `H(Z, Z)`, not `Z`.
    let payload: Vec<u8> = (0..6).flat_map(block).collect();
    let p: Vec<[u8; 32]> = (0..3)
        .map(|i| spec_pair(&leaf(2 * i), &leaf(2 * i + 1)))
        .collect();
    let pad = spec_pair(&zero, &zero);
    let root = spec_pair(&spec_pair(&p[0], &p[1]), &spec_pair(&p[2], &pad));
    download_webseed_kat("kat-3x32k", payload, piece_length, &p, &root).await;

    // Single-piece file shorter than the piece: the root covers
    // `next_power_of_two(blocks)` leaves, and the piece hash equals the root.
    let payload: Vec<u8> = (0..2).flat_map(block).collect();
    let root = spec_pair(&leaf(0), &leaf(1));
    download_webseed_kat("kat-single", payload, piece_length * 2, &[root], &root).await;
}
