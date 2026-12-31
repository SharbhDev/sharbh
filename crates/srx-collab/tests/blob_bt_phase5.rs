#![cfg(feature = "blob-bt")]
#![forbid(unsafe_code)]

//! Integration & security tests for Phase 5 clean-room `BEP 52` BitTorrent v2 engine (`ADR-0016`).

use srx_collab::bencode::{
    BencodeValue, Bep52FileEntry, bep52_piece_leaves, bep52_piece_pad,
    compute_bep52_file_piece_hashes, encode_bencode, encode_bep52_torrent_v2,
    extract_bep52_torrent_hints, parse_bep52_torrent,
};
use srx_collab::bt::{
    BEP52_BLOCK_BYTES, BT_HANDSHAKE_LEN, BtHandshake, BtLeechClient, BtMessage, BtSeedConfig,
    BtSeedFile, BtSeedServer, BtSessionConfig, BtTorrentFileSpec, MAX_BT_MESSAGE_BYTES,
    MAX_BT_PIECE_BYTES, announce_http_tracker_checked, bep52_piece_layer_index,
    build_bep52_merkle_proof, compute_bep52_merkle_root_from_pieces, compute_bep52_piece_hash,
    fetch_bep52_piece_layer_chunked_from_peers, fetch_bep52_piece_layer_from_peers,
    parse_compact_tracker_peers, read_bt_message, validate_and_resolve_tracker, validate_peer_addr,
    write_bt_message,
};
use srx_sandbox::SsrfPolicy;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "srx-bt-phase5-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

fn build_test_payload(
    piece_length: usize,
    num_pieces: usize,
) -> (Vec<u8>, Vec<[u8; 32]>, [u8; 32]) {
    let total = piece_length * num_pieces;
    let mut data = Vec::with_capacity(total);
    for i in 0..total {
        data.push(((i * 31 + 17) & 0xFF) as u8);
    }
    let piece_leaves = bep52_piece_leaves(total as u64, piece_length as u32);
    let piece_hashes: Vec<[u8; 32]> = data
        .chunks(piece_length)
        .map(|piece| compute_bep52_piece_hash(piece, piece_leaves))
        .collect();
    let root =
        compute_bep52_merkle_root_from_pieces(&piece_hashes, &bep52_piece_pad(piece_length as u32));
    (data, piece_hashes, root)
}

#[tokio::test]
async fn private_swarm_forbids_dht_lsd_pex_and_udp_trackers() {
    let bad_private = BtSessionConfig {
        dht_enabled: true,
        ..BtSessionConfig::default()
    };
    assert!(bad_private.validate().is_err());

    let bad_lsd = BtSessionConfig {
        lsd_enabled: true,
        ..BtSessionConfig::default()
    };
    assert!(bad_lsd.validate().is_err());

    let bad_pex = BtSessionConfig {
        pex_enabled: true,
        ..BtSessionConfig::default()
    };
    assert!(bad_pex.validate().is_err());

    let airgap = BtSessionConfig {
        ssrf_policy: SsrfPolicy::AirgapLocal,
        ..BtSessionConfig::default()
    };
    assert!(airgap.validate().is_err());

    let internet = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: false,
        ..BtSessionConfig::default()
    };
    assert!(
        validate_and_resolve_tracker("udp://tracker.example:6969/announce", &internet)
            .await
            .is_err()
    );
    assert!(
        validate_peer_addr(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 6881),
            &internet
        )
        .is_err()
    );
    assert!(
        validate_peer_addr(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 6881),
            &internet
        )
        .is_err()
    );
    assert!(
        validate_peer_addr(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 6881),
            &internet
        )
        .is_err()
    );

    // Compact tracker response: 1 IPv4 + 1 IPv6.
    let mut bencoded = Vec::new();
    bencoded.extend_from_slice(b"d5:peers6:");
    bencoded.extend_from_slice(&[198, 51, 100, 7, 0x1A, 0xE1]); // 198.51.100.7:6881
    bencoded.extend_from_slice(b"6:peers618:");
    bencoded.extend_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets());
    bencoded.extend_from_slice(&[0x1A, 0xE2]); // :6882
    bencoded.push(b'e');
    let parsed = parse_compact_tracker_peers(&bencoded)
        .unwrap_or_else(|e| panic!("parse_compact_tracker_peers: {e}"));
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].port(), 6881);
    assert_eq!(parsed[1].port(), 6882);

    let fail_resp = b"d14:failure reason12:access denied";
    assert!(parse_compact_tracker_peers(fail_resp).is_err());
}

#[tokio::test]
async fn bt_handshake_and_message_codec_reject_oversized_and_bad_infohash() {
    let root = [0xABu8; 32];
    let peer_id = [0x11u8; 20];
    let hs = BtHandshake::new_v2(root, peer_id);
    assert!(hs.supports_v2());
    let decoded = BtHandshake::decode(&hs.encode()).unwrap_or_else(|e| panic!("decode hs: {e}"));
    assert_eq!(decoded, hs);

    let mut bad_hs = hs.encode();
    bad_hs[1] = b'X';
    assert!(BtHandshake::decode(&bad_hs).is_err());

    let msgs = vec![
        BtMessage::KeepAlive,
        BtMessage::Choke,
        BtMessage::Unchoke,
        BtMessage::Interested,
        BtMessage::NotInterested,
        BtMessage::Have { piece_index: 3 },
        BtMessage::Bitfield(vec![0xFF, 0x80]),
        BtMessage::Request {
            index: 1,
            begin: 0,
            length: BEP52_BLOCK_BYTES as u32,
        },
        BtMessage::Piece {
            index: 1,
            begin: 0,
            block: vec![1, 2, 3, 4],
        },
        BtMessage::Cancel {
            index: 1,
            begin: 0,
            length: 16,
        },
        BtMessage::HashRequest {
            pieces_root: root,
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
        },
        BtMessage::Hashes {
            pieces_root: root,
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
            hashes: vec![[1u8; 32], [2u8; 32]],
        },
        BtMessage::HashReject {
            pieces_root: root,
            base_layer: 0,
            index: 0,
            length: 2,
            proof_layers: 1,
        },
    ];
    for m in msgs {
        let raw = m
            .encode_payload()
            .unwrap_or_else(|e| panic!("encode {m:?}: {e}"));
        let round = BtMessage::decode_payload(&raw).unwrap_or_else(|e| panic!("decode {m:?}: {e}"));
        assert_eq!(round, m);
    }

    let huge = vec![0u8; MAX_BT_MESSAGE_BYTES + 1];
    assert!(BtMessage::decode_payload(&huge).is_err());
}

#[tokio::test]
async fn byzantine_corrupt_piece_rejected_before_have_and_recovered_from_honest_peer() {
    let dir = unique_temp_dir("byzantine");
    let piece_len = BEP52_BLOCK_BYTES * 2; // 32 KiB per piece
    let (data, piece_hashes, root) = build_test_payload(piece_len, 2);

    let bad_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind bad peer: {e}"));
    let bad_addr = bad_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("bad local_addr: {e}"));
    let good_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind good peer: {e}"));
    let good_addr = good_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("good local_addr: {e}"));

    let bad_peer_saw_have = Arc::new(Mutex::new(Vec::<u32>::new()));
    let bad_haves_clone = Arc::clone(&bad_peer_saw_have);
    let bad_data = data.clone();
    let bad_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = bad_listener.accept().await else {
            return;
        };
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs_buf).await.is_err() {
            return;
        }
        let hs = BtHandshake::new_v2(root, [0xB1u8; 20]);
        let _ = sock.write_all(&hs.encode()).await;
        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
        loop {
            match tokio::time::timeout(Duration::from_secs(2), read_bt_message(&mut sock)).await {
                Ok(Ok(BtMessage::Request {
                    index,
                    begin,
                    length,
                })) => {
                    let off = index as usize * piece_len + begin as usize;
                    let mut block = bad_data[off..off + length as usize].to_vec();
                    // Corrupt piece 0!
                    if index == 0 && !block.is_empty() {
                        block[0] ^= 0xFF;
                    }
                    let _ = write_bt_message(
                        &mut sock,
                        &BtMessage::Piece {
                            index,
                            begin,
                            block,
                        },
                    )
                    .await;
                }
                Ok(Ok(BtMessage::Have { piece_index })) => {
                    if let Ok(mut g) = bad_haves_clone.lock() {
                        g.push(piece_index);
                    }
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => break,
            }
        }
    });

    let good_data = data.clone();
    let good_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = good_listener.accept().await else {
            return;
        };
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs_buf).await.is_err() {
            return;
        }
        let hs = BtHandshake::new_v2(root, [0xA1u8; 20]);
        let _ = sock.write_all(&hs.encode()).await;
        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
        loop {
            match tokio::time::timeout(Duration::from_secs(2), read_bt_message(&mut sock)).await {
                Ok(Ok(BtMessage::Request {
                    index,
                    begin,
                    length,
                })) => {
                    let off = index as usize * piece_len + begin as usize;
                    let block = good_data[off..off + length as usize].to_vec();
                    let _ = write_bt_message(
                        &mut sock,
                        &BtMessage::Piece {
                            index,
                            begin,
                            block,
                        },
                    )
                    .await;
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => break,
            }
        }
    });

    let cfg = BtSessionConfig {
        private: true,
        ssrf_policy: SsrfPolicy::LanVpnMesh {
            vpn_cidrs: Vec::new(),
        },
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    let slot = dir.join("0.part");
    let outcome = BtLeechClient::fetch_file_to_staging_slot(
        root,
        &piece_hashes,
        data.len() as u64,
        piece_len as u32,
        &[bad_addr, good_addr],
        &slot,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("fetch_file_to_staging_slot: {e}"));

    let _ = bad_task.await;
    let _ = good_task.await;

    assert_eq!(outcome.audit.byzantine_pieces_dropped, 1);
    assert_eq!(outcome.audit.dht_packets_sent, 0);
    assert_eq!(outcome.audit.lsd_packets_sent, 0);
    assert_eq!(outcome.audit.pex_peers_exchanged, 0);
    let bad_haves = bad_peer_saw_have
        .lock()
        .unwrap_or_else(|_| panic!("lock bad_haves"))
        .clone();
    assert!(
        bad_haves.is_empty(),
        "Byzantine peer must never receive Have"
    );
    assert_eq!(fs::read(&slot).ok(), Some(data));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn public_leech_then_stop_enforces_upload_ratio_cap_and_exits_at_completion() {
    let dir = unique_temp_dir("upload-cap");
    let piece_len = BEP52_BLOCK_BYTES * 2; // 32 KiB per piece
    let (data, piece_hashes, root) = build_test_payload(piece_len, 2);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind peer: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"));

    let peer_data = data.clone();
    let peer_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs_buf).await.is_err() {
            return;
        }
        let hs = BtHandshake::new_v2(root, [0xC1u8; 20]);
        let _ = sock.write_all(&hs.encode()).await;
        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
        let mut asked_back = false;
        loop {
            match tokio::time::timeout(Duration::from_secs(2), read_bt_message(&mut sock)).await {
                Ok(Ok(BtMessage::Request {
                    index,
                    begin,
                    length,
                })) => {
                    let off = index as usize * piece_len + begin as usize;
                    let block = peer_data[off..off + length as usize].to_vec();
                    let _ = write_bt_message(
                        &mut sock,
                        &BtMessage::Piece {
                            index,
                            begin,
                            block,
                        },
                    )
                    .await;
                }
                Ok(Ok(BtMessage::Have { piece_index: 0 })) if !asked_back => {
                    asked_back = true;
                    // Ask for 3 * 16 KiB (48 KiB) while client has only downloaded 32 KiB (1.0x cap!).
                    for b in [0u32, BEP52_BLOCK_BYTES as u32, 0u32] {
                        let _ = write_bt_message(
                            &mut sock,
                            &BtMessage::Request {
                                index: 0,
                                begin: b,
                                length: BEP52_BLOCK_BYTES as u32,
                            },
                        )
                        .await;
                    }
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => break,
            }
        }
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        seed_after: false,
        public_inflight_upload_ratio_bps: 10_000,
        ..BtSessionConfig::default()
    };
    let slot = dir.join("0.part");
    let outcome = BtLeechClient::fetch_file_to_staging_slot(
        root,
        &piece_hashes,
        data.len() as u64,
        piece_len as u32,
        &[addr],
        &slot,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("fetch_file_to_staging_slot: {e}"));

    let _ = peer_task.await;

    assert!(outcome.exited_at_completion);
    assert!(outcome.bytes_uploaded <= outcome.bytes_downloaded);
    assert!(outcome.upload_cap_chokes >= 1);
    assert_eq!(outcome.have_indices_broadcast, vec![0, 1]);
    assert_eq!(fs::read(&slot).ok(), Some(data));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_tracker_announce_parses_peers_blocks_injected_ssrf_and_rejects_redirects() {
    let tracker = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind tracker: {e}"));
    let tracker_addr = tracker
        .local_addr()
        .unwrap_or_else(|e| panic!("tracker addr: {e}"));

    // Compact peers: 93.184.216.34:6881 (allowed global unicast), 169.254.169.254:80 (IMDS blocked), 10.0.0.5:6881 (RFC1918 blocked).
    let mut bencoded = Vec::new();
    bencoded.extend_from_slice(b"d5:peers18:");
    bencoded.extend_from_slice(&[93, 184, 216, 34, 0x1A, 0xE1]);
    bencoded.extend_from_slice(&[169, 254, 169, 254, 0x00, 0x50]);
    bencoded.extend_from_slice(&[10, 0, 0, 5, 0x1A, 0xE1]);
    bencoded.push(b'e');

    let body_clone = bencoded.clone();
    let tracker_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = tracker.accept().await else {
            return;
        };
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_clone.len()
        );
        let _ = sock.write_all(header.as_bytes()).await;
        let _ = sock.write_all(&body_clone).await;
        let _ = sock.shutdown().await;
    });

    let redir = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind redir: {e}"));
    let redir_addr = redir
        .local_addr()
        .unwrap_or_else(|e| panic!("redir addr: {e}"));
    let redir_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = redir.accept().await else {
            return;
        };
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nConnection: close\r\n\r\n";
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.shutdown().await;
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    let url = format!("http://{tracker_addr}/announce?passkey=secret");
    let out = announce_http_tracker_checked(
        &url,
        [0x42u8; 32],
        *b"-SRX001-012345678901",
        6881,
        32768,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("announce_http_tracker_checked: {e}"));
    assert!(!out.sanitized_url.contains("secret"));
    assert_eq!(out.peers.len(), 1);
    assert_eq!(
        out.peers[0],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 6881)
    );
    assert_eq!(out.ssrf_peers_blocked, 2);

    let redir_url = format!("http://{redir_addr}/announce");
    let redir_res = announce_http_tracker_checked(
        &redir_url,
        [0x42u8; 32],
        *b"-SRX001-012345678901",
        6881,
        32768,
        &cfg,
    )
    .await;
    assert!(redir_res.is_err());

    let https_res = announce_http_tracker_checked(
        "https://tracker.example/announce",
        [0x42u8; 32],
        *b"-SRX001-012345678901",
        6881,
        32768,
        &cfg,
    )
    .await;
    assert!(https_res.is_err());

    let _ = tracker_task.await;
    let _ = redir_task.await;
}

#[tokio::test]
async fn tracker_url_framing_and_failure_reason_guards() {
    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    assert!(validate_peer_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), &cfg).is_err());
    assert!(
        validate_and_resolve_tracker("http://127.0.0.1:6969/a#frag", &cfg)
            .await
            .is_err()
    );
    assert!(
        validate_and_resolve_tracker("http://127.0.0.1:6969\\evil", &cfg)
            .await
            .is_err()
    );
    assert!(
        validate_and_resolve_tracker("http://user:pw@127.0.0.1:6969/a", &cfg)
            .await
            .is_err()
    );
    assert!(
        validate_and_resolve_tracker("http://127.0.0.1:0/announce", &cfg)
            .await
            .is_err()
    );
    assert!(
        validate_and_resolve_tracker("http://127.0.0.1:+80/announce", &cfg)
            .await
            .is_err()
    );

    // Failure reason strips control and non-ASCII bytes and caps length.
    let mut bad_reason = Vec::new();
    bad_reason.extend_from_slice(b"d14:failure reason");
    let raw_reason = format!("bad\x1b[31m\u{202E}{}", "x".repeat(400));
    bad_reason.extend_from_slice(format!("{}:{}", raw_reason.len(), raw_reason).as_bytes());
    bad_reason.push(b'e');
    let err = parse_compact_tracker_peers(&bad_reason).err();
    let msg = err.map(|e| e.to_string()).unwrap_or_default();
    assert!(!msg.contains('\x1b'));
    assert!(!msg.contains('\u{202E}'));
    assert!(msg.len() < 320);

    // Helper to serve one raw HTTP response and assert announce_http_tracker_checked fails.
    async fn assert_tracker_rejects(resp: &'static [u8], query_without_slash: bool) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"));
        let task = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await;
            let _ = sock.write_all(resp).await;
            let _ = sock.shutdown().await;
        });
        let cfg = BtSessionConfig {
            private: false,
            ssrf_policy: SsrfPolicy::InternetRelay,
            allow_loopback_for_tests: true,
            ..BtSessionConfig::default()
        };
        let url = if query_without_slash {
            format!("http://{addr}?passkey=1")
        } else {
            format!("http://{addr}/announce")
        };
        let res = announce_http_tracker_checked(
            &url,
            [0x11u8; 32],
            *b"-SRX001-012345678901",
            6881,
            16384,
            &cfg,
        )
        .await;
        let _ = task.await;
        assert!(res.is_err(), "expected error for response {resp:?}");
    }

    // Response smuggling: both Transfer-Encoding and Content-Length.
    assert_tracker_rejects(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nde\r\n0\r\n\r\n",
        false,
    )
    .await;
    // Truncated Content-Length body.
    assert_tracker_rejects(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nde", false).await;
    // Signed chunk length.
    assert_tracker_rejects(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nde\r\n0\r\n\r\n",
        false,
    )
    .await;
    // Invalid status line version.
    assert_tracker_rejects(b"HTTP/9.9 200 OK\r\n\r\nde", false).await;

    // Query-before-slash URL succeeds with proper Host and /? path.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind ok: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr ok: {e}"));
    let req_captured = Arc::new(Mutex::new(String::new()));
    let cap_clone = Arc::clone(&req_captured);
    let task = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut req = [0u8; 1024];
        let n = sock.read(&mut req).await.unwrap_or(0);
        if let Ok(mut g) = cap_clone.lock() {
            *g = String::from_utf8_lossy(&req[..n]).into_owned();
        }
        let body = b"d5:peers6:\x5d\xb8\xd8\x22\x1a\xe1e";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.write_all(body).await;
        let _ = sock.shutdown().await;
    });
    let url = format!("http://{addr}?passkey=secret");
    let ok = announce_http_tracker_checked(
        &url,
        [0x22u8; 32],
        *b"-SRX001-012345678901",
        6881,
        16384,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("query-before-slash tracker failed: {e}"));
    let _ = task.await;
    assert_eq!(ok.peers.len(), 1);
    let req_str = req_captured.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(req_str.starts_with("GET /?passkey=secret&info_hash="));
}

#[tokio::test]
async fn leech_rejects_oversized_piece_short_block_keepalive_flood_and_cross_piece_upload() {
    let dir = unique_temp_dir("hardening");
    let slot = dir.join("slot.bin");
    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        io_timeout: Duration::from_secs(2),
        ..BtSessionConfig::default()
    };

    // Reject piece_length above MAX_BT_PIECE_BYTES.
    let bad_len = BtLeechClient::fetch_file_to_staging_slot(
        [0u8; 32],
        &[],
        0,
        MAX_BT_PIECE_BYTES + BEP52_BLOCK_BYTES as u32,
        &[],
        &slot,
        &cfg,
    )
    .await;
    assert!(bad_len.is_err());

    let (data, piece_hashes, root) = build_test_payload(BEP52_BLOCK_BYTES, 2);

    // Peer sending a short block must be disconnected immediately.
    let short_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind short: {e}"));
    let short_addr = short_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr short: {e}"));
    let short_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = short_listener.accept().await else {
            return;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs).await.is_err() {
            return;
        }
        let reply = BtHandshake::new_v2(root, *b"-PEER01-012345678901");
        let _ = sock.write_all(&reply.encode()).await;
        let _ = read_bt_message(&mut sock).await;
        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
        let _ = read_bt_message(&mut sock).await;
        let _ = write_bt_message(
            &mut sock,
            &BtMessage::Piece {
                index: 0,
                begin: 0,
                block: vec![0xAA; 16],
            },
        )
        .await;
        let _ = sock.shutdown().await;
    });
    let short_res = BtLeechClient::fetch_file_to_staging_slot(
        root,
        &piece_hashes,
        data.len() as u64,
        BEP52_BLOCK_BYTES as u32,
        &[short_addr],
        &slot,
        &cfg,
    )
    .await;
    let _ = short_task.await;
    assert!(short_res.is_err());

    // Peer flooding KeepAlive frames must hit the per-piece message cap and disconnect.
    let flood_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind flood: {e}"));
    let flood_addr = flood_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr flood: {e}"));
    let flood_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = flood_listener.accept().await else {
            return;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs).await.is_err() {
            return;
        }
        let reply = BtHandshake::new_v2(root, *b"-PEER02-012345678901");
        let _ = sock.write_all(&reply.encode()).await;
        let _ = read_bt_message(&mut sock).await;
        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
        let _ = read_bt_message(&mut sock).await;
        for _ in 0..80 {
            if write_bt_message(&mut sock, &BtMessage::KeepAlive)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = sock.shutdown().await;
    });
    let flood_res = BtLeechClient::fetch_file_to_staging_slot(
        root,
        &piece_hashes,
        data.len() as u64,
        BEP52_BLOCK_BYTES as u32,
        &[flood_addr],
        &slot,
        &cfg,
    )
    .await;
    let _ = flood_task.await;
    assert!(flood_res.is_err());

    // Peer sending a cross-piece upload Request after piece 0 completes must be choked.
    let xpiece_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind xpiece: {e}"));
    let xpiece_addr = xpiece_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr xpiece: {e}"));
    let data_clone = data.clone();
    let xpiece_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = xpiece_listener.accept().await else {
            return false;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs).await.is_err() {
            return false;
        }
        let reply = BtHandshake::new_v2(root, *b"-PEER03-012345678901");
        let _ = sock.write_all(&reply.encode()).await;
        let _ = read_bt_message(&mut sock).await;
        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
        // Serve piece 0.
        let _ = read_bt_message(&mut sock).await;
        let _ = write_bt_message(
            &mut sock,
            &BtMessage::Piece {
                index: 0,
                begin: 0,
                block: data_clone[..BEP52_BLOCK_BYTES].to_vec(),
            },
        )
        .await;
        // Consume Have(0) and Request(1).
        let _ = read_bt_message(&mut sock).await;
        let _ = read_bt_message(&mut sock).await;
        // Attempt to read past piece 0 boundary into piece 1.
        let _ = write_bt_message(
            &mut sock,
            &BtMessage::Request {
                index: 0,
                begin: (BEP52_BLOCK_BYTES - 16) as u32,
                length: 32,
            },
        )
        .await;
        let got_choke = matches!(read_bt_message(&mut sock).await, Ok(BtMessage::Choke));
        let _ = write_bt_message(
            &mut sock,
            &BtMessage::Piece {
                index: 1,
                begin: 0,
                block: data_clone[BEP52_BLOCK_BYTES..].to_vec(),
            },
        )
        .await;
        let _ = sock.shutdown().await;
        got_choke
    });
    let outcome = BtLeechClient::fetch_file_to_staging_slot(
        root,
        &piece_hashes,
        data.len() as u64,
        BEP52_BLOCK_BYTES as u32,
        &[xpiece_addr],
        &slot,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("cross-piece fetch: {e}"));
    let got_choke = xpiece_task.await.unwrap_or(false);
    assert!(got_choke);
    assert!(outcome.upload_cap_chokes >= 1);
    assert_eq!(outcome.bytes_uploaded, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "blob-iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_bt_public_discovers_peer_via_checked_http_tracker_and_fetches() {
    use srx_proto::rpc_kind::{CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS};
    use srx_proto::{
        BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind, BlobDigestSet, BlobHints,
        BlobPointerManifest, BlobStageState, BlobWorkerFetchRequest, BlobWorkerProgress,
        EXT_TAG_TRACE_CTX, ExtTlvEntry, FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope,
        StagedBlobReport, StreamSeqTracker, decode_ext_tlv, decode_worker_frame,
        decode_worker_frame_header, encode_ext_tlv, encode_worker_frame,
    };
    use std::io::{ErrorKind, Read, Write};
    use std::process::{Command, Stdio};

    let dir = unique_temp_dir("worker-tracker-e2e");
    let cas_dir = dir.join("cas");
    let stage_dir = dir.join("stage");
    fs::create_dir_all(&cas_dir).unwrap_or_else(|e| panic!("mkdir cas: {e}"));
    fs::create_dir_all(&stage_dir).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

    let piece_len = BEP52_BLOCK_BYTES;
    let (data, piece_hashes, root) = build_test_payload(piece_len, 2);
    let to_hex = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };
    let root_hex = to_hex(&root);
    let b3_hex = blake3::hash(&data).to_hex().to_string();
    let p_hexes: Vec<String> = piece_hashes.iter().map(|h| to_hex(h)).collect();

    // Start live BEP 52 peer.
    let peer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind peer: {e}"));
    let peer_addr = peer_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("peer addr: {e}"));
    let peer_data = data.clone();
    let peer_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = peer_listener.accept().await else {
            return;
        };
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs_buf).await.is_err() {
            return;
        }
        let hs = BtHandshake::new_v2(root, [0xD1u8; 20]);
        let _ = sock.write_all(&hs.encode()).await;
        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
        loop {
            match tokio::time::timeout(Duration::from_secs(3), read_bt_message(&mut sock)).await {
                Ok(Ok(BtMessage::Request {
                    index,
                    begin,
                    length,
                })) => {
                    let off = index as usize * piece_len + begin as usize;
                    let block = peer_data[off..off + length as usize].to_vec();
                    let _ = write_bt_message(
                        &mut sock,
                        &BtMessage::Piece {
                            index,
                            begin,
                            block,
                        },
                    )
                    .await;
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => break,
            }
        }
    });

    // Start live HTTP tracker returning [real_peer, 169.254.169.254:80 (IMDS injected!)].
    let tracker = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind tracker: {e}"));
    let tracker_addr = tracker
        .local_addr()
        .unwrap_or_else(|e| panic!("tracker addr: {e}"));
    let mut bencoded = Vec::new();
    bencoded.extend_from_slice(b"d5:peers12:");
    let IpAddr::V4(v4) = peer_addr.ip() else {
        panic!("expected IPv4 loopback");
    };
    bencoded.extend_from_slice(&v4.octets());
    bencoded.extend_from_slice(&peer_addr.port().to_be_bytes());
    bencoded.extend_from_slice(&[169, 254, 169, 254, 0x00, 0x50]);
    bencoded.push(b'e');
    let tracker_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = tracker.accept().await else {
            return;
        };
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bencoded.len()
        );
        let _ = sock.write_all(hdr.as_bytes()).await;
        let _ = sock.write_all(&bencoded).await;
        let _ = sock.shutdown().await;
    });

    let trace_val = [0x77u8; 24];
    let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: trace_val.to_vec(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let bin = env!("CARGO_BIN_EXE_srx-blob");
    let mut child = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &stage_dir.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn srx-blob bt-public: {e}"));

    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("stdin"));
    let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("stdout"));

    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "tracked.bin".to_owned(),
        private: false,
        total_bytes: data.len() as u64,
        piece_length: piece_len as u32,
        file_count: 1,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: root_hex,
            iroh_blake3: b3_hex,
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let peer_hint_json = serde_json::json!({
        "peers": [],
        "trackers": [format!("http://{tracker_addr}/announce?passkey=supersecret")],
        "piece_hashes_hex": p_hexes,
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();
    let w_req = BlobWorkerFetchRequest {
        transfer_id: [0x55u8; 16],
        manifest,
        peer_addr_json: peer_hint_json,
        staging_dir: stage_dir.to_string_lossy().into_owned(),
        rel_path: "tracked.bin".to_owned(),
        fetch_metadata_via_ut_metadata: false,
        max_fetch_bytes: None,
    };
    let body = serde_json::to_vec(&w_req).unwrap_or_else(|e| panic!("enc req: {e}"));
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind: CMD_BLOB_WORKER_FETCH,
        ext_bytes,
        body_bytes: body,
    };
    let wire =
        encode_worker_frame(FrameFlags::empty(), 0, &env).unwrap_or_else(|e| panic!("enc: {e}"));
    stdin
        .write_all(&wire)
        .and_then(|()| stdin.flush())
        .unwrap_or_else(|e| panic!("write stdin: {e}"));
    drop(stdin);

    let mut tracker_seq = StreamSeqTracker::new();
    let mut saw_staged = false;
    let mut final_report: Option<StagedBlobReport> = None;
    loop {
        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0usize;
        let eof = loop {
            match stdout.read(&mut hdr_buf[filled..]) {
                Ok(0) if filled == 0 => break true,
                Ok(0) => panic!("truncated header"),
                Ok(n) => {
                    filled += n;
                    if filled == FRAME_HEADER_LEN {
                        break false;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => panic!("read hdr: {e}"),
            }
        };
        if eof {
            break;
        }
        let hdr = decode_worker_frame_header(&hdr_buf).unwrap_or_else(|e| panic!("hdr: {e}"));
        let mut fbuf = vec![0u8; FRAME_HEADER_LEN + hdr.payload_len as usize];
        fbuf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        stdout
            .read_exact(&mut fbuf[FRAME_HEADER_LEN..])
            .unwrap_or_else(|e| panic!("read body: {e}"));
        let (_h, resp_env) =
            decode_worker_frame(&fbuf, &mut tracker_seq).unwrap_or_else(|e| panic!("dec: {e}"));
        let tlv = decode_ext_tlv(&resp_env.ext_bytes, &[EXT_TAG_TRACE_CTX])
            .unwrap_or_else(|e| panic!("tlv: {e}"));
        assert!(
            tlv.iter()
                .any(|e| e.tag == EXT_TAG_TRACE_CTX && e.value == trace_val)
        );
        match resp_env.kind {
            CMD_BLOB_WORKER_PROGRESS => {
                let p: BlobWorkerProgress = serde_json::from_slice(&resp_env.body_bytes)
                    .unwrap_or_else(|e| panic!("dec progress: {e}"));
                if p.state == BlobStageState::Staged {
                    saw_staged = true;
                }
            }
            CMD_BLOB_WORKER_FETCH => {
                final_report = Some(
                    serde_json::from_slice(&resp_env.body_bytes)
                        .unwrap_or_else(|e| panic!("dec report: {e}")),
                );
            }
            other => panic!("unexpected kind {other:#06x}"),
        }
    }

    let status = child.wait().unwrap_or_else(|e| panic!("wait child: {e}"));
    let _ = tracker_task.await;
    let _ = peer_task.await;
    assert!(status.success());
    assert!(saw_staged);
    let report = final_report.unwrap_or_else(|| panic!("missing report"));
    assert_eq!(report.audit.ssrf_tracker_blocks, 1);
    assert_eq!(report.audit.dht_packets_sent, 0);
    assert_eq!(report.audit.lsd_packets_sent, 0);
    assert_eq!(report.audit.pex_peers_exchanged, 0);
    assert!(
        report
            .audit
            .tracker_hosts_sanitized
            .iter()
            .all(|u| !u.contains("supersecret"))
    );
    let staged_bytes =
        fs::read(&report.files[0].staging_slot).unwrap_or_else(|e| panic!("read staged: {e}"));
    assert_eq!(staged_bytes, data);
    let _ = fs::remove_dir_all(&dir);
}
#[tokio::test]
async fn bep52_hash_request_rejects_byzantine_layer_and_recovers_from_honest_peer() {
    // 3-piece (48 KiB) non-power-of-two payload requires 4-entry Hashes reply with 1 zero pad.
    let piece_len = BEP52_BLOCK_BYTES;
    let (data, piece_hashes, root) = build_test_payload(piece_len, 3);
    assert_eq!(bep52_piece_layer_index(piece_len as u32).ok(), Some(0));

    // Peer 1 returns a forged piece hash layer.
    let bad_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind bad: {e}"));
    let bad_addr = bad_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("bad addr: {e}"));
    let mut forged = piece_hashes.clone();
    forged[1][0] ^= 0xFF;
    forged.push([0u8; 32]);
    let bad_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = bad_listener.accept().await else {
            return;
        };
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs_buf).await.is_err() {
            return;
        }
        let _ = sock
            .write_all(&BtHandshake::new_v2(root, [0xB1u8; 20]).encode())
            .await;
        if let Ok(BtMessage::HashRequest {
            pieces_root,
            base_layer,
            index,
            length,
            proof_layers,
        }) = read_bt_message(&mut sock).await
        {
            let _ = write_bt_message(
                &mut sock,
                &BtMessage::Hashes {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    hashes: forged,
                },
            )
            .await;
        }
        let _ = sock.shutdown().await;
    });

    // Peer 2 returns the valid 3 piece hashes + 1 zero padding leaf.
    let good_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind good: {e}"));
    let good_addr = good_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("good addr: {e}"));
    let mut valid_padded = piece_hashes.clone();
    valid_padded.push([0u8; 32]);
    let good_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = good_listener.accept().await else {
            return;
        };
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs_buf).await.is_err() {
            return;
        }
        let _ = sock
            .write_all(&BtHandshake::new_v2(root, [0xB2u8; 20]).encode())
            .await;
        if let Ok(BtMessage::HashRequest {
            pieces_root,
            base_layer,
            index,
            length,
            proof_layers,
        }) = read_bt_message(&mut sock).await
        {
            let _ = write_bt_message(
                &mut sock,
                &BtMessage::Hashes {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    hashes: valid_padded,
                },
            )
            .await;
        }
        let _ = sock.shutdown().await;
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    let out = fetch_bep52_piece_layer_from_peers(
        root,
        data.len() as u64,
        piece_len as u32,
        &[bad_addr, good_addr],
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("fetch_bep52_piece_layer_from_peers: {e}"));
    let _ = bad_task.await;
    let _ = good_task.await;

    assert_eq!(out.byzantine_hash_drops, 1);
    assert_eq!(out.ssrf_blocks, 0);
    assert_eq!(out.piece_hashes, piece_hashes);
}

#[cfg(feature = "blob-iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_bt_public_bare_magnet_fetches_piece_layer_and_payload() {
    use srx_proto::rpc_kind::{CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS};
    use srx_proto::{
        BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind, BlobDigestSet, BlobHints,
        BlobPointerManifest, BlobStageState, BlobWorkerFetchRequest, BlobWorkerProgress,
        FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope, StagedBlobReport,
        StreamSeqTracker, decode_worker_frame, decode_worker_frame_header, encode_worker_frame,
    };
    use std::io::{ErrorKind, Read, Write};
    use std::process::{Command, Stdio};

    let dir = unique_temp_dir("worker-bare-magnet");
    let cas_dir = dir.join("cas");
    let stage_dir = dir.join("stage");
    fs::create_dir_all(&cas_dir).unwrap_or_else(|e| panic!("mkdir cas: {e}"));
    fs::create_dir_all(&stage_dir).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

    let piece_len = BEP52_BLOCK_BYTES;
    let (data, piece_hashes, root) = build_test_payload(piece_len, 3);
    let to_hex = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };
    let root_hex = to_hex(&root);
    let b3_hex = blake3::hash(&data).to_hex().to_string();

    // Peer answers HashRequest on the first connection and serves payload blocks on the second.
    let peer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind peer: {e}"));
    let peer_addr = peer_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("peer addr: {e}"));
    let peer_data = data.clone();
    let mut padded_hashes = piece_hashes.clone();
    padded_hashes.push([0u8; 32]);
    let peer_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = peer_listener.accept().await else {
                return;
            };
            let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
            if sock.read_exact(&mut hs_buf).await.is_err() {
                return;
            }
            let _ = sock
                .write_all(&BtHandshake::new_v2(root, [0xE1u8; 20]).encode())
                .await;
            loop {
                match tokio::time::timeout(Duration::from_secs(3), read_bt_message(&mut sock)).await
                {
                    Ok(Ok(BtMessage::HashRequest {
                        pieces_root,
                        base_layer,
                        index,
                        length,
                        proof_layers,
                    })) => {
                        let _ = write_bt_message(
                            &mut sock,
                            &BtMessage::Hashes {
                                pieces_root,
                                base_layer,
                                index,
                                length,
                                proof_layers,
                                hashes: padded_hashes.clone(),
                            },
                        )
                        .await;
                    }
                    Ok(Ok(BtMessage::Interested)) => {
                        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
                    }
                    Ok(Ok(BtMessage::Request {
                        index,
                        begin,
                        length,
                    })) => {
                        let off = index as usize * piece_len + begin as usize;
                        let block = peer_data[off..off + length as usize].to_vec();
                        let _ = write_bt_message(
                            &mut sock,
                            &BtMessage::Piece {
                                index,
                                begin,
                                block,
                            },
                        )
                        .await;
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(_)) | Err(_) => break,
                }
            }
        }
    });

    let bin = env!("CARGO_BIN_EXE_srx-blob");
    let mut child = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &stage_dir.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn srx-blob bt-public: {e}"));

    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("stdin"));
    let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("stdout"));

    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "bare-magnet.bin".to_owned(),
        private: false,
        total_bytes: data.len() as u64,
        piece_length: piece_len as u32,
        file_count: 1,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: root_hex,
            iroh_blake3: b3_hex,
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let peer_hint_json = serde_json::json!({
        "peers": [peer_addr.to_string()],
        "trackers": [],
        "piece_hashes_hex": [],
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();
    let w_req = BlobWorkerFetchRequest {
        transfer_id: [0x66u8; 16],
        manifest,
        peer_addr_json: peer_hint_json,
        staging_dir: stage_dir.to_string_lossy().into_owned(),
        rel_path: "bare-magnet.bin".to_owned(),
        fetch_metadata_via_ut_metadata: false,
        max_fetch_bytes: None,
    };
    let body = serde_json::to_vec(&w_req).unwrap_or_else(|e| panic!("enc req: {e}"));
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind: CMD_BLOB_WORKER_FETCH,
        ext_bytes: Vec::new(),
        body_bytes: body,
    };
    let wire =
        encode_worker_frame(FrameFlags::empty(), 0, &env).unwrap_or_else(|e| panic!("enc: {e}"));
    stdin
        .write_all(&wire)
        .and_then(|()| stdin.flush())
        .unwrap_or_else(|e| panic!("write stdin: {e}"));
    drop(stdin);

    let mut tracker_seq = StreamSeqTracker::new();
    let mut saw_staged = false;
    let mut final_report: Option<StagedBlobReport> = None;
    loop {
        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0usize;
        let eof = loop {
            match stdout.read(&mut hdr_buf[filled..]) {
                Ok(0) if filled == 0 => break true,
                Ok(0) => panic!("truncated header"),
                Ok(n) => {
                    filled += n;
                    if filled == FRAME_HEADER_LEN {
                        break false;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => panic!("read hdr: {e}"),
            }
        };
        if eof {
            break;
        }
        let hdr = decode_worker_frame_header(&hdr_buf).unwrap_or_else(|e| panic!("hdr: {e}"));
        let mut fbuf = vec![0u8; FRAME_HEADER_LEN + hdr.payload_len as usize];
        fbuf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        stdout
            .read_exact(&mut fbuf[FRAME_HEADER_LEN..])
            .unwrap_or_else(|e| panic!("read body: {e}"));
        let (_h, resp_env) =
            decode_worker_frame(&fbuf, &mut tracker_seq).unwrap_or_else(|e| panic!("dec: {e}"));
        match resp_env.kind {
            CMD_BLOB_WORKER_PROGRESS => {
                let p: BlobWorkerProgress = serde_json::from_slice(&resp_env.body_bytes)
                    .unwrap_or_else(|e| panic!("dec progress: {e}"));
                if p.state == BlobStageState::Staged {
                    saw_staged = true;
                }
            }
            CMD_BLOB_WORKER_FETCH => {
                final_report = Some(
                    serde_json::from_slice(&resp_env.body_bytes)
                        .unwrap_or_else(|e| panic!("dec report: {e}")),
                );
            }
            other => panic!("unexpected kind {other:#06x}"),
        }
    }

    let status = child.wait().unwrap_or_else(|e| panic!("wait child: {e}"));
    let _ = peer_task.await;
    assert!(status.success());
    assert!(saw_staged);
    let report = final_report.unwrap_or_else(|| panic!("missing report"));
    assert_eq!(report.audit.byzantine_pieces_dropped, 0);
    let staged_bytes =
        fs::read(&report.files[0].staging_slot).unwrap_or_else(|e| panic!("read staged: {e}"));
    assert_eq!(staged_bytes, data);
    let _ = fs::remove_dir_all(&dir);
}

/// Runs one chunked `HashRequest` fetch against a Byzantine peer and a conforming peer.
///
/// Peer 1 serves a valid chunk `0` and tampers the uncle proof of chunk `tamper_index`. Peer 2
/// acts as a `BEP 52` seeder: it returns `proof_layers - (log2(length) - 1)` uncle hashes and
/// records `(index, proof_layers, uncle count)` for each request it serves.
async fn run_chunked_hash_request_case(
    num_pieces: usize,
    max_chunk_len: usize,
    tamper_index: u32,
    expected_proof_layers: u32,
    expected_uncles: usize,
    expected_p2_indices: &[u32],
) {
    let piece_len = BEP52_BLOCK_BYTES;
    let (data, piece_hashes, root) = build_test_payload(piece_len, num_pieces);
    // A conforming seeder omits the first log2(length) - 1 proof layers but still counts them.
    let build_chunk =
        |hashes: &[[u8; 32]], start: usize, chunk_len: usize, proof_layers: u32| -> Vec<[u8; 32]> {
            let omitted_layers = chunk_len.trailing_zeros() - 1;
            let uncles = proof_layers.saturating_sub(omitted_layers) as usize;
            let mut out = Vec::with_capacity(chunk_len + uncles);
            for i in 0..chunk_len {
                let idx = start + i;
                out.push(if idx < hashes.len() {
                    hashes[idx]
                } else {
                    [0u8; 32]
                });
            }
            let proof =
                build_bep52_merkle_proof(hashes, start, chunk_len, BEP52_BLOCK_BYTES as u32)
                    .unwrap_or_else(|e| panic!("build_bep52_merkle_proof({start}): {e}"));
            out.extend(proof.into_iter().take(uncles));
            out
        };

    // Peer 1 serves valid chunk 0, then tampers the uncle proof of chunk `tamper_index`.
    let p1_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind p1: {e}"));
    let p1_addr = p1_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("p1 addr: {e}"));
    let p1_hashes = piece_hashes.clone();
    let p1_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = p1_listener.accept().await else {
            return;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs).await.is_err() {
            return;
        }
        let _ = sock
            .write_all(&BtHandshake::new_v2(root, [0xC1u8; 20]).encode())
            .await;
        while let Ok(BtMessage::HashRequest {
            pieces_root,
            base_layer,
            index,
            length,
            proof_layers,
        }) = read_bt_message(&mut sock).await
        {
            let mut reply = build_chunk(&p1_hashes, index as usize, length as usize, proof_layers);
            if index == tamper_index {
                // Corrupt the uncle hash closest to the root.
                let last = reply.len() - 1;
                reply[last][0] ^= 0xA5;
            }
            let _ = write_bt_message(
                &mut sock,
                &BtMessage::Hashes {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    hashes: reply,
                },
            )
            .await;
            if index == tamper_index {
                break;
            }
        }
        let _ = sock.shutdown().await;
    });

    // Peer 2 records the wire fields it serves and returns conforming chunks for the remainder.
    let p2_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind p2: {e}"));
    let p2_addr = p2_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("p2 addr: {e}"));
    let p2_hashes = piece_hashes.clone();
    let p2_seen = Arc::new(Mutex::new(Vec::<(u32, u32, usize)>::new()));
    let p2_seen_clone = Arc::clone(&p2_seen);
    let p2_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = p2_listener.accept().await else {
            return;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if sock.read_exact(&mut hs).await.is_err() {
            return;
        }
        let _ = sock
            .write_all(&BtHandshake::new_v2(root, [0xC2u8; 20]).encode())
            .await;
        while let Ok(BtMessage::HashRequest {
            pieces_root,
            base_layer,
            index,
            length,
            proof_layers,
        }) = read_bt_message(&mut sock).await
        {
            let reply = build_chunk(&p2_hashes, index as usize, length as usize, proof_layers);
            if let Ok(mut g) = p2_seen_clone.lock() {
                g.push((index, proof_layers, reply.len() - length as usize));
            }
            let _ = write_bt_message(
                &mut sock,
                &BtMessage::Hashes {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    hashes: reply,
                },
            )
            .await;
        }
        let _ = sock.shutdown().await;
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    let out = fetch_bep52_piece_layer_chunked_from_peers(
        root,
        root,
        data.len() as u64,
        piece_len as u32,
        &[p1_addr, p2_addr],
        max_chunk_len,
        &cfg,
    )
    .await;
    let _ = p1_task.await;
    let _ = p2_task.await;

    let seen = p2_seen.lock().map(|g| g.clone()).unwrap_or_default();
    let expected_seen: Vec<(u32, u32, usize)> = expected_p2_indices
        .iter()
        .map(|&index| (index, expected_proof_layers, expected_uncles))
        .collect();
    assert_eq!(
        seen, expected_seen,
        "conforming peer saw (index, proof_layers, uncles)"
    );
    let out = out.unwrap_or_else(|e| panic!("fetch_bep52_piece_layer_chunked_from_peers: {e}"));
    assert_eq!(out.byzantine_hash_drops, 1);
    assert_eq!(out.ssrf_blocks, 0);
    assert_eq!(out.piece_hashes, piece_hashes);
}

#[tokio::test]
async fn bep52_chunked_hash_request_verifies_merkle_proof_layers_and_survives_byzantine_peer() {
    // 5 pieces -> padded tree width 8 -> proof_layers = 2 on the wire (BEP 52 counts the layers
    // above the base layer up to the root). Chunks of 2 omit zero layers, so each reply carries
    // 2 uncle hashes. Chunks start at 0, 2, 4.
    run_chunked_hash_request_case(5, 2, 2, 2, 2, &[2, 4]).await;
}

#[tokio::test]
async fn bep52_chunked_hash_request_counts_omitted_proof_layers_for_chunks_of_four() {
    // 8 pieces -> tree width 8 -> proof_layers = 2 on the wire. Chunks of 4 omit the first
    // log2(4) - 1 = 1 layer, so each reply carries 2 - 1 = 1 uncle hash. Chunks start at 0, 4.
    run_chunked_hash_request_case(8, 4, 4, 2, 1, &[4]).await;
}

#[tokio::test]
async fn bep52_multi_file_torrent_fetches_aligned_pieces_and_empty_file_to_flat_slots() {
    use std::collections::BTreeMap;

    let dir = unique_temp_dir("multi-file-fetch");
    let stage_dir = dir.join("stage");
    let piece_len = BEP52_BLOCK_BYTES as u32;
    let file0_bytes: Vec<u8> = (0..(BEP52_BLOCK_BYTES * 3))
        .map(|i| (i % 251) as u8)
        .collect();
    let file2_bytes: Vec<u8> = (0..(BEP52_BLOCK_BYTES * 2))
        .map(|i| ((i * 7 + 13) % 241) as u8)
        .collect();

    let (root0_opt, hashes0) = compute_bep52_file_piece_hashes(&file0_bytes, piece_len)
        .unwrap_or_else(|e| panic!("hashes0: {e}"));
    let (root2_opt, hashes2) = compute_bep52_file_piece_hashes(&file2_bytes, piece_len)
        .unwrap_or_else(|e| panic!("hashes2: {e}"));
    let root0 = root0_opt.unwrap_or_else(|| panic!("root0 missing"));
    let root2 = root2_opt.unwrap_or_else(|| panic!("root2 missing"));

    let mut layers = BTreeMap::new();
    layers.insert(root0, hashes0.clone());
    layers.insert(root2, hashes2.clone());
    let torrent_bytes = encode_bep52_torrent_v2(
        "bundle",
        false,
        piece_len,
        &[
            Bep52FileEntry {
                rel_path: "a/part1.bin".to_owned(),
                byte_len: file0_bytes.len() as u64,
                pieces_root: Some(root0),
            },
            Bep52FileEntry {
                rel_path: "a/empty.txt".to_owned(),
                byte_len: 0,
                pieces_root: None,
            },
            Bep52FileEntry {
                rel_path: "b/part2.bin".to_owned(),
                byte_len: file2_bytes.len() as u64,
                pieces_root: Some(root2),
            },
        ],
        &layers,
    )
    .unwrap_or_else(|e| panic!("encode torrent: {e}"));
    let parsed = parse_bep52_torrent(&torrent_bytes).unwrap_or_else(|e| panic!("parse: {e}"));
    let info_hash_v2 = parsed.btmh_sha256;
    assert_ne!(info_hash_v2, root0);
    assert_ne!(info_hash_v2, root2);

    // Mock peer serves HashRequest (for file 0) and piece-aligned wire indices 0..5.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind peer: {e}"));
    let peer_addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("peer addr: {e}"));
    let f0 = file0_bytes.clone();
    let f2 = file2_bytes.clone();
    let mut padded0 = hashes0.clone();
    padded0.push([0u8; 32]);
    let peer_task = tokio::spawn(async move {
        // 3 connections: file 0 HashRequest, file 0 payload (0..3), file 2 payload (3..5).
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
            if sock.read_exact(&mut hs_buf).await.is_err() {
                return;
            }
            let got = BtHandshake::decode(&hs_buf).unwrap_or_else(|e| panic!("decode hs: {e}"));
            assert_eq!(got.info_hash_v2_trunc, info_hash_v2[..20]);
            let _ = sock
                .write_all(&BtHandshake::new_v2(info_hash_v2, [0xF1u8; 20]).encode())
                .await;
            loop {
                match tokio::time::timeout(Duration::from_secs(3), read_bt_message(&mut sock)).await
                {
                    Ok(Ok(BtMessage::HashRequest {
                        pieces_root,
                        base_layer,
                        index,
                        length,
                        proof_layers,
                    })) => {
                        assert_eq!(pieces_root, root0);
                        let _ = write_bt_message(
                            &mut sock,
                            &BtMessage::Hashes {
                                pieces_root,
                                base_layer,
                                index,
                                length,
                                proof_layers,
                                hashes: padded0.clone(),
                            },
                        )
                        .await;
                    }
                    Ok(Ok(BtMessage::Interested)) => {
                        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
                    }
                    Ok(Ok(BtMessage::Request {
                        index,
                        begin,
                        length,
                    })) => {
                        let block = if index < 3 {
                            let off = index as usize * BEP52_BLOCK_BYTES + begin as usize;
                            f0[off..off + length as usize].to_vec()
                        } else {
                            let off = (index - 3) as usize * BEP52_BLOCK_BYTES + begin as usize;
                            f2[off..off + length as usize].to_vec()
                        };
                        let _ = write_bt_message(
                            &mut sock,
                            &BtMessage::Piece {
                                index,
                                begin,
                                block,
                            },
                        )
                        .await;
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(_)) | Err(_) => break,
                }
            }
        }
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    let specs = vec![
        BtTorrentFileSpec {
            rel_path: "a/part1.bin".to_owned(),
            byte_len: file0_bytes.len() as u64,
            pieces_root: Some(root0),
            // Empty piece_hashes triggers peer-wire HashRequest using info_hash_v2 + root0.
            piece_hashes: Vec::new(),
        },
        BtTorrentFileSpec {
            rel_path: "a/empty.txt".to_owned(),
            byte_len: 0,
            pieces_root: None,
            piece_hashes: Vec::new(),
        },
        BtTorrentFileSpec {
            rel_path: "b/part2.bin".to_owned(),
            byte_len: file2_bytes.len() as u64,
            pieces_root: Some(root2),
            piece_hashes: hashes2,
        },
    ];
    let outcome = BtLeechClient::fetch_torrent_files_to_staging_dir(
        info_hash_v2,
        piece_len,
        &specs,
        &[peer_addr],
        &stage_dir,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("fetch_torrent_files_to_staging_dir: {e}"));
    let _ = peer_task.await;

    assert_eq!(outcome.files.len(), 3);
    assert_eq!(outcome.have_indices_broadcast, vec![0, 1, 2, 3, 4]);
    assert_eq!(fs::read(stage_dir.join("0.part")).ok(), Some(file0_bytes));
    assert_eq!(fs::read(stage_dir.join("1.part")).ok(), Some(Vec::new()));
    assert_eq!(fs::read(stage_dir.join("2.part")).ok(), Some(file2_bytes));
    assert!(!stage_dir.join("a").exists());
    assert!(!stage_dir.join("b").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "blob-iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_bt_public_multi_file_torrent_stages_all_files() {
    use srx_proto::rpc_kind::{CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS};
    use srx_proto::{
        BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind, BlobDigestSet, BlobHints,
        BlobPointerManifest, BlobStageState, BlobWorkerFetchRequest, BlobWorkerProgress,
        FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope, StagedBlobReport,
        StreamSeqTracker, decode_worker_frame, decode_worker_frame_header, encode_worker_frame,
    };
    use std::io::{ErrorKind, Read, Write};
    use std::process::{Command, Stdio};

    let dir = unique_temp_dir("worker-multi-file");
    let cas_dir = dir.join("cas");
    let stage_dir = dir.join("stage");
    fs::create_dir_all(&cas_dir).unwrap_or_else(|e| panic!("mkdir cas: {e}"));
    fs::create_dir_all(&stage_dir).unwrap_or_else(|e| panic!("mkdir stage: {e}"));

    let piece_len = BEP52_BLOCK_BYTES as u32;
    let file0: Vec<u8> = vec![0x41; BEP52_BLOCK_BYTES * 2];
    let file2: Vec<u8> = vec![0x42; BEP52_BLOCK_BYTES];
    let (root0_opt, hashes0) =
        compute_bep52_file_piece_hashes(&file0, piece_len).unwrap_or_else(|e| panic!("h0: {e}"));
    let (root2_opt, hashes2) =
        compute_bep52_file_piece_hashes(&file2, piece_len).unwrap_or_else(|e| panic!("h2: {e}"));
    let root0 = root0_opt.unwrap_or_else(|| panic!("r0"));
    let root2 = root2_opt.unwrap_or_else(|| panic!("r2"));
    let info_hash_v2 = [0x99u8; 32];
    let to_hex = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind peer: {e}"));
    let peer_addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("peer addr: {e}"));
    let f0 = file0.clone();
    let f2 = file2.clone();
    let peer_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
            if sock.read_exact(&mut hs_buf).await.is_err() {
                return;
            }
            let _ = sock
                .write_all(&BtHandshake::new_v2(info_hash_v2, [0xA9u8; 20]).encode())
                .await;
            loop {
                match tokio::time::timeout(Duration::from_secs(3), read_bt_message(&mut sock)).await
                {
                    Ok(Ok(BtMessage::Interested)) => {
                        let _ = write_bt_message(&mut sock, &BtMessage::Unchoke).await;
                    }
                    Ok(Ok(BtMessage::Request {
                        index,
                        begin,
                        length,
                    })) => {
                        let block = if index < 2 {
                            let off = index as usize * BEP52_BLOCK_BYTES + begin as usize;
                            f0[off..off + length as usize].to_vec()
                        } else {
                            let off = (index - 2) as usize * BEP52_BLOCK_BYTES + begin as usize;
                            f2[off..off + length as usize].to_vec()
                        };
                        let _ = write_bt_message(
                            &mut sock,
                            &BtMessage::Piece {
                                index,
                                begin,
                                block,
                            },
                        )
                        .await;
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(_)) | Err(_) => break,
                }
            }
        }
    });

    let total_bytes = (file0.len() + file2.len()) as u64;
    let bin = env!("CARGO_BIN_EXE_srx-blob");
    let mut child = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &stage_dir.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn srx-blob: {e}"));

    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("stdin"));
    let mut stdout = child.stdout.take().unwrap_or_else(|| panic!("stdout"));

    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "bundle".to_owned(),
        private: false,
        total_bytes,
        piece_length: piece_len,
        file_count: 3,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: to_hex(&info_hash_v2),
            iroh_blake3: "bb".repeat(32),
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let peer_hint_json = serde_json::json!({
        "peers": [peer_addr.to_string()],
        "trackers": [],
        "files": [
            {
                "rel_path": "a/f0.bin",
                "byte_len": file0.len(),
                "pieces_root_hex": to_hex(&root0),
                "piece_hashes_hex": hashes0.iter().map(|h| to_hex(h)).collect::<Vec<_>>()
            },
            {
                "rel_path": "a/empty.txt",
                "byte_len": 0
            },
            {
                "rel_path": "b/f2.bin",
                "byte_len": file2.len(),
                "pieces_root_hex": to_hex(&root2),
                "piece_hashes_hex": hashes2.iter().map(|h| to_hex(h)).collect::<Vec<_>>()
            }
        ],
        "seed_after": false,
        "allow_loopback_for_tests": true
    })
    .to_string();
    let w_req = BlobWorkerFetchRequest {
        transfer_id: [0x77u8; 16],
        manifest,
        peer_addr_json: peer_hint_json,
        staging_dir: stage_dir.to_string_lossy().into_owned(),
        rel_path: "bundle".to_owned(),
        fetch_metadata_via_ut_metadata: false,
        max_fetch_bytes: None,
    };
    let body = serde_json::to_vec(&w_req).unwrap_or_else(|e| panic!("enc req: {e}"));
    let env = RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind: CMD_BLOB_WORKER_FETCH,
        ext_bytes: Vec::new(),
        body_bytes: body,
    };
    let wire =
        encode_worker_frame(FrameFlags::empty(), 0, &env).unwrap_or_else(|e| panic!("enc: {e}"));
    stdin
        .write_all(&wire)
        .and_then(|()| stdin.flush())
        .unwrap_or_else(|e| panic!("write stdin: {e}"));
    drop(stdin);

    let mut tracker_seq = StreamSeqTracker::new();
    let mut saw_staged = false;
    let mut final_report: Option<StagedBlobReport> = None;
    loop {
        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0usize;
        let eof = loop {
            match stdout.read(&mut hdr_buf[filled..]) {
                Ok(0) if filled == 0 => break true,
                Ok(0) => panic!("truncated header"),
                Ok(n) => {
                    filled += n;
                    if filled == FRAME_HEADER_LEN {
                        break false;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => panic!("read hdr: {e}"),
            }
        };
        if eof {
            break;
        }
        let hdr = decode_worker_frame_header(&hdr_buf).unwrap_or_else(|e| panic!("hdr: {e}"));
        let mut fbuf = vec![0u8; FRAME_HEADER_LEN + hdr.payload_len as usize];
        fbuf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        stdout
            .read_exact(&mut fbuf[FRAME_HEADER_LEN..])
            .unwrap_or_else(|e| panic!("read body: {e}"));
        let (_h, resp_env) =
            decode_worker_frame(&fbuf, &mut tracker_seq).unwrap_or_else(|e| panic!("dec: {e}"));
        match resp_env.kind {
            CMD_BLOB_WORKER_PROGRESS => {
                let p: BlobWorkerProgress = serde_json::from_slice(&resp_env.body_bytes)
                    .unwrap_or_else(|e| panic!("dec progress: {e}"));
                if p.state == BlobStageState::Staged {
                    saw_staged = true;
                }
            }
            CMD_BLOB_WORKER_FETCH => {
                final_report = Some(
                    serde_json::from_slice(&resp_env.body_bytes)
                        .unwrap_or_else(|e| panic!("dec report: {e}")),
                );
            }
            other => panic!("unexpected kind {other:#06x}"),
        }
    }

    let status = child.wait().unwrap_or_else(|e| panic!("wait child: {e}"));
    let _ = peer_task.await;
    assert!(status.success());
    assert!(saw_staged);
    let report = final_report.unwrap_or_else(|| panic!("missing report"));
    assert_eq!(report.files.len(), 3);
    assert_eq!(fs::read(&report.files[0].staging_slot).ok(), Some(file0));
    assert_eq!(
        fs::read(&report.files[1].staging_slot).ok(),
        Some(Vec::new())
    );
    assert_eq!(fs::read(&report.files[2].staging_slot).ok(), Some(file2));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bep52_seed_server_and_leech_client_multi_file_chunked_proof_round_trip() {
    use std::collections::BTreeMap;

    let dir = unique_temp_dir("seed-server-e2e");
    let src_dir = dir.join("src");
    let stage_dir = dir.join("stage");
    fs::create_dir_all(src_dir.join("a")).unwrap_or_else(|e| panic!("mkdir a: {e}"));
    fs::create_dir_all(src_dir.join("b")).unwrap_or_else(|e| panic!("mkdir b: {e}"));

    let piece_len = BEP52_BLOCK_BYTES as u32;
    let f0_bytes: Vec<u8> = (0..(BEP52_BLOCK_BYTES * 5))
        .map(|i| ((i * 3 + 11) % 251) as u8)
        .collect();
    let f2_bytes: Vec<u8> = (0..(BEP52_BLOCK_BYTES * 2))
        .map(|i| ((i * 5 + 17) % 241) as u8)
        .collect();
    let f0_path = src_dir.join("a/five_pieces.bin");
    let f1_path = src_dir.join("a/empty.txt");
    let f2_path = src_dir.join("b/two_pieces.bin");
    fs::write(&f0_path, &f0_bytes).unwrap_or_else(|e| panic!("write f0: {e}"));
    fs::write(&f1_path, []).unwrap_or_else(|e| panic!("write f1: {e}"));
    fs::write(&f2_path, &f2_bytes).unwrap_or_else(|e| panic!("write f2: {e}"));

    let sf0 = BtSeedFile::from_local_file("a/five_pieces.bin", f0_path, piece_len)
        .unwrap_or_else(|e| panic!("sf0: {e}"));
    let sf1 = BtSeedFile::from_local_file("a/empty.txt", f1_path, piece_len)
        .unwrap_or_else(|e| panic!("sf1: {e}"));
    let sf2 = BtSeedFile::from_local_file("b/two_pieces.bin", f2_path, piece_len)
        .unwrap_or_else(|e| panic!("sf2: {e}"));
    let root0 = sf0.pieces_root.unwrap_or_else(|| panic!("root0 missing"));
    let root2 = sf2.pieces_root.unwrap_or_else(|| panic!("root2 missing"));
    let hashes0 = sf0.piece_hashes.clone();
    let hashes2 = sf2.piece_hashes.clone();

    let mut layers = BTreeMap::new();
    layers.insert(root0, hashes0.clone());
    layers.insert(root2, hashes2.clone());
    let torrent_bytes = encode_bep52_torrent_v2(
        "seed-bundle",
        false,
        piece_len,
        &[
            Bep52FileEntry {
                rel_path: "a/five_pieces.bin".to_owned(),
                byte_len: f0_bytes.len() as u64,
                pieces_root: Some(root0),
            },
            Bep52FileEntry {
                rel_path: "a/empty.txt".to_owned(),
                byte_len: 0,
                pieces_root: None,
            },
            Bep52FileEntry {
                rel_path: "b/two_pieces.bin".to_owned(),
                byte_len: f2_bytes.len() as u64,
                pieces_root: Some(root2),
            },
        ],
        &layers,
    )
    .unwrap_or_else(|e| panic!("encode torrent: {e}"));
    let parsed = parse_bep52_torrent(&torrent_bytes).unwrap_or_else(|e| panic!("parse: {e}"));
    let info_hash_v2 = parsed.btmh_sha256;

    let server = Arc::new(
        BtSeedServer::new(info_hash_v2, piece_len, vec![sf0, sf1, sf2])
            .unwrap_or_else(|e| panic!("BtSeedServer::new: {e}")),
    );
    // Reject bad pieces_root, misaligned index, and bad proof_layers.
    assert!(matches!(
        server.handle_hash_request([0x99u8; 32], 0, 0, 2, 2),
        BtMessage::HashReject { .. }
    ));
    assert!(matches!(
        server.handle_hash_request(root0, 0, 1, 2, 2),
        BtMessage::HashReject { .. }
    ));
    assert!(matches!(
        server.handle_hash_request(root0, 0, 0, 2, 1),
        BtMessage::HashReject { .. }
    ));
    // BEP 52 counts the omitted layer: 5 pieces give 8 leaves, so a chunk of 4 needs
    // proof_layers 2 and the reply carries 2 - (log2(4) - 1) = 1 uncle hash.
    match server.handle_hash_request(root0, 0, 0, 4, 2) {
        BtMessage::Hashes { hashes, .. } => assert_eq!(hashes.len(), 5),
        other => panic!("expected Hashes for proof_layers 2, got {other:?}"),
    }
    assert!(matches!(
        server.handle_hash_request(root0, 0, 0, 4, 1),
        BtMessage::HashReject { .. }
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind seeder: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("seeder addr: {e}"));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let srv_handle = tokio::spawn({
        let s = Arc::clone(&server);
        async move {
            s.serve_listener(listener, BtSeedConfig::default(), rx)
                .await
        }
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };

    // Exercise chunked proof_layers=2 HashRequest directly against real BtSeedServer.
    let layer_out = fetch_bep52_piece_layer_chunked_from_peers(
        info_hash_v2,
        root0,
        f0_bytes.len() as u64,
        piece_len,
        &[addr],
        2,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("chunked layer fetch from seeder: {e}"));
    assert_eq!(layer_out.piece_hashes, hashes0);

    // Fetch entire 3-file torrent with empty piece_hashes on File 0.
    let specs = vec![
        BtTorrentFileSpec {
            rel_path: "a/five_pieces.bin".to_owned(),
            byte_len: f0_bytes.len() as u64,
            pieces_root: Some(root0),
            piece_hashes: Vec::new(),
        },
        BtTorrentFileSpec {
            rel_path: "a/empty.txt".to_owned(),
            byte_len: 0,
            pieces_root: None,
            piece_hashes: Vec::new(),
        },
        BtTorrentFileSpec {
            rel_path: "b/two_pieces.bin".to_owned(),
            byte_len: f2_bytes.len() as u64,
            pieces_root: Some(root2),
            piece_hashes: hashes2,
        },
    ];
    let outcome = BtLeechClient::fetch_torrent_files_to_staging_dir(
        info_hash_v2,
        piece_len,
        &specs,
        &[addr],
        &stage_dir,
        &cfg,
    )
    .await
    .unwrap_or_else(|e| panic!("fetch from seeder: {e}"));

    let _ = tx.send(true);
    let stats = srv_handle
        .await
        .unwrap_or_else(|e| panic!("join seeder: {e}"))
        .unwrap_or_else(|e| panic!("seeder result: {e}"));

    assert_eq!(outcome.files.len(), 3);
    assert_eq!(
        fs::read(stage_dir.join("0.part")).ok(),
        Some(f0_bytes.clone())
    );
    assert_eq!(fs::read(stage_dir.join("1.part")).ok(), Some(Vec::new()));
    assert_eq!(
        fs::read(stage_dir.join("2.part")).ok(),
        Some(f2_bytes.clone())
    );
    assert!(stats.peers_served >= 3);
    assert!(stats.hash_requests_served >= 4);
    assert_eq!(
        stats.bytes_uploaded,
        (f0_bytes.len() + f2_bytes.len()) as u64
    );
    assert_eq!(stats.invalid_requests_choked, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extract_bep52_torrent_hints_parses_bep12_bep19_and_filters_unsafe_urls() {
    use std::collections::BTreeMap;

    let mut doc = BTreeMap::new();
    doc.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"http://t1.example/announce".to_vec()),
    );
    doc.insert(
        b"announce-list".to_vec(),
        BencodeValue::List(vec![
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"http://t1.example/announce".to_vec()),
                BencodeValue::Bytes(b"udp://blocked.example:6969/announce".to_vec()),
                BencodeValue::Bytes(b"file:///etc/passwd".to_vec()),
            ]),
            BencodeValue::List(vec![
                BencodeValue::Bytes(b"http://user:pw@evil.example/announce".to_vec()),
                BencodeValue::Bytes(b"https://t2.example/announce".to_vec()),
            ]),
        ]),
    );
    doc.insert(
        b"url-list".to_vec(),
        BencodeValue::List(vec![
            BencodeValue::Bytes(b"http://insecure-webseed.example/file".to_vec()),
            BencodeValue::Bytes(b"https://cdn1.example/file".to_vec()),
            BencodeValue::Bytes(b"https://cdn1.example/file".to_vec()),
            BencodeValue::Bytes(b"https://cdn2.example/file#frag".to_vec()),
        ]),
    );
    let raw = encode_bencode(&BencodeValue::Dict(doc));
    let hints = extract_bep52_torrent_hints(&raw)
        .unwrap_or_else(|e| panic!("extract_bep52_torrent_hints: {e}"));
    assert_eq!(
        hints.trackers,
        vec![
            "http://t1.example/announce".to_owned(),
            "https://t2.example/announce".to_owned(),
        ]
    );
    assert_eq!(hints.webseeds, vec!["https://cdn1.example/file".to_owned()]);
}

#[cfg(feature = "blob-iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_bt_public_seed_and_fetch_round_trip_with_soft_unload() {
    use srx_proto::rpc_kind::{
        CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS, CMD_BLOB_WORKER_SEED,
        CMD_BLOB_WORKER_SOFT_UNLOAD,
    };
    use srx_proto::{
        BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind, BlobDigestSet, BlobHints,
        BlobPointerManifest, BlobSeedResponse, BlobStageState, BlobWorkerFetchRequest,
        BlobWorkerProgress, BlobWorkerSeedRequest, EXT_TAG_TRACE_CTX, ExtTlvEntry,
        FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope, SoftUnloadRequest,
        StagedBlobReport, StreamSeqTracker, decode_ext_tlv, decode_worker_frame,
        decode_worker_frame_header, encode_ext_tlv, encode_worker_frame,
    };
    use std::io::{ErrorKind, Read, Write};
    use std::process::{Command, Stdio};

    let dir = unique_temp_dir("worker-seed-fetch-e2e");
    let cas_dir = dir.join("cas");
    let seed_stage = dir.join("seed-stage");
    let fetch_stage = dir.join("fetch-stage");
    fs::create_dir_all(&cas_dir).unwrap_or_else(|e| panic!("mkdir cas: {e}"));
    fs::create_dir_all(&seed_stage).unwrap_or_else(|e| panic!("mkdir seed-stage: {e}"));
    fs::create_dir_all(&fetch_stage).unwrap_or_else(|e| panic!("mkdir fetch-stage: {e}"));

    let piece_len = BEP52_BLOCK_BYTES as u32;
    let payload: Vec<u8> = (0..(BEP52_BLOCK_BYTES * 3))
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    let (root_opt, _hashes) =
        compute_bep52_file_piece_hashes(&payload, piece_len).unwrap_or_else(|e| panic!("{e}"));
    let root = root_opt.unwrap_or_else(|| panic!("missing root"));
    let b3_hex = blake3::hash(&payload).to_hex().to_string();
    let cas_file = cas_dir.join(&b3_hex);
    fs::write(&cas_file, &payload).unwrap_or_else(|e| panic!("write cas file: {e}"));

    let to_hex = |b: &[u8]| -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };
    let root_hex = to_hex(&root);
    let trace_val = [0x91u8; 24];
    let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: trace_val.to_vec(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let read_one_frame = |stdout: &mut std::process::ChildStdout,
                          seq: &mut StreamSeqTracker|
     -> Option<RpcEnvelope> {
        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0usize;
        while filled < FRAME_HEADER_LEN {
            match stdout.read(&mut hdr_buf[filled..]) {
                Ok(0) if filled == 0 => return None,
                Ok(0) => panic!("truncated frame header"),
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => panic!("read frame header: {e}"),
            }
        }
        let hdr = decode_worker_frame_header(&hdr_buf).unwrap_or_else(|e| panic!("hdr: {e}"));
        let mut fbuf = vec![0u8; FRAME_HEADER_LEN + hdr.payload_len as usize];
        fbuf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        stdout
            .read_exact(&mut fbuf[FRAME_HEADER_LEN..])
            .unwrap_or_else(|e| panic!("read frame body: {e}"));
        let (_h, env) = decode_worker_frame(&fbuf, seq).unwrap_or_else(|e| panic!("dec: {e}"));
        Some(env)
    };

    let bin = env!("CARGO_BIN_EXE_srx-blob");
    let mut seeder = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &seed_stage.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn seeder: {e}"));
    let mut s_in = seeder.stdin.take().unwrap_or_else(|| panic!("s_in"));
    let mut s_out = seeder.stdout.take().unwrap_or_else(|| panic!("s_out"));
    let mut s_seq = StreamSeqTracker::new();

    let seed_req = BlobWorkerSeedRequest {
        root_digest: root_hex.clone(),
        iroh_blake3: b3_hex.clone(),
        cas_file_path: cas_file.to_string_lossy().into_owned(),
        oneshot: false,
        idle_timeout_s: 30,
        files: Vec::new(),
        torrent_meta_cas_path: None,
    };
    let s_wire = encode_worker_frame(
        FrameFlags::empty(),
        0,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_SEED,
            ext_bytes: ext_bytes.clone(),
            body_bytes: serde_json::to_vec(&seed_req).unwrap_or_else(|e| panic!("enc seed: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("enc seed wire: {e}"));
    s_in.write_all(&s_wire)
        .and_then(|()| s_in.flush())
        .unwrap_or_else(|e| panic!("write seed req: {e}"));

    let s_resp_env =
        read_one_frame(&mut s_out, &mut s_seq).unwrap_or_else(|| panic!("missing seed response"));
    assert_eq!(s_resp_env.kind, CMD_BLOB_WORKER_SEED);
    let s_tlv = decode_ext_tlv(&s_resp_env.ext_bytes, &[EXT_TAG_TRACE_CTX])
        .unwrap_or_else(|e| panic!("s_tlv: {e}"));
    assert!(
        s_tlv
            .iter()
            .any(|e| e.tag == EXT_TAG_TRACE_CTX && e.value == trace_val)
    );
    let s_resp: BlobSeedResponse =
        serde_json::from_slice(&s_resp_env.body_bytes).unwrap_or_else(|e| panic!("dec seed: {e}"));
    let ep_val: serde_json::Value =
        serde_json::from_str(&s_resp.endpoint_addr_json).unwrap_or_else(|e| panic!("ep: {e}"));
    let peer_str = ep_val["peers"][0]
        .as_str()
        .unwrap_or_else(|| panic!("missing seeder peer"))
        .to_owned();

    // Spawn second srx-blob fetcher using bare-magnet HashRequest (empty piece_hashes_hex).
    let mut fetcher = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &fetch_stage.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn fetcher: {e}"));
    let mut f_in = fetcher.stdin.take().unwrap_or_else(|| panic!("f_in"));
    let mut f_out = fetcher.stdout.take().unwrap_or_else(|| panic!("f_out"));
    let mut f_seq = StreamSeqTracker::new();

    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "seed-fetch.bin".to_owned(),
        private: false,
        total_bytes: payload.len() as u64,
        piece_length: piece_len,
        file_count: 1,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: root_hex,
            iroh_blake3: b3_hex,
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let fetch_req = BlobWorkerFetchRequest {
        transfer_id: [0x88u8; 16],
        manifest,
        peer_addr_json: serde_json::json!({
            "peers": [peer_str],
            "trackers": [],
            "piece_hashes_hex": [],
            "seed_after": false,
            "allow_loopback_for_tests": true
        })
        .to_string(),
        staging_dir: fetch_stage.to_string_lossy().into_owned(),
        rel_path: "seed-fetch.bin".to_owned(),
        fetch_metadata_via_ut_metadata: false,
        max_fetch_bytes: None,
    };
    let f_wire = encode_worker_frame(
        FrameFlags::empty(),
        0,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_FETCH,
            ext_bytes: Vec::new(),
            body_bytes: serde_json::to_vec(&fetch_req).unwrap_or_else(|e| panic!("enc f: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("enc f wire: {e}"));
    f_in.write_all(&f_wire)
        .and_then(|()| f_in.flush())
        .unwrap_or_else(|e| panic!("write fetch req: {e}"));
    drop(f_in);

    let mut saw_staged = false;
    let mut final_report: Option<StagedBlobReport> = None;
    while let Some(f_env) = read_one_frame(&mut f_out, &mut f_seq) {
        match f_env.kind {
            CMD_BLOB_WORKER_PROGRESS => {
                let p: BlobWorkerProgress = serde_json::from_slice(&f_env.body_bytes)
                    .unwrap_or_else(|e| panic!("dec progress: {e}"));
                if p.state == BlobStageState::Staged {
                    saw_staged = true;
                }
            }
            CMD_BLOB_WORKER_FETCH => {
                final_report = Some(
                    serde_json::from_slice(&f_env.body_bytes)
                        .unwrap_or_else(|e| panic!("dec report: {e}")),
                );
            }
            other => panic!("unexpected fetcher frame {other:#06x}"),
        }
    }
    let f_status = fetcher
        .wait()
        .unwrap_or_else(|e| panic!("wait fetcher: {e}"));
    assert!(f_status.success());
    assert!(saw_staged);
    let report = final_report.unwrap_or_else(|| panic!("missing fetch report"));
    assert_eq!(fs::read(&report.files[0].staging_slot).ok(), Some(payload));

    // Soft-unload seeder cleanly.
    let u_wire = encode_worker_frame(
        FrameFlags::empty(),
        1,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_SOFT_UNLOAD,
            ext_bytes: ext_bytes.clone(),
            body_bytes: serde_json::to_vec(&SoftUnloadRequest { deadline_ms: 2_000 })
                .unwrap_or_else(|e| panic!("enc unload: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("enc unload wire: {e}"));
    s_in.write_all(&u_wire)
        .and_then(|()| s_in.flush())
        .unwrap_or_else(|e| panic!("write unload: {e}"));
    drop(s_in);

    let stop_env =
        read_one_frame(&mut s_out, &mut s_seq).unwrap_or_else(|| panic!("missing stopped frame"));
    assert_eq!(stop_env.kind, CMD_BLOB_WORKER_PROGRESS);
    let stop_tlv = decode_ext_tlv(&stop_env.ext_bytes, &[EXT_TAG_TRACE_CTX])
        .unwrap_or_else(|e| panic!("stop_tlv: {e}"));
    assert!(
        stop_tlv
            .iter()
            .any(|e| e.tag == EXT_TAG_TRACE_CTX && e.value == trace_val)
    );
    let stop_prog: BlobWorkerProgress =
        serde_json::from_slice(&stop_env.body_bytes).unwrap_or_else(|e| panic!("stop: {e}"));
    assert_eq!(stop_prog.state, BlobStageState::Stopped);
    let s_status = seeder.wait().unwrap_or_else(|e| panic!("wait seeder: {e}"));
    assert!(s_status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bep10_and_bep9_ut_metadata_codec_and_multi_piece_byzantine_rejection() {
    use srx_collab::bt::{
        BT_EXT_BIT_BEP10, UT_METADATA_EXT_ID, UT_METADATA_PIECE_BYTES, UtMetadataMsg,
        decode_ext_handshake, decode_ut_metadata_msg, encode_ext_handshake, encode_ut_metadata_msg,
        fetch_bep52_metadata_from_peers,
    };

    // 1. BEP 10 handshake codec round-trip and bounds checks.
    let ext_raw = encode_ext_handshake(Some(3), Some(20_000));
    let ext_dec = decode_ext_handshake(&ext_raw).unwrap_or_else(|e| panic!("dec ext hs: {e}"));
    assert_eq!(ext_dec.ut_metadata_id, Some(3));
    assert_eq!(ext_dec.metadata_size, Some(20_000));
    assert!(decode_ext_handshake(b"i42e").is_err());
    assert!(decode_ext_handshake(b"d1:md11:ut_metadatai999eee").is_err());
    assert!(decode_ext_handshake(b"d13:metadata_sizei-1ee").is_err());

    // 2. BEP 9 message codec round-trip and malformed input rejection.
    let req_msg = UtMetadataMsg::Request { piece: 1 };
    let req_raw = encode_ut_metadata_msg(&req_msg).unwrap_or_else(|e| panic!("enc req: {e}"));
    assert_eq!(
        decode_ut_metadata_msg(&req_raw).unwrap_or_else(|e| panic!("dec req: {e}")),
        req_msg
    );
    let mut bad_req = req_raw.clone();
    bad_req.push(b'x');
    assert!(decode_ut_metadata_msg(&bad_req).is_err());

    let rej_msg = UtMetadataMsg::Reject { piece: 2 };
    let rej_raw = encode_ut_metadata_msg(&rej_msg).unwrap_or_else(|e| panic!("enc rej: {e}"));
    assert_eq!(
        decode_ut_metadata_msg(&rej_raw).unwrap_or_else(|e| panic!("dec rej: {e}")),
        rej_msg
    );

    let data_bytes = vec![0x42u8; UT_METADATA_PIECE_BYTES];
    let data_msg = UtMetadataMsg::Data {
        piece: 0,
        total_size: UT_METADATA_PIECE_BYTES as u64 + 10,
        data: data_bytes,
    };
    let data_raw = encode_ut_metadata_msg(&data_msg).unwrap_or_else(|e| panic!("enc data: {e}"));
    assert_eq!(
        decode_ut_metadata_msg(&data_raw).unwrap_or_else(|e| panic!("dec data: {e}")),
        data_msg
    );
    assert!(decode_ut_metadata_msg(&data_raw[..data_raw.len() - 1]).is_err());

    // 3. Build a real multi-file BEP 52 torrent whose canonical `info` dict exceeds 16 KiB.
    let dir = unique_temp_dir("ut-metadata-multi");
    let piece_len = srx_proto::MIN_BLOB_PIECE_LENGTH;
    let payload: Vec<u8> = (0..(piece_len as usize))
        .map(|i| ((i * 11 + 5) % 251) as u8)
        .collect();
    let payload_path = dir.join("payload.bin");
    let empty_path = dir.join("empty.bin");
    assert!(fs::write(&payload_path, &payload).is_ok());
    assert!(fs::write(&empty_path, []).is_ok());

    let first_rel = "bundle/000-primary-payload.bin".to_owned();
    let first_sf = BtSeedFile::from_local_file(first_rel.clone(), payload_path, piece_len)
        .unwrap_or_else(|e| panic!("seed first: {e}"));
    let mut entries = vec![Bep52FileEntry {
        rel_path: first_rel,
        byte_len: payload.len() as u64,
        pieces_root: first_sf.pieces_root,
    }];
    let mut seed_files = vec![first_sf];
    for idx in 1..180usize {
        let rel = format!(
            "bundle/metadata-padding-dir-{idx:03}/long-canonical-entry-name-{idx:03}-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bin"
        );
        entries.push(Bep52FileEntry {
            rel_path: rel.clone(),
            byte_len: 0,
            pieces_root: None,
        });
        seed_files.push(BtSeedFile {
            rel_path: rel,
            byte_len: 0,
            pieces_root: None,
            piece_hashes: Vec::new(),
            source_path: empty_path.clone(),
        });
    }

    let raw_torrent = encode_bep52_torrent_v2(
        "bundle",
        false,
        piece_len,
        &entries,
        &std::collections::BTreeMap::new(),
    )
    .unwrap_or_else(|e| panic!("encode torrent: {e}"));
    let raw_info = srx_collab::bencode::extract_bep52_raw_info_dict(&raw_torrent)
        .unwrap_or_else(|e| panic!("extract raw info: {e}"));
    assert!(
        raw_info.len() > UT_METADATA_PIECE_BYTES,
        "expected multi-piece info dict (>16 KiB), got {}",
        raw_info.len()
    );
    let parsed_ref = srx_collab::bencode::parse_bep52_info_dict(&raw_info)
        .unwrap_or_else(|e| panic!("parse info dict: {e}"));
    let info_hash_v2 = parsed_ref.btmh_sha256;

    // 4. Verify handle_ut_metadata_request Reject on unset server and out-of-range piece.
    let base_server = BtSeedServer::new(info_hash_v2, piece_len, seed_files)
        .unwrap_or_else(|e| panic!("BtSeedServer::new: {e}"));
    assert_eq!(
        base_server.handle_ut_metadata_request(0),
        UtMetadataMsg::Reject { piece: 0 }
    );
    let seed_server = Arc::new(
        base_server
            .with_raw_info_dict(raw_info.clone())
            .unwrap_or_else(|e| panic!("with_raw_info_dict: {e}")),
    );
    assert_eq!(
        seed_server.handle_ut_metadata_request(99),
        UtMetadataMsg::Reject { piece: 99 }
    );

    // 5. Spawn Byzantine peer serving corrupted metadata + honest BtSeedServer.
    let bad_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind bad peer: {e}"));
    let bad_addr = bad_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("bad addr: {e}"));
    let poisoned_len = raw_info.len();
    let bad_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = bad_listener.accept().await else {
            return;
        };
        let mut hs = [0u8; 68];
        if stream.read_exact(&mut hs).await.is_err() {
            return;
        }
        let reply = BtHandshake::new_v2(info_hash_v2, *b"-EVIL01-000000000000");
        assert_eq!(reply.reserved[5] & BT_EXT_BIT_BEP10, BT_EXT_BIT_BEP10);
        if stream.write_all(&reply.encode()).await.is_err() {
            return;
        }
        let ext_hs = BtMessage::Extended {
            ext_id: 0,
            payload: encode_ext_handshake(Some(UT_METADATA_EXT_ID), Some(poisoned_len as u64)),
        };
        if write_bt_message(&mut stream, &ext_hs).await.is_err() {
            return;
        }
        let mut peer_ut = UT_METADATA_EXT_ID;
        for _ in 0..8 {
            let Ok(msg) = read_bt_message(&mut stream).await else {
                break;
            };
            match msg {
                BtMessage::Extended { ext_id: 0, payload } => {
                    if let Ok(h) = decode_ext_handshake(&payload)
                        && let Some(id) = h.ut_metadata_id
                    {
                        peer_ut = id;
                    }
                }
                BtMessage::Extended { payload, .. } => {
                    if let Ok(UtMetadataMsg::Request { piece }) = decode_ut_metadata_msg(&payload) {
                        let start = piece as usize * UT_METADATA_PIECE_BYTES;
                        let len = (poisoned_len - start).min(UT_METADATA_PIECE_BYTES);
                        let bad_data = vec![0xFFu8; len];
                        let Ok(p) = encode_ut_metadata_msg(&UtMetadataMsg::Data {
                            piece,
                            total_size: poisoned_len as u64,
                            data: bad_data,
                        }) else {
                            break;
                        };
                        let _ = write_bt_message(
                            &mut stream,
                            &BtMessage::Extended {
                                ext_id: peer_ut,
                                payload: p,
                            },
                        )
                        .await;
                    }
                }
                _ => {}
            }
        }
    });

    let good_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind good peer: {e}"));
    let good_addr = good_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("good addr: {e}"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let good_task = tokio::spawn({
        let s = Arc::clone(&seed_server);
        async move {
            s.serve_listener(
                good_listener,
                BtSeedConfig {
                    max_peers: 1,
                    ..BtSeedConfig::default()
                },
                shutdown_rx,
            )
            .await
        }
    });

    let cfg = BtSessionConfig {
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    let outcome = fetch_bep52_metadata_from_peers(info_hash_v2, &[bad_addr, good_addr], &cfg)
        .await
        .unwrap_or_else(|e| panic!("fetch_bep52_metadata_from_peers: {e}"));
    let _ = shutdown_tx.send(true);
    let _ = bad_task.await;
    let seed_stats = good_task
        .await
        .unwrap_or_else(|e| panic!("join good: {e}"))
        .unwrap_or_else(|e| panic!("seed stats: {e}"));

    assert_eq!(outcome.byzantine_metadata_drops, 1);
    assert_eq!(outcome.raw_info, raw_info);
    assert_eq!(outcome.parsed.btmh_sha256, info_hash_v2);
    assert_eq!(outcome.parsed.files.len(), 180);
    assert!(seed_stats.metadata_pieces_served >= 2);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bep15_udp_tracker_codec_ssrf_and_live_announce_round_trip() {
    use srx_collab::bt::{
        BEP15_PROTOCOL_ID, announce_tracker_checked, decode_udp_announce_response,
        decode_udp_connect_response, encode_udp_announce_request, encode_udp_connect_request,
    };

    // 1. Connect codec round-trip and error/tamper rejection.
    let creq = encode_udp_connect_request(0x1122_3344);
    assert_eq!(&creq[0..8], &BEP15_PROTOCOL_ID.to_be_bytes());
    assert_eq!(&creq[8..12], &0u32.to_be_bytes());
    assert_eq!(&creq[12..16], &0x1122_3344u32.to_be_bytes());

    let mut cresp = [0u8; 16];
    cresp[0..4].copy_from_slice(&0u32.to_be_bytes());
    cresp[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
    cresp[8..16].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_be_bytes());
    assert_eq!(
        decode_udp_connect_response(&cresp, 0x1122_3344).unwrap_or_else(|e| panic!("cresp: {e}")),
        0xDEAD_BEEF_CAFE_BABE
    );
    assert!(decode_udp_connect_response(&cresp, 0x9999_9999).is_err());
    assert!(decode_udp_connect_response(&cresp[..7], 0x1122_3344).is_err());

    let mut cerr = Vec::new();
    cerr.extend_from_slice(&3u32.to_be_bytes());
    cerr.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    cerr.extend_from_slice(b"bad\x07host");
    let err_msg = decode_udp_connect_response(&cerr, 0x1122_3344)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err_msg.contains("badhost"));

    // 2. Announce codec round-trip (IPv4 + IPv6) and stride/tx_id guards.
    let info_hash = [0xABu8; 32];
    let mut trunc = [0u8; 20];
    trunc.copy_from_slice(&info_hash[..20]);
    let areq = encode_udp_announce_request(
        0xDEAD_BEEF_CAFE_BABE,
        0x5566_7788,
        trunc,
        *b"-SRX001-000000000000",
        8192,
        6881,
        0xCAFE,
    );
    assert_eq!(areq.len(), 98);
    assert_eq!(&areq[8..12], &1u32.to_be_bytes());

    let mut aresp_v4 = vec![0u8; 20];
    aresp_v4[0..4].copy_from_slice(&1u32.to_be_bytes());
    aresp_v4[4..8].copy_from_slice(&0x5566_7788u32.to_be_bytes());
    aresp_v4.extend_from_slice(&[198, 51, 100, 7, 0x1A, 0xE1]);
    let v4_peers = decode_udp_announce_response(&aresp_v4, 0x5566_7788, false)
        .unwrap_or_else(|e| panic!("aresp v4: {e}"));
    assert_eq!(
        v4_peers,
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            6881
        )]
    );
    assert!(decode_udp_announce_response(&aresp_v4, 0x1234, false).is_err());
    aresp_v4.push(0x01);
    assert!(decode_udp_announce_response(&aresp_v4, 0x5566_7788, false).is_err());

    let mut aresp_v6 = vec![0u8; 20];
    aresp_v6[0..4].copy_from_slice(&1u32.to_be_bytes());
    aresp_v6[4..8].copy_from_slice(&0x5566_7788u32.to_be_bytes());
    aresp_v6.extend_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets());
    aresp_v6.extend_from_slice(&6882u16.to_be_bytes());
    let v6_peers = decode_udp_announce_response(&aresp_v6, 0x5566_7788, true)
        .unwrap_or_else(|e| panic!("aresp v6: {e}"));
    assert_eq!(
        v6_peers,
        vec![SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            6882
        )]
    );

    // 3. Fail-closed guards.
    let bad_private = BtSessionConfig {
        private: true,
        udp_trackers_enabled: true,
        ..BtSessionConfig::default()
    };
    assert!(bad_private.validate().is_err());

    let disabled = BtSessionConfig {
        private: false,
        udp_trackers_enabled: false,
        ..BtSessionConfig::default()
    };
    assert!(
        validate_and_resolve_tracker("udp://93.184.216.34:6969/announce", &disabled)
            .await
            .is_err()
    );

    let airgap = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::AirgapLocal,
        udp_trackers_enabled: true,
        ..BtSessionConfig::default()
    };
    assert!(
        validate_and_resolve_tracker("udp://93.184.216.34:6969/announce", &airgap)
            .await
            .is_err()
    );

    let enabled_internet = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        udp_trackers_enabled: true,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    assert!(
        validate_and_resolve_tracker("udp://tracker.example/announce", &enabled_internet)
            .await
            .is_err()
    );
    assert!(
        validate_and_resolve_tracker("udp://user:pass@127.0.0.1:6969/announce", &enabled_internet)
            .await
            .is_err()
    );

    // 4. Live mock BEP 15 UDP tracker filtering SSRF + zero-port peers and redacting passkey.
    let tracker_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind udp tracker: {e}"));
    let tracker_addr = tracker_sock
        .local_addr()
        .unwrap_or_else(|e| panic!("tracker addr: {e}"));
    let expected_trunc = trunc;
    let tracker_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let (n, src) = tracker_sock
            .recv_from(&mut buf)
            .await
            .unwrap_or_else(|e| panic!("recv connect: {e}"));
        assert_eq!(n, 16);
        assert_eq!(&buf[0..8], &BEP15_PROTOCOL_ID.to_be_bytes());
        assert_eq!(&buf[8..12], &0u32.to_be_bytes());
        let tx1 = &buf[12..16].to_vec();
        let mut cresp = [0u8; 16];
        cresp[0..4].copy_from_slice(&0u32.to_be_bytes());
        cresp[4..8].copy_from_slice(tx1);
        cresp[8..16].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        tracker_sock
            .send_to(&cresp, src)
            .await
            .unwrap_or_else(|e| panic!("send connect resp: {e}"));

        let (n2, src2) = tracker_sock
            .recv_from(&mut buf)
            .await
            .unwrap_or_else(|e| panic!("recv announce: {e}"));
        assert_eq!(n2, 98);
        assert_eq!(&buf[0..8], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&buf[8..12], &1u32.to_be_bytes());
        assert_eq!(&buf[16..36], &expected_trunc);
        let mut aresp = vec![0u8; 20];
        aresp[0..4].copy_from_slice(&1u32.to_be_bytes());
        aresp[4..8].copy_from_slice(&buf[12..16]);
        aresp[8..12].copy_from_slice(&60u32.to_be_bytes());
        // Valid loopback peer (test override enabled) + 2 SSRF peers + 1 zero-port peer.
        aresp.extend_from_slice(&[127, 0, 0, 1]);
        aresp.extend_from_slice(&42001u16.to_be_bytes());
        aresp.extend_from_slice(&[169, 254, 169, 254]);
        aresp.extend_from_slice(&6881u16.to_be_bytes());
        aresp.extend_from_slice(&[10, 0, 0, 1]);
        aresp.extend_from_slice(&6881u16.to_be_bytes());
        aresp.extend_from_slice(&[127, 0, 0, 1]);
        aresp.extend_from_slice(&0u16.to_be_bytes());
        tracker_sock
            .send_to(&aresp, src2)
            .await
            .unwrap_or_else(|e| panic!("send announce resp: {e}"));
    });

    let url = format!("udp://{tracker_addr}/announce?passkey=secret");
    let outcome = announce_tracker_checked(
        &url,
        info_hash,
        *b"-SRX001-000000000000",
        6881,
        16_384,
        &enabled_internet,
    )
    .await
    .unwrap_or_else(|e| panic!("announce_tracker_checked udp: {e}"));
    tracker_task
        .await
        .unwrap_or_else(|e| panic!("tracker task: {e}"));

    assert_eq!(
        outcome.sanitized_url,
        format!("udp://{tracker_addr}/announce")
    );
    assert!(!outcome.sanitized_url.contains("passkey"));
    assert_eq!(
        outcome.peers,
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            42001
        )]
    );
    assert_eq!(outcome.ssrf_peers_blocked, 3);
}

#[tokio::test]
async fn bep52_fast_resume_verifies_merkle_rejects_tampered_piece_and_cleans_checkpoint() {
    use srx_collab::bt::{
        BtFastResumeCheckpoint, BtResumeOptions, FAST_RESUME_SCHEMA_VERSION,
        load_fast_resume_checkpoint, save_fast_resume_checkpoint,
    };

    let dir = unique_temp_dir("fast-resume-merkle");
    let piece_len = srx_proto::MIN_BLOB_PIECE_LENGTH as usize;
    let (payload, piece_hashes, root) = build_test_payload(piece_len, 4);
    let slot_path = dir.join("0.part");
    let cp_path = dir.join("resume.json");

    // Pre-populate pieces 0 (valid), 1 (tampered!), and 2 (valid), leaving piece 3 empty.
    let mut staged = vec![0u8; payload.len()];
    staged[..piece_len * 3].copy_from_slice(&payload[..piece_len * 3]);
    staged[piece_len + 17] ^= 0xAA;
    assert!(fs::write(&slot_path, &staged).is_ok());

    let hex_lower_bytes = |b: &[u8; 32]| -> String {
        let mut s = String::with_capacity(64);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };

    let cp = BtFastResumeCheckpoint {
        schema_version: FAST_RESUME_SCHEMA_VERSION,
        info_hash_v2_hex: hex_lower_bytes(&root),
        pieces_root_hex: hex_lower_bytes(&root),
        file_idx: 0,
        total_bytes: payload.len() as u64,
        piece_length: piece_len as u32,
        completed_pieces: vec![0, 1, 2],
    };
    save_fast_resume_checkpoint(&cp_path, &cp).unwrap_or_else(|e| panic!("save cp: {e}"));

    // Reject wrong schema_version, unknown fields, and symlinks.
    let bad_schema = dir.join("bad-schema.json");
    assert!(
        fs::write(
            &bad_schema,
            r#"{"schema_version":99,"info_hash_v2_hex":"aa","pieces_root_hex":"aa","file_idx":0,"total_bytes":16,"piece_length":16384,"completed_pieces":[]}"#
        )
        .is_ok()
    );
    assert!(load_fast_resume_checkpoint(&bad_schema).is_err());

    let bad_field = dir.join("bad-field.json");
    assert!(
        fs::write(
            &bad_field,
            r#"{"schema_version":1,"info_hash_v2_hex":"aa","pieces_root_hex":"aa","file_idx":0,"total_bytes":16,"piece_length":16384,"completed_pieces":[],"extra":true}"#
        )
        .is_ok()
    );
    assert!(load_fast_resume_checkpoint(&bad_field).is_err());

    #[cfg(unix)]
    {
        let sym = dir.join("sym-resume.json");
        assert!(std::os::unix::fs::symlink(&cp_path, &sym).is_ok());
        assert!(load_fast_resume_checkpoint(&sym).is_err());
    }

    // Spawn honest peer recording every requested piece index.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind peer: {e}"));
    let peer_addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("peer addr: {e}"));
    let requested = Arc::new(Mutex::new(Vec::<u32>::new()));
    let req_clone = Arc::clone(&requested);
    let payload_clone = payload.clone();
    let peer_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if stream.read_exact(&mut hs).await.is_err() {
            return;
        }
        let reply = BtHandshake::new_v2(root, *b"-PEER01-000000000000");
        if stream.write_all(&reply.encode()).await.is_err() {
            return;
        }
        while let Ok(msg) = read_bt_message(&mut stream).await {
            match msg {
                BtMessage::Interested => {
                    let _ = write_bt_message(&mut stream, &BtMessage::Unchoke).await;
                }
                BtMessage::Request {
                    index,
                    begin,
                    length,
                } => {
                    if let Ok(mut g) = req_clone.lock() {
                        g.push(index);
                    }
                    let off = index as usize * piece_len + begin as usize;
                    let block = payload_clone[off..off + length as usize].to_vec();
                    let _ = write_bt_message(
                        &mut stream,
                        &BtMessage::Piece {
                            index,
                            begin,
                            block,
                        },
                    )
                    .await;
                }
                _ => {}
            }
        }
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        ..BtSessionConfig::default()
    };
    let outcome = BtLeechClient::fetch_file_to_staging_slot_resumable(
        root,
        &piece_hashes,
        payload.len() as u64,
        piece_len as u32,
        &[peer_addr],
        &slot_path,
        &cfg,
        BtResumeOptions {
            file_idx: 0,
            checkpoint_path: &cp_path,
            cancel: None,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("resumable fetch: {e}"));
    let _ = peer_task.await;

    assert_eq!(outcome.pieces_resumed, 2);
    assert_eq!(outcome.bytes_resumed, (piece_len * 2) as u64);
    assert_eq!(outcome.bytes_downloaded, (piece_len * 2) as u64);
    assert_eq!(outcome.total_bytes_staged(), payload.len() as u64);
    let seen = requested.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(
        seen,
        vec![1, 3],
        "peer should only be asked for tampered/missing pieces"
    );
    assert_eq!(fs::read(&slot_path).ok(), Some(payload));
    assert!(
        !cp_path.exists(),
        "checkpoint must be removed on completion"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_bt_public_soft_unload_flushes_checkpoint_and_second_worker_resumes() {
    use srx_collab::bt::load_fast_resume_checkpoint;
    use srx_proto::rpc_kind::{
        CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS, CMD_BLOB_WORKER_SOFT_UNLOAD,
    };
    use srx_proto::{
        BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind, BlobDigestSet, BlobHints,
        BlobPointerManifest, BlobStageState, BlobWorkerFetchRequest, BlobWorkerProgress,
        EXT_TAG_TRACE_CTX, ExtTlvEntry, FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope,
        SoftUnloadRequest, StagedBlobReport, StreamSeqTracker, decode_ext_tlv, decode_worker_frame,
        decode_worker_frame_header, encode_ext_tlv, encode_worker_frame,
    };
    use std::io::{ErrorKind, Read, Write};
    use std::process::{Command, Stdio};

    let hex_lower_bytes = |b: &[u8; 32]| -> String {
        let mut s = String::with_capacity(64);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    };
    let read_one_frame = |stdout: &mut std::process::ChildStdout,
                          seq: &mut StreamSeqTracker|
     -> Option<RpcEnvelope> {
        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0usize;
        while filled < FRAME_HEADER_LEN {
            match stdout.read(&mut hdr_buf[filled..]) {
                Ok(0) if filled == 0 => return None,
                Ok(0) => panic!("truncated frame header"),
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => panic!("read frame header: {e}"),
            }
        }
        let hdr = decode_worker_frame_header(&hdr_buf).unwrap_or_else(|e| panic!("hdr: {e}"));
        let mut fbuf = vec![0u8; FRAME_HEADER_LEN + hdr.payload_len as usize];
        fbuf[..FRAME_HEADER_LEN].copy_from_slice(&hdr_buf);
        stdout
            .read_exact(&mut fbuf[FRAME_HEADER_LEN..])
            .unwrap_or_else(|e| panic!("read frame body: {e}"));
        let (_h, env) =
            decode_worker_frame(&fbuf, seq).unwrap_or_else(|e| panic!("dec frame: {e}"));
        Some(env)
    };

    let dir = unique_temp_dir("worker-soft-unload-resume");
    let stage_dir = dir.join("stage");
    let cas_dir = dir.join("cas");
    assert!(fs::create_dir_all(&stage_dir).is_ok());
    assert!(fs::create_dir_all(&cas_dir).is_ok());
    let cp_path = stage_dir.join("resume.json");

    let piece_len = srx_proto::MIN_BLOB_PIECE_LENGTH as usize;
    let (payload, piece_hashes, root) = build_test_payload(piece_len, 4);
    let root_hex = hex_lower_bytes(&root);
    let piece_hexes: Vec<String> = piece_hashes.iter().map(hex_lower_bytes).collect();
    let trace_val = vec![0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4];
    let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: trace_val.clone(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    // Peer A serves pieces 0 and 1, signals notified, then stalls before piece 2.
    let listener_a = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind A: {e}"));
    let addr_a = listener_a
        .local_addr()
        .unwrap_or_else(|e| panic!("addr A: {e}"));
    let served_two = Arc::new(tokio::sync::Notify::new());
    let served_two_sig = Arc::clone(&served_two);
    let payload_a = payload.clone();
    let task_a = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener_a.accept().await else {
            return;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if stream.read_exact(&mut hs).await.is_err() {
            return;
        }
        let reply = BtHandshake::new_v2(root, *b"-PEERA1-000000000000");
        if stream.write_all(&reply.encode()).await.is_err() {
            return;
        }
        let mut sent_have_1 = false;
        while let Ok(msg) = read_bt_message(&mut stream).await {
            match msg {
                BtMessage::Interested => {
                    let _ = write_bt_message(&mut stream, &BtMessage::Unchoke).await;
                }
                BtMessage::Have { piece_index: 1 } => {
                    sent_have_1 = true;
                    served_two_sig.notify_one();
                }
                BtMessage::Request {
                    index,
                    begin,
                    length,
                } if index < 2 => {
                    let off = index as usize * piece_len + begin as usize;
                    let block = payload_a[off..off + length as usize].to_vec();
                    let _ = write_bt_message(
                        &mut stream,
                        &BtMessage::Piece {
                            index,
                            begin,
                            block,
                        },
                    )
                    .await;
                }
                BtMessage::Request { .. } => {
                    if !sent_have_1 {
                        served_two_sig.notify_one();
                    }
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    break;
                }
                _ => {}
            }
        }
    });

    let bin = env!("CARGO_BIN_EXE_srx-blob");
    let mut w1 = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &stage_dir.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn w1: {e}"));
    let mut w1_in = w1.stdin.take().unwrap_or_else(|| panic!("w1_in"));
    let mut w1_out = w1.stdout.take().unwrap_or_else(|| panic!("w1_out"));
    let mut w1_seq = StreamSeqTracker::new();

    let manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "resume.bin".to_owned(),
        private: false,
        total_bytes: payload.len() as u64,
        piece_length: piece_len as u32,
        file_count: 1,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: root_hex.clone(),
            iroh_blake3: root_hex,
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };
    let req1 = BlobWorkerFetchRequest {
        transfer_id: [0xA1u8; 16],
        manifest: manifest.clone(),
        peer_addr_json: serde_json::json!({
            "peers": [addr_a.to_string()],
            "trackers": [],
            "piece_hashes_hex": piece_hexes,
            "seed_after": false,
            "allow_loopback_for_tests": true,
            "resume_checkpoint_path": cp_path.to_string_lossy()
        })
        .to_string(),
        staging_dir: stage_dir.to_string_lossy().into_owned(),
        rel_path: "resume.bin".to_owned(),
        fetch_metadata_via_ut_metadata: false,
        max_fetch_bytes: None,
    };
    let wire1 = encode_worker_frame(
        FrameFlags::empty(),
        0,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_FETCH,
            ext_bytes: ext_bytes.clone(),
            body_bytes: serde_json::to_vec(&req1).unwrap_or_else(|e| panic!("enc req1: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("wire1: {e}"));
    w1_in
        .write_all(&wire1)
        .and_then(|()| w1_in.flush())
        .unwrap_or_else(|e| panic!("write w1: {e}"));

    tokio::time::timeout(Duration::from_secs(5), served_two.notified())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for peer A pieces 0..=1"));

    let t0 = std::time::Instant::now();
    let unload_wire = encode_worker_frame(
        FrameFlags::empty(),
        1,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_SOFT_UNLOAD,
            ext_bytes: ext_bytes.clone(),
            body_bytes: serde_json::to_vec(&SoftUnloadRequest { deadline_ms: 2_000 })
                .unwrap_or_else(|e| panic!("enc unload: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("unload wire: {e}"));
    w1_in
        .write_all(&unload_wire)
        .and_then(|()| w1_in.flush())
        .unwrap_or_else(|e| panic!("write unload: {e}"));
    drop(w1_in);

    let stop_env = read_one_frame(&mut w1_out, &mut w1_seq)
        .unwrap_or_else(|| panic!("missing Stopped frame from w1"));
    assert_eq!(stop_env.kind, CMD_BLOB_WORKER_PROGRESS);
    let stop_tlv = decode_ext_tlv(&stop_env.ext_bytes, &[EXT_TAG_TRACE_CTX])
        .unwrap_or_else(|e| panic!("stop_tlv: {e}"));
    assert!(
        stop_tlv
            .iter()
            .any(|e| e.tag == EXT_TAG_TRACE_CTX && e.value == trace_val)
    );
    let stop_prog: BlobWorkerProgress =
        serde_json::from_slice(&stop_env.body_bytes).unwrap_or_else(|e| panic!("dec stop: {e}"));
    assert_eq!(stop_prog.state, BlobStageState::Stopped);
    assert_eq!(stop_prog.bytes_done, (piece_len * 2) as u64);
    let w1_status = w1.wait().unwrap_or_else(|e| panic!("wait w1: {e}"));
    assert!(w1_status.success());
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "soft_unload exceeded 2s budget: {:?}",
        t0.elapsed()
    );
    task_a.abort();

    let saved = load_fast_resume_checkpoint(&cp_path)
        .unwrap_or_else(|e| panic!("load cp: {e}"))
        .unwrap_or_else(|| panic!("expected saved checkpoint"));
    assert_eq!(saved.completed_pieces, vec![0, 1]);

    // Spawn Peer B recording requested piece indices and resume with second srx-blob worker.
    let listener_b = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind B: {e}"));
    let addr_b = listener_b
        .local_addr()
        .unwrap_or_else(|e| panic!("addr B: {e}"));
    let req_b = Arc::new(Mutex::new(Vec::<u32>::new()));
    let req_b_clone = Arc::clone(&req_b);
    let payload_b = payload.clone();
    let task_b = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener_b.accept().await else {
            return;
        };
        let mut hs = [0u8; BT_HANDSHAKE_LEN];
        if stream.read_exact(&mut hs).await.is_err() {
            return;
        }
        let reply = BtHandshake::new_v2(root, *b"-PEERB1-000000000000");
        if stream.write_all(&reply.encode()).await.is_err() {
            return;
        }
        while let Ok(msg) = read_bt_message(&mut stream).await {
            match msg {
                BtMessage::Interested => {
                    let _ = write_bt_message(&mut stream, &BtMessage::Unchoke).await;
                }
                BtMessage::Request {
                    index,
                    begin,
                    length,
                } => {
                    if let Ok(mut g) = req_b_clone.lock() {
                        g.push(index);
                    }
                    let off = index as usize * piece_len + begin as usize;
                    let block = payload_b[off..off + length as usize].to_vec();
                    let _ = write_bt_message(
                        &mut stream,
                        &BtMessage::Piece {
                            index,
                            begin,
                            block,
                        },
                    )
                    .await;
                }
                _ => {}
            }
        }
    });

    let mut w2 = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &stage_dir.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn w2: {e}"));
    let mut w2_in = w2.stdin.take().unwrap_or_else(|| panic!("w2_in"));
    let mut w2_out = w2.stdout.take().unwrap_or_else(|| panic!("w2_out"));
    let mut w2_seq = StreamSeqTracker::new();

    let req2 = BlobWorkerFetchRequest {
        transfer_id: [0xA2u8; 16],
        manifest,
        peer_addr_json: serde_json::json!({
            "peers": [addr_b.to_string()],
            "trackers": [],
            "piece_hashes_hex": piece_hexes,
            "seed_after": false,
            "allow_loopback_for_tests": true,
            "resume_checkpoint_path": cp_path.to_string_lossy()
        })
        .to_string(),
        staging_dir: stage_dir.to_string_lossy().into_owned(),
        rel_path: "resume.bin".to_owned(),
        fetch_metadata_via_ut_metadata: false,
        max_fetch_bytes: None,
    };
    let wire2 = encode_worker_frame(
        FrameFlags::empty(),
        0,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_FETCH,
            ext_bytes,
            body_bytes: serde_json::to_vec(&req2).unwrap_or_else(|e| panic!("enc req2: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("wire2: {e}"));
    w2_in
        .write_all(&wire2)
        .and_then(|()| w2_in.flush())
        .unwrap_or_else(|e| panic!("write w2: {e}"));
    drop(w2_in);

    let mut report: Option<StagedBlobReport> = None;
    while let Some(env) = read_one_frame(&mut w2_out, &mut w2_seq) {
        if env.kind == CMD_BLOB_WORKER_FETCH {
            report = Some(
                serde_json::from_slice(&env.body_bytes)
                    .unwrap_or_else(|e| panic!("dec report2: {e}")),
            );
        }
    }
    let w2_status = w2.wait().unwrap_or_else(|e| panic!("wait w2: {e}"));
    assert!(w2_status.success());
    let _ = task_b.await;

    let rep = report.unwrap_or_else(|| panic!("missing report2"));
    assert_eq!(rep.files[0].byte_len, payload.len() as u64);
    assert_eq!(fs::read(&rep.files[0].staging_slot).ok(), Some(payload));
    let seen_b = req_b.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(
        seen_b,
        vec![2, 3],
        "resumed worker must only fetch pieces 2 and 3"
    );
    assert!(
        !cp_path.exists(),
        "checkpoint must be removed after completion"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bep52_multi_file_fast_resume_skips_completed_and_rejects_tampered_file() {
    use srx_collab::bt::{BtMultiFileResumeOptions, load_fast_resume_checkpoint};

    let dir = unique_temp_dir("multi-file-fast-resume");
    let stage_dir = dir.join("stage");
    let cp_dir = dir.join("checkpoints");
    let seed_dir = dir.join("seed");
    assert!(fs::create_dir_all(&stage_dir).is_ok());
    assert!(fs::create_dir_all(&cp_dir).is_ok());
    assert!(fs::create_dir_all(&seed_dir).is_ok());

    let piece_len = srx_proto::MIN_BLOB_PIECE_LENGTH as usize;
    let (alpha_bytes, alpha_hashes, alpha_root) = build_test_payload(piece_len, 2);
    let mut beta_bytes = vec![0u8; piece_len * 2];
    for (i, b) in beta_bytes.iter_mut().enumerate() {
        *b = ((i * 53 + 7) & 0xFF) as u8;
    }
    let beta_leaves = bep52_piece_leaves(beta_bytes.len() as u64, piece_len as u32);
    let beta_hashes: Vec<[u8; 32]> = beta_bytes
        .chunks(piece_len)
        .map(|piece| compute_bep52_piece_hash(piece, beta_leaves))
        .collect();
    let beta_root =
        compute_bep52_merkle_root_from_pieces(&beta_hashes, &bep52_piece_pad(piece_len as u32));

    let alpha_path = seed_dir.join("alpha.bin");
    let beta_path = seed_dir.join("beta.bin");
    assert!(fs::write(&alpha_path, &alpha_bytes).is_ok());
    assert!(fs::write(&beta_path, &beta_bytes).is_ok());

    let entries = vec![
        Bep52FileEntry {
            rel_path: "alpha.bin".to_owned(),
            byte_len: alpha_bytes.len() as u64,
            pieces_root: Some(alpha_root),
        },
        Bep52FileEntry {
            rel_path: "beta.bin".to_owned(),
            byte_len: beta_bytes.len() as u64,
            pieces_root: Some(beta_root),
        },
    ];
    let mut piece_layers = std::collections::BTreeMap::new();
    piece_layers.insert(alpha_root, alpha_hashes.clone());
    piece_layers.insert(beta_root, beta_hashes.clone());
    let torrent =
        encode_bep52_torrent_v2("bundle", false, piece_len as u32, &entries, &piece_layers)
            .unwrap_or_else(|e| panic!("encode torrent: {e}"));
    let parsed = parse_bep52_torrent(&torrent).unwrap_or_else(|e| panic!("parse torrent: {e}"));
    let info_hash_v2 = parsed.btmh_sha256;

    // Peer A serves wire pieces 0, 1 (File 0) and 2 (File 1 piece 0), then drops on piece 3.
    let listener_a = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind A: {e}"));
    let addr_a = listener_a
        .local_addr()
        .unwrap_or_else(|e| panic!("addr A: {e}"));
    let alpha_a = alpha_bytes.clone();
    let beta_a = beta_bytes.clone();
    let task_a = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener_a.accept().await else {
                break;
            };
            let mut hs = [0u8; BT_HANDSHAKE_LEN];
            if stream.read_exact(&mut hs).await.is_err() {
                continue;
            }
            let reply = BtHandshake::new_v2(info_hash_v2, *b"-MPEERA-000000000000");
            if stream.write_all(&reply.encode()).await.is_err() {
                continue;
            }
            while let Ok(msg) = read_bt_message(&mut stream).await {
                match msg {
                    BtMessage::Interested => {
                        let _ = write_bt_message(&mut stream, &BtMessage::Unchoke).await;
                    }
                    BtMessage::Request {
                        index,
                        begin,
                        length,
                    } => {
                        if index >= 3 {
                            let _ = stream.shutdown().await;
                            return;
                        }
                        let block = if index < 2 {
                            let off = index as usize * piece_len + begin as usize;
                            alpha_a[off..off + length as usize].to_vec()
                        } else {
                            let off = (index - 2) as usize * piece_len + begin as usize;
                            beta_a[off..off + length as usize].to_vec()
                        };
                        let _ = write_bt_message(
                            &mut stream,
                            &BtMessage::Piece {
                                index,
                                begin,
                                block,
                            },
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        }
    });

    let cfg = BtSessionConfig {
        private: false,
        ssrf_policy: SsrfPolicy::InternetRelay,
        allow_loopback_for_tests: true,
        io_timeout: Duration::from_secs(3),
        ..BtSessionConfig::default()
    };
    let specs = vec![
        BtTorrentFileSpec {
            rel_path: "alpha.bin".to_owned(),
            byte_len: alpha_bytes.len() as u64,
            pieces_root: Some(alpha_root),
            piece_hashes: alpha_hashes.clone(),
        },
        BtTorrentFileSpec {
            rel_path: "beta.bin".to_owned(),
            byte_len: beta_bytes.len() as u64,
            pieces_root: Some(beta_root),
            piece_hashes: beta_hashes.clone(),
        },
    ];

    let first = BtLeechClient::fetch_torrent_files_to_staging_dir_resumable(
        info_hash_v2,
        piece_len as u32,
        &specs,
        &[addr_a],
        &stage_dir,
        &cfg,
        BtMultiFileResumeOptions {
            checkpoint_dir: &cp_dir,
            cancel: None,
        },
    )
    .await;
    assert!(
        first.is_err(),
        "partial peer must fail incomplete multi-file fetch"
    );
    let _ = task_a.await;

    let cp0_path = cp_dir.join(".resume-0.json");
    let cp1_path = cp_dir.join(".resume-1.json");
    let cp0 = load_fast_resume_checkpoint(&cp0_path)
        .unwrap_or_else(|e| panic!("load cp0: {e}"))
        .unwrap_or_else(|| panic!("missing cp0"));
    let cp1 = load_fast_resume_checkpoint(&cp1_path)
        .unwrap_or_else(|e| panic!("load cp1: {e}"))
        .unwrap_or_else(|| panic!("missing cp1"));
    assert_eq!(cp0.completed_pieces, vec![0, 1]);
    assert_eq!(cp1.completed_pieces, vec![0]);

    // Tamper 1 byte in File 1 piece 0; File 0 remains intact.
    let slot1 = stage_dir.join("1.part");
    let mut tampered = fs::read(&slot1).unwrap_or_else(|e| panic!("read slot1: {e}"));
    tampered[128] ^= 0xFF;
    assert!(fs::write(&slot1, &tampered).is_ok());

    // Start full BtSeedServer (Peer B) and resume.
    let sf0 = BtSeedFile::from_local_file("alpha.bin".to_owned(), alpha_path, piece_len as u32)
        .unwrap_or_else(|e| panic!("sf0: {e}"));
    let sf1 = BtSeedFile::from_local_file("beta.bin".to_owned(), beta_path, piece_len as u32)
        .unwrap_or_else(|e| panic!("sf1: {e}"));
    let server = Arc::new(
        BtSeedServer::new(info_hash_v2, piece_len as u32, vec![sf0, sf1])
            .unwrap_or_else(|e| panic!("seed server: {e}")),
    );
    let listener_b = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind B: {e}"));
    let addr_b = listener_b
        .local_addr()
        .unwrap_or_else(|e| panic!("addr B: {e}"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_task =
        tokio::spawn(server.serve_listener(listener_b, BtSeedConfig::default(), shutdown_rx));

    let outcome = BtLeechClient::fetch_torrent_files_to_staging_dir_resumable(
        info_hash_v2,
        piece_len as u32,
        &specs,
        &[addr_b],
        &stage_dir,
        &cfg,
        BtMultiFileResumeOptions {
            checkpoint_dir: &cp_dir,
            cancel: None,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("resume multi-file fetch: {e}"));
    let _ = shutdown_tx.send(true);
    let _ = server_task.await;

    assert_eq!(outcome.pieces_resumed, 2);
    assert_eq!(outcome.bytes_resumed, (piece_len * 2) as u64);
    assert_eq!(outcome.bytes_downloaded, (piece_len * 2) as u64);
    assert_eq!(outcome.total_bytes_staged(), (piece_len * 4) as u64);
    assert!(!cp0_path.exists(), "cp0 must be deleted on completion");
    assert!(!cp1_path.exists(), "cp1 must be deleted on completion");
    assert_eq!(fs::read(stage_dir.join("0.part")).ok(), Some(alpha_bytes));
    assert_eq!(fs::read(stage_dir.join("1.part")).ok(), Some(beta_bytes));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "blob-iroh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_bt_public_multi_file_soft_unload_and_resume_with_ut_metadata() {
    use srx_collab::bencode::extract_bep52_raw_info_dict;
    use srx_collab::bt::load_fast_resume_checkpoint;
    use srx_proto::rpc_kind::{
        CMD_BLOB_WORKER_FETCH, CMD_BLOB_WORKER_PROGRESS, CMD_BLOB_WORKER_SOFT_UNLOAD,
    };
    use srx_proto::{
        BLOB_POINTER_SCHEMA_VERSION, BlobArtifactKind, BlobDigestSet, BlobHints,
        BlobPointerManifest, BlobStageState, BlobWorkerFetchRequest, BlobWorkerProgress,
        EXT_TAG_TRACE_CTX, ExtTlvEntry, FRAME_HEADER_LEN, FrameFlags, ProtoVersion, RpcEnvelope,
        SoftUnloadRequest, StagedBlobReport, StreamSeqTracker, decode_ext_tlv, decode_worker_frame,
        decode_worker_frame_header, encode_ext_tlv, encode_worker_frame,
    };
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    let hex_lower_bytes = |bytes: &[u8; 32]| -> String {
        let mut s = String::with_capacity(64);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    let read_one_frame = |stdout: &mut std::process::ChildStdout,
                          seq: &mut StreamSeqTracker|
     -> Option<RpcEnvelope> {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        match stdout.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
            Err(e) => panic!("read frame hdr: {e}"),
        }
        let h = decode_worker_frame_header(&hdr).unwrap_or_else(|e| panic!("hdr: {e}"));
        let total = FRAME_HEADER_LEN + h.payload_len as usize;
        let mut fbuf = vec![0u8; total];
        fbuf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        stdout
            .read_exact(&mut fbuf[FRAME_HEADER_LEN..])
            .unwrap_or_else(|e| panic!("read frame body: {e}"));
        let (_h, env) =
            decode_worker_frame(&fbuf, seq).unwrap_or_else(|e| panic!("dec frame: {e}"));
        Some(env)
    };

    let dir = unique_temp_dir("worker-multi-soft-unload-ut");
    let stage_dir = dir.join("stage");
    let cp_dir = dir.join("checkpoints");
    let cas_dir = dir.join("cas");
    let seed_dir = dir.join("seed");
    assert!(fs::create_dir_all(&stage_dir).is_ok());
    assert!(fs::create_dir_all(&cp_dir).is_ok());
    assert!(fs::create_dir_all(&cas_dir).is_ok());
    assert!(fs::create_dir_all(&seed_dir).is_ok());

    let piece_len = srx_proto::MIN_BLOB_PIECE_LENGTH as usize;
    let (alpha_bytes, alpha_hashes, alpha_root) = build_test_payload(piece_len, 2);
    let mut beta_bytes = vec![0u8; piece_len * 2];
    for (i, b) in beta_bytes.iter_mut().enumerate() {
        *b = ((i * 71 + 13) & 0xFF) as u8;
    }
    let beta_leaves = bep52_piece_leaves(beta_bytes.len() as u64, piece_len as u32);
    let beta_hashes: Vec<[u8; 32]> = beta_bytes
        .chunks(piece_len)
        .map(|piece| compute_bep52_piece_hash(piece, beta_leaves))
        .collect();
    let beta_root =
        compute_bep52_merkle_root_from_pieces(&beta_hashes, &bep52_piece_pad(piece_len as u32));

    let alpha_path = seed_dir.join("a.bin");
    let beta_path = seed_dir.join("b.bin");
    assert!(fs::write(&alpha_path, &alpha_bytes).is_ok());
    assert!(fs::write(&beta_path, &beta_bytes).is_ok());

    let entries = vec![
        Bep52FileEntry {
            rel_path: "dir/a.bin".to_owned(),
            byte_len: alpha_bytes.len() as u64,
            pieces_root: Some(alpha_root),
        },
        Bep52FileEntry {
            rel_path: "dir/b.bin".to_owned(),
            byte_len: beta_bytes.len() as u64,
            pieces_root: Some(beta_root),
        },
    ];
    let mut piece_layers = std::collections::BTreeMap::new();
    piece_layers.insert(alpha_root, alpha_hashes);
    piece_layers.insert(beta_root, beta_hashes);
    let torrent = encode_bep52_torrent_v2("dir", false, piece_len as u32, &entries, &piece_layers)
        .unwrap_or_else(|e| panic!("encode torrent: {e}"));
    let raw_info =
        extract_bep52_raw_info_dict(&torrent).unwrap_or_else(|e| panic!("extract raw_info: {e}"));
    let parsed = parse_bep52_torrent(&torrent).unwrap_or_else(|e| panic!("parse torrent: {e}"));
    let info_hash_v2 = parsed.btmh_sha256;
    let root_hex = hex_lower_bytes(&info_hash_v2);

    let sf0 = BtSeedFile::from_local_file("dir/a.bin".to_owned(), alpha_path, piece_len as u32)
        .unwrap_or_else(|e| panic!("sf0: {e}"));
    let sf1 = BtSeedFile::from_local_file("dir/b.bin".to_owned(), beta_path, piece_len as u32)
        .unwrap_or_else(|e| panic!("sf1: {e}"));
    let server = Arc::new(
        BtSeedServer::new(info_hash_v2, piece_len as u32, vec![sf0, sf1])
            .and_then(|s| s.with_raw_info_dict(raw_info))
            .unwrap_or_else(|e| panic!("seed server: {e}")),
    );
    let seeder_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind seeder: {e}"));
    let seeder_addr = seeder_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("seeder addr: {e}"));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_task =
        tokio::spawn(server.serve_listener(seeder_listener, BtSeedConfig::default(), shutdown_rx));

    // Stalling TCP proxy in front of BtSeedServer: forwards ut_metadata, HashRequest/Hashes,
    // and wire pieces 0..=2; notifies once client sends Have(2); stalls on Request(3).
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind proxy: {e}"));
    let proxy_addr = proxy_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("proxy addr: {e}"));
    let served_three = Arc::new(tokio::sync::Notify::new());
    let served_three_sig = Arc::clone(&served_three);
    let proxy_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            let Ok((mut client, _)) = proxy_listener.accept().await else {
                break;
            };
            let sig = Arc::clone(&served_three_sig);
            conns.spawn(async move {
                let Ok(mut upstream) = tokio::net::TcpStream::connect(seeder_addr).await else {
                    return;
                };
                let mut c_hs = [0u8; BT_HANDSHAKE_LEN];
                if client.read_exact(&mut c_hs).await.is_err() {
                    return;
                }
                if upstream.write_all(&c_hs).await.is_err() {
                    return;
                }
                let mut s_hs = [0u8; BT_HANDSHAKE_LEN];
                if upstream.read_exact(&mut s_hs).await.is_err() {
                    return;
                }
                if client.write_all(&s_hs).await.is_err() {
                    return;
                }
                loop {
                    tokio::select! {
                        c_msg = read_bt_message(&mut client) => {
                            let Ok(msg) = c_msg else { break };
                            match msg {
                                BtMessage::Have { piece_index: 2 } => {
                                    sig.notify_waiters();
                                    if write_bt_message(&mut upstream, &msg).await.is_err() {
                                        break;
                                    }
                                }
                                BtMessage::Request { index: 3, .. } => {
                                    // Stall client waiting for piece 3 until SOFT_UNLOAD arrives.
                                    continue;
                                }
                                other => {
                                    if write_bt_message(&mut upstream, &other).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        s_msg = read_bt_message(&mut upstream) => {
                            let Ok(msg) = s_msg else { break };
                            if write_bt_message(&mut client, &msg).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        while conns.join_next().await.is_some() {}
    });

    let bin = env!("CARGO_BIN_EXE_srx-blob");
    let trace_val = vec![0xCA, 0xFE, 0xBA, 0xBE, 9, 8, 7, 6];
    let ext_bytes = encode_ext_tlv(&[ExtTlvEntry {
        tag: EXT_TAG_TRACE_CTX,
        flags: 0,
        value: trace_val.clone(),
    }])
    .unwrap_or_else(|e| panic!("encode_ext_tlv: {e}"));

    let bare_manifest = BlobPointerManifest {
        schema_version: BLOB_POINTER_SCHEMA_VERSION,
        name: "dir".to_owned(),
        private: false,
        total_bytes: 0,
        piece_length: piece_len as u32,
        file_count: 0,
        artifact_kind: BlobArtifactKind::Dataset,
        digests: BlobDigestSet {
            btmh_sha256: root_hex.clone(),
            iroh_blake3: root_hex,
            btih_sha1: None,
            file_sha256: None,
        },
        torrent_meta_blake3: None,
        hints: BlobHints::default(),
        sshsig: None,
    };

    // Worker 1: fetches ut_metadata + pieces 0..=2 through stalling proxy, then receives SOFT_UNLOAD.
    let mut w1 = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &stage_dir.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn w1: {e}"));
    let mut w1_in = w1.stdin.take().unwrap_or_else(|| panic!("w1_in"));
    let mut w1_out = w1.stdout.take().unwrap_or_else(|| panic!("w1_out"));
    let mut w1_seq = StreamSeqTracker::new();

    let req1 = BlobWorkerFetchRequest {
        transfer_id: [0xB1u8; 16],
        manifest: bare_manifest.clone(),
        peer_addr_json: serde_json::json!({
            "peers": [proxy_addr.to_string()],
            "trackers": [],
            "allow_loopback_for_tests": true,
            "resume_checkpoint_dir": cp_dir.to_string_lossy()
        })
        .to_string(),
        staging_dir: stage_dir.to_string_lossy().into_owned(),
        rel_path: "dir".to_owned(),
        fetch_metadata_via_ut_metadata: true,
        max_fetch_bytes: Some((piece_len * 8) as u64),
    };
    let wire1 = encode_worker_frame(
        FrameFlags::empty(),
        0,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_FETCH,
            ext_bytes: ext_bytes.clone(),
            body_bytes: serde_json::to_vec(&req1).unwrap_or_else(|e| panic!("enc req1: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("wire1: {e}"));
    w1_in
        .write_all(&wire1)
        .and_then(|()| w1_in.flush())
        .unwrap_or_else(|e| panic!("write w1: {e}"));

    tokio::time::timeout(Duration::from_secs(5), served_three.notified())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for Have(2)"));

    let t0 = std::time::Instant::now();
    let unload_wire = encode_worker_frame(
        FrameFlags::empty(),
        1,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_SOFT_UNLOAD,
            ext_bytes: ext_bytes.clone(),
            body_bytes: serde_json::to_vec(&SoftUnloadRequest { deadline_ms: 2_000 })
                .unwrap_or_else(|e| panic!("enc unload: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("unload wire: {e}"));
    w1_in
        .write_all(&unload_wire)
        .and_then(|()| w1_in.flush())
        .unwrap_or_else(|e| panic!("write unload: {e}"));
    drop(w1_in);

    let stop_env = read_one_frame(&mut w1_out, &mut w1_seq)
        .unwrap_or_else(|| panic!("missing Stopped frame from w1"));
    assert_eq!(stop_env.kind, CMD_BLOB_WORKER_PROGRESS);
    let stop_tlv = decode_ext_tlv(&stop_env.ext_bytes, &[EXT_TAG_TRACE_CTX])
        .unwrap_or_else(|e| panic!("stop_tlv: {e}"));
    assert!(
        stop_tlv
            .iter()
            .any(|e| e.tag == EXT_TAG_TRACE_CTX && e.value == trace_val)
    );
    let stop_prog: BlobWorkerProgress =
        serde_json::from_slice(&stop_env.body_bytes).unwrap_or_else(|e| panic!("dec stop: {e}"));
    assert_eq!(stop_prog.state, BlobStageState::Stopped);
    assert_eq!(stop_prog.bytes_done, (piece_len * 3) as u64);
    assert_eq!(stop_prog.total_bytes, (piece_len * 4) as u64);
    let w1_status = w1.wait().unwrap_or_else(|e| panic!("wait w1: {e}"));
    assert!(w1_status.success());
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "soft-unload took {:?} (expected < 2 s)",
        t0.elapsed()
    );

    proxy_task.abort();

    assert!(stage_dir.join(".ut_metadata.bencode").exists());
    let cp0_path = cp_dir.join(".resume-0.json");
    let cp1_path = cp_dir.join(".resume-1.json");
    let cp0 = load_fast_resume_checkpoint(&cp0_path)
        .unwrap_or_else(|e| panic!("load cp0: {e}"))
        .unwrap_or_else(|| panic!("missing cp0"));
    let cp1 = load_fast_resume_checkpoint(&cp1_path)
        .unwrap_or_else(|e| panic!("load cp1: {e}"))
        .unwrap_or_else(|| panic!("missing cp1"));
    assert_eq!(cp0.completed_pieces, vec![0, 1]);
    assert_eq!(cp1.completed_pieces, vec![0]);

    // Worker 2: reuses .ut_metadata.bencode + fast-resume checkpoints directly against BtSeedServer.
    let mut w2 = Command::new(bin)
        .args([
            "--mode",
            "bt-public",
            "--staging-dir",
            &stage_dir.to_string_lossy(),
            "--cas-dir",
            &cas_dir.to_string_lossy(),
        ])
        .env("SRX_BLOB_BT_ALLOW_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn w2: {e}"));
    let mut w2_in = w2.stdin.take().unwrap_or_else(|| panic!("w2_in"));
    let mut w2_out = w2.stdout.take().unwrap_or_else(|| panic!("w2_out"));
    let mut w2_seq = StreamSeqTracker::new();

    let req2 = BlobWorkerFetchRequest {
        transfer_id: [0xB2u8; 16],
        manifest: bare_manifest,
        peer_addr_json: serde_json::json!({
            "peers": [seeder_addr.to_string()],
            "trackers": [],
            "allow_loopback_for_tests": true,
            "resume_checkpoint_dir": cp_dir.to_string_lossy()
        })
        .to_string(),
        staging_dir: stage_dir.to_string_lossy().into_owned(),
        rel_path: "dir".to_owned(),
        fetch_metadata_via_ut_metadata: true,
        max_fetch_bytes: Some((piece_len * 8) as u64),
    };
    let wire2 = encode_worker_frame(
        FrameFlags::empty(),
        0,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: CMD_BLOB_WORKER_FETCH,
            ext_bytes,
            body_bytes: serde_json::to_vec(&req2).unwrap_or_else(|e| panic!("enc req2: {e}")),
        },
    )
    .unwrap_or_else(|e| panic!("wire2: {e}"));
    w2_in
        .write_all(&wire2)
        .and_then(|()| w2_in.flush())
        .unwrap_or_else(|e| panic!("write w2: {e}"));
    drop(w2_in);

    let mut report: Option<StagedBlobReport> = None;
    while let Some(env) = read_one_frame(&mut w2_out, &mut w2_seq) {
        if env.kind == CMD_BLOB_WORKER_FETCH {
            report = Some(
                serde_json::from_slice(&env.body_bytes)
                    .unwrap_or_else(|e| panic!("dec report2: {e}")),
            );
        }
    }
    let w2_status = w2.wait().unwrap_or_else(|e| panic!("wait w2: {e}"));
    assert!(w2_status.success());
    let _ = shutdown_tx.send(true);
    let _ = server_task.await;

    let rep = report.unwrap_or_else(|| panic!("missing report2"));
    assert_eq!(rep.files.len(), 2);
    assert_eq!(rep.manifest.total_bytes, (piece_len * 4) as u64);
    assert_eq!(
        rep.files.iter().map(|f| f.byte_len).sum::<u64>(),
        (piece_len * 4) as u64
    );
    assert!(!cp0_path.exists(), "cp0 must be deleted on completion");
    assert!(!cp1_path.exists(), "cp1 must be deleted on completion");
    assert_eq!(fs::read(stage_dir.join("0.part")).ok(), Some(alpha_bytes));
    assert_eq!(fs::read(stage_dir.join("1.part")).ok(), Some(beta_bytes));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fast_resume_checkpoint_validates_hex_piece_length_file_idx_and_indices()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_collab::bt::{
        BtFastResumeCheckpoint, FAST_RESUME_SCHEMA_VERSION, load_fast_resume_checkpoint,
        save_fast_resume_checkpoint,
    };

    let dir = std::env::temp_dir().join(format!(
        "srx-bt-resume-validate-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7().simple()
    ));
    fs::create_dir_all(&dir)?;
    let cp_path = dir.join(".resume-0.json");

    let valid = BtFastResumeCheckpoint {
        schema_version: FAST_RESUME_SCHEMA_VERSION,
        info_hash_v2_hex: "aa".repeat(32),
        pieces_root_hex: "bb".repeat(32),
        file_idx: 0,
        total_bytes: 32 * 1024,
        piece_length: 16 * 1024,
        completed_pieces: vec![0, 1],
    };
    save_fast_resume_checkpoint(&cp_path, &valid)?;
    assert_eq!(load_fast_resume_checkpoint(&cp_path)?, Some(valid.clone()));

    // Zero-byte file allows all-zero pieces_root_hex per BEP 52.
    let empty_file = BtFastResumeCheckpoint {
        pieces_root_hex: "00".repeat(32),
        total_bytes: 0,
        completed_pieces: Vec::new(),
        ..valid.clone()
    };
    save_fast_resume_checkpoint(&cp_path, &empty_file)?;
    assert_eq!(load_fast_resume_checkpoint(&cp_path)?, Some(empty_file));

    let bad_cases = [
        // Uppercase info_hash_v2_hex
        BtFastResumeCheckpoint {
            info_hash_v2_hex: "AA".repeat(32),
            ..valid.clone()
        },
        // Short non-hex info_hash_v2_hex
        BtFastResumeCheckpoint {
            info_hash_v2_hex: "not-hex".to_owned(),
            ..valid.clone()
        },
        // All-zero info_hash_v2_hex
        BtFastResumeCheckpoint {
            info_hash_v2_hex: "00".repeat(32),
            ..valid.clone()
        },
        // All-zero pieces_root_hex for non-empty file
        BtFastResumeCheckpoint {
            pieces_root_hex: "00".repeat(32),
            ..valid.clone()
        },
        // file_idx out of bounds
        BtFastResumeCheckpoint {
            file_idx: srx_proto::MAX_BLOB_FILE_COUNT,
            ..valid.clone()
        },
        // Invalid piece_length (0, non-power-of-two, < 16 KiB)
        BtFastResumeCheckpoint {
            piece_length: 0,
            ..valid.clone()
        },
        BtFastResumeCheckpoint {
            piece_length: 12_345,
            ..valid.clone()
        },
        BtFastResumeCheckpoint {
            piece_length: 8 * 1024,
            ..valid.clone()
        },
        // Duplicate piece index
        BtFastResumeCheckpoint {
            completed_pieces: vec![0, 0],
            ..valid.clone()
        },
        // Piece index >= piece_count
        BtFastResumeCheckpoint {
            completed_pieces: vec![0, 2],
            ..valid
        },
    ];
    for (idx, bad) in bad_cases.iter().enumerate() {
        assert!(
            save_fast_resume_checkpoint(&cp_path, bad).is_err(),
            "expected save rejection for case {idx}"
        );
        let raw_path = dir.join(format!(".raw-{idx}.json"));
        fs::write(&raw_path, serde_json::to_vec(bad)?)?;
        assert!(
            load_fast_resume_checkpoint(&raw_path).is_err(),
            "expected load rejection for case {idx}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
