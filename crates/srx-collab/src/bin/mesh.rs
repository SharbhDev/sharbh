#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Persistent `srx-mesh` worker binary multiplexing `iroh_blobs::ALPN` and `sharbh/mesh/1`
//! (`design/mesh.md`, `required-features = ["compute-mesh"]`).
//!
//! Keeps `iroh` and `rustls` completely out of `srxd`. Exits cleanly with `0 MiB` `iroh` RSS
//! under `--egress airgap-local` (the fail-closed default).

use iroh::{RelayMap, RelayUrl};
use srx_collab::compute::{
    DaemonBridgeMeshFrameHandler, DefaultMeshFrameHandler, MAX_ALLOWED_MESH_PEERS,
    MESH_HEARTBEAT_INTERVAL_MS, MESH_HEARTBEAT_TTL_MS, MeshFrameHandler, MeshLeaseTracker,
    MeshProtocolHandler, PipelineTensorFrameHandler, RelayUsageLedger,
    StageWorkerBridgeTensorFrameHandler, TensorFrameHandler, TensorProtocolHandler,
    current_unix_ms, parse_ed25519_hex,
};
use srx_collab::iroh::{IrohBlobNode, relay_mode_for_egress};
use srx_proto::{EgressTier, MESH_ALPN, TENSOR_ALPN};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

const MAX_IDLE_TIMEOUT_SECS: u64 = 86_400;
const MAX_CLI_ARGS: usize = 1_024;
const MAX_RELAY_URL_BYTES: usize = 512;
const MAX_TENSOR_PROXIES: usize = 16;

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

fn read_regular_bytes_nofollow_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let pre = fs::symlink_metadata(path).map_err(|e| format!("stat: {e}"))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err("must be a regular non-symlink file".to_owned());
    }
    if pre.len() > max_bytes {
        return Err(format!("exceeds {max_bytes} bytes"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| format!("open: {e}"))?;
    let post = file.metadata().map_err(|e| format!("fstat: {e}"))?;
    if !post.file_type().is_file() {
        return Err("opened file is not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err("file changed between stat and open".to_owned());
        }
    }
    if post.len() > max_bytes {
        return Err(format!("exceeds {max_bytes} bytes"));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("exceeds {max_bytes} bytes"));
    }
    Ok(buf)
}

struct MeshCli {
    store_dir: PathBuf,
    data_dir: PathBuf,
    staging_dir: PathBuf,
    worker_sock: Option<PathBuf>,
    tensor_sock: Option<PathBuf>,
    tensor_proxies: Vec<(PathBuf, PathBuf)>,
    print_endpoint_id: bool,
    egress: EgressTier,
    relay_url: Option<String>,
    allow_relay_bulk: bool,
    allowed_peers: BTreeSet<[u8; 32]>,
    enable_tensor: bool,
    idle_timeout_s: Option<u64>,
}

fn is_invisible_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

fn validate_clean_dir(raw: &str, flag: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    if raw.is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || raw.chars().any(is_invisible_or_control)
    {
        return Err(format!("invalid {flag} path"));
    }
    Ok(path.to_path_buf())
}

fn ensure_private_dir(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "{label} must be a regular non-symlink directory: {}",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|err| format!("create {label}: {err}"))?;
            let meta = fs::symlink_metadata(path).map_err(|err| format!("stat {label}: {err}"))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "{label} must be a regular non-symlink directory: {}",
                    path.display()
                ));
            }
        }
        Err(e) => return Err(format!("stat {label}: {e}")),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {label}: {e}"))?;
    }
    Ok(())
}

fn validate_relay_url(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.len() > MAX_RELAY_URL_BYTES
        || raw
            .chars()
            .any(|c| is_invisible_or_control(c) || c.is_whitespace())
        || !raw.starts_with("https://")
    {
        return Err("invalid --relay-url: must be clean https:// URL <= 512 bytes".to_owned());
    }
    Ok(raw.to_owned())
}

fn print_help() {
    println!("srx-mesh - Persistent authenticated iroh compute-mesh transport worker");
    println!();
    println!("USAGE:");
    println!(
        "  srx-mesh --store-dir <path> --data-dir <path> --staging-dir <path> [--worker-sock <path>] [--tensor-sock <path>] [--tensor-proxy <sock>=<peer_addr_file>]... [--tensor-proxy-sock <path> --tensor-peer-addr-file <path>] [--print-endpoint-id] [--egress <airgap-local|lan-vpn-mesh|internet-relay>] [--relay-url <url>] [--allow-relay-bulk] [--allow-peer <64-hex>]... [--enable-tensor] [--idle-timeout-s <secs>]"
    );
    println!("  srx-mesh --help");
    println!("  srx-mesh --version");
}

fn parse_egress(raw: &str) -> Result<EgressTier, String> {
    match raw {
        "airgap-local" => Ok(EgressTier::AirgapLocal),
        "lan-vpn-mesh" => Ok(EgressTier::LanVpnMesh),
        "internet-relay" => Ok(EgressTier::InternetRelay),
        other => Err(format!("invalid --egress value '{other}'")),
    }
}

fn parse_args() -> Result<Option<MeshCli>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() > MAX_CLI_ARGS {
        return Err(format!("too many CLI arguments (max {MAX_CLI_ARGS})"));
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(None);
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("srx-mesh {}", env!("CARGO_PKG_VERSION"));
        return Ok(None);
    }

    let mut store_dir: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut staging_dir: Option<PathBuf> = None;
    let mut worker_sock: Option<PathBuf> = None;
    let mut tensor_sock: Option<PathBuf> = None;
    let mut tensor_proxy_sock: Option<PathBuf> = None;
    let mut tensor_peer_addr_file: Option<PathBuf> = None;
    let mut tensor_proxies: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut print_endpoint_id = false;
    let mut egress: Option<EgressTier> = None;
    let mut relay_url: Option<String> = None;
    let mut allow_relay_bulk = false;
    let mut allowed_peers = BTreeSet::new();
    let mut enable_tensor = false;
    let mut idle_timeout_s: Option<u64> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store-dir" => {
                if store_dir.is_some() {
                    return Err("duplicate --store-dir flag".to_owned());
                }
                let v = args.get(i + 1).ok_or("missing value for --store-dir")?;
                store_dir = Some(validate_clean_dir(v, "--store-dir")?);
                i += 2;
            }
            "--data-dir" => {
                if data_dir.is_some() {
                    return Err("duplicate --data-dir flag".to_owned());
                }
                let v = args.get(i + 1).ok_or("missing value for --data-dir")?;
                data_dir = Some(validate_clean_dir(v, "--data-dir")?);
                i += 2;
            }
            "--staging-dir" => {
                if staging_dir.is_some() {
                    return Err("duplicate --staging-dir flag".to_owned());
                }
                let v = args.get(i + 1).ok_or("missing value for --staging-dir")?;
                staging_dir = Some(validate_clean_dir(v, "--staging-dir")?);
                i += 2;
            }
            "--worker-sock" => {
                if worker_sock.is_some() {
                    return Err("duplicate --worker-sock flag".to_owned());
                }
                let v = args.get(i + 1).ok_or("missing value for --worker-sock")?;
                worker_sock = Some(validate_clean_dir(v, "--worker-sock")?);
                i += 2;
            }
            "--tensor-sock" => {
                if tensor_sock.is_some() {
                    return Err("duplicate --tensor-sock flag".to_owned());
                }
                let v = args.get(i + 1).ok_or("missing value for --tensor-sock")?;
                tensor_sock = Some(validate_clean_dir(v, "--tensor-sock")?);
                i += 2;
            }
            "--tensor-proxy-sock" => {
                if tensor_proxy_sock.is_some() {
                    return Err("duplicate --tensor-proxy-sock flag".to_owned());
                }
                let v = args
                    .get(i + 1)
                    .ok_or("missing value for --tensor-proxy-sock")?;
                tensor_proxy_sock = Some(validate_clean_dir(v, "--tensor-proxy-sock")?);
                i += 2;
            }
            "--tensor-peer-addr-file" => {
                if tensor_peer_addr_file.is_some() {
                    return Err("duplicate --tensor-peer-addr-file flag".to_owned());
                }
                let v = args
                    .get(i + 1)
                    .ok_or("missing value for --tensor-peer-addr-file")?;
                tensor_peer_addr_file = Some(validate_clean_dir(v, "--tensor-peer-addr-file")?);
                i += 2;
            }
            "--tensor-proxy" => {
                let v = args.get(i + 1).ok_or("missing value for --tensor-proxy")?;
                let (sock_raw, addr_raw) = v
                    .split_once('=')
                    .ok_or("invalid --tensor-proxy: expected <sock>=<peer_addr_file>")?;
                if sock_raw.is_empty() || addr_raw.is_empty() {
                    return Err(
                        "invalid --tensor-proxy: both <sock> and <peer_addr_file> must be non-empty"
                            .to_owned(),
                    );
                }
                let sock = validate_clean_dir(sock_raw, "--tensor-proxy")?;
                let addr = validate_clean_dir(addr_raw, "--tensor-proxy")?;
                tensor_proxies.push((sock, addr));
                if tensor_proxies.len() > MAX_TENSOR_PROXIES {
                    return Err(format!(
                        "--tensor-proxy count exceeds cap {MAX_TENSOR_PROXIES}"
                    ));
                }
                i += 2;
            }
            "--print-endpoint-id" => {
                print_endpoint_id = true;
                i += 1;
            }
            "--egress" => {
                if egress.is_some() {
                    return Err("duplicate --egress flag".to_owned());
                }
                let v = args.get(i + 1).ok_or("missing value for --egress")?;
                egress = Some(parse_egress(v)?);
                i += 2;
            }
            "--relay-url" => {
                if relay_url.is_some() {
                    return Err("duplicate --relay-url flag".to_owned());
                }
                let v = args.get(i + 1).ok_or("missing value for --relay-url")?;
                relay_url = Some(validate_relay_url(v)?);
                i += 2;
            }
            "--allow-relay-bulk" => {
                allow_relay_bulk = true;
                i += 1;
            }
            "--allow-peer" => {
                let v = args.get(i + 1).ok_or("missing value for --allow-peer")?;
                let key = parse_ed25519_hex(v).map_err(|e| format!("invalid --allow-peer: {e}"))?;
                allowed_peers.insert(key);
                if allowed_peers.len() > MAX_ALLOWED_MESH_PEERS {
                    return Err(format!(
                        "--allow-peer count exceeds cap {MAX_ALLOWED_MESH_PEERS}"
                    ));
                }
                i += 2;
            }
            "--enable-tensor" => {
                enable_tensor = true;
                i += 1;
            }
            "--idle-timeout-s" => {
                if idle_timeout_s.is_some() {
                    return Err("duplicate --idle-timeout-s flag".to_owned());
                }
                let v = args
                    .get(i + 1)
                    .ok_or("missing value for --idle-timeout-s")?;
                let secs: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --idle-timeout-s '{v}'"))?;
                if secs == 0 || secs > MAX_IDLE_TIMEOUT_SECS {
                    return Err(format!(
                        "--idle-timeout-s must be 1..={MAX_IDLE_TIMEOUT_SECS}"
                    ));
                }
                idle_timeout_s = Some(secs);
                i += 2;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    let egress = egress.unwrap_or(EgressTier::AirgapLocal);
    if print_endpoint_id {
        let store_dir = store_dir.ok_or("missing required --store-dir for --print-endpoint-id")?;
        return Ok(Some(MeshCli {
            store_dir,
            data_dir: data_dir.unwrap_or_default(),
            staging_dir: staging_dir.unwrap_or_default(),
            worker_sock,
            tensor_sock,
            tensor_proxies,
            print_endpoint_id,
            egress,
            relay_url,
            allow_relay_bulk,
            allowed_peers,
            enable_tensor,
            idle_timeout_s,
        }));
    }
    if relay_url.is_some() && egress != EgressTier::InternetRelay {
        return Err("--relay-url is only valid with --egress internet-relay".to_owned());
    }
    if tensor_sock.is_some() && !enable_tensor {
        return Err("--tensor-sock requires --enable-tensor".to_owned());
    }
    if tensor_proxy_sock.is_some() != tensor_peer_addr_file.is_some() {
        return Err(
            "--tensor-proxy-sock and --tensor-peer-addr-file must be provided together".to_owned(),
        );
    }
    if let (Some(sock), Some(addr)) = (tensor_proxy_sock, tensor_peer_addr_file) {
        tensor_proxies.push((sock, addr));
    }
    if tensor_proxies.len() > MAX_TENSOR_PROXIES {
        return Err(format!(
            "--tensor-proxy count exceeds cap {MAX_TENSOR_PROXIES}"
        ));
    }
    let mut seen_proxy_socks = BTreeSet::new();
    for (sock, _) in &tensor_proxies {
        if !seen_proxy_socks.insert(sock.clone()) {
            return Err(format!(
                "duplicate tensor proxy socket path: {}",
                sock.display()
            ));
        }
    }
    if !tensor_proxies.is_empty() && !enable_tensor {
        return Err("--tensor-proxy requires --enable-tensor".to_owned());
    }

    if egress == EgressTier::AirgapLocal {
        return Ok(Some(MeshCli {
            store_dir: store_dir.unwrap_or_default(),
            data_dir: data_dir.unwrap_or_default(),
            staging_dir: staging_dir.unwrap_or_default(),
            worker_sock,
            tensor_sock,
            tensor_proxies,
            print_endpoint_id,
            egress,
            relay_url,
            allow_relay_bulk,
            allowed_peers,
            enable_tensor,
            idle_timeout_s,
        }));
    }

    let store_dir = store_dir.ok_or("missing required --store-dir")?;
    let data_dir = data_dir.ok_or("missing required --data-dir")?;
    let staging_dir = staging_dir.ok_or("missing required --staging-dir")?;
    Ok(Some(MeshCli {
        store_dir,
        data_dir,
        staging_dir,
        worker_sock,
        tensor_sock,
        tensor_proxies,
        print_endpoint_id,
        egress,
        relay_url,
        allow_relay_bulk,
        allowed_peers,
        enable_tensor,
        idle_timeout_s,
    }))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::from(2);
        }
    };

    if cli.print_endpoint_id {
        match srx_collab::iroh::load_or_create_mesh_secret_key(&cli.store_dir) {
            Ok(key) => {
                let id = key.public().to_string();
                println!("{{\"endpoint_id\":\"{id}\"}}");
                let _ = std::io::Write::flush(&mut std::io::stdout());
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if cli.egress == EgressTier::AirgapLocal {
        println!("{{\"status\":\"stopped\",\"reason\":\"airgap-local\",\"iroh_rss_mib\":0}}");
        return ExitCode::SUCCESS;
    }

    for (path, label) in [
        (&cli.store_dir, "--store-dir"),
        (&cli.data_dir, "--data-dir"),
        (&cli.staging_dir, "--staging-dir"),
    ] {
        if let Err(err) = ensure_private_dir(path, label) {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    }
    if let Some(ref sock) = cli.worker_sock
        && let Ok(meta) = fs::symlink_metadata(sock)
        && meta.file_type().is_symlink()
    {
        eprintln!("ERROR: --worker-sock must not be a symlink");
        return ExitCode::from(2);
    }
    if let Some(ref sock) = cli.tensor_sock
        && let Ok(meta) = fs::symlink_metadata(sock)
        && meta.file_type().is_symlink()
    {
        eprintln!("ERROR: --tensor-sock must not be a symlink");
        return ExitCode::from(2);
    }
    let mut resolved_proxies: Vec<(PathBuf, iroh::EndpointAddr)> =
        Vec::with_capacity(cli.tensor_proxies.len());
    const MAX_PEER_ADDR_BYTES: u64 = 65_536;
    for (proxy_sock, addr_path) in cli.tensor_proxies {
        if let Ok(meta) = fs::symlink_metadata(&proxy_sock)
            && meta.file_type().is_symlink()
        {
            eprintln!("ERROR: --tensor-proxy socket must not be a symlink");
            return ExitCode::from(2);
        }
        let raw = match read_regular_bytes_nofollow_capped(&addr_path, MAX_PEER_ADDR_BYTES) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("ERROR: --tensor-proxy peer addr file {e}");
                return ExitCode::from(2);
            }
        };
        let addr: iroh::EndpointAddr = match serde_json::from_slice(&raw) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("ERROR: parse --tensor-proxy peer addr file: {e}");
                return ExitCode::from(2);
            }
        };
        if !cli.allowed_peers.contains(addr.id.as_bytes()) {
            eprintln!("ERROR: --tensor-proxy peer is not in --allow-peer allowlist");
            return ExitCode::from(2);
        }
        resolved_proxies.push((proxy_sock, addr));
    }

    let relay_ledger =
        (cli.egress == EgressTier::InternetRelay).then(|| RelayUsageLedger::new(&cli.data_dir));
    let custom_relay = if cli.egress == EgressTier::InternetRelay {
        match cli.relay_url.as_deref() {
            Some(raw) => match RelayUrl::from_str(raw) {
                Ok(url) => Some(RelayMap::from(url)),
                Err(e) => {
                    eprintln!("ERROR: invalid --relay-url: {e}");
                    return ExitCode::from(2);
                }
            },
            None => None,
        }
    } else {
        None
    };

    let relay_mode = match relay_mode_for_egress(cli.egress, custom_relay) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };

    let leases = Arc::new(MeshLeaseTracker::new());
    let frame_handler: Arc<dyn MeshFrameHandler> = match cli.worker_sock {
        Some(sock) => Arc::new(DaemonBridgeMeshFrameHandler::new(
            sock,
            relay_ledger,
            cli.allow_relay_bulk,
        )),
        None => Arc::new(DefaultMeshFrameHandler),
    };
    let handler = MeshProtocolHandler::new(
        leases.clone(),
        Some(cli.allowed_peers.clone()),
        frame_handler,
    );
    let node = if cli.enable_tensor {
        let tensor_frame_handler: Arc<dyn TensorFrameHandler> = match cli.tensor_sock {
            Some(sock) => Arc::new(StageWorkerBridgeTensorFrameHandler::new(sock)),
            None => Arc::new(PipelineTensorFrameHandler),
        };
        let tensor_handler =
            TensorProtocolHandler::new(cli.allowed_peers.clone(), tensor_frame_handler);
        match IrohBlobNode::start_with_mesh_and_tensor(
            &cli.store_dir,
            handler,
            tensor_handler,
            relay_mode,
        )
        .await
        {
            Ok(n) => n,
            Err(err) => {
                eprintln!("ERROR: start srx-mesh: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match IrohBlobNode::start_with_mesh(&cli.store_dir, handler, relay_mode).await {
            Ok(n) => n,
            Err(err) => {
                eprintln!("ERROR: start srx-mesh: {err}");
                return ExitCode::FAILURE;
            }
        }
    };

    let node = Arc::new(node);
    let proxy_shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(unix)]
    let mut proxy_tasks: Vec<(String, tokio::task::JoinHandle<()>)> =
        Vec::with_capacity(resolved_proxies.len());
    #[cfg(unix)]
    for (proxy_sock, peer_addr) in resolved_proxies {
        let listener = match srx_collab::compute::bind_tensor_proxy_uds(&proxy_sock) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("ERROR: {err}");
                proxy_shutdown.store(true, std::sync::atomic::Ordering::Release);
                for (_, task) in proxy_tasks {
                    let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
                }
                if let Ok(owned) = Arc::try_unwrap(node) {
                    let _ = owned.shutdown().await;
                }
                return ExitCode::FAILURE;
            }
        };
        let label = proxy_sock.to_string_lossy().into_owned();
        let node_c = Arc::clone(&node);
        let sd_c = Arc::clone(&proxy_shutdown);
        let task = tokio::spawn(async move {
            let _ = srx_collab::compute::serve_tensor_proxy_listener(
                listener, proxy_sock, node_c, peer_addr, sd_c,
            )
            .await;
        });
        proxy_tasks.push((label, task));
    }

    let alpn = String::from_utf8_lossy(MESH_ALPN);
    let allowed_count = cli.allowed_peers.len();
    let mut ready = serde_json::json!({
        "endpoint_id": node.endpoint_id().to_string(),
        "endpoint_addr": node.endpoint_addr(),
        "alpn": alpn,
        "allowed_peer_count": allowed_count,
    });
    if cli.enable_tensor
        && let Some(obj) = ready.as_object_mut()
    {
        obj.insert(
            "tensor_alpn".to_owned(),
            serde_json::Value::String(String::from_utf8_lossy(TENSOR_ALPN).into_owned()),
        );
    }
    #[cfg(unix)]
    if !proxy_tasks.is_empty()
        && let Some(obj) = ready.as_object_mut()
    {
        let labels: Vec<serde_json::Value> = proxy_tasks
            .iter()
            .map(|(l, _)| serde_json::Value::String(l.clone()))
            .collect();
        if labels.len() == 1 {
            obj.insert("tensor_proxy_sock".to_owned(), labels[0].clone());
        }
        obj.insert(
            "tensor_proxy_socks".to_owned(),
            serde_json::Value::Array(labels),
        );
    }
    match serde_json::to_string(&ready) {
        Ok(line) => {
            println!("{line}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        Err(err) => {
            eprintln!("ERROR: serialize readiness JSON: {err}");
            proxy_shutdown.store(true, std::sync::atomic::Ordering::Release);
            #[cfg(unix)]
            for (_, task) in proxy_tasks {
                let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
            }
            if let Ok(owned) = Arc::try_unwrap(node) {
                let _ = owned.shutdown().await;
            }
            return ExitCode::FAILURE;
        }
    }

    let reaper_leases = leases.clone();
    let reaper = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(MESH_HEARTBEAT_INTERVAL_MS));
        loop {
            tick.tick().await;
            let _ = reaper_leases.reap_expired(current_unix_ms(), MESH_HEARTBEAT_TTL_MS);
        }
    });

    if let Some(secs) = cli.idle_timeout_s {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }

    proxy_shutdown.store(true, std::sync::atomic::Ordering::Release);
    #[cfg(unix)]
    for (_, task) in proxy_tasks {
        let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
    }
    reaper.abort();
    if let Ok(owned) = Arc::try_unwrap(node) {
        let _ = owned.shutdown().await;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_bytes_nofollow_capped_enforces_limit() {
        let dir = std::env::temp_dir().join(format!("srx-mesh-bin-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let file = dir.join("peer.json");
        fs::write(&file, b"{\"id\":1}").unwrap_or_else(|e| panic!("write: {e}"));
        let ok = read_regular_bytes_nofollow_capped(&file, 8)
            .unwrap_or_else(|e| panic!("read failed: {e}"));
        assert_eq!(ok, b"{\"id\":1}");
        let err = read_regular_bytes_nofollow_capped(&file, 4)
            .err()
            .unwrap_or_else(|| panic!("expected cap error"));
        assert!(err.contains("exceeds 4 bytes"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_regular_bytes_nofollow_capped_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("srx-mesh-bin-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let real = dir.join("real.json");
        let link = dir.join("link.json");
        fs::write(&real, b"{}").unwrap_or_else(|e| panic!("write: {e}"));
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        let err = read_regular_bytes_nofollow_capped(&link, 1024)
            .err()
            .unwrap_or_else(|| panic!("expected symlink rejection"));
        assert!(err.contains("non-symlink"));
        let _ = fs::remove_dir_all(&dir);
    }
}
