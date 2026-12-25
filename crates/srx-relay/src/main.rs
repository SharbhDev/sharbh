#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-relay` CLI binary for `serve`, lazy `bridge`, and `--config`.

use srx_proto::EgressTier;
use srx_relay::{
    BlindTlsRelayServer, BridgeConfig, GatewayConfig, RelayConfig, UpstreamProxy, parse_host_port,
    serve_bridge, serve_gateway,
};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Notify;

fn print_help() {
    println!("srx-relay - Blind-TLS SNI relay, push-box hub, and mobile/web client gateway");
    println!();
    println!("USAGE:");
    println!("  srx-relay serve [--config <path>] [--dry-run]");
    println!(
        "  srx-relay bridge [--egress airgap|lan|relay] [--listen 127.0.0.1:7841] [--allow-lan] [--state-dir <path>] [--relay-upstream <host:port>] [--http-proxy <addr> | --socks5-proxy <addr>] [--dry-run]"
    );
    println!(
        "  srx-relay gateway --state-dir <path> [--listen 127.0.0.1:7840] [--token <tok>] [--allowed-origin <origin>] [--allow-lan] [--dry-run]"
    );
    println!("  srx-relay --config <path>");
    println!("  srx-relay --help");
    println!("  srx-relay --version");
}

fn next_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    let Some(val) = args.get(*idx + 1) else {
        return Err(format!("missing value for {flag}"));
    };
    *idx += 1;
    Ok(val.clone())
}

#[derive(Debug)]
enum RelayCommand {
    Help,
    Version,
    Gateway {
        cfg: GatewayConfig,
        dry_run: bool,
    },
    Bridge {
        cfg: BridgeConfig,
        egress_label: String,
        dry_run: bool,
    },
    Serve {
        config_path: Option<PathBuf>,
        dry_run: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct CliParseError {
    message: String,
    show_help: bool,
}

impl CliParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            show_help: false,
        }
    }

    fn with_help(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            show_help: true,
        }
    }
}

fn parse_cli_args(args: &[String]) -> Result<RelayCommand, CliParseError> {
    let (mode, rest) = match args.first().map(String::as_str) {
        Some("--help") | Some("-h") => return Ok(RelayCommand::Help),
        Some("--version") | Some("-V") => return Ok(RelayCommand::Version),
        Some("bridge") => ("bridge", &args[1..]),
        Some("gateway") => ("gateway", &args[1..]),
        Some("serve") => ("serve", &args[1..]),
        Some("--config") | Some("--dry-run") | None => ("serve", args),
        Some(other) => {
            return Err(CliParseError::with_help(format!(
                "unknown command '{other}'"
            )));
        }
    };

    if mode == "gateway" {
        let mut state_dir = PathBuf::from(".srx/daemon");
        let mut listen_addr = "127.0.0.1:7840".to_owned();
        let mut bearer_token = None;
        let mut allowed_origin = None;
        let mut allow_lan = false;
        let mut dry_run = false;
        let mut i = 0usize;
        while i < rest.len() {
            match rest[i].as_str() {
                "--help" | "-h" => return Ok(RelayCommand::Help),
                "--version" | "-V" => return Ok(RelayCommand::Version),
                "--state-dir" => {
                    state_dir = PathBuf::from(
                        next_flag_value(rest, &mut i, "--state-dir").map_err(CliParseError::new)?,
                    );
                }
                "--listen" => {
                    listen_addr =
                        next_flag_value(rest, &mut i, "--listen").map_err(CliParseError::new)?;
                }
                "--token" => {
                    bearer_token =
                        Some(next_flag_value(rest, &mut i, "--token").map_err(CliParseError::new)?);
                }
                "--allowed-origin" => {
                    allowed_origin = Some(
                        next_flag_value(rest, &mut i, "--allowed-origin")
                            .map_err(CliParseError::new)?,
                    );
                }
                "--allow-lan" => allow_lan = true,
                "--dry-run" => dry_run = true,
                other => {
                    return Err(CliParseError::new(format!(
                        "unknown gateway option '{other}'"
                    )));
                }
            }
            i += 1;
        }
        return Ok(RelayCommand::Gateway {
            cfg: GatewayConfig {
                listen_addr,
                state_dir,
                bearer_token,
                allow_lan,
                allowed_origin,
            },
            dry_run,
        });
    }

    if mode == "bridge" {
        let mut egress = "airgap".to_owned();
        let mut listen_addr = "127.0.0.1:7841".to_owned();
        let mut allow_lan = false;
        let mut state_dir: Option<PathBuf> = None;
        let mut relay_upstream: Option<(String, u16)> = None;
        let mut upstream_proxy: Option<UpstreamProxy> = None;
        let mut dry_run = false;
        let mut i = 0usize;
        while i < rest.len() {
            match rest[i].as_str() {
                "--help" | "-h" => return Ok(RelayCommand::Help),
                "--version" | "-V" => return Ok(RelayCommand::Version),
                "--egress" => {
                    egress =
                        next_flag_value(rest, &mut i, "--egress").map_err(CliParseError::new)?;
                }
                "--listen" => {
                    listen_addr =
                        next_flag_value(rest, &mut i, "--listen").map_err(CliParseError::new)?;
                }
                "--allow-lan" => allow_lan = true,
                "--state-dir" => {
                    state_dir = Some(PathBuf::from(
                        next_flag_value(rest, &mut i, "--state-dir").map_err(CliParseError::new)?,
                    ));
                }
                "--relay-upstream" => {
                    let v = next_flag_value(rest, &mut i, "--relay-upstream")
                        .map_err(CliParseError::new)?;
                    let hp = parse_host_port(&v).map_err(|e| CliParseError::new(e.to_string()))?;
                    relay_upstream = Some(hp);
                }
                "--http-proxy" => {
                    if upstream_proxy.is_some() {
                        return Err(CliParseError::new(
                            "cannot specify multiple upstream proxy flags (--http-proxy / --socks5-proxy)",
                        ));
                    }
                    let v = next_flag_value(rest, &mut i, "--http-proxy")
                        .map_err(CliParseError::new)?;
                    let addr = v.parse::<SocketAddr>().map_err(|_| {
                        CliParseError::new(format!("invalid --http-proxy socket address '{v}'"))
                    })?;
                    upstream_proxy = Some(UpstreamProxy::HttpConnect(addr));
                }
                "--socks5-proxy" => {
                    if upstream_proxy.is_some() {
                        return Err(CliParseError::new(
                            "cannot specify multiple upstream proxy flags (--http-proxy / --socks5-proxy)",
                        ));
                    }
                    let v = next_flag_value(rest, &mut i, "--socks5-proxy")
                        .map_err(CliParseError::new)?;
                    let addr = v.parse::<SocketAddr>().map_err(|_| {
                        CliParseError::new(format!("invalid --socks5-proxy socket address '{v}'"))
                    })?;
                    upstream_proxy = Some(UpstreamProxy::Socks5(addr));
                }
                "--dry-run" => dry_run = true,
                other => {
                    return Err(CliParseError::new(format!(
                        "unknown bridge option '{other}'"
                    )));
                }
            }
            i += 1;
        }
        let egress_tier = match egress.as_str() {
            "airgap" => EgressTier::AirgapLocal,
            "lan" => EgressTier::LanVpnMesh,
            "relay" => EgressTier::InternetRelay,
            other => {
                return Err(CliParseError::new(format!(
                    "invalid --egress value '{other}' (expected airgap, lan, or relay)"
                )));
            }
        };
        return Ok(RelayCommand::Bridge {
            cfg: BridgeConfig {
                egress: egress_tier,
                listen_addr,
                allow_lan,
                state_dir,
                relay_upstream,
                upstream_proxy: upstream_proxy.unwrap_or(UpstreamProxy::Direct),
                host_node_id: None,
            },
            egress_label: egress,
            dry_run,
        });
    }

    let mut config_path = None;
    let mut dry_run = false;
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--help" | "-h" => return Ok(RelayCommand::Help),
            "--version" | "-V" => return Ok(RelayCommand::Version),
            "--config" => {
                config_path = Some(PathBuf::from(
                    next_flag_value(rest, &mut i, "--config").map_err(CliParseError::new)?,
                ));
            }
            "--dry-run" => dry_run = true,
            other => {
                return Err(CliParseError::new(format!(
                    "unknown serve option '{other}'"
                )));
            }
        }
        i += 1;
    }

    Ok(RelayCommand::Serve {
        config_path,
        dry_run,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_cli_args(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {}", err.message);
            if err.show_help {
                print_help();
            }
            return ExitCode::FAILURE;
        }
    };

    match cmd {
        RelayCommand::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        RelayCommand::Version => {
            println!("srx-relay {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        RelayCommand::Gateway { cfg, dry_run } => {
            if let Err(e) = cfg.validate() {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            if dry_run {
                println!(
                    "srx-relay gateway dry-run OK: listen={} allow_lan={}",
                    cfg.listen_addr, cfg.allow_lan
                );
                return ExitCode::SUCCESS;
            }
            let listener = match TcpListener::bind(&cfg.listen_addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: bind failed on {}: {e}", cfg.listen_addr);
                    return ExitCode::FAILURE;
                }
            };
            let shutdown = Arc::new(Notify::new());
            match serve_gateway(cfg, listener, shutdown).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        RelayCommand::Bridge {
            cfg,
            egress_label,
            dry_run,
        } => {
            if let Err(e) = cfg.validate() {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            if dry_run {
                // Exact prefix checked by `srxd` relay probe.
                println!("srx-relay bridge ready (egress={egress_label}, dry_run=true)");
                return ExitCode::SUCCESS;
            }
            if cfg.egress == EgressTier::AirgapLocal {
                eprintln!("error: bridge sockets stay closed in airgap mode");
                return ExitCode::FAILURE;
            }
            let listener = match TcpListener::bind(&cfg.listen_addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: bind failed on {}: {e}", cfg.listen_addr);
                    return ExitCode::FAILURE;
                }
            };
            println!(
                "srx-relay bridge ready (egress={egress_label}, listen={})",
                cfg.listen_addr
            );
            let shutdown = Arc::new(Notify::new());
            match serve_bridge(cfg, listener, shutdown).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        RelayCommand::Serve {
            config_path,
            dry_run,
        } => {
            let config = match config_path {
                Some(path) => match RelayConfig::load_file(&path) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => RelayConfig::default(),
            };

            if dry_run {
                println!(
                    "srx-relay serve dry-run OK: listen={} max_client_hello={} timeout_ms={}",
                    config.listen_addr, config.max_client_hello_bytes, config.handshake_timeout_ms
                );
                return ExitCode::SUCCESS;
            }

            let server = match BlindTlsRelayServer::new(config.clone()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let listener = match TcpListener::bind(&config.listen_addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: bind failed on {}: {e}", config.listen_addr);
                    return ExitCode::FAILURE;
                }
            };
            match server.serve(listener).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn flag_values_matching_help_or_version_are_not_hijacked() {
        match parse_cli_args(&args(&["gateway", "--token", "--help", "--dry-run"])) {
            Ok(RelayCommand::Gateway { cfg, dry_run }) => {
                assert_eq!(cfg.bearer_token.as_deref(), Some("--help"));
                assert!(dry_run);
            }
            other => panic!("expected Gateway command, got {other:?}"),
        }

        match parse_cli_args(&args(&["gateway", "--token", "-V"])) {
            Ok(RelayCommand::Gateway { cfg, dry_run }) => {
                assert_eq!(cfg.bearer_token.as_deref(), Some("-V"));
                assert!(!dry_run);
            }
            other => panic!("expected Gateway command, got {other:?}"),
        }

        match parse_cli_args(&args(&["serve", "--config", "--version", "--dry-run"])) {
            Ok(RelayCommand::Serve {
                config_path,
                dry_run,
            }) => {
                assert_eq!(config_path, Some(PathBuf::from("--version")));
                assert!(dry_run);
            }
            other => panic!("expected Serve command, got {other:?}"),
        }
    }

    #[test]
    fn bridge_rejects_conflicting_or_duplicate_proxy_flags() {
        let both = parse_cli_args(&args(&[
            "bridge",
            "--http-proxy",
            "127.0.0.1:8080",
            "--socks5-proxy",
            "127.0.0.1:1080",
        ]));
        assert!(
            both.is_err(),
            "expected error when both proxy flags are set"
        );

        let dup_http = parse_cli_args(&args(&[
            "bridge",
            "--http-proxy",
            "127.0.0.1:8080",
            "--http-proxy",
            "127.0.0.1:8081",
        ]));
        assert!(
            dup_http.is_err(),
            "expected error on duplicate --http-proxy"
        );

        let dup_socks = parse_cli_args(&args(&[
            "bridge",
            "--socks5-proxy",
            "127.0.0.1:1080",
            "--socks5-proxy",
            "127.0.0.1:1081",
        ]));
        assert!(
            dup_socks.is_err(),
            "expected error on duplicate --socks5-proxy"
        );

        match parse_cli_args(&args(&[
            "bridge",
            "--socks5-proxy",
            "127.0.0.1:1080",
            "--dry-run",
        ])) {
            Ok(RelayCommand::Bridge { cfg, dry_run, .. }) => {
                assert!(dry_run);
                assert!(matches!(cfg.upstream_proxy, UpstreamProxy::Socks5(_)));
            }
            other => panic!("expected Bridge command, got {other:?}"),
        }
    }

    #[test]
    fn unknown_command_with_help_still_errors_and_valid_help_flags_succeed() {
        let bad = parse_cli_args(&args(&["bogus", "--help"]));
        assert!(bad.is_err());

        assert!(matches!(
            parse_cli_args(&args(&["--help"])),
            Ok(RelayCommand::Help)
        ));
        assert!(matches!(
            parse_cli_args(&args(&["-V"])),
            Ok(RelayCommand::Version)
        ));
        assert!(matches!(
            parse_cli_args(&args(&["bridge", "--help"])),
            Ok(RelayCommand::Help)
        ));
        assert!(matches!(
            parse_cli_args(&args(&["gateway", "-h"])),
            Ok(RelayCommand::Help)
        ));
        assert!(matches!(
            parse_cli_args(&args(&["serve", "--help"])),
            Ok(RelayCommand::Help)
        ));
    }
}
