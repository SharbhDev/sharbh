//! Global-unicast IPv4/IPv6 SSRF guard, pinned allowlist, redirect check, and anti-spoof headers.

use crate::broker::is_bidi_or_invisible_control;
use crate::{PinnedAllowRule, SandboxError};
use srx_proto::EgressTier;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Default maximum HTTP redirects followed by `srx-proxy`.
pub const DEFAULT_MAX_REDIRECTS: u8 = 3;

/// Default maximum request body size accepted by `srx-proxy` (`16 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Parsed IPv4 or IPv6 CIDR prefix for `LanVpnMesh` allowlists (`ADR-0016`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 { addr: Ipv4Addr, prefix_len: u8 },
    V6 { addr: Ipv6Addr, prefix_len: u8 },
}

impl IpCidr {
    /// Parses a strict `addr/prefix_len` CIDR string.
    pub fn parse(raw: &str) -> Result<Self, SandboxError> {
        if raw.is_empty()
            || raw
                .chars()
                .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
        {
            return Err(SandboxError::SsrfBlocked {
                target_ip: raw.to_owned(),
                rule: "invalid_cidr_chars".to_owned(),
            });
        }
        let Some((ip_str, mask_str)) = raw.split_once('/') else {
            return Err(SandboxError::SsrfBlocked {
                target_ip: raw.to_owned(),
                rule: "invalid_cidr_missing_mask".to_owned(),
            });
        };
        let prefix_len: u8 = mask_str.parse().map_err(|_| SandboxError::SsrfBlocked {
            target_ip: raw.to_owned(),
            rule: "invalid_cidr_mask".to_owned(),
        })?;
        let ip: IpAddr = ip_str.parse().map_err(|_| SandboxError::SsrfBlocked {
            target_ip: raw.to_owned(),
            rule: "invalid_cidr_addr".to_owned(),
        })?;
        match ip {
            IpAddr::V4(addr) if prefix_len <= 32 => Ok(Self::V4 { addr, prefix_len }),
            IpAddr::V6(addr) if prefix_len <= 128 => Ok(Self::V6 { addr, prefix_len }),
            _ => Err(SandboxError::SsrfBlocked {
                target_ip: raw.to_owned(),
                rule: "invalid_cidr_prefix_len".to_owned(),
            }),
        }
    }

    /// Returns `true` when `ip` matches the CIDR family and prefix bits.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { addr, prefix_len }, IpAddr::V4(cand)) => {
                if prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - prefix_len);
                (u32::from(addr) & mask) == (u32::from(cand) & mask)
            }
            (Self::V6 { addr, prefix_len }, IpAddr::V6(cand)) => {
                if prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - prefix_len);
                (u128::from(addr) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }
}

/// Tier-symmetric SSRF policy shared by proxy, WebSeed, and blob transports (`ADR-0016`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfPolicy {
    AirgapLocal,
    LanVpnMesh { vpn_cidrs: Vec<IpCidr> },
    InternetRelay,
}

/// Checks whether a parsed IP address is permitted under `policy`.
pub fn check_ip_with_policy(ip: IpAddr, policy: &SsrfPolicy) -> Result<(), SandboxError> {
    match policy {
        SsrfPolicy::AirgapLocal => block_ip(ip, "airgap_local_denied"),
        SsrfPolicy::InternetRelay => check_ip_allowed(ip, EgressTier::InternetRelay, false),
        SsrfPolicy::LanVpnMesh { vpn_cidrs } => match ip {
            IpAddr::V4(v4) => check_ipv4_lan_vpn_mesh(v4, vpn_cidrs),
            IpAddr::V6(v6) => check_ipv6_lan_vpn_mesh(v6, vpn_cidrs),
        },
    }
}

fn check_ipv4_lan_vpn_mesh(ip: Ipv4Addr, vpn_cidrs: &[IpCidr]) -> Result<(), SandboxError> {
    let o = ip.octets();
    if o[0] == 0 {
        return block_ip(ip, "ipv4_unspecified_0_8");
    }
    if ip.is_loopback() {
        return block_ip(ip, "ipv4_loopback");
    }
    if ip.is_link_local() {
        return block_ip(ip, "ipv4_link_local_metadata");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return block_ip(ip, "ipv4_ietf_protocol_192_0_0_24");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return block_ip(ip, "ipv4_testnet_192_0_2_24");
    }
    if o[0] == 198 && (18..=19).contains(&o[1]) {
        return block_ip(ip, "ipv4_benchmark_198_18_15");
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return block_ip(ip, "ipv4_testnet_198_51_100_24");
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return block_ip(ip, "ipv4_testnet_203_0_113_24");
    }
    if ip.is_multicast() {
        return block_ip(ip, "ipv4_multicast");
    }
    if ip.is_broadcast() || o[0] >= 240 {
        return block_ip(ip, "ipv4_reserved_or_broadcast");
    }
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    if ip.is_private() || is_cgnat || vpn_cidrs.iter().any(|c| c.contains(IpAddr::V4(ip))) {
        return Ok(());
    }
    block_ip(ip, "lan_vpn_mesh_public_denied")
}

fn check_ipv6_lan_vpn_mesh(ip: Ipv6Addr, vpn_cidrs: &[IpCidr]) -> Result<(), SandboxError> {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return check_ipv4_lan_vpn_mesh(mapped, vpn_cidrs);
    }
    let s = ip.segments();
    if ip.is_unspecified() {
        return block_ip(ip, "ipv6_unspecified");
    }
    if ip.is_loopback() {
        return block_ip(ip, "ipv6_loopback");
    }
    if s[0..6] == [0; 6] {
        return block_ip(ip, "ipv6_ipv4_compatible");
    }
    if s[0..4] == [0; 4] && s[4] == 0xffff && s[5] == 0 {
        return block_ip(ip, "ipv6_ipv4_translated");
    }
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return block_ip(ip, "ipv6_discard_100_64");
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return block_ip(ip, "ipv6_link_local");
    }
    if ip.is_multicast() {
        return block_ip(ip, "ipv6_multicast");
    }
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return block_ip(ip, "ipv6_nat64");
    }
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0 {
        return block_ip(ip, "ipv6_benchmark_2001_2_48");
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return block_ip(ip, "ipv6_documentation_2001_db8_32");
    }
    if s[0] == 0x2002 {
        return block_ip(ip, "ipv6_6to4");
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return block_ip(ip, "ipv6_teredo");
    }
    let is_ula = (s[0] & 0xfe00) == 0xfc00;
    if is_ula || vpn_cidrs.iter().any(|c| c.contains(IpAddr::V6(ip))) {
        return Ok(());
    }
    block_ip(ip, "lan_vpn_mesh_public_denied")
}

/// Validates a host string and checks literal IP addresses against `policy`.
pub fn parse_and_check_host_with_policy(
    host: &str,
    policy: &SsrfPolicy,
) -> Result<Option<IpAddr>, SandboxError> {
    if host
        .chars()
        .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "host_control_char_denied".to_owned(),
        });
    }
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains('%') {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "ipv6_zone_id_denied".to_owned(),
        });
    }
    let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "empty_host_denied".to_owned(),
        });
    }
    if norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.ends_with(".local")
        || norm == "metadata.google.internal"
    {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "reserved_local_hostname_denied".to_owned(),
        });
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        check_ip_with_policy(ip, policy)?;
        return Ok(Some(ip));
    }
    if is_nonstandard_ipv4_encoding(&norm) {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "ipv4_nonstandard_encoding_denied".to_owned(),
        });
    }
    Ok(None)
}

/// Checks whether a parsed IP address is safe for outbound proxy connections.
///
/// Blocks loopback, unspecified, link-local, metadata, CGNAT, ULA, NAT64, 6to4,
/// Teredo, multicast, broadcast, reserved, and RFC1918 ranges outside allowed `LanVpnMesh`.
pub fn check_ip_allowed(
    ip: IpAddr,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
) -> Result<(), SandboxError> {
    if egress_tier == EgressTier::AirgapLocal {
        return block_ip(ip, "airgap_local_denied");
    }
    match ip {
        IpAddr::V4(v4) => check_ipv4_allowed(v4, egress_tier, allow_lan_rfc1918),
        IpAddr::V6(v6) => check_ipv6_allowed(v6, egress_tier, allow_lan_rfc1918),
    }
}

fn block_ip(ip: impl std::fmt::Display, rule: &str) -> Result<(), SandboxError> {
    Err(SandboxError::SsrfBlocked {
        target_ip: ip.to_string(),
        rule: rule.to_owned(),
    })
}

fn check_ipv4_allowed(
    ip: Ipv4Addr,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
) -> Result<(), SandboxError> {
    let o = ip.octets();
    if o[0] == 0 {
        return block_ip(ip, "ipv4_unspecified_0_8");
    }
    if ip.is_loopback() {
        return block_ip(ip, "ipv4_loopback");
    }
    if ip.is_link_local() {
        return block_ip(ip, "ipv4_link_local_metadata");
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return block_ip(ip, "ipv4_cgnat_100_64_10");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return block_ip(ip, "ipv4_ietf_protocol_192_0_0_24");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return block_ip(ip, "ipv4_testnet_192_0_2_24");
    }
    if o[0] == 198 && (18..=19).contains(&o[1]) {
        return block_ip(ip, "ipv4_benchmark_198_18_15");
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return block_ip(ip, "ipv4_testnet_198_51_100_24");
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return block_ip(ip, "ipv4_testnet_203_0_113_24");
    }
    if ip.is_multicast() {
        return block_ip(ip, "ipv4_multicast");
    }
    if ip.is_broadcast() || o[0] >= 240 {
        return block_ip(ip, "ipv4_reserved_or_broadcast");
    }
    if ip.is_private() {
        if egress_tier == EgressTier::LanVpnMesh && allow_lan_rfc1918 {
            return Ok(());
        }
        return block_ip(ip, "ipv4_rfc1918_denied");
    }
    Ok(())
}

fn check_ipv6_allowed(
    ip: Ipv6Addr,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
) -> Result<(), SandboxError> {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return check_ipv4_allowed(mapped, egress_tier, allow_lan_rfc1918);
    }
    let s = ip.segments();
    if ip.is_unspecified() {
        return block_ip(ip, "ipv6_unspecified");
    }
    if ip.is_loopback() {
        return block_ip(ip, "ipv6_loopback");
    }
    // Deprecated IPv4-compatible ::/96
    if s[0..6] == [0; 6] {
        return block_ip(ip, "ipv6_ipv4_compatible");
    }
    // IPv4-translated ::ffff:0:0:0/96
    if s[0..4] == [0; 4] && s[4] == 0xffff && s[5] == 0 {
        return block_ip(ip, "ipv6_ipv4_translated");
    }
    // Discard-only prefix 100::/64
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return block_ip(ip, "ipv6_discard_100_64");
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return block_ip(ip, "ipv6_link_local");
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return block_ip(ip, "ipv6_ula_fc00_7");
    }
    if ip.is_multicast() {
        return block_ip(ip, "ipv6_multicast");
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return block_ip(ip, "ipv6_nat64");
    }
    // Benchmarking 2001:2::/48
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0 {
        return block_ip(ip, "ipv6_benchmark_2001_2_48");
    }
    // Documentation 2001:db8::/32
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return block_ip(ip, "ipv6_documentation_2001_db8_32");
    }
    // 6to4 (2002::/16)
    if s[0] == 0x2002 {
        return block_ip(ip, "ipv6_6to4");
    }
    // Teredo (2001:0000::/32)
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return block_ip(ip, "ipv6_teredo");
    }
    Ok(())
}

fn is_nonstandard_ipv4_encoding(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|part| {
        if part.is_empty() {
            return false;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            part.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// Checks a host string and rejects IPv6 zone IDs (`%eth0`), reserved local hostnames,
/// and non-standard IPv4 encodings before parsing.
pub fn parse_and_check_host_ip(
    host: &str,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
) -> Result<Option<IpAddr>, SandboxError> {
    if host
        .chars()
        .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "host_control_char_denied".to_owned(),
        });
    }
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains('%') {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "ipv6_zone_id_denied".to_owned(),
        });
    }
    let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "empty_host_denied".to_owned(),
        });
    }
    if norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.ends_with(".local")
        || norm == "metadata.google.internal"
    {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "reserved_local_hostname_denied".to_owned(),
        });
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        check_ip_allowed(ip, egress_tier, allow_lan_rfc1918)?;
        return Ok(Some(ip));
    }
    if is_nonstandard_ipv4_encoding(&norm) {
        return Err(SandboxError::SsrfBlocked {
            target_ip: host.to_owned(),
            rule: "ipv4_nonstandard_encoding_denied".to_owned(),
        });
    }
    Ok(None)
}

fn has_unsafe_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains('\\')
        || path
            .chars()
            .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return true;
    }
    let full_lower = path.to_ascii_lowercase();
    if full_lower.contains("%00") || full_lower.contains("%0a") || full_lower.contains("%0d") {
        return true;
    }
    let clean = path.split(['?', '#']).next().unwrap_or(path);
    let lower = clean.to_ascii_lowercase();
    if lower.contains("%25")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return true;
    }
    clean.split('/').any(|seg| seg == ".." || seg == ".")
}

fn matches_prefix_boundary(clean_path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return clean_path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return clean_path.starts_with(prefix);
    }
    clean_path == prefix
        || (clean_path.starts_with(prefix)
            && clean_path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Finds the first pinned allowlist rule matching `(host, path)` ignoring scheme.
#[cfg(feature = "proxy")]
pub(crate) fn match_pinned_allowlist_by_host_path<'a>(
    host: &str,
    path: &str,
    allowlist: &'a [PinnedAllowRule],
) -> Option<&'a PinnedAllowRule> {
    if host.contains('@') || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if has_unsafe_path(path) {
        return None;
    }
    let clean_path = path.split(['?', '#']).next().unwrap_or(path);
    let h = host.to_ascii_lowercase();
    allowlist.iter().find(|r| {
        r.host.eq_ignore_ascii_case(&h) && matches_prefix_boundary(clean_path, &r.path_prefix)
    })
}

/// Finds the first pinned allowlist rule that matches `(scheme, host, path)`.
pub fn match_pinned_allowlist<'a>(
    scheme: &str,
    host: &str,
    path: &str,
    rules: &'a [PinnedAllowRule],
) -> Option<&'a PinnedAllowRule> {
    if host.contains('@') || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if has_unsafe_path(path) {
        return None;
    }
    let clean_path = path.split(['?', '#']).next().unwrap_or(path);
    let s = scheme.to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    rules.iter().find(|r| {
        r.scheme.eq_ignore_ascii_case(&s)
            && r.host.eq_ignore_ascii_case(&h)
            && matches_prefix_boundary(clean_path, &r.path_prefix)
    })
}

/// Outcome of validating one HTTP redirect hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectDecision {
    pub next_scheme: String,
    pub next_host: String,
    pub next_path: String,
    pub strip_auth_headers: bool,
}

/// Validates an HTTP `30x` redirect location against hop caps, allowlist, and SSRF guards.
pub fn check_redirect(
    orig_scheme: &str,
    orig_host: &str,
    location: &str,
    rules: &[PinnedAllowRule],
    egress_tier: EgressTier,
    redirects_used: u8,
    max_redirects: u8,
) -> Result<RedirectDecision, SandboxError> {
    check_redirect_with_targets(
        orig_scheme,
        orig_host,
        location,
        rules,
        &[],
        egress_tier,
        redirects_used,
        max_redirects,
    )
}

/// Validates an HTTP redirect hop against `rules` and optional cross-origin `redirect_rules`.
#[allow(clippy::too_many_arguments)]
pub fn check_redirect_with_targets(
    orig_scheme: &str,
    orig_host: &str,
    location: &str,
    rules: &[PinnedAllowRule],
    redirect_rules: &[PinnedAllowRule],
    egress_tier: EgressTier,
    redirects_used: u8,
    max_redirects: u8,
) -> Result<RedirectDecision, SandboxError> {
    if egress_tier == EgressTier::AirgapLocal {
        return Err(SandboxError::RedirectBlocked {
            location: location.to_owned(),
        });
    }
    if redirects_used >= max_redirects
        || location.contains('\\')
        || location
            .chars()
            .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::RedirectBlocked {
            location: location.to_owned(),
        });
    }
    let Some((scheme, rest)) = location.split_once("://") else {
        return Err(SandboxError::RedirectBlocked {
            location: location.to_owned(),
        });
    };
    if orig_scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("https") {
        return Err(SandboxError::RedirectBlocked {
            location: location.to_owned(),
        });
    }
    let split_idx = rest.find(['/', '?', '#']);
    let (authority, path_part) = match split_idx {
        Some(idx) => {
            let (a, tail) = rest.split_at(idx);
            if tail.starts_with('/') {
                (a, tail.to_owned())
            } else {
                (a, format!("/{tail}"))
            }
        }
        None => (rest, "/".to_owned()),
    };
    let (host, _port) =
        split_authority_host_port(authority).map_err(|_| SandboxError::RedirectBlocked {
            location: location.to_owned(),
        })?;
    if host.is_empty() {
        return Err(SandboxError::RedirectBlocked {
            location: location.to_owned(),
        });
    }
    if parse_and_check_host_ip(host, egress_tier, false).is_err() {
        return Err(SandboxError::RedirectBlocked {
            location: location.to_owned(),
        });
    }
    let same_origin =
        orig_scheme.eq_ignore_ascii_case(scheme) && orig_host.eq_ignore_ascii_case(authority);
    let primary_ok = match_pinned_allowlist(scheme, host, &path_part, rules).is_some();
    let redirect_ok =
        !same_origin && match_pinned_allowlist(scheme, host, &path_part, redirect_rules).is_some();
    if !primary_ok && !redirect_ok {
        return Err(SandboxError::RedirectBlocked {
            location: location.to_owned(),
        });
    }
    Ok(RedirectDecision {
        next_scheme: scheme.to_ascii_lowercase(),
        next_host: host.to_ascii_lowercase(),
        next_path: path_part,
        strip_auth_headers: !same_origin,
    })
}

pub(crate) fn split_authority_host_port(
    authority: &str,
) -> Result<(&str, Option<u16>), SandboxError> {
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::PolicyDenied(
            "invalid authority header".to_owned(),
        ));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(SandboxError::PolicyDenied(
                "unclosed IPv6 bracket in authority".to_owned(),
            ));
        };
        if host.is_empty() {
            return Err(SandboxError::PolicyDenied(
                "empty IPv6 host in authority".to_owned(),
            ));
        }
        if after.is_empty() {
            return Ok((host, None));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(SandboxError::PolicyDenied(
                "unexpected suffix after IPv6 literal in authority".to_owned(),
            ));
        };
        let port = parse_nonzero_port(port_str)?;
        return Ok((host, Some(port)));
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return Err(SandboxError::PolicyDenied(
                "malformed host:port authority".to_owned(),
            ));
        }
        let port = parse_nonzero_port(port_str)?;
        return Ok((host, Some(port)));
    }
    Ok((authority, None))
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, SandboxError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SandboxError::PolicyDenied(
            "invalid port in authority".to_owned(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| SandboxError::PolicyDenied("port out of range in authority".to_owned()))?;
    if port == 0 {
        return Err(SandboxError::PolicyDenied(
            "port zero rejected in authority".to_owned(),
        ));
    }
    Ok(port)
}

/// Removes spoofable internal proxy headers before forwarding a request.
pub fn strip_anti_spoof_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        let lower = name.trim().to_ascii_lowercase();
        !lower.starts_with("x-srx-")
            && !lower.starts_with("x-forwarded-")
            && lower != "forwarded"
            && lower != "service-worker-allowed"
            && lower != "srx.policy_applied"
            && lower != "srx.telemetry_role"
    });
}

/// Validates a Phase 2 Thunderbolt/USB4 direct link-local peer IP (`ADR-0022`).
///
/// Permits only explicitly allowlisted RFC 3927 IPv4 (`169.254.1.0..=169.254.254.255`) or
/// IPv6 link-local (`fe80::/10`) peers under non-air-gapped egress. Unconditionally rejects
/// cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`) and
/// RFC 3927 reserved edges (`169.254.0.0/24`, `169.254.255.0/24`).
pub fn check_thunderbolt_mesh_peer_ip(
    egress: EgressTier,
    ip: IpAddr,
    paired_allowlist: &[IpCidr],
) -> Result<(), SandboxError> {
    if egress == EgressTier::AirgapLocal {
        return Err(SandboxError::SsrfBlocked {
            target_ip: ip.to_string(),
            rule: "airgap_forbids_thunderbolt_mesh".to_owned(),
        });
    }
    let is_metadata = match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct == [169, 254, 169, 254]
                || oct == [169, 254, 170, 2]
                || (oct[0] == 169 && oct[1] == 254 && (oct[2] == 0 || oct[2] == 255))
        }
        IpAddr::V6(v6) => v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    };
    if is_metadata {
        return Err(SandboxError::SsrfBlocked {
            target_ip: ip.to_string(),
            rule: "cloud_metadata_forbidden".to_owned(),
        });
    }
    let is_link_local = match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 169 && oct[1] == 254 && (1..=254).contains(&oct[2])
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    if !is_link_local {
        return Err(SandboxError::SsrfBlocked {
            target_ip: ip.to_string(),
            rule: "thunderbolt_requires_link_local".to_owned(),
        });
    }
    if !paired_allowlist.iter().any(|cidr| cidr.contains(ip)) {
        return Err(SandboxError::SsrfBlocked {
            target_ip: ip.to_string(),
            rule: "thunderbolt_peer_not_allowlisted".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod thunderbolt_tests {
    use super::*;

    #[test]
    fn thunderbolt_link_local_gate_blocks_metadata_airgap_and_unpaired()
    -> Result<(), Box<dyn std::error::Error>> {
        let wide_v4 = IpCidr::parse("169.254.0.0/16")?;
        let wide_v6 = IpCidr::parse("fe80::/10")?;
        let allow = [wide_v4, wide_v6];

        let peer_v4: IpAddr = "169.254.10.2".parse()?;
        let peer_v6: IpAddr = "fe80::2".parse()?;
        let imds_v4: IpAddr = "169.254.169.254".parse()?;
        let ecs_v4: IpAddr = "169.254.170.2".parse()?;
        let imds_v6: IpAddr = "fd00:ec2::254".parse()?;
        let edge_v4: IpAddr = "169.254.0.1".parse()?;
        let loopback: IpAddr = "127.0.0.1".parse()?;
        let global: IpAddr = "1.1.1.1".parse()?;

        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, peer_v4, &allow).is_ok());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, peer_v6, &allow).is_ok());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::AirgapLocal, peer_v4, &allow).is_err());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, imds_v4, &allow).is_err());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, ecs_v4, &allow).is_err());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, imds_v6, &allow).is_err());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, edge_v4, &allow).is_err());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, peer_v4, &[]).is_err());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, loopback, &allow).is_err());
        assert!(check_thunderbolt_mesh_peer_ip(EgressTier::LanVpnMesh, global, &allow).is_err());
        Ok(())
    }

    #[test]
    fn host_and_path_guards_block_empty_hosts_and_encoded_crlf_queries() {
        for empty_host in ["", ".", "...", "[]"] {
            assert!(parse_and_check_host_ip(empty_host, EgressTier::InternetRelay, false).is_err());
            assert!(
                parse_and_check_host_with_policy(empty_host, &SsrfPolicy::InternetRelay).is_err()
            );
        }
        assert!(has_unsafe_path("/v1/items?q=foo%0d%0aX-Injected:1"));
        assert!(has_unsafe_path("/v1/items?q=foo%00bar"));
        assert!(!has_unsafe_path("/v1/items?q=ok"));
    }
}
