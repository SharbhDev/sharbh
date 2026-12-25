//! Ephemeral loopback-only `PreviewProxy` isolating worktree cookies and origins.

use crate::broker::is_bidi_or_invisible_control;
use crate::{PreviewProxy, PreviewRoute, SandboxError};
use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Name of the host-locked preview isolation cookie.
pub const PREVIEW_COOKIE_NAME: &str = "__Host-srx_preview";

/// Maximum concurrent active routes retained in [`LoopbackPreviewProxy`].
pub const MAX_PREVIEW_ROUTES: usize = 256;

fn is_invalid_route_ident(raw: &str) -> bool {
    raw.is_empty()
        || raw.len() > 128
        || raw.trim() != raw
        || raw.chars().any(|ch| {
            is_bidi_or_invisible_control(ch)
                || ch.is_whitespace()
                || ch == ':'
                || matches!(
                    ch,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{115F}'
                        | '\u{1160}'
                        | '\u{17B4}'
                        | '\u{17B5}'
                        | '\u{180E}'
                        | '\u{3164}'
                        | '\u{FFA0}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

/// Thread-safe in-memory route table enforcing flat `.localhost` hosts and lease TTLs.
pub struct LoopbackPreviewProxy {
    routes: Mutex<BTreeMap<String, RegisteredRoute>>,
    secret_key: Zeroizing<[u8; 32]>,
}

struct RegisteredRoute {
    route: PreviewRoute,
    cookie_token: Zeroizing<String>,
}

impl Default for LoopbackPreviewProxy {
    fn default() -> Self {
        Self::new()
    }
}

fn generate_preview_secret() -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    for i in 0..8u64 {
        let mut s = RandomState::new().build_hasher();
        s.write_u64(i);
        hasher.update(&s.finish().to_le_bytes());
    }
    hasher.update(&std::process::id().to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(&nanos.to_le_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(hasher.finalize().as_bytes());
    key
}

impl LoopbackPreviewProxy {
    /// Creates an empty loopback preview proxy route table with a per-instance secret key.
    pub fn new() -> Self {
        Self {
            routes: Mutex::new(BTreeMap::new()),
            secret_key: generate_preview_secret(),
        }
    }

    /// Formats a flat RFC 6761 single-label host `<branch>-<short-hash>.localhost`.
    pub fn format_loopback_host(branch_slug: &str, worktree_id: &str) -> String {
        let mut sanitized = String::with_capacity(branch_slug.len());
        for ch in branch_slug.chars() {
            if ch.is_ascii_alphanumeric() {
                sanitized.push(ch.to_ascii_lowercase());
            } else if ch == '-' || ch == '_' || ch == '/' {
                sanitized.push('-');
            }
        }
        let sanitized = sanitized.trim_matches('-');
        let truncated = &sanitized[..sanitized.len().min(32)].trim_end_matches('-');
        let prefix = if truncated.is_empty() {
            "wt"
        } else {
            truncated
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"srx-preview-host-v1\0");
        update_len_prefixed(&mut hasher, branch_slug);
        update_len_prefixed(&mut hasher, worktree_id);
        let digest = hasher.finalize();
        let short_hash = &digest.to_hex()[..8];
        format!("{prefix}-{short_hash}.localhost")
    }

    /// Validates that `host` is a single-label `<label>.localhost` host with no nested dots.
    pub fn is_valid_flat_localhost(host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        let Some(label) = lower.strip_suffix(".localhost") else {
            return false;
        };
        !label.is_empty()
            && label.len() <= 63
            && !label.contains('.')
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    /// Issues a deterministic 128-bit hex token for a registered preview route.
    pub fn cookie_token_for(&self, branch_slug: &str) -> Option<String> {
        let guard = self.routes.lock().ok()?;
        guard
            .get(branch_slug)
            .map(|r| r.cookie_token.as_str().to_owned())
    }

    /// Removes all preview routes whose lease has expired at `now_ns` and returns how many were purged.
    pub fn purge_expired(&self, now_ns: i64) -> Result<usize, SandboxError> {
        let mut guard = self
            .routes
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("preview route lock poisoned".into()))?;
        let before = guard.len();
        guard.retain(|_, v| v.route.expires_ns > now_ns);
        Ok(before.saturating_sub(guard.len()))
    }

    /// Validates cookie, `Origin`, and `Sec-Fetch-Site` on state-changing or WebSocket requests.
    pub fn authorize_request(
        &self,
        branch_slug: &str,
        cookie_value: &str,
        origin_host: Option<&str>,
        sec_fetch_site: Option<&str>,
        now_ns: i64,
    ) -> Result<u16, SandboxError> {
        let guard = self
            .routes
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("preview route lock poisoned".into()))?;
        let Some(entry) = guard.get(branch_slug) else {
            return Err(SandboxError::SsrfBlocked {
                target_ip: branch_slug.to_owned(),
                rule: "preview_route_unleased".to_owned(),
            });
        };
        if entry.route.expires_ns <= now_ns {
            return Err(SandboxError::SsrfBlocked {
                target_ip: entry.route.loopback_host.clone(),
                rule: "preview_route_expired".to_owned(),
            });
        }
        let cookie_ok = bool::from(cookie_value.as_bytes().ct_eq(entry.cookie_token.as_bytes()));
        if !cookie_ok {
            return Err(SandboxError::PolicyDenied(
                "missing or invalid __Host-srx_preview cookie".to_owned(),
            ));
        }
        if let Some(sfs) = sec_fetch_site
            && !sfs.eq_ignore_ascii_case("same-origin")
        {
            return Err(SandboxError::PolicyDenied(
                "cross-site preview request rejected".to_owned(),
            ));
        }
        if let Some(origin) = origin_host
            && !origin.eq_ignore_ascii_case(&entry.route.loopback_host)
        {
            return Err(SandboxError::PolicyDenied(
                "preview origin mismatch rejected".to_owned(),
            ));
        }
        Ok(entry.route.leased_port)
    }
}

impl PreviewProxy for LoopbackPreviewProxy {
    fn register_route(&self, route: &PreviewRoute, now_ns: i64) -> Result<(), SandboxError> {
        if is_invalid_route_ident(&route.branch_slug) || is_invalid_route_ident(&route.worktree_id)
        {
            return Err(SandboxError::PolicyDenied(
                "invalid preview route branch_slug or worktree_id".to_owned(),
            ));
        }
        if route.leased_port == 0 {
            return Err(SandboxError::SsrfBlocked {
                target_ip: route.loopback_host.clone(),
                rule: "preview_unleased_port_zero".to_owned(),
            });
        }
        if route.expires_ns <= now_ns {
            return Err(SandboxError::SsrfBlocked {
                target_ip: route.loopback_host.clone(),
                rule: "preview_route_expired".to_owned(),
            });
        }
        if !Self::is_valid_flat_localhost(&route.loopback_host) {
            return Err(SandboxError::SsrfBlocked {
                target_ip: route.loopback_host.clone(),
                rule: "preview_host_not_flat_localhost".to_owned(),
            });
        }
        let mut mac_hasher = blake3::Hasher::new_keyed(&self.secret_key);
        mac_hasher.update(b"srx-preview-cookie-v1\0");
        update_len_prefixed(&mut mac_hasher, &route.branch_slug);
        update_len_prefixed(&mut mac_hasher, &route.worktree_id);
        mac_hasher.update(&route.leased_port.to_le_bytes());
        mac_hasher.update(&route.expires_ns.to_le_bytes());
        let token_hash = mac_hasher.finalize();
        let cookie_token = Zeroizing::new(token_hash.to_hex()[..32].to_owned());
        let mut guard = self
            .routes
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("preview route lock poisoned".into()))?;
        guard.retain(|_, v| v.route.expires_ns > now_ns);
        if !guard.contains_key(&route.branch_slug) && guard.len() >= MAX_PREVIEW_ROUTES {
            return Err(SandboxError::PolicyDenied(format!(
                "preview route table cap ({MAX_PREVIEW_ROUTES}) reached"
            )));
        }
        for (slug, existing) in guard.iter() {
            if slug != &route.branch_slug
                && (existing
                    .route
                    .loopback_host
                    .eq_ignore_ascii_case(&route.loopback_host)
                    || existing.route.leased_port == route.leased_port)
            {
                return Err(SandboxError::PolicyDenied(
                    "preview host or port already leased to another branch".to_owned(),
                ));
            }
        }
        guard.insert(
            route.branch_slug.clone(),
            RegisteredRoute {
                route: route.clone(),
                cookie_token,
            },
        );
        Ok(())
    }

    fn remove_route(&self, branch_slug: &str) -> Result<(), SandboxError> {
        let mut guard = self
            .routes
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("preview route lock poisoned".into()))?;
        guard.remove(branch_slug);
        Ok(())
    }

    fn remove_worktree_routes(&self, worktree_id: &str) -> Result<u64, SandboxError> {
        let mut guard = self
            .routes
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("preview route lock poisoned".into()))?;
        let before = guard.len();
        guard.retain(|_, v| v.route.worktree_id != worktree_id);
        let removed = before.saturating_sub(guard.len());
        Ok(removed as u64)
    }

    fn list_routes(&self, now_ns: i64) -> Result<Vec<PreviewRoute>, SandboxError> {
        let guard = self
            .routes
            .lock()
            .map_err(|_| SandboxError::HelperSpawnFailed("preview route lock poisoned".into()))?;
        Ok(guard
            .values()
            .filter(|e| e.route.expires_ns > now_ns)
            .map(|e| e.route.clone())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_loopback_host_avoids_delimiter_collisions_and_trailing_hyphens() {
        let h1 = LoopbackPreviewProxy::format_loopback_host("a:b", "c");
        let h2 = LoopbackPreviewProxy::format_loopback_host("a", "b:c");
        assert_ne!(h1, h2);
        assert!(LoopbackPreviewProxy::is_valid_flat_localhost(&h1));
        assert!(LoopbackPreviewProxy::is_valid_flat_localhost(&h2));

        let slug = format!("{}-tail", "a".repeat(31));
        let h3 = LoopbackPreviewProxy::format_loopback_host(&slug, "wt-1");
        assert!(LoopbackPreviewProxy::is_valid_flat_localhost(&h3));
        assert!(!h3.contains("--"));
    }

    #[test]
    fn register_route_rejects_whitespace_colon_and_unicode_tag_identifiers() {
        let proxy = LoopbackPreviewProxy::new();
        let host = LoopbackPreviewProxy::format_loopback_host("feat", "wt-1");
        for bad in [" feat", "feat ", "fe at", "a:b", "feat\u{E0041}"] {
            let r_slug = PreviewRoute {
                branch_slug: bad.to_owned(),
                worktree_id: "wt-1".to_owned(),
                leased_port: 4100,
                loopback_host: host.clone(),
                expires_ns: 2_000,
            };
            assert!(proxy.register_route(&r_slug, 1_000).is_err());

            let r_wt = PreviewRoute {
                branch_slug: "feat".to_owned(),
                worktree_id: bad.to_owned(),
                leased_port: 4100,
                loopback_host: host.clone(),
                expires_ns: 2_000,
            };
            assert!(proxy.register_route(&r_wt, 1_000).is_err());
        }
    }
}
