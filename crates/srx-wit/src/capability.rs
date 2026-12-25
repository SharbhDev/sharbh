//! Typed `WASI 0.3` WIT interface identifiers and capability sets (`FF-116`).

use crate::error::WitError;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

/// Hard cap on `put-blob` payloads (`16 MiB`, ADR-0007).
pub const MAX_PUT_BLOB_BYTES: usize = 16 * 1024 * 1024;

/// Maximum capabilities a single plugin manifest may declare.
pub const MAX_CAPABILITIES_PER_PLUGIN: usize = 64;

/// Maximum byte length of a validated [`WitInterfaceId`].
pub const MAX_INTERFACE_ID_BYTES: usize = 128;

/// Validated `namespace:package/interface@major.minor.patch` WIT identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct WitInterfaceId(String);

impl<'de> Deserialize<'de> for WitInterfaceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn is_valid_kebab(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.ends_with('-')
        && !s.contains("--")
}

fn is_valid_semver(s: &str) -> bool {
    let mut parts = s.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [maj, min, pat].iter().all(|p| {
        !p.is_empty()
            && !(p.len() > 1 && p.starts_with('0'))
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok()
    })
}

impl WitInterfaceId {
    /// Parses and validates `namespace:package/interface@major.minor.patch`.
    pub fn parse(raw: &str) -> Result<Self, WitError> {
        if raw.is_empty() || raw.len() > MAX_INTERFACE_ID_BYTES {
            return Err(WitError::InvalidInterfaceId(
                "interface id must be 1..=128 bytes".to_owned(),
            ));
        }
        let Some((left, version)) = raw.split_once('@') else {
            return Err(WitError::InvalidInterfaceId(format!(
                "missing '@version' in '{raw}'"
            )));
        };
        if !is_valid_semver(version) {
            return Err(WitError::InvalidInterfaceId(format!(
                "invalid semver '{version}' in '{raw}'"
            )));
        }
        let Some((ns_pkg, iface)) = left.split_once('/') else {
            return Err(WitError::InvalidInterfaceId(format!(
                "missing '/interface' in '{raw}'"
            )));
        };
        let Some((ns, pkg)) = ns_pkg.split_once(':') else {
            return Err(WitError::InvalidInterfaceId(format!(
                "missing 'namespace:' in '{raw}'"
            )));
        };
        if !is_valid_kebab(ns) || !is_valid_kebab(pkg) || !is_valid_kebab(iface) {
            return Err(WitError::InvalidInterfaceId(format!(
                "invalid kebab-case segment in '{raw}'"
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Typed host capability declared in a plugin manifest or Codemode plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind")]
pub enum WitCapability {
    BlobRead,
    BlobWrite,
    ToolInvoke { tool_name: String },
    EventEmit,
    ClockRead,
    Custom(WitInterfaceId),
}

impl<'de> Deserialize<'de> for WitCapability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "kind", deny_unknown_fields)]
        enum RawWitCapability {
            BlobRead,
            BlobWrite,
            ToolInvoke { tool_name: String },
            EventEmit,
            ClockRead,
            Custom(WitInterfaceId),
        }
        let cap = match RawWitCapability::deserialize(deserializer)? {
            RawWitCapability::BlobRead => Self::BlobRead,
            RawWitCapability::BlobWrite => Self::BlobWrite,
            RawWitCapability::ToolInvoke { tool_name } => Self::ToolInvoke { tool_name },
            RawWitCapability::EventEmit => Self::EventEmit,
            RawWitCapability::ClockRead => Self::ClockRead,
            RawWitCapability::Custom(id) => Self::Custom(id),
        };
        cap.validate().map_err(serde::de::Error::custom)?;
        Ok(cap)
    }
}

impl WitCapability {
    /// Validates internal capability bounds and identifiers.
    pub fn validate(&self) -> Result<(), WitError> {
        match self {
            Self::ToolInvoke { tool_name } => {
                let first = tool_name.as_bytes().first().copied();
                let last = tool_name.as_bytes().last().copied();
                if tool_name.is_empty()
                    || tool_name.len() > 64
                    || tool_name.contains("..")
                    || tool_name.contains("::")
                    || !first.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
                    || matches!(last, Some(b'.' | b'-' | b':'))
                    || !tool_name.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || b == b'_'
                            || b == b'-'
                            || b == b'.'
                            || b == b':'
                    })
                {
                    return Err(WitError::InvalidManifest(format!(
                        "invalid tool_name '{tool_name}' in ToolInvoke capability"
                    )));
                }
                Ok(())
            }
            Self::Custom(id) => {
                let _ = WitInterfaceId::parse(id.as_str())?;
                Ok(())
            }
            Self::BlobRead | Self::BlobWrite | Self::EventEmit | Self::ClockRead => Ok(()),
        }
    }

    /// Returns the canonical WIT interface string associated with this capability.
    pub fn interface_id(&self) -> &str {
        match self {
            Self::BlobRead | Self::BlobWrite => "sharbh:core/blob-store@1.0.0",
            Self::ToolInvoke { .. } => "sharbh:core/tool-host@1.0.0",
            Self::EventEmit => "sharbh:core/event-stream@1.0.0",
            Self::ClockRead => "wasi:clocks/monotonic-clock@0.3.0",
            Self::Custom(id) => id.as_str(),
        }
    }
}

/// Validated, bounded set of declared [`WitCapability`] grants.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct WitCapabilitySet {
    caps: BTreeSet<WitCapability>,
}

impl<'de> Deserialize<'de> for WitCapabilitySet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawCapabilitySet {
            caps: Vec<WitCapability>,
        }
        let raw = RawCapabilitySet::deserialize(deserializer)?;
        Self::from_declared(raw.caps).map_err(serde::de::Error::custom)
    }
}

impl WitCapabilitySet {
    /// Builds a validated capability set from declared manifest entries.
    pub fn from_declared(declared: Vec<WitCapability>) -> Result<Self, WitError> {
        if declared.len() > MAX_CAPABILITIES_PER_PLUGIN {
            return Err(WitError::InvalidManifest(format!(
                "declared capabilities count {} exceeds limit {MAX_CAPABILITIES_PER_PLUGIN}",
                declared.len()
            )));
        }
        let mut caps = BTreeSet::new();
        for cap in declared {
            cap.validate()?;
            caps.insert(cap);
        }
        Ok(Self { caps })
    }

    /// Returns whether `cap` is explicitly granted by this set.
    pub fn contains(&self, cap: &WitCapability) -> bool {
        if self.caps.contains(cap) {
            return true;
        }
        // A ToolInvoke("*") wildcard is intentionally NOT supported (fail-closed exact grant).
        false
    }

    /// Verifies that every required import capability is explicitly declared.
    pub fn validate_required_imports(&self, required: &[WitCapability]) -> Result<(), WitError> {
        for req in required {
            req.validate()?;
            if !self.contains(req) {
                return Err(WitError::UndeclaredCapability(format!(
                    "{} ({req:?})",
                    req.interface_id()
                )));
            }
        }
        Ok(())
    }

    /// Iterates declared capabilities in deterministic sorted order.
    pub fn iter(&self) -> impl Iterator<Item = &WitCapability> {
        self.caps.iter()
    }

    pub fn len(&self) -> usize {
        self.caps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty()
    }
}

/// Enforces the `16 MiB` `put-blob` payload cap (`ADR-0007`).
pub fn validate_blob_size(len: usize) -> Result<(), WitError> {
    if len > MAX_PUT_BLOB_BYTES {
        return Err(WitError::BlobTooLarge {
            bytes: len,
            limit: MAX_PUT_BLOB_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wit_interface_ids_strictly() {
        assert!(WitInterfaceId::parse("sharbh:core/blob-store@1.0.0").is_ok());
        assert!(WitInterfaceId::parse("wasi:clocks/monotonic-clock@0.3.0").is_ok());
        assert!(WitInterfaceId::parse("bad").is_err());
        assert!(WitInterfaceId::parse("Sharbh:core/x@1.0.0").is_err());
        assert!(WitInterfaceId::parse("sharbh:core/x@1.0").is_err());
        assert!(WitInterfaceId::parse("sharbh:-bad/x@1.0.0").is_err());
    }

    #[test]
    fn rejects_undeclared_capabilities_and_oversized_blobs() -> Result<(), WitError> {
        let set = WitCapabilitySet::from_declared(vec![
            WitCapability::BlobRead,
            WitCapability::ToolInvoke {
                tool_name: "read_file".to_owned(),
            },
        ])?;
        assert!(
            set.validate_required_imports(&[WitCapability::BlobRead])
                .is_ok()
        );
        assert!(matches!(
            set.validate_required_imports(&[WitCapability::BlobWrite]),
            Err(WitError::UndeclaredCapability(_))
        ));
        assert!(matches!(
            set.validate_required_imports(&[WitCapability::ToolInvoke {
                tool_name: "write_file".to_owned()
            }]),
            Err(WitError::UndeclaredCapability(_))
        ));
        assert!(validate_blob_size(MAX_PUT_BLOB_BYTES).is_ok());
        assert!(matches!(
            validate_blob_size(MAX_PUT_BLOB_BYTES + 1),
            Err(WitError::BlobTooLarge { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_invalid_kebab_segments_and_validates_capability_on_deserialize()
    -> Result<(), serde_json::Error> {
        for bad_id in [
            "0ns:pkg/iface@1.0.0",
            "sharbh:0pkg/iface@1.0.0",
            "sharbh:core/0iface@1.0.0",
            "sharbh:core/my--iface@1.0.0",
        ] {
            assert!(WitInterfaceId::parse(bad_id).is_err());
        }

        for bad_tool in [".hidden", "trail.", "-flag", "trail-", "ns::tool"] {
            let j = format!(r#"{{"kind":"ToolInvoke","tool_name":"{bad_tool}"}}"#);
            assert!(serde_json::from_str::<WitCapability>(&j).is_err());
        }

        let valid: WitCapability =
            serde_json::from_str(r#"{"kind":"ToolInvoke","tool_name":"fs:read_file"}"#)?;
        assert_eq!(
            valid,
            WitCapability::ToolInvoke {
                tool_name: "fs:read_file".to_owned()
            }
        );
        Ok(())
    }
}
