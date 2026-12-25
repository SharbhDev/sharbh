//! Ephemeral cloud VM recipes (`TrustedRepoHead` `.srx/config.toml`) and `cloud_leases`
//! lifecycle manager (`FF-112`, `specs/compute.md` §6.3).

use crate::{RemoteError, validate_cli_identifier, validate_short_id};
use serde::{Deserialize, Serialize};
use srx_proto::ConfigLayer;
use srx_store::{CloudLeaseRecord, KernelStore};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Maximum byte length allowed for `environment_recipes` TOML input (`256 KiB`).
pub const MAX_RECIPES_TOML_BYTES: usize = 256 * 1024;
/// Maximum number of environment recipes allowed in one config document.
pub const MAX_ENVIRONMENT_RECIPES: usize = 64;
/// Maximum CPU cores permitted in one ephemeral cloud VM recipe.
pub const MAX_CLOUD_CPU_CORES: u16 = 256;
/// Maximum memory (MiB) permitted in one ephemeral cloud VM recipe (`2 TiB`).
pub const MAX_CLOUD_MEMORY_MIB: u32 = 2 * 1024 * 1024;
/// Maximum default TTL (seconds) permitted in one ephemeral cloud VM recipe (`24 h`).
pub const MAX_CLOUD_TTL_SECS: u64 = 86_400;

fn is_extended_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Declarative cloud VM recipe parsed strictly from committed Git `HEAD` `.srx/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentRecipe {
    pub name: String,
    pub provider: String,
    pub region: String,
    pub image: String,
    pub cpu_cores: u16,
    pub memory_mib: u32,
    pub default_ttl_secs: u64,
    pub max_spend_micro_usd: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecipe {
    provider: String,
    region: String,
    image: String,
    cpu_cores: u16,
    memory_mib: u32,
    default_ttl_secs: u64,
    max_spend_micro_usd: u64,
}

#[derive(Debug, Deserialize)]
struct RawConfigFile {
    #[serde(default)]
    environment_recipes: BTreeMap<String, RawRecipe>,
}

fn validate_recipe(recipe: &EnvironmentRecipe) -> Result<(), RemoteError> {
    validate_cli_identifier("recipe name", &recipe.name, 64)?;
    validate_cli_identifier("provider", &recipe.provider, 64)?;
    validate_cli_identifier("region", &recipe.region, 64)?;
    validate_short_id("image", &recipe.image, 256)?;
    for (field, value) in [
        ("recipe name", recipe.name.as_str()),
        ("provider", recipe.provider.as_str()),
        ("region", recipe.region.as_str()),
        ("image", recipe.image.as_str()),
    ] {
        if value.chars().any(is_extended_invisible) {
            return Err(RemoteError::InvalidInput(format!(
                "{field} contains invisible or Unicode tag characters"
            )));
        }
    }
    if recipe.image.starts_with('-')
        || recipe.image.contains("..")
        || recipe.image.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\\' | ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '<' | '>' | '?' | '#'
                )
        })
    {
        return Err(RemoteError::InvalidInput(format!(
            "image '{}' contains forbidden CLI or shell characters",
            recipe.image
        )));
    }
    if recipe.cpu_cores == 0
        || recipe.cpu_cores > MAX_CLOUD_CPU_CORES
        || recipe.memory_mib < 256
        || recipe.memory_mib > MAX_CLOUD_MEMORY_MIB
        || recipe.default_ttl_secs == 0
        || recipe.default_ttl_secs > MAX_CLOUD_TTL_SECS
        || recipe.max_spend_micro_usd == 0
    {
        return Err(RemoteError::InvalidInput(format!(
            "recipe '{}' has invalid compute, TTL, or spend bounds",
            recipe.name
        )));
    }
    Ok(())
}

/// Parses `[environment_recipes.<name>]` strictly from `ConfigLayer::TrustedRepoHead` TOML.
pub fn parse_environment_recipes(
    toml_src: &str,
    layer: ConfigLayer,
) -> Result<Vec<EnvironmentRecipe>, RemoteError> {
    if layer != ConfigLayer::TrustedRepoHead {
        return Err(RemoteError::UntrustedConfigLayer(format!("{layer:?}")));
    }
    if toml_src.len() > MAX_RECIPES_TOML_BYTES {
        return Err(RemoteError::InvalidInput(format!(
            "environment_recipes TOML exceeds {MAX_RECIPES_TOML_BYTES} bytes"
        )));
    }
    if toml_src
        .chars()
        .any(|c| is_extended_invisible(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(RemoteError::InvalidInput(
            "environment_recipes TOML contains control, bidirectional, or invisible characters"
                .to_owned(),
        ));
    }
    let parsed: RawConfigFile = toml::from_str(toml_src)
        .map_err(|e| RemoteError::InvalidInput(format!("invalid environment_recipes TOML: {e}")))?;
    if parsed.environment_recipes.len() > MAX_ENVIRONMENT_RECIPES {
        return Err(RemoteError::InvalidInput(format!(
            "environment_recipes count exceeds {MAX_ENVIRONMENT_RECIPES}"
        )));
    }

    let mut recipes = Vec::with_capacity(parsed.environment_recipes.len());
    for (name, raw) in parsed.environment_recipes {
        let recipe = EnvironmentRecipe {
            name,
            provider: raw.provider,
            region: raw.region,
            image: raw.image,
            cpu_cores: raw.cpu_cores,
            memory_mib: raw.memory_mib,
            default_ttl_secs: raw.default_ttl_secs,
            max_spend_micro_usd: raw.max_spend_micro_usd,
        };
        validate_recipe(&recipe)?;
        recipes.push(recipe);
    }
    Ok(recipes)
}

/// Explicit operator consent and cost/TTL ceiling required before cloud VM provisioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudVmApproval {
    pub user_global_opt_in: bool,
    pub operator_approved_cost_micro_usd: u64,
    pub operator_approved_ttl_secs: u64,
}

/// Lifecycle manager persisting cloud VM leases in `srx-kernel.db` `cloud_leases`.
pub struct CloudLeaseManager<'a> {
    store: &'a KernelStore,
}

impl<'a> CloudLeaseManager<'a> {
    pub const fn new(store: &'a KernelStore) -> Self {
        Self { store }
    }

    /// Validates opt-in and cost/TTL approval, then records a `provisioning` lease.
    pub fn provision_lease(
        &self,
        recipe: &EnvironmentRecipe,
        approval: CloudVmApproval,
        client_token: &str,
        now_ns: i64,
    ) -> Result<CloudLeaseRecord, RemoteError> {
        if now_ns < 0 {
            return Err(RemoteError::InvalidInput(
                "now_ns must be non-negative".to_owned(),
            ));
        }
        validate_recipe(recipe)?;
        validate_cli_identifier("client_token", client_token, 128)?;
        if client_token.chars().any(is_extended_invisible) {
            return Err(RemoteError::InvalidInput(
                "client_token contains invisible or Unicode tag characters".to_owned(),
            ));
        }
        if !approval.user_global_opt_in {
            return Err(RemoteError::OptInRequired);
        }
        if approval.operator_approved_cost_micro_usd < recipe.max_spend_micro_usd {
            return Err(RemoteError::ApprovalRequired(format!(
                "approved cost {} < recipe max {}",
                approval.operator_approved_cost_micro_usd, recipe.max_spend_micro_usd
            )));
        }
        if approval.operator_approved_ttl_secs < recipe.default_ttl_secs
            || approval.operator_approved_ttl_secs > MAX_CLOUD_TTL_SECS
        {
            return Err(RemoteError::ApprovalRequired(format!(
                "approved TTL {}s must be within {}..={MAX_CLOUD_TTL_SECS}",
                approval.operator_approved_ttl_secs, recipe.default_ttl_secs
            )));
        }
        let ttl_ns = i64::try_from(recipe.default_ttl_secs)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .ok_or_else(|| RemoteError::InvalidInput("TTL overflow".to_owned()))?;
        let expires_ns = now_ns
            .checked_add(ttl_ns)
            .ok_or_else(|| RemoteError::InvalidInput("expiry overflow".to_owned()))?;
        let record = CloudLeaseRecord {
            lease_id: Uuid::now_v7(),
            client_token: client_token.to_owned(),
            provider: recipe.provider.clone(),
            instance_id: None,
            region: recipe.region.clone(),
            spend_cap_micro_usd: recipe.max_spend_micro_usd,
            state: "provisioning".to_owned(),
            reap_attempts: 0,
            started_ns: now_ns,
            expires_ns,
        };
        self.store
            .insert_cloud_lease(&record)
            .map_err(|e| RemoteError::Storage(e.to_string()))?;
        Ok(record)
    }

    /// Marks a lease `active` with its cloud instance identifier.
    pub fn activate_lease(&self, lease_id: Uuid, instance_id: &str) -> Result<bool, RemoteError> {
        if lease_id.is_nil() {
            return Err(RemoteError::InvalidInput(
                "lease_id must not be nil".to_owned(),
            ));
        }
        validate_cli_identifier("instance_id", instance_id, 128)?;
        if instance_id.chars().any(is_extended_invisible) {
            return Err(RemoteError::InvalidInput(
                "instance_id contains invisible or Unicode tag characters".to_owned(),
            ));
        }
        self.store
            .update_cloud_lease_state(lease_id, "active", 0, Some(instance_id))
            .map_err(|e| RemoteError::Storage(e.to_string()))
    }

    /// Terminates every active or provisioning lease whose `expires_ns <= now_ns`.
    pub fn reap_expired_leases(&self, now_ns: i64) -> Result<Vec<Uuid>, RemoteError> {
        if now_ns < 0 {
            return Err(RemoteError::InvalidInput(
                "now_ns must be non-negative".to_owned(),
            ));
        }
        let active = self
            .store
            .list_active_cloud_leases()
            .map_err(|e| RemoteError::Storage(e.to_string()))?;
        let mut reaped = Vec::new();
        for lease in active {
            if lease.expires_ns <= now_ns {
                let updated = self
                    .store
                    .update_cloud_lease_state(
                        lease.lease_id,
                        "terminated",
                        lease.reap_attempts.saturating_add(1),
                        None,
                    )
                    .map_err(|e| RemoteError::Storage(e.to_string()))?;
                if updated {
                    reaped.push(lease.lease_id);
                }
            }
        }
        Ok(reaped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invisible_toml_negative_clock_and_nil_lease_id() -> Result<(), RemoteError> {
        let tag_toml = "[environment_recipes.dev]\nprovider=\"hetzner\"\nregion=\"eu\"\nimage=\"u24\u{E0041}\"\ncpu_cores=2\nmemory_mib=512\ndefault_ttl_secs=60\nmax_spend_micro_usd=100\n";
        assert!(matches!(
            parse_environment_recipes(tag_toml, ConfigLayer::TrustedRepoHead),
            Err(RemoteError::InvalidInput(_))
        ));

        let store =
            KernelStore::open_in_memory().map_err(|e| RemoteError::Storage(e.to_string()))?;
        let mgr = CloudLeaseManager::new(&store);
        let recipe = EnvironmentRecipe {
            name: "dev".to_owned(),
            provider: "hetzner".to_owned(),
            region: "eu".to_owned(),
            image: "u24".to_owned(),
            cpu_cores: 2,
            memory_mib: 512,
            default_ttl_secs: 60,
            max_spend_micro_usd: 100,
        };
        let approval = CloudVmApproval {
            user_global_opt_in: true,
            operator_approved_cost_micro_usd: 200,
            operator_approved_ttl_secs: 120,
        };
        assert!(matches!(
            mgr.provision_lease(&recipe, approval, "tok-1", -1),
            Err(RemoteError::InvalidInput(_))
        ));
        assert!(matches!(
            mgr.activate_lease(Uuid::nil(), "vm-1"),
            Err(RemoteError::InvalidInput(_))
        ));
        assert!(matches!(
            mgr.reap_expired_leases(-5),
            Err(RemoteError::InvalidInput(_))
        ));
        Ok(())
    }
}
