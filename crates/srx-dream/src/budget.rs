//! Fail-closed budget caps, stop reasons, and error types for `srx-dream`.

use serde::{Deserialize, Deserializer, Serialize, de};
use srx_oracle::OracleError;
use srx_proto::EgressTier;
use thiserror::Error;

/// Hard ceiling for refinement rounds per dream run.
pub const MAX_DREAM_ROUNDS_CAP: u32 = 50;
/// Hard ceiling for consecutive non-improving rounds before stopping.
pub const MAX_DREAM_STALL_CAP: u32 = 10;
/// Hard ceiling for total tokens consumed per dream run.
pub const MAX_DREAM_TOKENS_CAP: u64 = 2_000_000;
/// Hard ceiling for cumulative wall time in milliseconds per dream run (`1 hour`).
pub const MAX_DREAM_WALL_MS_CAP: u64 = 3_600_000;
/// Hard ceiling for holdout oracle probes submitted per dream run.
pub const MAX_DREAM_ORACLE_PROBES_CAP: u32 = 50;
/// Maximum normalized candidate quality score (`1.000`).
pub const MAX_SCORE_MILLI: u32 = 1_000;

/// Errors returned by `srx-dream` budget checks, redaction, ledger recovery, or execution.
#[derive(Debug, Error)]
pub enum DreamError {
    #[error("invalid dream budget: {0}")]
    InvalidBudget(String),
    #[error("srx-dream requires AirgapLocal egress; got {0:?}")]
    EgressNotAirgapLocal(EgressTier),
    #[error("prompt or secret leak blocked before admission: {0}")]
    PromptOrSecretLeakDetected(String),
    #[error("oracle barrier error: {0}")]
    Oracle(#[from] OracleError),
    #[error("dream ledger error: {0}")]
    Ledger(String),
    #[error("proposer error: {0}")]
    Proposer(String),
    #[error("verifier error: {0}")]
    Verifier(String),
}

/// Fail-closed execution budget enforcing offline operation and finite resource caps (`FF-040`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DreamBudget {
    pub max_rounds: u32,
    pub max_stall_rounds: u32,
    pub max_total_tokens: u64,
    pub max_wall_ms: u64,
    pub max_oracle_probes: u32,
    pub egress_tier: EgressTier,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDreamBudget {
    max_rounds: u32,
    max_stall_rounds: u32,
    max_total_tokens: u64,
    max_wall_ms: u64,
    max_oracle_probes: u32,
    egress_tier: EgressTier,
}

impl<'de> Deserialize<'de> for DreamBudget {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawDreamBudget::deserialize(deserializer)?;
        let budget = Self {
            max_rounds: raw.max_rounds,
            max_stall_rounds: raw.max_stall_rounds,
            max_total_tokens: raw.max_total_tokens,
            max_wall_ms: raw.max_wall_ms,
            max_oracle_probes: raw.max_oracle_probes,
            egress_tier: raw.egress_tier,
        };
        budget.validate().map_err(de::Error::custom)?;
        Ok(budget)
    }
}

impl Default for DreamBudget {
    fn default() -> Self {
        Self {
            max_rounds: 8,
            max_stall_rounds: 3,
            max_total_tokens: 100_000,
            max_wall_ms: 120_000,
            max_oracle_probes: 4,
            egress_tier: EgressTier::AirgapLocal,
        }
    }
}

impl DreamBudget {
    /// Verifies `AirgapLocal` egress and bounded non-zero resource caps.
    pub fn validate(&self) -> Result<(), DreamError> {
        if self.egress_tier != EgressTier::AirgapLocal {
            return Err(DreamError::EgressNotAirgapLocal(self.egress_tier));
        }
        if self.max_rounds == 0 || self.max_rounds > MAX_DREAM_ROUNDS_CAP {
            return Err(DreamError::InvalidBudget(format!(
                "max_rounds={} outside 1..={MAX_DREAM_ROUNDS_CAP}",
                self.max_rounds
            )));
        }
        if self.max_stall_rounds == 0 || self.max_stall_rounds > MAX_DREAM_STALL_CAP {
            return Err(DreamError::InvalidBudget(format!(
                "max_stall_rounds={} outside 1..={MAX_DREAM_STALL_CAP}",
                self.max_stall_rounds
            )));
        }
        if self.max_total_tokens == 0 || self.max_total_tokens > MAX_DREAM_TOKENS_CAP {
            return Err(DreamError::InvalidBudget(format!(
                "max_total_tokens={} outside 1..={MAX_DREAM_TOKENS_CAP}",
                self.max_total_tokens
            )));
        }
        if self.max_wall_ms == 0 || self.max_wall_ms > MAX_DREAM_WALL_MS_CAP {
            return Err(DreamError::InvalidBudget(format!(
                "max_wall_ms={} outside 1..={MAX_DREAM_WALL_MS_CAP}",
                self.max_wall_ms
            )));
        }
        if self.max_oracle_probes == 0 || self.max_oracle_probes > MAX_DREAM_ORACLE_PROBES_CAP {
            return Err(DreamError::InvalidBudget(format!(
                "max_oracle_probes={} outside 1..={MAX_DREAM_ORACLE_PROBES_CAP}",
                self.max_oracle_probes
            )));
        }
        Ok(())
    }
}

/// Terminal stop reason recorded for every `srx-dream` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Admitted,
    ProposerExhausted,
    MaxRoundsExhausted,
    TokenBudgetExhausted,
    WallTimeBudgetExhausted,
    StallLimitReached,
    OracleBudgetExhausted,
    DetectorInert,
    ReadOnlyViolation,
    SecretLeakBlocked,
}

/// Mutable accounting tracker for one `srx-dream` run.
#[derive(Debug, Clone)]
pub struct DreamBudgetTracker {
    budget: DreamBudget,
    pub rounds_used: u32,
    pub consecutive_stalls: u32,
    pub tokens_used: u64,
    pub wall_ms_used: u64,
    pub oracle_probes_used: u32,
    pub best_score_milli: Option<u32>,
}

impl DreamBudgetTracker {
    /// Creates a validated tracker starting from zero usage.
    pub fn new(budget: DreamBudget) -> Result<Self, DreamError> {
        budget.validate()?;
        Ok(Self {
            budget,
            rounds_used: 0,
            consecutive_stalls: 0,
            tokens_used: 0,
            wall_ms_used: 0,
            oracle_probes_used: 0,
            best_score_milli: None,
        })
    }

    /// Returns the remaining token allowance.
    pub const fn remaining_tokens(&self) -> u64 {
        self.budget
            .max_total_tokens
            .saturating_sub(self.tokens_used)
    }

    /// Returns the remaining wall-time allowance in milliseconds.
    pub const fn remaining_wall_ms(&self) -> u64 {
        self.budget.max_wall_ms.saturating_sub(self.wall_ms_used)
    }

    /// Returns the remaining holdout oracle probe allowance.
    pub const fn remaining_oracle_probes(&self) -> u32 {
        self.budget
            .max_oracle_probes
            .saturating_sub(self.oracle_probes_used)
    }

    /// Checks whether round, token, wall-time, or stall caps prevent starting another round.
    pub const fn pre_round_stop(&self) -> Option<StopReason> {
        if self.rounds_used >= self.budget.max_rounds {
            Some(StopReason::MaxRoundsExhausted)
        } else if self.consecutive_stalls >= self.budget.max_stall_rounds {
            Some(StopReason::StallLimitReached)
        } else if self.tokens_used >= self.budget.max_total_tokens {
            Some(StopReason::TokenBudgetExhausted)
        } else if self.wall_ms_used >= self.budget.max_wall_ms {
            Some(StopReason::WallTimeBudgetExhausted)
        } else {
            None
        }
    }

    /// Charges a proposal's round, token, and wall-time consumption fail-closed before grading.
    pub fn charge_proposal(&mut self, tokens: u64, wall_ms: u64) -> Option<StopReason> {
        if let Some(stop) = self.pre_round_stop() {
            return Some(stop);
        }
        let next_tokens = self.tokens_used.saturating_add(tokens);
        if next_tokens > self.budget.max_total_tokens {
            self.tokens_used = self.budget.max_total_tokens;
            return Some(StopReason::TokenBudgetExhausted);
        }
        let next_wall = self.wall_ms_used.saturating_add(wall_ms);
        if next_wall > self.budget.max_wall_ms {
            self.wall_ms_used = self.budget.max_wall_ms;
            return Some(StopReason::WallTimeBudgetExhausted);
        }
        self.rounds_used = self.rounds_used.saturating_add(1);
        self.tokens_used = next_tokens;
        self.wall_ms_used = next_wall;
        None
    }

    /// Reserves one holdout oracle probe slot before invoking `OracleBarrier::evaluate`.
    pub fn reserve_oracle_probe(&mut self) -> Option<StopReason> {
        if self.oracle_probes_used >= self.budget.max_oracle_probes {
            return Some(StopReason::OracleBudgetExhausted);
        }
        self.oracle_probes_used = self.oracle_probes_used.saturating_add(1);
        None
    }

    /// Updates stall tracking from a candidate score and returns `StallLimitReached` at the cap.
    pub fn record_score(&mut self, score_milli: u32) -> Option<StopReason> {
        let score_milli = score_milli.min(MAX_SCORE_MILLI);
        let improved = match self.best_score_milli {
            None => true,
            Some(best) => score_milli > best,
        };
        if improved {
            self.best_score_milli = Some(score_milli);
            self.consecutive_stalls = 0;
        } else {
            self.consecutive_stalls = self.consecutive_stalls.saturating_add(1);
        }
        if self.consecutive_stalls >= self.budget.max_stall_rounds {
            Some(StopReason::StallLimitReached)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_rejects_invalid_egress_or_zero_budget_caps() {
        let bad_egress = r#"{"max_rounds":1,"max_stall_rounds":1,"max_total_tokens":100,"max_wall_ms":100,"max_oracle_probes":1,"egress_tier":"InternetRelay"}"#;
        assert!(serde_json::from_str::<DreamBudget>(bad_egress).is_err());

        let zero_rounds = r#"{"max_rounds":0,"max_stall_rounds":1,"max_total_tokens":100,"max_wall_ms":100,"max_oracle_probes":1,"egress_tier":"AirgapLocal"}"#;
        assert!(serde_json::from_str::<DreamBudget>(zero_rounds).is_err());
    }

    #[test]
    fn charge_proposal_blocks_zero_cost_bypass_after_exhaustion_or_stall() -> Result<(), DreamError>
    {
        let mut tok_tracker = DreamBudgetTracker::new(DreamBudget {
            max_rounds: 5,
            max_total_tokens: 100,
            ..DreamBudget::default()
        })?;
        assert_eq!(tok_tracker.charge_proposal(100, 1), None);
        assert_eq!(
            tok_tracker.charge_proposal(0, 0),
            Some(StopReason::TokenBudgetExhausted)
        );

        let mut stall_tracker = DreamBudgetTracker::new(DreamBudget {
            max_rounds: 5,
            max_stall_rounds: 1,
            ..DreamBudget::default()
        })?;
        assert_eq!(stall_tracker.record_score(500), None);
        assert_eq!(
            stall_tracker.record_score(500),
            Some(StopReason::StallLimitReached)
        );
        assert_eq!(
            stall_tracker.charge_proposal(0, 0),
            Some(StopReason::StallLimitReached)
        );
        Ok(())
    }
}
