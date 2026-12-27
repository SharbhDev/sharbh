//! Migration, dedup, FK cascade, CHECK constraint, and epoch-CAS tests for
//! `KERNEL_V9_USER_VERSION = 9` (`llm_account_quota_state`, `QUOTA_POOL_V1`).

use rusqlite::{Connection, params};
use srx_store::{
    KERNEL_SCHEMA_VERSION, KERNEL_V1_DDL, KERNEL_V2_DDL, KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL,
    KERNEL_V3_DDL, KERNEL_V4_DDL, KERNEL_V5_DDL, KERNEL_V6_DDL, KERNEL_V7_DDL, KERNEL_V8_DDL,
    KERNEL_V8_USER_VERSION, KERNEL_V13_TABLE_COUNT, KERNEL_V13_USER_VERSION, KernelStore,
    LlmAccountQuotaRow, migration_backup_path_for,
};
use std::fs;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn v8_to_v9_migration_dedups_creates_backup_and_enforces_epoch_cas() -> TestResult {
    let dir = std::env::temp_dir().join(format!("srx-store-v9-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    let db_path = dir.join("srx-kernel.db");

    let old_dup = [0x11u8; 16];
    let kept_dup = [0x22u8; 16];
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "{KERNEL_V1_DDL}\n{KERNEL_V2_DDL}\n{KERNEL_V2_SINGLE_HEAVY_GPU_INDEX_DDL}\n{KERNEL_V3_DDL}\n{KERNEL_V4_DDL}\n{KERNEL_V5_DDL}\n{KERNEL_V6_DDL}\n{KERNEL_V7_DDL}\n{KERNEL_V8_DDL}\nPRAGMA user_version = {KERNEL_V8_USER_VERSION};"
        ))?;
        // Seed duplicate (provider, handle_label) rows + prefix pin on the older row.
        conn.execute(
            "INSERT INTO llm_accounts (account_id, provider, handle_label, auth_kind, token_epoch, status, updated_ns)
             VALUES (?1, 'openai', 'work', 'oauth', 0, 'healthy', 100)",
            params![old_dup.as_slice()],
        )?;
        conn.execute(
            "INSERT INTO llm_prefix_pins (prefix_hash, account_id, pinned_ns, expires_ns)
             VALUES (?1, ?2, 100, 200)",
            params![[0xAAu8; 32].as_slice(), old_dup.as_slice()],
        )?;
        conn.execute(
            "INSERT INTO llm_accounts (account_id, provider, handle_label, auth_kind, token_epoch, status, updated_ns)
             VALUES (?1, 'openai', 'work', 'oauth', 2, 'healthy', 200)",
            params![kept_dup.as_slice()],
        )?;
    }

    let store = KernelStore::open(&db_path)?;
    assert_eq!(KERNEL_SCHEMA_VERSION, KERNEL_V13_USER_VERSION);
    assert_eq!(store.user_version()?, KERNEL_V13_USER_VERSION);
    assert_eq!(store.table_count()?, KERNEL_V13_TABLE_COUNT);
    let bak = migration_backup_path_for(&db_path, KERNEL_V13_USER_VERSION);
    assert!(bak.is_file(), "missing v9 backup: {}", bak.display());

    // Dedup kept the newer row and cleared orphaned prefix pin cleanly.
    let refs = store.list_llm_account_refs()?;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].account_id, kept_dup);
    assert_eq!(refs[0].token_epoch, 2);

    // CAS token_epoch advance succeeds on matching epoch and rejects stale epoch.
    assert_eq!(store.cas_advance_llm_token_epoch(kept_dup, 1, 300)?, None);
    assert_eq!(
        store.cas_advance_llm_token_epoch(kept_dup, 2, 300)?,
        Some(3)
    );
    assert_eq!(store.cas_advance_llm_token_epoch(kept_dup, 2, 301)?, None);

    // Stale min_epoch writer is fenced; matching min_epoch writer applies.
    assert!(!store.sync_llm_account_with_epoch(
        kept_dup,
        "openai",
        "work",
        "oauth",
        "cooldown",
        Some("429"),
        1,
        1_000,
        Some(999),
        1,
        Some(2),
        400,
    )?);
    assert!(store.sync_llm_account_with_epoch(
        kept_dup,
        "openai",
        "work",
        "oauth",
        "cooldown",
        Some("429"),
        1,
        1_000,
        Some(999),
        2,
        Some(3),
        401,
    )?);

    // Upsert quota row enforces pool_epoch monotonicity.
    let q_v1 = LlmAccountQuotaRow {
        account_id: kept_dup,
        window_kind: "rolling_7d".to_owned(),
        billing_class: "quota_pack".to_owned(),
        trust_ring: "org_zdr".to_owned(),
        source: "official_header".to_owned(),
        draining: false,
        limit_requests: Some(1000),
        remaining_requests: Some(800),
        limit_tokens: Some(100_000),
        remaining_tokens: Some(75_000),
        reset_at_ns: Some(9_000_000),
        reason_code: None,
        consecutive_faults: 0,
        weight: 2,
        pool_epoch: 5,
        header_parse_fallbacks: 1,
        updated_ns: 500,
    };
    assert!(store.upsert_llm_account_quota_state(&q_v1)?);
    let q_stale = LlmAccountQuotaRow {
        remaining_tokens: Some(1),
        pool_epoch: 4,
        ..q_v1.clone()
    };
    assert!(!store.upsert_llm_account_quota_state(&q_stale)?);
    assert_eq!(
        store.list_llm_account_quota_states()?[0].remaining_tokens,
        Some(75_000)
    );

    // CHECK constraints reject invalid enums.
    let q_bad_ring = LlmAccountQuotaRow {
        trust_ring: "invalid".to_owned(),
        pool_epoch: 6,
        ..q_v1.clone()
    };
    assert!(store.upsert_llm_account_quota_state(&q_bad_ring).is_err());

    // Overflowing i64 quota values fail closed rather than becoming NULL.
    let q_overflow_limit = LlmAccountQuotaRow {
        limit_requests: Some(u64::MAX),
        pool_epoch: 6,
        ..q_v1.clone()
    };
    assert!(
        store
            .upsert_llm_account_quota_state(&q_overflow_limit)
            .is_err()
    );
    let q_overflow_tokens = LlmAccountQuotaRow {
        remaining_tokens: Some((i64::MAX as u64) + 1),
        pool_epoch: 6,
        ..q_v1.clone()
    };
    assert!(
        store
            .upsert_llm_account_quota_state(&q_overflow_tokens)
            .is_err()
    );

    // sync_llm_account_with_epoch rejects zero account_id, epoch overflow, and control/BiDi text.
    assert!(
        store
            .sync_llm_account_with_epoch(
                [0u8; 16], "openai", "work", "oauth", "healthy", None, 0, 0, None, 1, None, 550,
            )
            .is_err()
    );
    assert!(
        store
            .sync_llm_account_with_epoch(
                kept_dup,
                "openai",
                "work",
                "oauth",
                "healthy",
                None,
                0,
                0,
                None,
                1,
                Some(u64::MAX),
                550,
            )
            .is_err()
    );
    assert!(
        store
            .sync_llm_account_with_epoch(
                kept_dup, "open\nai", "work", "oauth", "healthy", None, 0, 0, None, 1, None, 550,
            )
            .is_err()
    );
    assert!(
        store
            .sync_llm_account_with_epoch(
                kept_dup,
                "openai",
                "work",
                "oauth",
                "healthy",
                Some("bad\u{202e}reason"),
                0,
                0,
                None,
                1,
                None,
                550,
            )
            .is_err()
    );

    // Deterministic hydration tie-break: same updated_ns prefers higher pool_epoch.
    let q_tie_higher = LlmAccountQuotaRow {
        window_kind: "rolling_30d".to_owned(),
        trust_ring: "mesh".to_owned(),
        draining: true,
        pool_epoch: 10,
        updated_ns: 500,
        ..q_v1.clone()
    };
    let q_tie_lower = LlmAccountQuotaRow {
        window_kind: "burst".to_owned(),
        trust_ring: "local".to_owned(),
        draining: false,
        pool_epoch: 2,
        updated_ns: 500,
        ..q_v1.clone()
    };
    assert!(store.upsert_llm_account_quota_state(&q_tie_lower)?);
    assert!(store.upsert_llm_account_quota_state(&q_tie_higher)?);
    let tied = store.list_llm_pool_hydration()?;
    assert_eq!(tied.len(), 1);
    assert_eq!(tied[0].trust_ring, "mesh");
    assert!(tied[0].draining);

    // Draining toggle + hydration join reflect latest state.
    assert!(store.set_llm_account_draining(kept_dup, false, 600)?);
    let hydrated = store.list_llm_pool_hydration()?;
    assert_eq!(hydrated.len(), 1);
    assert_eq!(hydrated[0].trust_ring, "mesh");
    assert!(!hydrated[0].draining);

    // Deleting account cascades to llm_account_quota_state.
    assert!(store.remove_llm_account_ref("openai", "work")?);
    assert!(store.list_llm_account_quota_states()?.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn hydrated_ring_and_draining(
    store: &KernelStore,
    account_id: [u8; 16],
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let row = store
        .list_llm_pool_hydration()?
        .into_iter()
        .find(|r| r.account_id == account_id)
        .ok_or("missing hydration row")?;
    Ok((row.trust_ring, row.draining))
}

#[test]
fn draining_toggle_keeps_local_default_ring() -> TestResult {
    let store = KernelStore::open_in_memory()?;
    let ollama = [0x33u8; 16];
    let anthropic = [0x44u8; 16];
    assert!(store.sync_llm_account_with_epoch(
        ollama,
        "ollama",
        "box",
        "static_api_key",
        "healthy",
        None,
        0,
        0,
        None,
        1,
        None,
        100,
    )?);
    assert!(store.sync_llm_account_with_epoch(
        anthropic,
        "anthropic",
        "work",
        "oauth",
        "healthy",
        None,
        0,
        0,
        None,
        1,
        None,
        100,
    )?);

    // No quota row yet: hydration applies the provider default ring.
    assert_eq!(
        hydrated_ring_and_draining(&store, ollama)?,
        ("local".to_owned(), false)
    );
    assert_eq!(
        hydrated_ring_and_draining(&store, anthropic)?,
        ("personal".to_owned(), false)
    );

    // The first drain creates the quota row; the ring must not change.
    assert!(store.set_llm_account_draining(ollama, true, 101)?);
    assert!(store.set_llm_account_draining(anthropic, true, 101)?);
    assert_eq!(
        hydrated_ring_and_draining(&store, ollama)?,
        ("local".to_owned(), true)
    );
    assert_eq!(
        hydrated_ring_and_draining(&store, anthropic)?,
        ("personal".to_owned(), true)
    );

    // A mixed-case provider name follows the same case-insensitive rule.
    let ollama_mixed = [0x66u8; 16];
    assert!(store.sync_llm_account_with_epoch(
        ollama_mixed,
        "Ollama",
        "desk",
        "static_api_key",
        "healthy",
        None,
        0,
        0,
        None,
        1,
        None,
        100,
    )?);
    assert_eq!(
        hydrated_ring_and_draining(&store, ollama_mixed)?,
        ("local".to_owned(), false)
    );
    assert!(store.set_llm_account_draining(ollama_mixed, true, 101)?);
    assert_eq!(
        hydrated_ring_and_draining(&store, ollama_mixed)?,
        ("local".to_owned(), true)
    );

    // The persisted rows carry the provider default ring, not the DDL default.
    let rows = store.list_llm_account_quota_states()?;
    assert_eq!(rows.len(), 3);
    for row in &rows {
        assert_eq!(row.window_kind, "burst");
        assert!(row.draining);
        let expected = if row.account_id == anthropic {
            "personal"
        } else {
            "local"
        };
        assert_eq!(row.trust_ring, expected);
    }

    // Undrain keeps the ring; an unknown account returns false and creates no row.
    assert!(store.set_llm_account_draining(ollama, false, 102)?);
    assert_eq!(
        hydrated_ring_and_draining(&store, ollama)?,
        ("local".to_owned(), false)
    );
    assert!(!store.set_llm_account_draining([0x55u8; 16], true, 103)?);
    assert_eq!(store.list_llm_account_quota_states()?.len(), 3);
    Ok(())
}
