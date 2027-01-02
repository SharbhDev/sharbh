use srx_kernel::KernelError;
use srx_kernel::shader_interop::{
    BOOT_SENTINEL_FILENAME, BOOT_SENTINEL_SCHEMA, BootSentinelGuard, BootSentinelOutcome,
    GraphicsKillSwitches, MAX_BOOT_SENTINEL_BYTES, MAX_SN_SHADER_ENVELOPE_BYTES,
    MAX_VAULT0_SYNC_TOML_BYTES, ShaderPayloadKind, compile_confined_user_shader_stdio,
    filter_vault0_shader_sync_toml, run_confined_stdio_command, validate_sn_shader_envelope_json,
    validate_sn_shader_envelope_json_with_source_len,
};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(label: &str) -> TempDirGuard {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "srx-shader-interop-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod 0700 {}: {e}", path.display()));
    }
    TempDirGuard(path)
}

fn write_file_mode(path: &Path, content: &[u8], mode: u32) {
    std::fs::write(path, content).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("chmod {mode:o} {}: {e}", path.display()));
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn valid_spirv_header() -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&[0x03, 0x02, 0x23, 0x07]);
    out[4..8].copy_from_slice(&0x0001_0300u32.to_le_bytes());
    out[12..16].copy_from_slice(&1u32.to_le_bytes());
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn sample_spv_envelope(source_hex: &str, spv_bytes: &[u8]) -> String {
    let spv_b64 = encode_base64(spv_bytes);
    let spv_hex = blake3::hash(spv_bytes).to_hex().to_string();
    format!(
        "{{\"schema_ver\":1,\"no_fast_math\":true,\"profile_tier\":\"layer0_bg_v1\",\
\"target\":\"spv\",\"source_blake3\":\"{source_hex}\",\"payload_blake3\":\"{spv_hex}\",\
\"payload_b64\":\"{spv_b64}\",\
\"cost_receipt\":{{\"source_bytes\":128,\"weighted_ir_ops\":16,\"texture_samples\":0,\
\"uniform_bytes\":16,\"local_bytes\":0,\"max_loop_trip\":0}}}}"
    )
}

fn sample_utf8_envelope(source_hex: &str, payload: &str, source_bytes: u64) -> String {
    let payload_hex = blake3::hash(payload.as_bytes()).to_hex().to_string();
    let escaped = serde_json::to_string(payload).unwrap_or_else(|e| panic!("escape payload: {e}"));
    format!(
        "{{\"schema_ver\":1,\"no_fast_math\":true,\"profile_tier\":\"layer0_bg_v1\",\
\"target\":\"wgsl\",\"source_blake3\":\"{source_hex}\",\"payload_blake3\":\"{payload_hex}\",\
\"payload_utf8\":{escaped},\
\"cost_receipt\":{{\"source_bytes\":{source_bytes},\"weighted_ir_ops\":64,\"texture_samples\":0,\
\"uniform_bytes\":64,\"local_bytes\":128,\"max_loop_trip\":8}}}}"
    )
}

#[test]
fn kill_switches_parse_env_and_cli_flags() {
    let off = GraphicsKillSwitches::from_env_and_cli(Some("0"), None, false);
    assert!(!off.disable_shaders);
    assert!(!off.disable_hdr);
    assert!(!off.safe_graphics);

    let on_num = GraphicsKillSwitches::from_env_and_cli(Some("1"), Some("1"), false);
    assert!(on_num.disable_shaders);
    assert!(on_num.disable_hdr);
    assert!(!on_num.safe_graphics);

    let on_true = GraphicsKillSwitches::from_env_and_cli(Some("TrUe"), Some("true"), true);
    assert!(on_true.disable_shaders);
    assert!(on_true.disable_hdr);
    assert!(on_true.safe_graphics);

    let mixed = GraphicsKillSwitches::from_env_and_cli(Some("false"), Some(" 1 "), true);
    assert!(!mixed.disable_shaders);
    assert!(mixed.disable_hdr);
    assert!(mixed.safe_graphics);
}

#[test]
fn boot_sentinel_frame0_and_dormant_clean_exits_stay_armed_next_boot() {
    let dir = make_temp_dir("clean");
    let sentinel = dir.0.join(BOOT_SENTINEL_FILENAME);

    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm 1: {e}")),
        BootSentinelOutcome::Armed
    );
    let armed_text = std::fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(
        armed_text,
        format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus=armed\nboot_seq=1\n")
    );

    BootSentinelGuard::disarm_frame0_or_clean_exit(&dir.0)
        .unwrap_or_else(|e| panic!("disarm 1: {e}"));
    let disarmed_text = std::fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(
        disarmed_text,
        format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus=disarmed\nboot_seq=0\n")
    );

    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm 2: {e}")),
        BootSentinelOutcome::Armed
    );
    BootSentinelGuard::disarm_frame0_or_clean_exit(&dir.0)
        .unwrap_or_else(|e| panic!("disarm 2: {e}"));
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm 3: {e}")),
        BootSentinelOutcome::Armed
    );
}

#[test]
fn boot_sentinel_crash_quarantines_and_requires_explicit_reset() {
    let dir = make_temp_dir("crash");
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm 1: {e}")),
        BootSentinelOutcome::Armed
    );
    // Simulate crash by calling arm again without disarm.
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm 2: {e}")),
        BootSentinelOutcome::Quarantined
    );
    let sentinel = dir.0.join(BOOT_SENTINEL_FILENAME);
    let q_text = std::fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(
        q_text,
        format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus=quarantined\nboot_seq=1\n")
    );
    // Clean exit must leave quarantine intact.
    BootSentinelGuard::disarm_frame0_or_clean_exit(&dir.0)
        .unwrap_or_else(|e| panic!("disarm while quarantined: {e}"));
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm 3: {e}")),
        BootSentinelOutcome::Quarantined
    );
    // Explicit recovery clears quarantine.
    BootSentinelGuard::reset_quarantine(&dir.0).unwrap_or_else(|e| panic!("reset: {e}"));
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm 4: {e}")),
        BootSentinelOutcome::Armed
    );
}

#[test]
fn boot_sentinel_corrupt_and_oversized_fail_closed_to_quarantined() {
    let dir = make_temp_dir("corrupt");
    let sentinel = dir.0.join(BOOT_SENTINEL_FILENAME);

    write_file_mode(&sentinel, b"garbage=yes\n", 0o600);
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm corrupt: {e}")),
        BootSentinelOutcome::Quarantined
    );

    // Corrupt with leading zero boot_seq must also fail closed.
    write_file_mode(
        &sentinel,
        format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus=armed\nboot_seq=01\n").as_bytes(),
        0o600,
    );
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm leading zero: {e}")),
        BootSentinelOutcome::Quarantined
    );

    // Oversized file fails closed.
    write_file_mode(&sentinel, &vec![b'x'; MAX_BOOT_SENTINEL_BYTES + 1], 0o600);
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm oversized: {e}")),
        BootSentinelOutcome::Quarantined
    );
}

#[test]
fn boot_sentinel_disarm_on_corrupt_latches_quarantined_and_missing_refuses() {
    let dir = make_temp_dir("disarm-corrupt");
    let sentinel = dir.0.join(BOOT_SENTINEL_FILENAME);

    // Missing sentinel cannot be silently disarmed.
    assert!(matches!(
        BootSentinelGuard::disarm_frame0_or_clean_exit(&dir.0),
        Err(KernelError::PolicyDenied(_))
    ));
    assert!(!sentinel.exists());

    // Corrupt sentinel must latch quarantined (never disarmed) and return Err.
    write_file_mode(
        &sentinel,
        b"schema=wrong\nstatus=disarmed\nboot_seq=0\n",
        0o600,
    );
    assert!(matches!(
        BootSentinelGuard::disarm_frame0_or_clean_exit(&dir.0),
        Err(KernelError::PolicyDenied(_))
    ));
    let latched = std::fs::read_to_string(&sentinel).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(
        latched,
        format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus=quarantined\nboot_seq=1\n")
    );
}

#[cfg(unix)]
#[test]
fn boot_sentinel_rejects_mode_0644_symlink_and_writes_0600_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = make_temp_dir("mode-symlink");
    let sentinel = dir.0.join(BOOT_SENTINEL_FILENAME);

    // World/group-readable 0644 sentinel must be rejected.
    write_file_mode(
        &sentinel,
        format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus=disarmed\nboot_seq=0\n").as_bytes(),
        0o644,
    );
    assert!(matches!(
        BootSentinelGuard::arm(&dir.0),
        Err(KernelError::PolicyDenied(_))
    ));
    std::fs::remove_file(&sentinel).unwrap_or_else(|e| panic!("remove 0644: {e}"));

    let decoy = dir.0.join("decoy.txt");
    write_file_mode(
        &decoy,
        format!("schema={BOOT_SENTINEL_SCHEMA}\nstatus=disarmed\nboot_seq=0\n").as_bytes(),
        0o600,
    );
    std::os::unix::fs::symlink(&decoy, &sentinel).unwrap_or_else(|e| panic!("symlink: {e}"));

    assert!(matches!(
        BootSentinelGuard::arm(&dir.0),
        Err(KernelError::PolicyDenied(_))
    ));
    assert!(matches!(
        BootSentinelGuard::disarm_frame0_or_clean_exit(&dir.0),
        Err(KernelError::PolicyDenied(_))
    ));
    assert!(matches!(
        BootSentinelGuard::reset_quarantine(&dir.0),
        Err(KernelError::PolicyDenied(_))
    ));

    std::fs::remove_file(&sentinel).unwrap_or_else(|e| panic!("remove symlink: {e}"));
    assert_eq!(
        BootSentinelGuard::arm(&dir.0).unwrap_or_else(|e| panic!("arm real: {e}")),
        BootSentinelOutcome::Armed
    );
    let mode = std::fs::symlink_metadata(&sentinel)
        .unwrap_or_else(|e| panic!("stat sentinel: {e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn validate_shader_envelope_accepts_canonical_utf8_and_spv_b64_and_rejects_violations() {
    let source_hex = "a".repeat(64);
    let valid = sample_utf8_envelope(&source_hex, "@fragment fn main() {}\n", 128);
    let env = validate_sn_shader_envelope_json_with_source_len(&valid, &source_hex, Some(128))
        .unwrap_or_else(|e| panic!("valid envelope rejected: {e}"));
    assert_eq!(env.schema_ver, 1);
    assert!(env.no_fast_math);
    assert_eq!(env.profile_tier, "layer0_bg_v1");
    assert_eq!(env.payload_kind, ShaderPayloadKind::Utf8);
    assert_eq!(env.payload_bytes, b"@fragment fn main() {}\n");
    assert_eq!(env.cost_receipt.texture_samples, 0);

    // Valid SPIR-V 1.3 header base64 envelope.
    let spv_bytes = valid_spirv_header();
    let spv_json = sample_spv_envelope(&source_hex, &spv_bytes);
    let spv_env = validate_sn_shader_envelope_json(&spv_json, &source_hex)
        .unwrap_or_else(|e| panic!("valid spv envelope rejected: {e}"));
    assert_eq!(spv_env.payload_kind, ShaderPayloadKind::Base64Spv);
    assert_eq!(spv_env.payload_bytes, spv_bytes);

    // Accepted SPIR-V header boundaries (version 1.0 and max ID bound 65_536).
    let mut boundary_spv = spv_bytes;
    boundary_spv[4..8].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    boundary_spv[12..16].copy_from_slice(&65_536u32.to_le_bytes());
    assert!(
        validate_sn_shader_envelope_json(
            &sample_spv_envelope(&source_hex, &boundary_spv),
            &source_hex
        )
        .is_ok()
    );

    // Invalid SPIR-V headers (truncated, unaligned, magic, version/reserved, bound, schema).
    assert!(matches!(
        validate_sn_shader_envelope_json(
            &sample_spv_envelope(&source_hex, &spv_bytes[..16]),
            &source_hex
        ),
        Err(KernelError::PolicyDenied(_))
    ));
    let mut unaligned_spv = spv_bytes.to_vec();
    unaligned_spv.push(0);
    assert!(matches!(
        validate_sn_shader_envelope_json(
            &sample_spv_envelope(&source_hex, &unaligned_spv),
            &source_hex
        ),
        Err(KernelError::PolicyDenied(_))
    ));
    let mut bad_magic = spv_bytes;
    bad_magic[0] = 0x00;
    assert!(matches!(
        validate_sn_shader_envelope_json(
            &sample_spv_envelope(&source_hex, &bad_magic),
            &source_hex
        ),
        Err(KernelError::PolicyDenied(_))
    ));
    for bad_ver in [
        0u32,
        0x0001_0001u32,
        0x0002_0000u32,
        0x0001_0301u32,
        0x0101_0300u32,
        0x0001_0400u32,
    ] {
        let mut bad = spv_bytes;
        bad[4..8].copy_from_slice(&bad_ver.to_le_bytes());
        assert!(matches!(
            validate_sn_shader_envelope_json(&sample_spv_envelope(&source_hex, &bad), &source_hex),
            Err(KernelError::PolicyDenied(_))
        ));
    }
    for bad_bound in [0u32, 65_537u32] {
        let mut bad = spv_bytes;
        bad[12..16].copy_from_slice(&bad_bound.to_le_bytes());
        assert!(matches!(
            validate_sn_shader_envelope_json(&sample_spv_envelope(&source_hex, &bad), &source_hex),
            Err(KernelError::PolicyDenied(_))
        ));
    }
    let mut bad_schema = spv_bytes;
    bad_schema[16..20].copy_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        validate_sn_shader_envelope_json(
            &sample_spv_envelope(&source_hex, &bad_schema),
            &source_hex
        ),
        Err(KernelError::PolicyDenied(_))
    ));

    // Tampered payload_blake3 must be rejected.
    let tampered_hex = "d".repeat(64);
    let real_payload_hex = blake3::hash(b"@fragment fn main() {}\n")
        .to_hex()
        .to_string();
    let tampered = valid.replace(&real_payload_hex, &tampered_hex);
    assert!(matches!(
        validate_sn_shader_envelope_json(&tampered, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    // Source length mismatch must be rejected.
    assert!(matches!(
        validate_sn_shader_envelope_json_with_source_len(&valid, &source_hex, Some(64)),
        Err(KernelError::PolicyDenied(_))
    ));

    // Unknown root key and unknown cost_receipt key must be rejected.
    let unknown_root = valid.replace("\"schema_ver\":1,", "\"schema_ver\":1,\"extra\":true,");
    assert!(matches!(
        validate_sn_shader_envelope_json(&unknown_root, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));
    let unknown_receipt =
        valid.replace("\"max_loop_trip\":8", "\"max_loop_trip\":8,\"surprise\":1");
    assert!(matches!(
        validate_sn_shader_envelope_json(&unknown_receipt, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    // Both payload_utf8 and payload_b64 must be rejected.
    let both_payloads = valid.replace(
        "\"payload_utf8\":\"@fragment fn main() {}\\n\",",
        "\"payload_utf8\":\"@fragment fn main() {}\\n\",\"payload_b64\":\"U1BWIQ==\",",
    );
    assert!(matches!(
        validate_sn_shader_envelope_json(&both_payloads, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    let bad_ver = valid.replace("\"schema_ver\":1", "\"schema_ver\":2");
    assert!(matches!(
        validate_sn_shader_envelope_json(&bad_ver, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    let bad_math = valid.replace("\"no_fast_math\":true", "\"no_fast_math\":false");
    assert!(matches!(
        validate_sn_shader_envelope_json(&bad_math, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    let wrong_digest = "c".repeat(64);
    assert!(matches!(
        validate_sn_shader_envelope_json(&valid, &wrong_digest),
        Err(KernelError::PolicyDenied(_))
    ));

    let bad_tex = valid.replace("\"texture_samples\":0", "\"texture_samples\":1");
    assert!(matches!(
        validate_sn_shader_envelope_json(&bad_tex, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    let bad_ops = valid.replace("\"weighted_ir_ops\":64", "\"weighted_ir_ops\":257");
    assert!(matches!(
        validate_sn_shader_envelope_json(&bad_ops, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    // Disallowed control char inside payload_utf8 must be rejected.
    let ctrl_payload = sample_utf8_envelope(&source_hex, "fn main() {}\u{0008}", 128);
    assert!(matches!(
        validate_sn_shader_envelope_json(&ctrl_payload, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    let oversized = " ".repeat(MAX_SN_SHADER_ENVELOPE_BYTES + 1);
    assert!(matches!(
        validate_sn_shader_envelope_json(&oversized, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));
}

#[test]
fn compile_confined_user_shader_rejects_invalid_target() {
    let dir = make_temp_dir("bad-target");
    let fake_bin = dir.0.join("sn-shader");
    write_file_mode(&fake_bin, b"#!/bin/sh\nexit 0\n", 0o700);
    let source_hex = "a".repeat(64);
    let err = compile_confined_user_shader_stdio(
        &dir.0,
        &dir.0.join("srx/shaders/bg.wgsl"),
        &source_hex,
        &[],
        &fake_bin,
        "dxil",
        100,
    );
    assert!(matches!(err, Err(KernelError::PolicyDenied(ref msg)) if msg.contains("target")));
}

#[cfg(unix)]
#[test]
fn confined_stdio_command_kills_sleeping_subprocess_promptly() {
    let sleep_bin = Path::new("/bin/sleep");
    if !sleep_bin.is_file() {
        return;
    }
    let start = Instant::now();
    let err = match run_confined_stdio_command(sleep_bin, &["10"], b"", 150) {
        Ok(out) => panic!("sleeping subprocess must time out, got {} bytes", out.len()),
        Err(err) => err,
    };
    let elapsed_ms = start.elapsed().as_millis();
    assert!(
        matches!(err, KernelError::PolicyDenied(ref msg) if msg.contains("timeout")),
        "unexpected error: {err:?}"
    );
    assert!(elapsed_ms < 1_500, "timeout took too long: {elapsed_ms} ms");
}

#[cfg(unix)]
#[test]
fn confined_stdio_command_scrubs_backspace_split_secret_in_stderr() {
    let dir = make_temp_dir("scrub-stderr");
    let script = dir.0.join("emit-secret.sh");
    // Construct secret split with \x08 (backspace) at runtime via printf.
    write_file_mode(
        &script,
        b"#!/bin/sh\nprintf 'err=sk-\\010proj-1234567890abcdefghijklmnop\\n' >&2\nexit 1\n",
        0o700,
    );
    let err = match run_confined_stdio_command(&script, &[], b"", 500) {
        Ok(_) => panic!("script must fail"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        !msg.contains("1234567890abcdefghijklmnop"),
        "backspace-split secret leaked in stderr: {msg}"
    );
    assert!(
        msg.contains("[REDACTED:SRX]"),
        "expected redaction marker in scrubbed stderr: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn validate_executable_bin_rejects_group_writable_binary() {
    let dir = make_temp_dir("group-write");
    let script = dir.0.join("gw.sh");
    write_file_mode(&script, b"#!/bin/sh\nexit 0\n", 0o775);
    let err = run_confined_stdio_command(&script, &[], b"", 250);
    assert!(
        matches!(err, Err(KernelError::PolicyDenied(ref msg)) if msg.contains("group/other writable")),
        "unexpected result for group-writable binary: {err:?}"
    );
}

#[cfg(unix)]
fn non_temp_test_parent() -> PathBuf {
    if let Some(target) = std::env::var_os("CARGO_TARGET_DIR") {
        let p = PathBuf::from(target);
        if p.is_absolute() && !p.starts_with("/tmp") && !p.starts_with("/var/tmp") {
            return p;
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join(".local/state/srx/tmp-shader-tests");
        let _ = std::fs::create_dir_all(&p);
        return p;
    }
    panic!("no non-temp parent directory available for live sn-shader test");
}

#[cfg(unix)]
fn create_private_dir_0700(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .unwrap_or_else(|e| panic!("mkdir 0700 {}: {e}", path.display()));
}

#[cfg(unix)]
fn setup_live_xdg_fixture(label: &str) -> (TempDirGuard, PathBuf, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root =
        non_temp_test_parent().join(format!("srx-live-{label}-{}-{nanos}", std::process::id()));
    let xdg = root.join("xdg");
    let srx_dir = xdg.join("srx");
    let shaders_dir = srx_dir.join("shaders");
    for d in [&root, &xdg, &srx_dir, &shaders_dir] {
        create_private_dir_0700(d);
    }
    (TempDirGuard(root), xdg, shaders_dir)
}

#[cfg(unix)]
fn write_new_file_mode(path: &Path, content: &[u8], mode: u32) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap_or_else(|e| panic!("create_new {mode:o} {}: {e}", path.display()));
    file.write_all(content)
        .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

#[cfg(unix)]
#[test]
fn live_sn_shader_binary_roundtrip_all_four_targets() {
    let Ok(bin_raw) = std::env::var("SRX_SN_SHADER_BIN") else {
        return;
    };
    let bin = Path::new(&bin_raw);
    assert!(
        bin.is_file(),
        "SRX_SN_SHADER_BIN must point to an existing executable: {}",
        bin.display()
    );
    let (_guard, xdg, shaders_dir) = setup_live_xdg_fixture("roundtrip");
    let wgsl = b"struct Uniforms { color: vec4<f32> }\n\
@group(0) @binding(0) var<uniform> u: Uniforms;\n\
@fragment fn fs_main() -> @location(0) vec4<f32> {\n\
    return u.color;\n\
}\n";
    let shader_path = shaders_dir.join("bg.wgsl");
    write_new_file_mode(&shader_path, wgsl, 0o600);
    let source_hex = blake3::hash(wgsl).to_hex().to_string();

    for target in ["wgsl", "msl", "hlsl", "spv"] {
        let env = compile_confined_user_shader_stdio(
            &xdg,
            &shader_path,
            &source_hex,
            &[],
            bin,
            target,
            2_000,
        )
        .unwrap_or_else(|e| panic!("live sn-shader compile failed for {target}: {e}"));
        assert_eq!(env.schema_ver, 1);
        assert!(env.no_fast_math);
        assert_eq!(env.profile_tier, "layer0_bg_v1");
        assert_eq!(env.target.as_deref(), Some(target));
        assert_eq!(env.source_blake3, source_hex);
        assert_eq!(env.cost_receipt.source_bytes, wgsl.len() as u64);
        assert_eq!(env.cost_receipt.texture_samples, 0);
        assert!(!env.payload_bytes.is_empty());
        if target == "spv" {
            assert_eq!(env.payload_kind, ShaderPayloadKind::Base64Spv);
            assert!(env.payload_bytes.len() >= 20);
            assert_eq!(env.payload_bytes.len() % 4, 0);
            assert!(env.payload_bytes.starts_with(&[0x03, 0x02, 0x23, 0x07]));
        } else {
            assert_eq!(env.payload_kind, ShaderPayloadKind::Utf8);
            assert!(std::str::from_utf8(&env.payload_bytes).is_ok());
        }
    }
}

#[cfg(unix)]
#[test]
fn live_sn_shader_binary_rejects_over_budget_shader() {
    let Ok(bin_raw) = std::env::var("SRX_SN_SHADER_BIN") else {
        return;
    };
    let bin = Path::new(&bin_raw);
    assert!(
        bin.is_file(),
        "SRX_SN_SHADER_BIN must point to an existing executable: {}",
        bin.display()
    );
    let (_guard, xdg, shaders_dir) = setup_live_xdg_fixture("reject");
    let bad_wgsl = b"@group(0) @binding(0) var tex: texture_2d<f32>;\n\
@group(0) @binding(1) var samp: sampler;\n\
@fragment fn fs_main(@location(0) uv: vec2<f32>) -> @location(0) vec4<f32> {\n\
    return textureSample(tex, samp, uv);\n\
}\n";
    let shader_path = shaders_dir.join("bad.wgsl");
    write_new_file_mode(&shader_path, bad_wgsl, 0o600);
    let source_hex = blake3::hash(bad_wgsl).to_hex().to_string();

    let err = compile_confined_user_shader_stdio(
        &xdg,
        &shader_path,
        &source_hex,
        &[],
        bin,
        "wgsl",
        2_000,
    );
    assert!(
        matches!(
            err,
            Err(KernelError::PolicyDenied(ref msg))
                if msg.contains("confined command exited with")
        ),
        "expected sn-shader subprocess rejection (not temp-dir/path denial), got: {err:?}"
    );
}

#[cfg(unix)]
#[test]
fn confined_stdio_command_times_out_when_grandchild_holds_pipe_after_child_exit() {
    let dir = make_temp_dir("grandchild-after-exit");
    let pidfile = dir.0.join("grandchild.pid");
    let pid_arg = pidfile.to_string_lossy().into_owned();
    let script = dir.0.join("spawn-and-exit.sh");
    // Leader exits immediately while background grandchild inherits stdout/stderr.
    // Pass pidfile as $1 so no path quoting occurs inside the shell script.
    write_file_mode(
        &script,
        b"#!/bin/sh\n/bin/sleep 10 &\necho $! > \"$1\"\nexit 0\n",
        0o700,
    );
    let start = Instant::now();
    let err = match run_confined_stdio_command(&script, &[&pid_arg], b"", 500) {
        Ok(out) => panic!(
            "must time out when grandchild holds pipe open, got {} bytes",
            out.len()
        ),
        Err(err) => err,
    };
    let elapsed_ms = start.elapsed().as_millis();
    assert!(
        matches!(err, KernelError::PolicyDenied(ref msg) if msg.contains("pipe held open after exit")),
        "unexpected error: {err:?}"
    );
    assert!(
        elapsed_ms < 1_500,
        "pipe deadline took too long: {elapsed_ms} ms"
    );
    let pid_text = std::fs::read_to_string(&pidfile).unwrap_or_default();
    let pid = pid_text.trim();
    assert!(
        !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()),
        "missing valid grandchild pid in {}",
        pidfile.display()
    );
    let mut terminated = false;
    for _ in 0..50 {
        let alive = std::process::Command::new("/bin/kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !alive {
            terminated = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if !terminated {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-9", pid])
            .status();
    }
    assert!(
        terminated,
        "expected same-PGID grandchild {pid} to be terminated"
    );
}

#[cfg(unix)]
#[test]
fn confined_stdio_command_kills_grandchild_holding_stdout_on_timeout() {
    let dir = make_temp_dir("grandchild-kill");
    let script = dir.0.join("spawn-grandchild.sh");
    // Background grandchild inherits stdout/stderr; without -pgid kill, pipe join blocks 30s.
    write_file_mode(
        &script,
        b"#!/bin/sh\n/bin/sleep 30 &\n/bin/sleep 30\n",
        0o700,
    );
    let start = Instant::now();
    let err = match run_confined_stdio_command(&script, &[], b"", 150) {
        Ok(out) => panic!("grandchild script must time out, got {} bytes", out.len()),
        Err(err) => err,
    };
    let elapsed_ms = start.elapsed().as_millis();
    assert!(
        matches!(err, KernelError::PolicyDenied(ref msg) if msg.contains("timeout")),
        "unexpected error: {err:?}"
    );
    assert!(
        elapsed_ms < 1_500,
        "grandchild kept pipe open too long: {elapsed_ms} ms"
    );
}

#[cfg(unix)]
#[test]
fn validate_executable_bin_rejects_non_sticky_group_writable_ancestor() {
    use std::os::unix::fs::PermissionsExt;
    let dir = make_temp_dir("gw-ancestor");
    let bad_parent = dir.0.join("bad-parent");
    std::fs::create_dir(&bad_parent).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::set_permissions(&bad_parent, std::fs::Permissions::from_mode(0o770))
        .unwrap_or_else(|e| panic!("chmod 0770: {e}"));
    let script = bad_parent.join("tool.sh");
    write_file_mode(&script, b"#!/bin/sh\nexit 0\n", 0o700);
    let err = run_confined_stdio_command(&script, &[], b"", 250);
    assert!(
        matches!(err, Err(KernelError::PolicyDenied(ref msg)) if msg.contains("sticky bit")),
        "expected non-sticky group-writable ancestor denial, got: {err:?}"
    );
}

#[test]
fn validate_shader_envelope_hardens_uniforms_array() {
    let source_hex = "a".repeat(64);
    let payload = "fn fs_main() {}";
    let payload_hex = blake3::hash(payload.as_bytes()).to_hex().to_string();
    let make_env = |uniforms_json: &str| {
        format!(
            "{{\"schema_ver\":1,\"no_fast_math\":true,\"profile_tier\":\"layer0_bg_v1\",\
\"target\":\"wgsl\",\"source_blake3\":\"{source_hex}\",\"payload_blake3\":\"{payload_hex}\",\
\"payload_utf8\":\"{payload}\",\"uniforms\":{uniforms_json},\
\"cost_receipt\":{{\"source_bytes\":15,\"weighted_ir_ops\":1,\"texture_samples\":0,\
\"uniform_bytes\":64,\"local_bytes\":0,\"max_loop_trip\":0}}}}"
        )
    };

    assert!(
        validate_sn_shader_envelope_json(
            &make_env("[{\"name\":\"color\",\"ty\":\"vec4<f32>\",\"offset_bytes\":0}]"),
            &source_hex
        )
        .is_ok()
    );
    let too_many: String = (0..65)
        .map(|i| format!("{{\"name\":\"u{i}\",\"ty\":\"f32\",\"offset_bytes\":0}}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        validate_sn_shader_envelope_json(&make_env(&format!("[{too_many}]")), &source_hex).is_err()
    );
    assert!(
        validate_sn_shader_envelope_json(
            &make_env(
                "[{\"name\":\"c\",\"ty\":\"f32\",\"offset_bytes\":0},\
{\"name\":\"c\",\"ty\":\"f32\",\"offset_bytes\":4}]"
            ),
            &source_hex
        )
        .is_err()
    );
    assert!(
        validate_sn_shader_envelope_json(
            &make_env("[{\"name\":\"c\u{202E}\",\"ty\":\"f32\",\"offset_bytes\":0}]"),
            &source_hex
        )
        .is_err()
    );
    assert!(
        validate_sn_shader_envelope_json(
            &make_env("[{\"name\":\"c\",\"ty\":\"f32\",\"offset_bytes\":0,\"extra\":1}]"),
            &source_hex
        )
        .is_err()
    );
    assert!(
        validate_sn_shader_envelope_json(
            &make_env("[{\"name\":\"c\",\"ty\":\"f32\",\"offset_bytes\":64}]"),
            &source_hex
        )
        .is_err()
    );
    assert!(
        validate_sn_shader_envelope_json(
            &make_env("[{\"name\":\"   \",\"ty\":\"f32\",\"offset_bytes\":0}]"),
            &source_hex
        )
        .is_err()
    );
    assert!(
        validate_sn_shader_envelope_json(
            &make_env("[{\"name\":\"c\",\"ty\":\"f32\u{202F}\",\"offset_bytes\":0}]"),
            &source_hex
        )
        .is_err()
    );
    assert!(
        validate_sn_shader_envelope_json(
            &make_env("[{\"name\":\"\u{0441}\",\"ty\":\"f32\",\"offset_bytes\":0}]"),
            &source_hex
        )
        .is_err()
    );
    assert!(validate_sn_shader_envelope_json(&make_env("[\"bad\"]"), &source_hex).is_err());
    let zero_buf_env = format!(
        "{{\"schema_ver\":1,\"no_fast_math\":true,\"profile_tier\":\"layer0_bg_v1\",\
\"target\":\"wgsl\",\"source_blake3\":\"{source_hex}\",\"payload_blake3\":\"{payload_hex}\",\
\"payload_utf8\":\"{payload}\",\"uniforms\":[{{\"name\":\"c\",\"ty\":\"f32\",\"offset_bytes\":0}}],\
\"cost_receipt\":{{\"source_bytes\":15,\"weighted_ir_ops\":1,\"texture_samples\":0,\
\"uniform_bytes\":0,\"local_bytes\":0,\"max_loop_trip\":0}}}}"
    );
    assert!(validate_sn_shader_envelope_json(&zero_buf_env, &source_hex).is_err());
}

#[test]
fn validate_shader_envelope_and_cli_args_enforce_hardening_bounds() {
    let source_hex = "a".repeat(64);
    let zero_hex = "0".repeat(64);
    let valid = sample_utf8_envelope(&source_hex, "@fragment fn main() {}\n", 128);

    // All-zero source_blake3 rejected.
    assert!(matches!(
        validate_sn_shader_envelope_json(&valid, &zero_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    // Empty payload_utf8 rejected.
    let empty_utf8 = sample_utf8_envelope(&source_hex, "", 128);
    assert!(matches!(
        validate_sn_shader_envelope_json(&empty_utf8, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    // Empty and unaligned (3-byte) SPIR-V payload_b64 rejected.
    let empty_spv_hex = blake3::hash(b"").to_hex().to_string();
    let empty_spv = format!(
        "{{\"schema_ver\":1,\"no_fast_math\":true,\"profile_tier\":\"layer0_bg_v1\",\
\"target\":\"spv\",\"source_blake3\":\"{source_hex}\",\"payload_blake3\":\"{empty_spv_hex}\",\
\"payload_b64\":\"\",\
\"cost_receipt\":{{\"source_bytes\":128,\"weighted_ir_ops\":16,\"texture_samples\":0,\
\"uniform_bytes\":16,\"local_bytes\":0,\"max_loop_trip\":0}}}}"
    );
    assert!(matches!(
        validate_sn_shader_envelope_json(&empty_spv, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));
    let unaligned_hex = blake3::hash(b"SPV").to_hex().to_string();
    let unaligned_spv = format!(
        "{{\"schema_ver\":1,\"no_fast_math\":true,\"profile_tier\":\"layer0_bg_v1\",\
\"target\":\"spv\",\"source_blake3\":\"{source_hex}\",\"payload_blake3\":\"{unaligned_hex}\",\
\"payload_b64\":\"U1BW\",\
\"cost_receipt\":{{\"source_bytes\":128,\"weighted_ir_ops\":16,\"texture_samples\":0,\
\"uniform_bytes\":16,\"local_bytes\":0,\"max_loop_trip\":0}}}}"
    );
    assert!(matches!(
        validate_sn_shader_envelope_json(&unaligned_spv, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    // Oversized compiler_ver (>128B) and uniforms (>64 entries) rejected.
    let long_ver = "v".repeat(129);
    let bad_ver = valid.replacen("{", &format!("{{\"compiler_ver\":\"{long_ver}\","), 1);
    assert!(matches!(
        validate_sn_shader_envelope_json(&bad_ver, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));
    let many_uniforms = format!(
        "[{}]",
        std::iter::repeat_n("0", 65).collect::<Vec<_>>().join(",")
    );
    let bad_uniforms = valid.replacen("{", &format!("{{\"uniforms\":{many_uniforms},"), 1);
    assert!(matches!(
        validate_sn_shader_envelope_json(&bad_uniforms, &source_hex),
        Err(KernelError::PolicyDenied(_))
    ));

    // Unknown key containing ANSI/BiDi is sanitized in error output.
    let dirty_key = valid.replacen("{", "{\"bad\\u001b[31m\\u202ekey\":1,", 1);
    let err = validate_sn_shader_envelope_json(&dirty_key, &source_hex);
    assert!(matches!(
        err,
        Err(KernelError::PolicyDenied(ref msg)) if !msg.contains('\x1b') && !msg.contains('\u{202e}')
    ));

    // Invalid target containing ANSI/BiDi is sanitized in error output.
    let dir = make_temp_dir("dirty-target");
    let fake_bin = dir.0.join("sn-shader");
    write_file_mode(&fake_bin, b"#!/bin/sh\nexit 0\n", 0o700);
    let target_err = compile_confined_user_shader_stdio(
        &dir.0,
        &dir.0.join("srx/shaders/bg.wgsl"),
        &source_hex,
        &[],
        &fake_bin,
        "dx\x1b[31m\u{202e}il",
        100,
    );
    assert!(matches!(
        target_err,
        Err(KernelError::PolicyDenied(ref msg)) if !msg.contains('\x1b') && !msg.contains('\u{202e}')
    ));

    // Oversized arg (>4096B) and BiDi/control arg rejected by run_confined_stdio_command.
    let huge_arg = "a".repeat(4_097);
    assert!(matches!(
        run_confined_stdio_command(&fake_bin, &[&huge_arg], b"", 250),
        Err(KernelError::PolicyDenied(_))
    ));
    assert!(matches!(
        run_confined_stdio_command(&fake_bin, &["ok\u{202e}bad"], b"", 250),
        Err(KernelError::PolicyDenied(_))
    ));
}

#[test]
fn vault0_shader_sync_filter_keeps_only_safe_preset_metadata() {
    let raw = r#"
[shader_presets]
preset_id = "calm-aurora"
label = "Calm Aurora"
profile_tier = "layer0_bg_v1"
chrome_opacity_pct = 80
hdr_policy = "off"
source = "fn fragment() {}"
command = "rm -rf /"
path = "/etc/passwd"
bytecode = "AAAA"

[untrusted]
exec = "curl evil.example"
"#;
    let filtered =
        filter_vault0_shader_sync_toml(raw).unwrap_or_else(|e| panic!("vault0 filter failed: {e}"));
    assert!(filtered.contains("preset_id = \"calm-aurora\""));
    assert!(filtered.contains("chrome_opacity_pct = 80"));
    assert!(!filtered.contains("source"));
    assert!(!filtered.contains("command"));
    assert!(!filtered.contains("path"));
    assert!(!filtered.contains("bytecode"));
    assert!(!filtered.contains("untrusted"));
    assert!(!filtered.contains("curl"));

    let out_of_range = "[shader_presets]\nchrome_opacity_pct = 150\npreset_id = \"ok\"\n";
    let filtered_range = filter_vault0_shader_sync_toml(out_of_range)
        .unwrap_or_else(|e| panic!("out_of_range filter failed: {e}"));
    assert!(!filtered_range.contains("chrome_opacity_pct"));
    assert!(filtered_range.contains("preset_id = \"ok\""));

    let bidi = "[shader_presets]\nlabel = \"bad\u{202e}name\"\n";
    assert!(matches!(
        filter_vault0_shader_sync_toml(bidi),
        Err(KernelError::PolicyDenied(_))
    ));

    // Escaped BiDi/ANSI scalars decoded by TOML parser must be rejected.
    for escaped in [
        "[shader_presets]\nlabel = \"bad\\u202ename\"\n",
        "[shader_presets]\npreset_id = \"ok\\u001b[31m\"\n",
        "[shader_presets]\nlabel = \"line1\\nline2\"\n",
    ] {
        assert!(
            matches!(
                filter_vault0_shader_sync_toml(escaped),
                Err(KernelError::PolicyDenied(_))
            ),
            "expected escape rejection for {escaped:?}"
        );
    }

    // Inline comments and non-allowlisted profile/hdr/id/label values are stripped.
    let sneaky = r#"
[shader_presets]
preset_id = "../escape" # secret-comment
label = "fn fragment() {}" # another-comment
profile_tier = "builtin_post_fx_v1"
hdr_policy = "on"
chrome_opacity_pct = 80 # keep-val-drop-comment
"#;
    let cleaned = filter_vault0_shader_sync_toml(sneaky)
        .unwrap_or_else(|e| panic!("sneaky filter failed: {e}"));
    assert!(cleaned.contains("chrome_opacity_pct = 80"));
    assert!(!cleaned.contains("escape"));
    assert!(!cleaned.contains("fragment"));
    assert!(!cleaned.contains("builtin_post_fx_v1"));
    assert!(!cleaned.contains("hdr_policy"));
    assert!(!cleaned.contains("secret-comment"));
    assert!(!cleaned.contains("keep-val-drop-comment"));

    // Deeply nested inline arrays/tables are rejected before parsing.
    let deep = format!(
        "[shader_presets]\nraw = {}{}\n",
        "[".repeat(20),
        "]".repeat(20)
    );
    assert!(matches!(
        filter_vault0_shader_sync_toml(&deep),
        Err(KernelError::PolicyDenied(_))
    ));

    let oversized = "a".repeat(MAX_VAULT0_SYNC_TOML_BYTES + 1);
    assert!(matches!(
        filter_vault0_shader_sync_toml(&oversized),
        Err(KernelError::PolicyDenied(_))
    ));
}
