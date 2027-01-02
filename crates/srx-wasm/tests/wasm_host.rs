#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `srx-wasm` signed plugin hosting, CAS FD verification,
//! capability enforcement, fuel/memory ceilings, Codemode chaining, and `--self-test`.

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use srx_policy::PolicyVerdict;
use srx_proto::SessionId;
use srx_wasm::{
    CodemodePolicyChecker, CodemodeToolHandler, DefaultCodemodePolicyGate, ExtensionCall,
    ExtensionRuntime, NullHostDispatcher, ParsedWasmModule, PtcRuntime, PtcVmRunner,
    SandboxedWasmHost, WasmError, asm_fixture,
};
use srx_wit::{
    CodemodePlan, CodemodeStep, CodemodeToolCall, ExtensionLimits, PluginManifest, PtcLimits,
    PtcOutcome, SigstorePin, WitCapability, sign_plugin_manifest,
};
use std::sync::{Arc, Mutex};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn build_manifest(
    id: &str,
    wasm: &[u8],
    caps: Vec<WitCapability>,
    limits: ExtensionLimits,
) -> PluginManifest {
    let digest = sha256(wasm);
    PluginManifest {
        plugin_id: id.to_owned(),
        version: "1.0.0".to_owned(),
        wit_world: "sharbh:core/plugin@1.0.0".to_owned(),
        wasm_sha256: digest,
        declared_capabilities: caps,
        limits,
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    }
}

#[test]
fn signed_plugin_loads_invokes_and_unloads() -> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wasm = asm_fixture::add_module();
    let mut manifest = build_manifest("acme/adder", &wasm, vec![], ExtensionLimits::default());
    sign_plugin_manifest(&mut manifest, &sk)?;

    let host = SandboxedWasmHost::new(vec![pk]);
    let loaded_id = host.verify_and_load_manifest_and_wasm(&manifest, &wasm)?;
    assert_eq!(loaded_id, "acme/adder");
    assert!(host.is_loaded("acme/adder"));

    let resp = host.invoke(&ExtensionCall {
        extension_id: "acme/adder".to_owned(),
        cas_digest: manifest.wasm_sha256,
        export_name: "add".to_owned(),
        payload: serde_json::to_vec(&vec![19i32, 23i32])?,
        limits: ExtensionLimits::default(),
        pin: manifest.sigstore_pin.clone(),
    })?;
    let val: Value = serde_json::from_slice(&resp)?;
    assert_eq!(val["values"], json!([42]));
    assert!(val["fuel_used"].as_u64().unwrap_or(0) > 0);

    host.unload("acme/adder")?;
    assert!(!host.is_loaded("acme/adder"));
    assert!(matches!(
        host.unload("acme/adder"),
        Err(WasmError::PluginNotFound(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_and_load_cas_reads_immutable_fd_and_checks_digest()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wasm = asm_fixture::add_module();
    let mut manifest = build_manifest("acme/cas-adder", &wasm, vec![], ExtensionLimits::default());
    sign_plugin_manifest(&mut manifest, &sk)?;

    let dir = std::env::temp_dir().join(format!("srx-wasm-cas-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("plugin.wasm");
    {
        let mut f = std::fs::File::create(&path)?;
        f.write_all(&wasm)?;
    }

    let host = SandboxedWasmHost::new(vec![pk]);
    host.register_manifest(manifest.clone())?;

    // Wrong pin digest fails closed.
    let mut bad_pin = manifest.sigstore_pin.clone();
    bad_pin.expected_sha256 = [0xffu8; 32];
    let fd_bad = std::fs::File::open(&path)?.into();
    assert_eq!(
        host.verify_and_load_cas(fd_bad, &bad_pin),
        Err(WasmError::CasDigestMismatch)
    );

    // Valid CAS FD loads cleanly.
    let fd_ok = std::fs::File::open(&path)?.into();
    let id = host.verify_and_load_cas(fd_ok, &manifest.sigstore_pin)?;
    assert_eq!(id, "acme/cas-adder");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn rejects_unsigned_untrusted_tampered_and_undeclared_imports()
-> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let add_wasm = asm_fixture::add_module();
    let host = SandboxedWasmHost::new(vec![pk]);

    // Unsigned manifest.
    let unsigned = build_manifest("acme/u", &add_wasm, vec![], ExtensionLimits::default());
    assert!(matches!(
        host.verify_and_load_manifest_and_wasm(&unsigned, &add_wasm),
        Err(WasmError::SignatureVerificationFailed(_))
    ));

    // Untrusted signer.
    let rogue_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let mut rogue = build_manifest("acme/r", &add_wasm, vec![], ExtensionLimits::default());
    sign_plugin_manifest(&mut rogue, &rogue_sk)?;
    assert!(matches!(
        host.verify_and_load_manifest_and_wasm(&rogue, &add_wasm),
        Err(WasmError::SignatureVerificationFailed(_))
    ));

    // Undeclared host capability (`put-blob` imported without `BlobWrite`).
    let imp_wasm = asm_fixture::import_blob_write_module();
    let mut missing_cap = build_manifest(
        "acme/needs-write",
        &imp_wasm,
        vec![WitCapability::BlobRead],
        ExtensionLimits::default(),
    );
    sign_plugin_manifest(&mut missing_cap, &sk)?;
    assert!(matches!(
        host.verify_and_load_manifest_and_wasm(&missing_cap, &imp_wasm),
        Err(WasmError::UndeclaredCapability(_))
    ));
    assert!(!host.is_loaded("acme/needs-write"));

    // Oversized table rejected before instantiation.
    let tbl_wasm = asm_fixture::oversized_table_module(2_048);
    let mut tbl_manifest = build_manifest(
        "acme/big-table",
        &tbl_wasm,
        vec![],
        ExtensionLimits {
            max_table_elements: 16,
            ..ExtensionLimits::default()
        },
    );
    sign_plugin_manifest(&mut tbl_manifest, &sk)?;
    assert_eq!(
        host.verify_and_load_manifest_and_wasm(&tbl_manifest, &tbl_wasm),
        Err(WasmError::MemoryLimitExceeded)
    );
    Ok(())
}

#[test]
fn halts_cleanly_on_fuel_exhaustion_and_memory_ceiling() -> Result<(), Box<dyn std::error::Error>> {
    let mut null = NullHostDispatcher;

    let spin = ParsedWasmModule::parse(&asm_fixture::infinite_loop_module())?;
    let fuel_limits = ExtensionLimits {
        fuel_budget: 50,
        ..ExtensionLimits::default()
    };
    assert_eq!(
        spin.execute_export("spin", &[], &fuel_limits, &mut null),
        Err(WasmError::FuelExhausted)
    );

    let grow = ParsedWasmModule::parse(&asm_fixture::memory_grow_module(1))?;
    let mem_limits = ExtensionLimits {
        max_linear_memory_bytes: 2 * 65_536,
        ..ExtensionLimits::default()
    };
    assert_eq!(
        grow.execute_export("grow", &[4], &mem_limits, &mut null),
        Err(WasmError::MemoryLimitExceeded)
    );
    // Valid growth within ceiling succeeds.
    let ok = grow.execute_export("grow", &[1], &mem_limits, &mut null)?;
    assert_eq!(ok.values, vec![1]);
    assert_eq!(ok.memory_pages, 2);
    Ok(())
}

struct RecordingToolHandler {
    calls: Mutex<Vec<CodemodeToolCall>>,
}

impl CodemodeToolHandler for RecordingToolHandler {
    fn invoke_tool(&self, call: &CodemodeToolCall) -> Result<Value, WasmError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(call.clone());
        }
        match call.tool_name.as_str() {
            "read_file" => Ok(json!({ "content": "fn main() {}" })),
            "analyze" => Ok(json!({ "summary": "ok", "input": call.args_json })),
            "format_out" => Ok(json!({ "done": true, "from_step1": call.args_json["step1"] })),
            _ => Ok(json!({ "ok": true })),
        }
    }
}

struct ApproveWriteGate;

impl CodemodePolicyChecker for ApproveWriteGate {
    fn check_step(&self, session_id: SessionId, call: &CodemodeToolCall) -> PolicyVerdict {
        if call.tool_name == "write_file" {
            return PolicyVerdict::RequireApproval {
                advice_reason: "needs human approval".to_owned(),
            };
        }
        if call.tool_name == "declassify_tool" {
            return PolicyVerdict::RequireDeclassification {
                rule_id: "declass-untrusted-read".to_owned(),
                taint_origin: "slot:1".to_owned(),
                source_digest: [0xAA; 32],
                destination_scope: "external".to_owned(),
            };
        }
        if matches!(
            call.tool_name.as_str(),
            "read_file" | "analyze" | "format_out"
        ) {
            let (_, hits) = srx_policy::redact_json_value(
                &srx_policy::LinearSecretMatcher::new(),
                &call.args_json,
            );
            if hits > 0 {
                return PolicyVerdict::Forbid {
                    rule_id: "codemode-secret-in-args".to_owned(),
                };
            }
            return PolicyVerdict::Permit;
        }
        DefaultCodemodePolicyGate.check_step(session_id, call)
    }
}

#[test]
fn codemode_chains_steps_blocks_mutations_declass_and_caps_budgets()
-> Result<(), Box<dyn std::error::Error>> {
    let handler = Arc::new(RecordingToolHandler {
        calls: Mutex::new(Vec::new()),
    });
    let runner = PtcVmRunner::new(handler, Arc::new(ApproveWriteGate));
    let sid = SessionId([0x55u8; 16]);

    // 3-step chain substituting $prev and $steps.<id>.
    let c_read = WitCapability::ToolInvoke {
        tool_name: "read_file".to_owned(),
    };
    let c_analyze = WitCapability::ToolInvoke {
        tool_name: "analyze".to_owned(),
    };
    let c_fmt = WitCapability::ToolInvoke {
        tool_name: "format_out".to_owned(),
    };
    let plan = CodemodePlan {
        plan_id: "chain".to_owned(),
        declared_capabilities: vec![c_read.clone(), c_analyze.clone(), c_fmt.clone()],
        steps: vec![
            CodemodeStep {
                step_id: "s1".to_owned(),
                capability: c_read,
                tool_name: "read_file".to_owned(),
                args_json: json!({ "path": "src/main.rs" }),
                bind_output_as: Some("source".to_owned()),
                requires_approval: false,
            },
            CodemodeStep {
                step_id: "s2".to_owned(),
                capability: c_analyze,
                tool_name: "analyze".to_owned(),
                args_json: json!({ "prev": "$prev" }),
                bind_output_as: None,
                requires_approval: false,
            },
            CodemodeStep {
                step_id: "s3".to_owned(),
                capability: c_fmt,
                tool_name: "format_out".to_owned(),
                args_json: json!({ "step1": "$steps.source" }),
                bind_output_as: None,
                requires_approval: false,
            },
        ],
    };
    let out = runner.run_script(sid, &serde_json::to_string(&plan)?, &PtcLimits::default())?;
    match out {
        PtcOutcome::Completed {
            output_json,
            steps_used,
        } => {
            assert_eq!(steps_used, 3);
            let v: Value = serde_json::from_slice(&output_json)?;
            assert_eq!(v["done"], json!(true));
            assert_eq!(v["from_step1"]["content"], json!("fn main() {}"));
        }
        other => return Err(format!("expected Completed, got {other:?}").into()),
    }

    // RequireApproval is PolicyBlocked (read-only 0G; no Suspended backdoor).
    let c_write = WitCapability::ToolInvoke {
        tool_name: "write_file".to_owned(),
    };
    let c_done = WitCapability::ToolInvoke {
        tool_name: "format_out".to_owned(),
    };
    let gated_plan = CodemodePlan {
        plan_id: "gated".to_owned(),
        declared_capabilities: vec![c_write.clone(), c_done.clone()],
        steps: vec![
            CodemodeStep {
                step_id: "w".to_owned(),
                capability: c_write,
                tool_name: "write_file".to_owned(),
                args_json: json!({ "path": "a.rs" }),
                bind_output_as: Some("wr".to_owned()),
                requires_approval: false,
            },
            CodemodeStep {
                step_id: "done".to_owned(),
                capability: c_done,
                tool_name: "format_out".to_owned(),
                args_json: json!({ "step1": "$steps.wr" }),
                bind_output_as: None,
                requires_approval: false,
            },
        ],
    };
    let blocked_write = runner.run_script(
        sid,
        &serde_json::to_string(&gated_plan)?,
        &PtcLimits::default(),
    )?;
    assert!(matches!(
        blocked_write,
        PtcOutcome::PolicyBlocked { ref reason } if reason == "ptc-mutation-forbidden"
    ));

    // step.requires_approval = true fails closed in 0G.
    let c_ra = WitCapability::ToolInvoke {
        tool_name: "read_file".to_owned(),
    };
    let ra_plan = CodemodePlan {
        plan_id: "ra".to_owned(),
        declared_capabilities: vec![c_ra.clone()],
        steps: vec![CodemodeStep {
            step_id: "s1".to_owned(),
            capability: c_ra,
            tool_name: "read_file".to_owned(),
            args_json: json!({ "path": "a.rs" }),
            bind_output_as: None,
            requires_approval: true,
        }],
    };
    assert!(matches!(
        runner.run_script(
            sid,
            &serde_json::to_string(&ra_plan)?,
            &PtcLimits::default()
        )?,
        PtcOutcome::PolicyBlocked { .. }
    ));

    // resume_checkpoint always fails closed in 0G.
    assert!(matches!(
        runner.resume_checkpoint(sid, b"{}", br#"{"written":true}"#, &PtcLimits::default()),
        Err(WasmError::PolicyDenied(_))
    ));

    // RequireDeclassification preserves rule_id.
    let c_decl = WitCapability::ToolInvoke {
        tool_name: "declassify_tool".to_owned(),
    };
    let decl_plan = CodemodePlan {
        plan_id: "decl".to_owned(),
        declared_capabilities: vec![c_decl.clone()],
        steps: vec![CodemodeStep {
            step_id: "d".to_owned(),
            capability: c_decl,
            tool_name: "declassify_tool".to_owned(),
            args_json: json!({}),
            bind_output_as: None,
            requires_approval: false,
        }],
    };
    assert!(matches!(
        runner.run_script(sid, &serde_json::to_string(&decl_plan)?, &PtcLimits::default())?,
        PtcOutcome::PolicyBlocked { ref reason } if reason == "declass-untrusted-read"
    ));

    // Undefined $steps.missing fails closed with PTC_E007_UNDEFINED_BINDING.
    let c_rf = WitCapability::ToolInvoke {
        tool_name: "read_file".to_owned(),
    };
    let undef_plan = CodemodePlan {
        plan_id: "undef".to_owned(),
        declared_capabilities: vec![c_rf.clone()],
        steps: vec![CodemodeStep {
            step_id: "u".to_owned(),
            capability: c_rf,
            tool_name: "read_file".to_owned(),
            args_json: json!({ "path": "$steps.missing" }),
            bind_output_as: None,
            requires_approval: false,
        }],
    };
    let undef_err = runner.run_script(
        sid,
        &serde_json::to_string(&undef_plan)?,
        &PtcLimits::default(),
    );
    assert!(matches!(
        undef_err,
        Err(WasmError::GuestTrap(ref msg)) if msg.contains("PTC_E007_UNDEFINED_BINDING")
    ));

    // Secret in args is PolicyBlocked.
    let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
    let c_echo = WitCapability::ToolInvoke {
        tool_name: "analyze".to_owned(),
    };
    let secret_plan = CodemodePlan {
        plan_id: "sec".to_owned(),
        declared_capabilities: vec![c_echo.clone()],
        steps: vec![CodemodeStep {
            step_id: "s".to_owned(),
            capability: c_echo,
            tool_name: "analyze".to_owned(),
            args_json: json!({ "token": fake_gh }),
            bind_output_as: None,
            requires_approval: false,
        }],
    };
    let blocked = runner.run_script(
        sid,
        &serde_json::to_string(&secret_plan)?,
        &PtcLimits::default(),
    )?;
    assert!(matches!(blocked, PtcOutcome::PolicyBlocked { .. }));

    // BudgetExceeded on max_host_calls = 1.
    let tight = PtcLimits {
        max_host_calls: 1,
        ..PtcLimits::default()
    };
    let budget = runner.run_script(sid, &serde_json::to_string(&plan)?, &tight)?;
    assert!(matches!(
        budget,
        PtcOutcome::BudgetExceeded { ref kind } if kind == "host_calls"
    ));
    Ok(())
}

#[test]
fn binary_self_test_exits_zero() -> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let out = std::process::Command::new(bin)
        .arg("--self-test")
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Invalid worker FDs (stdio fd 0 or bad fd 999) fail closed with exit code 2.
    for bad_fd in ["0", "999", "not-a-fd"] {
        let bad = std::process::Command::new(bin)
            .args(["--worker-ptc", "--worker-fd", bad_fd])
            .output()?;
        assert_eq!(
            bad.status.code(),
            Some(2),
            "expected exit 2 for --worker-fd {bad_fd}, got {:?} ({})",
            bad.status.code(),
            String::from_utf8_lossy(&bad.stderr)
        );
    }
    Ok(())
}

#[test]
fn wasm_host_rejects_mismatched_invoke_pin_bad_export_and_caps_args()
-> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wasm = asm_fixture::add_module();
    let mut manifest = build_manifest("acme/pin-check", &wasm, vec![], ExtensionLimits::default());
    sign_plugin_manifest(&mut manifest, &sk)?;

    let host = SandboxedWasmHost::new(vec![pk]);
    host.verify_and_load_manifest_and_wasm(&manifest, &wasm)?;

    // Mismatched SigstorePin (even with matching expected_sha256) fails closed.
    let mut forged_pin = manifest.sigstore_pin.clone();
    forged_pin.subject = "repo:evil/spoof".to_owned();
    assert!(matches!(
        host.invoke(&ExtensionCall {
            extension_id: "acme/pin-check".to_owned(),
            cas_digest: manifest.wasm_sha256,
            export_name: "add".to_owned(),
            payload: serde_json::to_vec(&vec![1i32, 2i32])?,
            limits: ExtensionLimits::default(),
            pin: forged_pin,
        }),
        Err(WasmError::SignatureVerificationFailed(_))
    ));

    // Empty or control-char export names fail closed.
    for bad_export in ["", "add\n"] {
        assert!(matches!(
            host.invoke(&ExtensionCall {
                extension_id: "acme/pin-check".to_owned(),
                cas_digest: manifest.wasm_sha256,
                export_name: bad_export.to_owned(),
                payload: Vec::new(),
                limits: ExtensionLimits::default(),
                pin: manifest.sigstore_pin.clone(),
            }),
            Err(WasmError::InvalidModule(_))
        ));
    }
    Ok(())
}

#[test]
fn hardening_blocks_unbounded_limits_zero_sigstore_pin_and_untrusted_register()
-> Result<(), Box<dyn std::error::Error>> {
    let trusted_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let untrusted_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let trusted_pk = trusted_sk.verifying_key().to_bytes();
    let wasm = asm_fixture::add_module();
    let host = SandboxedWasmHost::new(vec![trusted_pk]);

    // Upper-bound ExtensionLimits enforcement.
    let bad_fuel = ExtensionLimits {
        fuel_budget: srx_wit::HARD_MAX_FUEL_BUDGET + 1,
        ..ExtensionLimits::default()
    };
    assert!(bad_fuel.validate().is_err());

    let bad_timeout = ExtensionLimits {
        wall_timeout_ms: srx_wit::HARD_MAX_WALL_TIMEOUT_MS + 1,
        ..ExtensionLimits::default()
    };
    assert!(bad_timeout.validate().is_err());

    let bad_table = ExtensionLimits {
        max_table_elements: srx_wit::HARD_MAX_TABLE_ELEMENTS + 1,
        ..ExtensionLimits::default()
    };
    assert!(bad_table.validate().is_err());

    // All-zero SigstorePin digest and whitespace pin fields fail closed.
    let mut zero_manifest =
        build_manifest("acme/zero-pin", &wasm, vec![], ExtensionLimits::default());
    zero_manifest.sigstore_pin.expected_sha256 = [0u8; 32];
    sign_plugin_manifest(&mut zero_manifest, &trusted_sk)?;
    assert!(host.register_manifest(zero_manifest).is_err());

    let mut ws_manifest = build_manifest("acme/ws-pin", &wasm, vec![], ExtensionLimits::default());
    ws_manifest.sigstore_pin.subject = "repo:bad subject".to_owned();
    sign_plugin_manifest(&mut ws_manifest, &trusted_sk)?;
    assert!(host.register_manifest(ws_manifest).is_err());

    // Untrusted and unsigned manifests cannot consume pending_manifests slots.
    let mut untrusted = build_manifest("acme/untrusted", &wasm, vec![], ExtensionLimits::default());
    sign_plugin_manifest(&mut untrusted, &untrusted_sk)?;
    assert!(matches!(
        host.register_manifest(untrusted),
        Err(WasmError::SignatureVerificationFailed(_))
    ));

    let unsigned = build_manifest("acme/unsigned", &wasm, vec![], ExtensionLimits::default());
    assert!(matches!(
        host.register_manifest(unsigned),
        Err(WasmError::SignatureVerificationFailed(_))
    ));
    Ok(())
}

#[test]
fn srx_wasm_cli_check_plugin_accepts_portable_and_rejects_native_and_symlink()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-check-plugin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let add_wasm = asm_fixture::add_module();
    let wasm_path = dir.join("add.wasm");
    std::fs::write(&wasm_path, &add_wasm)?;

    let ok_out = Command::new(bin)
        .args(["--check-plugin", wasm_path.to_str().unwrap_or(""), "--json"])
        .output()?;
    assert!(
        ok_out.status.success(),
        "expected valid portable wasm to pass: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok_out.stdout)?;
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["import_count"], 0);
    assert_eq!(parsed["size_bytes"], add_wasm.len());
    assert_eq!(parsed["aot_verified"], cfg!(feature = "aot-wasmtime"));

    let elf_path = dir.join("native.cwasm");
    std::fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00")?;
    let elf_out = Command::new(bin)
        .args(["--check-plugin", elf_path.to_str().unwrap_or("")])
        .output()?;
    assert!(!elf_out.status.success());
    let elf_err = String::from_utf8_lossy(&elf_out.stderr).to_ascii_lowercase();
    assert!(
        elf_err.contains("precompiled") || elf_err.contains("rejected"),
        "unexpected stderr for ELF: {elf_err}"
    );

    #[cfg(unix)]
    {
        let link_path = dir.join("link.wasm");
        std::os::unix::fs::symlink(&wasm_path, &link_path)?;
        let link_out = Command::new(bin)
            .args(["--check-plugin", link_path.to_str().unwrap_or("")])
            .output()?;
        assert!(!link_out.status.success());
        let link_err = String::from_utf8_lossy(&link_out.stderr).to_ascii_lowercase();
        assert!(
            link_err.contains("symlink"),
            "unexpected stderr for symlink: {link_err}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_wasm_cli_verify_hub_plugin_enforces_gate_crl_and_symlink_blocks()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-verify-hub-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let pk_bytes = sk.verifying_key().to_bytes();
    let mut pk_hex = String::with_capacity(64);
    for b in pk_bytes {
        pk_hex.push_str(&format!("{b:02x}"));
    }

    let wasm = asm_fixture::add_module();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/tool-provider@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"InvokeTool",
    resource == Srx::Tool::"forbidden.tool"
);"#;
    let proof_caps = vec!["sharbh:core/cas-store@2.0.0".to_owned()];

    let mut plugin_manifest = PluginManifest {
        plugin_id: "acme/cli-hub-add".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: wasm_digest,
        declared_capabilities: vec![WitCapability::BlobRead],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: wasm_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut plugin_manifest, &sk)?;

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-add".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex.clone(),
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![wasm_hex.clone()],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let revocation = srx_proto::TufRevocationMetadata {
        epoch: 7,
        expires_utc_secs: 4_000_000_000,
        revoked_key_ids: Vec::new(),
        revoked_manifest_sha256s: vec![wasm_hex.clone()],
    };

    let wasm_path = dir.join("add.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let rev_path = dir.join("revocation.json");
    let spec_path = dir.join("spec.json");
    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(&plugin_path, serde_json::to_vec(&plugin_manifest)?)?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(&rev_path, serde_json::to_vec(&revocation)?)?;

    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;
    let write_spec = |allow: bool, rev: Option<&std::path::Path>, cedar: &std::path::Path| {
        let obj = json!({
            "hub_manifest_path": hub_path,
            "plugin_manifest_path": plugin_path,
            "wasm_path": wasm_path,
            "cedar_policy_path": cedar,
            "revocation_path": rev,
            "trusted_signers_hex": [pk_hex],
            "allowed_capabilities": proof_caps,
            "allow_wasi_plugins": allow,
            "repo_id": "Tantrh/plugins",
        });
        std::fs::write(&spec_path, serde_json::to_vec(&obj)?)?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };

    // 1. Default fail-closed gate rejects when allow_wasi_plugins is false.
    write_spec(false, None, &cedar_path)?;
    let disabled_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!disabled_out.status.success());

    // 2. Revoked manifest digest fails closed even when allow_wasi_plugins is true.
    write_spec(true, Some(&rev_path), &cedar_path)?;
    let rev_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!rev_out.status.success());

    // 3. Symlinked Cedar overlay is rejected.
    #[cfg(unix)]
    {
        let link_cedar = dir.join("link.cedar");
        std::os::unix::fs::symlink(&cedar_path, &link_cedar)?;
        write_spec(true, None, &link_cedar)?;
        let sym_out = Command::new(bin)
            .args(["--verify-hub-plugin", spec_str, "--json"])
            .output()?;
        assert!(!sym_out.status.success());
        let sym_err = String::from_utf8_lossy(&sym_out.stderr).to_ascii_lowercase();
        assert!(
            sym_err.contains("symlink"),
            "unexpected stderr for symlinked cedar: {sym_err}"
        );
    }

    // 4. Valid spec succeeds with verified JSON metadata.
    write_spec(true, None, &cedar_path)?;
    let ok_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        ok_out.status.success(),
        "expected valid hub plugin spec to pass: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_out.stdout)?;
    assert_eq!(parsed["verified"], true);
    assert_eq!(parsed["plugin_id"], "acme/cli-hub-add");
    assert_eq!(parsed["world"], world);
    assert_eq!(parsed["sha256"], wasm_hex);
    assert_eq!(parsed["aot_enabled"], cfg!(feature = "aot-wasmtime"));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_wasm_cli_invoke_hub_plugin_runs_export_and_caches_cwasm()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-invoke-hub-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cache_dir = dir.join("cwasm-cache");
    std::fs::create_dir_all(&cache_dir)?;

    let sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let pk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let wasm = asm_fixture::add_module();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/tool-provider@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"InvokeTool",
    resource == Srx::Tool::"forbidden.tool"
);"#;
    let proof_caps = vec!["sharbh:core/cas-store@2.0.0".to_owned()];

    let mut plugin_manifest = PluginManifest {
        plugin_id: "acme/cli-hub-invoke".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: wasm_digest,
        declared_capabilities: vec![WitCapability::BlobRead],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: wasm_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut plugin_manifest, &sk)?;

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-invoke".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex.clone(),
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![wasm_hex.clone()],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let wasm_path = dir.join("add.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let spec_path = dir.join("spec.json");
    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(&plugin_path, serde_json::to_vec(&plugin_manifest)?)?;
    std::fs::write(&cedar_path, cedar_src)?;

    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;
    let cache_str = cache_dir.to_str().ok_or("non-UTF-8 cache dir")?;
    let write_spec = |allow: bool| -> Result<(), Box<dyn std::error::Error>> {
        let obj = json!({
            "hub_manifest_path": hub_path,
            "plugin_manifest_path": plugin_path,
            "wasm_path": wasm_path,
            "cedar_policy_path": cedar_path,
            "trusted_signers_hex": [pk_hex],
            "allowed_capabilities": proof_caps,
            "allow_wasi_plugins": allow,
            "repo_id": "Tantrh/plugins",
        });
        std::fs::write(&spec_path, serde_json::to_vec(&obj)?)?;
        Ok(())
    };

    // 1. Disabled allow_wasi_plugins fails closed.
    write_spec(false)?;
    let disabled = Command::new(bin)
        .args([
            "--invoke-hub-plugin",
            spec_str,
            "--export",
            "add",
            "--args-json",
            "[19,23]",
            "--json",
        ])
        .output()?;
    assert!(!disabled.status.success());

    // 2. Unknown export fails closed.
    write_spec(true)?;
    let missing_exp = Command::new(bin)
        .args([
            "--invoke-hub-plugin",
            spec_str,
            "--export",
            "missing",
            "--args-json",
            "[19,23]",
            "--json",
        ])
        .output()?;
    assert!(!missing_exp.status.success());

    // 3. Symlinked --cwasm-cache-dir fails closed.
    #[cfg(unix)]
    {
        let link_cache = dir.join("link-cache");
        std::os::unix::fs::symlink(&cache_dir, &link_cache)?;
        let link_str = link_cache.to_str().ok_or("non-UTF-8 link cache")?;
        let sym_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "add",
                "--args-json",
                "[19,23]",
                "--cwasm-cache-dir",
                link_str,
                "--json",
            ])
            .output()?;
        assert!(!sym_out.status.success());
    }

    // 4. Valid invocation returns [42] and populates 0600 .cwasm cache under aot-wasmtime.
    let ok_out = Command::new(bin)
        .args([
            "--invoke-hub-plugin",
            spec_str,
            "--export",
            "add",
            "--args-json",
            "[19,23]",
            "--cwasm-cache-dir",
            cache_str,
            "--json",
        ])
        .output()?;
    assert!(
        ok_out.status.success(),
        "expected invoke-hub-plugin to pass: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_out.stdout)?;
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["plugin_id"], "acme/cli-hub-invoke");
    assert_eq!(parsed["world"], world);
    assert_eq!(parsed["export"], "add");
    assert_eq!(parsed["sha256"], wasm_hex);
    assert_eq!(parsed["values"], json!([42]));
    assert!(parsed["fuel_used"].as_u64().unwrap_or(0) > 0);
    assert_eq!(parsed["aot_enabled"], cfg!(feature = "aot-wasmtime"));

    #[cfg(feature = "aot-wasmtime")]
    {
        let mut cwasm_count = 0usize;
        for entry in std::fs::read_dir(&cache_dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().ends_with(".cwasm") {
                cwasm_count += 1;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let mode = std::fs::metadata(entry.path())?.permissions().mode() & 0o777;
                    assert_eq!(mode, 0o600);
                }
            }
        }
        assert_eq!(cwasm_count, 1);
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn digest_clock_event_probe_wasm() -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
        buf.push(id);
        let mut n = body.len();
        loop {
            let mut byte = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if n == 0 {
                break;
            }
        }
        buf.extend_from_slice(body);
    };
    push_sec(
        &mut out,
        1,
        &[
            5, 0x60, 2, 0x7e, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7e, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1,
            0x7f, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f,
        ],
    );
    let mut imp = vec![4u8];
    for (mod_name, fname, ty_idx) in [
        (&b"sharbh:core/cas-store@2.0.0"[..], &b"digest"[..], 0u8),
        (&b"wasi:clocks/monotonic-clock@0.3.0"[..], &b"now"[..], 1u8),
        (
            &b"sharbh:core/event-stream@2.0.0"[..],
            &b"emit-event"[..],
            2u8,
        ),
        (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 3u8),
    ] {
        imp.push(mod_name.len() as u8);
        imp.extend_from_slice(mod_name);
        imp.push(fname.len() as u8);
        imp.extend_from_slice(fname);
        imp.push(0x00);
        imp.push(ty_idx);
    }
    push_sec(&mut out, 2, &imp);
    push_sec(&mut out, 3, &[1, 4]);
    push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
    let mut exp = vec![2u8];
    exp.push(6);
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    exp.push(3);
    exp.extend_from_slice(b"run");
    exp.extend_from_slice(&[0x00, 0x04]);
    push_sec(&mut out, 7, &exp);
    let func_body: &[u8] = &[
        1, 1, 0x7f, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0xc0, 0x00, 0x41, 0x80, 0x08, 0x10, 0x03,
        0x21, 0x01, 0x10, 0x01, 0x1a, 0x41, 0xc0, 0x00, 0x41, 0x0a, 0x41, 0xca, 0x00, 0x20, 0x01,
        0x41, 0x0a, 0x6b, 0x10, 0x02, 0x1a, 0x20, 0x00, 0xad, 0x41, 0x00, 0x10, 0x00, 0x0b,
    ];
    let mut code = vec![1u8, func_body.len() as u8];
    code.extend_from_slice(func_body);
    push_sec(&mut out, 10, &code);
    out
}

#[test]
fn srx_wasm_cli_invoke_hub_plugin_seeds_cas_emits_scrubbed_event_and_rejects_bad_seeds()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-hub-v2-io-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x81u8; 32]);
    let pk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let wasm = digest_clock_event_probe_wasm();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/tool-provider@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"InvokeTool",
    resource == Srx::Tool::"forbidden.tool"
);"#;
    let proof_caps = vec![
        "sharbh:core/cas-store@2.0.0".to_owned(),
        "sharbh:core/event-stream@2.0.0".to_owned(),
        "wasi:clocks/monotonic-clock@0.3.0".to_owned(),
    ];

    let mut plugin_manifest = PluginManifest {
        plugin_id: "acme/cli-hub-v2-io".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: wasm_digest,
        declared_capabilities: vec![
            WitCapability::BlobRead,
            WitCapability::ClockRead,
            WitCapability::EventEmit,
        ],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: wasm_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut plugin_manifest, &sk)?;

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-v2-io".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex,
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![srx_policy::sha256_hex_lower(&wasm)],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let cas_blob = b"audit.note{\"msg\":\"tok ghp_abcdefghijklmnopqrstuvwxyz0123456789\"}";
    let wasm_path = dir.join("probe.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let cas_path = dir.join("cas-input.bin");
    let spec_path = dir.join("spec.json");
    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(&plugin_path, serde_json::to_vec(&plugin_manifest)?)?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(&cas_path, cas_blob)?;

    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;
    let write_spec =
        |cas_file: &std::path::Path, target_rel: &str| -> Result<(), Box<dyn std::error::Error>> {
            let obj = json!({
                "hub_manifest_path": hub_path,
                "plugin_manifest_path": plugin_path,
                "wasm_path": wasm_path,
                "cedar_policy_path": cedar_path,
                "trusted_signers_hex": [pk_hex],
                "allowed_capabilities": proof_caps,
                "allow_wasi_plugins": true,
                "repo_id": "Tantrh/plugins",
                "cas_inputs": [cas_file],
                "outliner_targets": [
                    {
                        "rel_path": target_rel,
                        "current_blake3_hex": "11".repeat(32),
                    }
                ],
            });
            std::fs::write(&spec_path, serde_json::to_vec(&obj)?)?;
            Ok(())
        };

    // 1. Symlinked cas_inputs entry fails closed.
    #[cfg(unix)]
    {
        let link_cas = dir.join("cas-link.bin");
        std::os::unix::fs::symlink(&cas_path, &link_cas)?;
        write_spec(&link_cas, "notes/daily.md")?;
        let sym_out = Command::new(bin)
            .args(["--verify-hub-plugin", spec_str, "--json"])
            .output()?;
        assert!(!sym_out.status.success());
    }

    // 2. Path traversal in outliner_targets fails closed.
    write_spec(&cas_path, "../escape.md")?;
    let bad_target = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!bad_target.status.success());

    // 3. Valid spec passes verification.
    write_spec(&cas_path, "notes/daily.md")?;
    let verify_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_out.status.success(),
        "expected verify-hub-plugin with v2 seeds to pass: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verified: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verified["verified"], true);

    // 4. Under aot-wasmtime, live invoke reads seeded CAS handle and emits scrubbed event.
    #[cfg(feature = "aot-wasmtime")]
    {
        let cas_sha256_hex = srx_policy::sha256_hex_lower(cas_blob);
        let invoke_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "run",
                "--args-json",
                "[1]",
                "--json",
            ])
            .output()?;
        assert!(
            invoke_out.status.success(),
            "expected invoke-hub-plugin v2 probe to pass: {}",
            String::from_utf8_lossy(&invoke_out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&invoke_out.stdout)?;
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["values"], json!([32]));
        assert_eq!(parsed["aot_enabled"], true);
        assert_eq!(
            parsed["cas_input_handles"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(parsed["cas_input_handles"][0]["handle_id"], 1);
        assert_eq!(parsed["cas_input_handles"][0]["byte_len"], cas_blob.len());
        assert_eq!(parsed["cas_input_handles"][0]["sha256"], cas_sha256_hex);
        assert_eq!(parsed["events_count"], 1);
        assert_eq!(parsed["events"][0]["topic"], "audit.note");
        assert!(parsed["events"][0]["redacted_hits"].as_u64().unwrap_or(0) >= 1);
        assert!(
            !parsed["events"][0]["payload_json"]
                .as_str()
                .unwrap_or("")
                .contains("ghp_")
        );
        assert_eq!(parsed["ui_slot_patches"], json!([]));
        assert_eq!(parsed["outliner_proposals"], json!([]));
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn outliner_propose_patch_probe_wasm() -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
        buf.push(id);
        let mut n = body.len();
        loop {
            let mut byte = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if n == 0 {
                break;
            }
        }
        buf.extend_from_slice(body);
    };
    push_sec(
        &mut out,
        1,
        &[
            3, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 5, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1,
            0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f,
        ],
    );
    let mut imp = vec![2u8];
    for (mod_name, fname, ty_idx) in [
        (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
        (
            &b"sharbh:core/outliner-host@2.0.0"[..],
            &b"propose-patch"[..],
            1u8,
        ),
    ] {
        imp.push(mod_name.len() as u8);
        imp.extend_from_slice(mod_name);
        imp.push(fname.len() as u8);
        imp.extend_from_slice(fname);
        imp.push(0x00);
        imp.push(ty_idx);
    }
    push_sec(&mut out, 2, &imp);
    push_sec(&mut out, 3, &[1, 2]);
    push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
    let mut exp = vec![2u8];
    exp.push(6);
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    exp.push(7);
    exp.extend_from_slice(b"propose");
    exp.extend_from_slice(&[0x00, 0x02]);
    push_sec(&mut out, 7, &exp);
    let func_body: &[u8] = &[
        0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a, 0x41,
        0x00, 0x41, 0x0d, 0x41, 0x0d, 0x41, 0x2d, 0x20, 0x01, 0x10, 0x01, 0x0b,
    ];
    let mut code = vec![1u8, func_body.len() as u8];
    code.extend_from_slice(func_body);
    push_sec(&mut out, 10, &code);
    out
}

fn ui_slot_host_probe_wasm() -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
        buf.push(id);
        let mut n = body.len();
        loop {
            let mut byte = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if n == 0 {
                break;
            }
        }
        buf.extend_from_slice(body);
    };
    push_sec(
        &mut out,
        1,
        &[
            3, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f,
        ],
    );
    let mut imp = vec![2u8];
    for (mod_name, fname, ty_idx) in [
        (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
        (
            &b"sharbh:core/ui-slot-host@2.0.0"[..],
            &b"patch-slot"[..],
            1u8,
        ),
    ] {
        imp.push(mod_name.len() as u8);
        imp.extend_from_slice(mod_name);
        imp.push(fname.len() as u8);
        imp.extend_from_slice(fname);
        imp.push(0x00);
        imp.push(ty_idx);
    }
    push_sec(&mut out, 2, &imp);
    push_sec(&mut out, 3, &[1, 2]);
    push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
    let mut exp = vec![2u8];
    exp.push(6);
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    exp.push(5);
    exp.extend_from_slice(b"patch");
    exp.extend_from_slice(&[0x00, 0x02]);
    push_sec(&mut out, 7, &exp);
    let func_body: &[u8] = &[
        0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a, 0x41,
        0x00, 0x20, 0x01, 0x20, 0x01, 0x20, 0x02, 0x10, 0x01, 0x0b,
    ];
    let mut code = vec![1u8, func_body.len() as u8];
    code.extend_from_slice(func_body);
    push_sec(&mut out, 10, &code);
    out
}

#[test]
fn srx_wasm_cli_invoke_hub_plugin_roundtrips_outliner_proposals_and_enforces_cedar_and_secrets()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-hub-outliner-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x85u8; 32]);
    let pk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let wasm = outliner_propose_patch_probe_wasm();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/outliner-extension@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"WriteFile",
    resource == Srx::File::"notes/lock.md"
);"#;
    let outliner_iface = srx_wit::WitInterfaceId::parse("sharbh:core/outliner-host@2.0.0")?;
    let proof_caps = vec![
        "sharbh:core/cas-store@2.0.0".to_owned(),
        "sharbh:core/outliner-host@2.0.0".to_owned(),
    ];

    let mut plugin_manifest = PluginManifest {
        plugin_id: "acme/cli-hub-outliner".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: wasm_digest,
        declared_capabilities: vec![
            WitCapability::BlobRead,
            WitCapability::Custom(outliner_iface),
        ],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: wasm_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut plugin_manifest, &sk)?;

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-outliner".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex.clone(),
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![wasm_hex],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let target_blake3 = [0x55u8; 32];
    let target_blake3_hex = "55".repeat(32);
    let clean_patch = b"- mediated task\n";
    let secret_patch = b"tok ghp_abcdefghijklmnopqrstuvwxyz0123456789\n";

    let mut clean_blob = Vec::with_capacity(45 + clean_patch.len());
    clean_blob.extend_from_slice(b"notes/plan.md");
    clean_blob.extend_from_slice(&target_blake3);
    clean_blob.extend_from_slice(clean_patch);

    let mut locked_blob = Vec::with_capacity(45 + clean_patch.len());
    locked_blob.extend_from_slice(b"notes/lock.md");
    locked_blob.extend_from_slice(&target_blake3);
    locked_blob.extend_from_slice(clean_patch);

    let mut secret_blob = Vec::with_capacity(45 + secret_patch.len());
    secret_blob.extend_from_slice(b"notes/plan.md");
    secret_blob.extend_from_slice(&target_blake3);
    secret_blob.extend_from_slice(secret_patch);

    let wasm_path = dir.join("outliner.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let cas_clean = dir.join("cas-clean.bin");
    let cas_locked = dir.join("cas-locked.bin");
    let cas_secret = dir.join("cas-secret.bin");
    let spec_path = dir.join("spec.json");
    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(&plugin_path, serde_json::to_vec(&plugin_manifest)?)?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(&cas_clean, &clean_blob)?;
    std::fs::write(&cas_locked, &locked_blob)?;
    std::fs::write(&cas_secret, &secret_blob)?;

    let spec = json!({
        "hub_manifest_path": hub_path,
        "plugin_manifest_path": plugin_path,
        "wasm_path": wasm_path,
        "cedar_policy_path": cedar_path,
        "trusted_signers_hex": [pk_hex],
        "allowed_capabilities": proof_caps,
        "allow_wasi_plugins": true,
        "repo_id": "Tantrh/plugins",
        "cas_inputs": [cas_clean, cas_locked, cas_secret],
        "outliner_targets": [
            { "rel_path": "notes/plan.md", "current_blake3_hex": target_blake3_hex },
            { "rel_path": "notes/lock.md", "current_blake3_hex": target_blake3_hex },
        ],
    });
    std::fs::write(&spec_path, serde_json::to_vec(&spec)?)?;
    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;

    let verify_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify-hub-plugin failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verified: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["world"], world);

    #[cfg(feature = "aot-wasmtime")]
    {
        // 1. Clean proposal round-trips through outliner_proposals.
        let clean_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "propose",
                "--args-json",
                "[1,16]",
                "--json",
            ])
            .output()?;
        assert!(
            clean_out.status.success(),
            "clean outliner invoke failed: {}",
            String::from_utf8_lossy(&clean_out.stderr)
        );
        let clean_val: Value = serde_json::from_slice(&clean_out.stdout)?;
        assert_eq!(clean_val["ok"], true);
        assert_eq!(clean_val["values"], json!([0]));
        assert_eq!(clean_val["outliner_proposals_count"], 1);
        assert_eq!(
            clean_val["outliner_proposals"][0]["rel_path"],
            "notes/plan.md"
        );
        assert_eq!(
            clean_val["outliner_proposals"][0]["expected_blake3"],
            target_blake3_hex
        );
        assert_eq!(
            clean_val["outliner_proposals"][0]["actual_blake3"],
            target_blake3_hex
        );
        assert_eq!(
            clean_val["outliner_proposals"][0]["patch_utf8"],
            "- mediated task\n"
        );

        // 2. Cedar-forbidden path is denied.
        let locked_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "propose",
                "--args-json",
                "[2,16]",
                "--json",
            ])
            .output()?;
        assert!(locked_out.status.success());
        let locked_val: Value = serde_json::from_slice(&locked_out.stdout)?;
        assert_eq!(locked_val["ok"], true);
        assert_eq!(locked_val["values"], json!([-1]));
        assert_eq!(locked_val["outliner_proposals_count"], 0);
        assert_eq!(locked_val["outliner_proposals"], json!([]));

        // 3. Secret-bearing patch is rejected.
        let sec_args = format!("[3,{}]", secret_patch.len());
        let sec_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "propose",
                "--args-json",
                &sec_args,
                "--json",
            ])
            .output()?;
        assert!(sec_out.status.success());
        let sec_val: Value = serde_json::from_slice(&sec_out.stdout)?;
        assert_eq!(sec_val["ok"], true);
        assert_eq!(sec_val["values"], json!([-1]));
        assert_eq!(sec_val["outliner_proposals_count"], 0);
        assert_eq!(sec_val["outliner_proposals"], json!([]));
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_wasm_cli_invoke_hub_plugin_roundtrips_ui_slot_patches_and_enforces_cedar_and_xss()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-hub-uislot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x89u8; 32]);
    let pk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let wasm = ui_slot_host_probe_wasm();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/ui-slot-provider@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"MountPluginSlot",
    resource == Srx::Plugin::"panel.blocked"
);"#;
    let slot_iface = srx_wit::WitInterfaceId::parse("sharbh:core/ui-slot-host@2.0.0")?;
    let proof_caps = vec![
        "sharbh:core/cas-store@2.0.0".to_owned(),
        "sharbh:core/ui-slot-host@2.0.0".to_owned(),
    ];

    let mut plugin_manifest = PluginManifest {
        plugin_id: "acme/cli-hub-uislot".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: wasm_digest,
        declared_capabilities: vec![WitCapability::BlobRead, WitCapability::Custom(slot_iface)],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: wasm_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut plugin_manifest, &sk)?;

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-uislot".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex.clone(),
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![wasm_hex],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let clean_tree = br#"{"kind":"badge","text":"ready"}"#;
    let xss_tree = br#"{"html":"<script>alert(1)</script>"}"#;

    let mut clean_blob = Vec::with_capacity(12 + clean_tree.len());
    clean_blob.extend_from_slice(b"panel.status");
    clean_blob.extend_from_slice(clean_tree);

    let mut blocked_blob = Vec::with_capacity(13 + clean_tree.len());
    blocked_blob.extend_from_slice(b"panel.blocked");
    blocked_blob.extend_from_slice(clean_tree);

    let mut xss_blob = Vec::with_capacity(12 + xss_tree.len());
    xss_blob.extend_from_slice(b"panel.status");
    xss_blob.extend_from_slice(xss_tree);

    let wasm_path = dir.join("uislot.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let cas_clean = dir.join("cas-clean.bin");
    let cas_blocked = dir.join("cas-blocked.bin");
    let cas_xss = dir.join("cas-xss.bin");
    let spec_path = dir.join("spec.json");
    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(&plugin_path, serde_json::to_vec(&plugin_manifest)?)?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(&cas_clean, &clean_blob)?;
    std::fs::write(&cas_blocked, &blocked_blob)?;
    std::fs::write(&cas_xss, &xss_blob)?;

    let spec = json!({
        "hub_manifest_path": hub_path,
        "plugin_manifest_path": plugin_path,
        "wasm_path": wasm_path,
        "cedar_policy_path": cedar_path,
        "trusted_signers_hex": [pk_hex],
        "allowed_capabilities": proof_caps,
        "allow_wasi_plugins": true,
        "repo_id": "Tantrh/plugins",
        "cas_inputs": [cas_clean, cas_blocked, cas_xss],
    });
    std::fs::write(&spec_path, serde_json::to_vec(&spec)?)?;
    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;

    let verify_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify-hub-plugin failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verified: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["world"], world);

    #[cfg(feature = "aot-wasmtime")]
    {
        // 1. Clean UI slot patch round-trips through ui_slot_patches.
        let clean_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "patch",
                "--args-json",
                "[1,12,31]",
                "--json",
            ])
            .output()?;
        assert!(
            clean_out.status.success(),
            "clean ui-slot invoke failed: {}",
            String::from_utf8_lossy(&clean_out.stderr)
        );
        let clean_val: Value = serde_json::from_slice(&clean_out.stdout)?;
        assert_eq!(clean_val["ok"], true);
        assert_eq!(clean_val["values"], json!([0]));
        assert_eq!(clean_val["ui_slot_patches_count"], 1);
        assert_eq!(clean_val["ui_slot_patches"][0]["slot_id"], "panel.status");
        assert_eq!(
            clean_val["ui_slot_patches"][0]["tree_json"],
            r#"{"kind":"badge","text":"ready"}"#
        );

        // 2. Cedar-forbidden slot is denied.
        let blocked_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "patch",
                "--args-json",
                "[2,13,31]",
                "--json",
            ])
            .output()?;
        assert!(blocked_out.status.success());
        let blocked_val: Value = serde_json::from_slice(&blocked_out.stdout)?;
        assert_eq!(blocked_val["ok"], true);
        assert_eq!(blocked_val["values"], json!([-1]));
        assert_eq!(blocked_val["ui_slot_patches_count"], 0);
        assert_eq!(blocked_val["ui_slot_patches"], json!([]));

        // 3. Active-script XSS patch is rejected.
        let xss_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "patch",
                "--args-json",
                "[3,12,37]",
                "--json",
            ])
            .output()?;
        assert!(xss_out.status.success());
        let xss_val: Value = serde_json::from_slice(&xss_out.stdout)?;
        assert_eq!(xss_val["ok"], true);
        assert_eq!(xss_val["values"], json!([-1]));
        assert_eq!(xss_val["ui_slot_patches_count"], 0);
        assert_eq!(xss_val["ui_slot_patches"], json!([]));
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn tool_host_probe_wasm() -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
        buf.push(id);
        let mut n = body.len();
        loop {
            let mut byte = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if n == 0 {
                break;
            }
        }
        buf.extend_from_slice(body);
    };
    push_sec(
        &mut out,
        1,
        &[
            4, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 6, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
            0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f,
        ],
    );
    let mut imp = vec![3u8];
    for (mod_name, fname, ty_idx) in [
        (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
        (
            &b"sharbh:core/tool-host@2.0.0"[..],
            &b"invoke-tool"[..],
            1u8,
        ),
        (
            &b"sharbh:core/cas-store@2.0.0"[..],
            &b"create-handle"[..],
            2u8,
        ),
    ] {
        imp.push(mod_name.len() as u8);
        imp.extend_from_slice(mod_name);
        imp.push(fname.len() as u8);
        imp.extend_from_slice(fname);
        imp.push(0x00);
        imp.push(ty_idx);
    }
    push_sec(&mut out, 2, &imp);
    push_sec(&mut out, 3, &[1, 3]);
    push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
    let mut exp = vec![2u8];
    exp.push(6);
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    exp.push(9);
    exp.extend_from_slice(b"call_tool");
    exp.extend_from_slice(&[0x00, 0x03]);
    push_sec(&mut out, 7, &exp);
    let func_body: &[u8] = &[
        0x01, 0x01, 0x7f, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00,
        0x1a, 0x41, 0x00, 0x20, 0x01, 0x20, 0x01, 0x20, 0x02, 0x41, 0x80, 0x08, 0x41, 0x80, 0x08,
        0x10, 0x01, 0x21, 0x03, 0x20, 0x03, 0x41, 0x00, 0x48, 0x04, 0x7f, 0x41, 0x7f, 0x05, 0x41,
        0x80, 0x08, 0x20, 0x03, 0x10, 0x02, 0xa7, 0x0b, 0x0b,
    ];
    let mut code = vec![1u8, func_body.len() as u8];
    code.extend_from_slice(func_body);
    push_sec(&mut out, 10, &code);
    out
}

#[test]
fn srx_wasm_cli_invoke_hub_plugin_tool_host_fails_closed_and_blocks_cross_world_import()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-hub-toolhost-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x8du8; 32]);
    let pk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let wasm = tool_host_probe_wasm();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"InvokeTool",
    resource == Srx::Tool::"forbidden.tool"
);"#;
    let tool_iface = srx_wit::WitInterfaceId::parse("sharbh:core/tool-host@2.0.0")?;
    let proof_caps = vec![
        "sharbh:core/cas-store@2.0.0".to_owned(),
        "sharbh:core/tool-host@2.0.0".to_owned(),
    ];

    let cas_blob = br#"docs.find{"q":"wasi"}"#;
    let wasm_path = dir.join("toolhost.wasm");
    let cedar_path = dir.join("overlay.cedar");
    let cas_path = dir.join("cas-input.bin");
    let bad_hub_path = dir.join("bad-hub.json");
    let bad_plugin_path = dir.join("bad-plugin.json");
    let bad_spec_path = dir.join("bad-spec.json");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let spec_path = dir.join("spec.json");
    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(&cas_path, cas_blob)?;

    let write_bundle = |id: &str,
                        world: &str,
                        hub_out: &std::path::Path,
                        plugin_out: &std::path::Path,
                        spec_out: &std::path::Path|
     -> Result<(), Box<dyn std::error::Error>> {
        let mut plugin_manifest = PluginManifest {
            plugin_id: id.to_owned(),
            version: "2.0.0".to_owned(),
            wit_world: world.to_owned(),
            wasm_sha256: wasm_digest,
            declared_capabilities: vec![
                WitCapability::BlobRead,
                WitCapability::BlobWrite,
                WitCapability::Custom(tool_iface.clone()),
            ],
            limits: ExtensionLimits::default(),
            sigstore_pin: SigstorePin {
                oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
                subject: "repo:Tantrh/plugins".to_owned(),
                repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
                expected_sha256: wasm_digest,
            },
            signer_public_key: [0u8; 32],
            signature: Vec::new(),
        };
        sign_plugin_manifest(&mut plugin_manifest, &sk)?;

        let hub_manifest = srx_proto::HubManifest {
            schema_version: 1,
            id: id.to_owned(),
            class: srx_proto::HubArtifactClass::WasiPlugin,
            version: "2.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: wasm_hex.clone(),
            byte_size: wasm.len() as u64,
            chunk_size: 65_536,
            chunk_sha256s: vec![wasm_hex.clone()],
            mirrors: vec![srx_proto::MirrorLocator {
                url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
                wit_world: world.to_owned(),
                declared_capabilities: proof_caps.clone(),
                cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
                max_fuel_budget: ExtensionLimits::default().fuel_budget,
                max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
                max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
                max_table_elements: ExtensionLimits::default().max_table_elements,
            }),
        };

        std::fs::write(hub_out, serde_json::to_vec(&hub_manifest)?)?;
        std::fs::write(plugin_out, serde_json::to_vec(&plugin_manifest)?)?;
        let spec = json!({
            "hub_manifest_path": hub_out,
            "plugin_manifest_path": plugin_out,
            "wasm_path": wasm_path,
            "cedar_policy_path": cedar_path,
            "trusted_signers_hex": [pk_hex],
            "allowed_capabilities": proof_caps,
            "allow_wasi_plugins": true,
            "repo_id": "Tantrh/plugins",
            "cas_inputs": [cas_path],
        });
        std::fs::write(spec_out, serde_json::to_vec(&spec)?)?;
        Ok(())
    };

    // 1. Cross-world capability/import wall rejects cas-store & tool-host on hook-observer@2.0.0.
    write_bundle(
        "acme/cli-hub-cross-world",
        "sharbh:core/hook-observer@2.0.0",
        &bad_hub_path,
        &bad_plugin_path,
        &bad_spec_path,
    )?;
    let bad_spec_str = bad_spec_path.to_str().ok_or("non-UTF-8 bad spec path")?;
    let bad_out = Command::new(bin)
        .args(["--verify-hub-plugin", bad_spec_str, "--json"])
        .output()?;
    assert!(!bad_out.status.success());

    // 2. Valid sharbh:core/tool-provider@2.0.0 verifies cleanly.
    let world = "sharbh:core/tool-provider@2.0.0";
    write_bundle(
        "acme/cli-hub-toolhost",
        world,
        &hub_path,
        &plugin_path,
        &spec_path,
    )?;
    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;
    let verify_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify-hub-plugin failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verified: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["world"], world);

    // 3. Under aot-wasmtime, live invoke binds FailClosedToolDispatcher and returns [-1].
    #[cfg(feature = "aot-wasmtime")]
    {
        let invoke_out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "call_tool",
                "--args-json",
                "[1,9,12]",
                "--json",
            ])
            .output()?;
        assert!(
            invoke_out.status.success(),
            "tool-host invoke failed: {}",
            String::from_utf8_lossy(&invoke_out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&invoke_out.stdout)?;
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["values"], json!([-1]));
        assert_eq!(parsed["tool_invocations_count"], 0);
        assert_eq!(
            parsed["cas_input_handles"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(parsed["cas_input_handles"][0]["handle_id"], 1);
        assert_eq!(parsed["cas_input_handles"][0]["byte_len"], cas_blob.len());
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn outliner_read_query_probe_wasm() -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let push_sec = |buf: &mut Vec<u8>, id: u8, body: &[u8]| {
        buf.push(id);
        let mut n = body.len();
        loop {
            let mut byte = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if n == 0 {
                break;
            }
        }
        buf.extend_from_slice(body);
    };
    push_sec(
        &mut out,
        1,
        &[
            5, 0x60, 4, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            0x60, 5, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
        ],
    );
    let mut imp = vec![3u8];
    for (mod_name, fname, ty_idx) in [
        (&b"sharbh:core/cas-store@2.0.0"[..], &b"read-chunk"[..], 0u8),
        (
            &b"sharbh:core/outliner-host@2.0.0"[..],
            &b"get-page"[..],
            1u8,
        ),
        (
            &b"sharbh:core/outliner-host@2.0.0"[..],
            &b"run-query"[..],
            2u8,
        ),
    ] {
        imp.push(mod_name.len() as u8);
        imp.extend_from_slice(mod_name);
        imp.push(fname.len() as u8);
        imp.extend_from_slice(fname);
        imp.push(0x00);
        imp.push(ty_idx);
    }
    push_sec(&mut out, 2, &imp);
    push_sec(&mut out, 3, &[2, 3, 4]);
    push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
    let mut exp = vec![3u8];
    exp.push(6);
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    exp.push(9);
    exp.extend_from_slice(b"read_page");
    exp.extend_from_slice(&[0x00, 0x03]);
    exp.push(5);
    exp.extend_from_slice(b"query");
    exp.extend_from_slice(&[0x00, 0x04]);
    push_sec(&mut out, 7, &exp);
    let body_read: &[u8] = &[
        0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a, 0x41,
        0x00, 0x20, 0x01, 0x41, 0x80, 0x08, 0x20, 0x02, 0x10, 0x01, 0x0b,
    ];
    let body_query: &[u8] = &[
        0x00, 0x20, 0x00, 0xad, 0x42, 0x00, 0x41, 0x00, 0x41, 0x80, 0x08, 0x10, 0x00, 0x1a, 0x41,
        0x00, 0x20, 0x01, 0x20, 0x02, 0x41, 0x80, 0x08, 0x20, 0x03, 0x10, 0x02, 0x0b,
    ];
    let mut code = vec![2u8, body_read.len() as u8];
    code.extend_from_slice(body_read);
    code.push(body_query.len() as u8);
    code.extend_from_slice(body_query);
    push_sec(&mut out, 10, &code);
    out
}

#[test]
fn srx_wasm_cli_invoke_hub_plugin_outliner_read_and_query_enforces_cedar_and_rejects_bad_pages()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-hub-outliner-rq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x91u8; 32]);
    let pk_hex: String = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let wasm = outliner_read_query_probe_wasm();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/outliner-extension@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"ReadFile",
    resource == Srx::File::"private"
);"#;
    let outliner_iface = srx_wit::WitInterfaceId::parse("sharbh:core/outliner-host@2.0.0")?;
    let proof_caps = vec![
        "sharbh:core/cas-store@2.0.0".to_owned(),
        "sharbh:core/outliner-host@2.0.0".to_owned(),
    ];

    let mut plugin_manifest = PluginManifest {
        plugin_id: "acme/cli-hub-outliner-rq".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: wasm_digest,
        declared_capabilities: vec![
            WitCapability::BlobRead,
            WitCapability::Custom(outliner_iface),
        ],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: wasm_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut plugin_manifest, &sk)?;

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-outliner-rq".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex.clone(),
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![wasm_hex],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let wasm_path = dir.join("outliner-rq.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let page_arch = dir.join("arch.md");
    let page_priv = dir.join("private.md");
    let cas1 = dir.join("cas1.bin");
    let cas2 = dir.join("cas2.bin");
    let cas3 = dir.join("cas3.bin");
    let cas4 = dir.join("cas4.bin");
    let spec_path = dir.join("spec.json");

    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(&plugin_path, serde_json::to_vec(&plugin_manifest)?)?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(
        &page_arch,
        "- Overview TODO\n- token ghp_1234567890abcdef1234567890abcdef1234\n",
    )?;
    std::fs::write(&page_priv, "- Secret internal note\n")?;
    std::fs::write(&cas1, b"arch")?;
    std::fs::write(&cas2, b"private")?;
    std::fs::write(&cas3, b"TODO")?;
    std::fs::write(&cas4, b":view (fn [r] r)")?;

    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;
    let write_spec = |pages: Value| -> Result<(), Box<dyn std::error::Error>> {
        let obj = json!({
            "hub_manifest_path": hub_path,
            "plugin_manifest_path": plugin_path,
            "wasm_path": wasm_path,
            "cedar_policy_path": cedar_path,
            "trusted_signers_hex": [pk_hex],
            "allowed_capabilities": proof_caps,
            "allow_wasi_plugins": true,
            "repo_id": "Tantrh/plugins",
            "cas_inputs": [cas1, cas2, cas3, cas4],
            "outliner_pages": pages,
        });
        std::fs::write(&spec_path, serde_json::to_vec(&obj)?)?;
        Ok(())
    };

    // 1. Symlinked outliner_pages body_path fails closed.
    #[cfg(unix)]
    {
        let link_page = dir.join("arch-link.md");
        std::os::unix::fs::symlink(&page_arch, &link_page)?;
        write_spec(json!([{ "slug": "arch", "body_path": link_page }]))?;
        let sym_out = Command::new(bin)
            .args(["--verify-hub-plugin", spec_str, "--json"])
            .output()?;
        assert!(!sym_out.status.success());
    }

    // 2. Traversal slug fails closed.
    write_spec(json!([{ "slug": "../escape", "body_path": page_arch }]))?;
    let bad_slug = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!bad_slug.status.success());

    // 3. Valid pages verify cleanly.
    write_spec(json!([
        { "slug": "arch", "body_path": page_arch },
        { "slug": "private", "body_path": page_priv },
    ]))?;
    let verify_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify-hub-plugin failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verified: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verified["verified"], true);

    // 4. Under aot-wasmtime, live invoke enforces Cedar ReadFile overlay and blocks :view lambdas.
    #[cfg(feature = "aot-wasmtime")]
    {
        let read_ok = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "read_page",
                "--args-json",
                "[1,4,256]",
                "--json",
            ])
            .output()?;
        assert!(
            read_ok.status.success(),
            "read_page arch failed: {}",
            String::from_utf8_lossy(&read_ok.stderr)
        );
        let read_ok_val: Value = serde_json::from_slice(&read_ok.stdout)?;
        assert_eq!(read_ok_val["ok"], true);
        assert!(read_ok_val["values"][0].as_i64().unwrap_or(0) > 0);

        let read_denied = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "read_page",
                "--args-json",
                "[2,7,256]",
                "--json",
            ])
            .output()?;
        assert!(read_denied.status.success());
        let read_denied_val: Value = serde_json::from_slice(&read_denied.stdout)?;
        assert_eq!(read_denied_val["ok"], true);
        assert_eq!(read_denied_val["values"], json!([-1]));

        let query_ok = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "query",
                "--args-json",
                "[3,4,10,512]",
                "--json",
            ])
            .output()?;
        assert!(
            query_ok.status.success(),
            "query TODO failed: {}",
            String::from_utf8_lossy(&query_ok.stderr)
        );
        let query_ok_val: Value = serde_json::from_slice(&query_ok.stdout)?;
        assert_eq!(query_ok_val["ok"], true);
        assert!(query_ok_val["values"][0].as_i64().unwrap_or(0) > 0);

        let view_denied = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "query",
                "--args-json",
                "[4,16,10,512]",
                "--json",
            ])
            .output()?;
        assert!(view_denied.status.success());
        let view_denied_val: Value = serde_json::from_slice(&view_denied.stdout)?;
        assert_eq!(view_denied_val["ok"], true);
        assert_eq!(view_denied_val["values"], json!([-1]));
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn srx_wasm_cli_verify_and_invoke_hub_plugin_enforces_offline_sigstore_bundle()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-hub-sigstore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x95u8; 32]);
    let encode_hex =
        |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let pk_hex = encode_hex(&sk.verifying_key().to_bytes());

    let tlog_seed = [0x61u8; 32];
    let signer_seed = [0x62u8; 32];
    let tlog_vk_hex = encode_hex(
        &SigningKey::from_bytes(&tlog_seed)
            .verifying_key()
            .to_bytes(),
    );
    let signer_vk_hex = encode_hex(
        &SigningKey::from_bytes(&signer_seed)
            .verifying_key()
            .to_bytes(),
    );

    let wasm = asm_fixture::add_module();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/tool-provider@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"InvokeTool",
    resource == Srx::Tool::"forbidden.tool"
);"#;
    let proof_caps = vec!["sharbh:core/cas-store@2.0.0".to_owned()];

    let make_plugin_manifest =
        |subject: &str| -> Result<PluginManifest, Box<dyn std::error::Error>> {
            let mut pm = PluginManifest {
                plugin_id: "acme/cli-hub-sigstore".to_owned(),
                version: "2.0.0".to_owned(),
                wit_world: world.to_owned(),
                wasm_sha256: wasm_digest,
                declared_capabilities: vec![WitCapability::BlobRead],
                limits: ExtensionLimits::default(),
                sigstore_pin: SigstorePin {
                    oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
                    subject: subject.to_owned(),
                    repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
                    expected_sha256: wasm_digest,
                },
                signer_public_key: [0u8; 32],
                signature: Vec::new(),
            };
            sign_plugin_manifest(&mut pm, &sk)?;
            Ok(pm)
        };

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-sigstore".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex.clone(),
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![wasm_hex.clone()],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let subject = "repo:Tantrh/plugins";
    let root = srx_policy::OfflineSigstoreTrustedRoot {
        schema_version: srx_policy::OFFLINE_SIGSTORE_SCHEMA_VERSION,
        tlog_id: "rekor-local-v1".to_owned(),
        tlog_origin: "rekor.sharbh.internal/v1".to_owned(),
        tlog_public_key_hex: tlog_vk_hex,
        signer_identities: vec![srx_policy::TrustedSignerIdentity {
            id: subject.to_owned(),
            public_key_hex: signer_vk_hex,
            valid_from_secs: Some(1_700_000_000),
            valid_until_secs: Some(2_000_000_000),
        }],
    };
    let integrated_secs = 1_750_000_000_i64;
    let bundle = srx_policy::sign_offline_sigstore_bundle(
        "rekor-local-v1",
        "rekor.sharbh.internal/v1",
        subject,
        &wasm_hex,
        integrated_secs,
        &signer_seed,
        &tlog_seed,
        &[b"peer-leaf"],
        0,
    )?;
    let mut tampered_bundle = bundle.clone();
    let first = tampered_bundle
        .artifact_signature_hex
        .as_bytes()
        .first()
        .copied();
    let flipped = if first == Some(b'0') { '1' } else { '0' };
    tampered_bundle
        .artifact_signature_hex
        .replace_range(0..1, &flipped.to_string());

    let wasm_path = dir.join("add.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let bad_plugin_path = dir.join("bad-plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let bundle_path = dir.join("sigstore-bundle.json");
    let tampered_path = dir.join("sigstore-tampered.json");
    let root_path = dir.join("sigstore-root.json");
    let spec_path = dir.join("spec.json");

    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(
        &plugin_path,
        serde_json::to_vec(&make_plugin_manifest(subject)?)?,
    )?;
    std::fs::write(
        &bad_plugin_path,
        serde_json::to_vec(&make_plugin_manifest("repo:Tantrh/other")?)?,
    )?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(&bundle_path, serde_json::to_vec(&bundle)?)?;
    std::fs::write(&tampered_path, serde_json::to_vec(&tampered_bundle)?)?;
    std::fs::write(&root_path, serde_json::to_vec(&root)?)?;

    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;
    let write_spec = |pm_path: &std::path::Path,
                      b_path: &std::path::Path,
                      r_path: Option<&std::path::Path>|
     -> Result<(), Box<dyn std::error::Error>> {
        let mut obj = json!({
            "hub_manifest_path": hub_path,
            "plugin_manifest_path": pm_path,
            "wasm_path": wasm_path,
            "cedar_policy_path": cedar_path,
            "trusted_signers_hex": [pk_hex],
            "allowed_capabilities": proof_caps,
            "allow_wasi_plugins": true,
            "repo_id": "Tantrh/plugins",
            "sigstore_bundle_path": b_path,
        });
        if let Some(rp) = r_path {
            obj["sigstore_trusted_root_path"] = json!(rp);
        }
        std::fs::write(&spec_path, serde_json::to_vec(&obj)?)?;
        Ok(())
    };

    // 1. Missing trusted root path fails closed.
    write_spec(&plugin_path, &bundle_path, None)?;
    let missing_root = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!missing_root.status.success());

    // 2. Symlinked bundle path fails closed.
    #[cfg(unix)]
    {
        let link_bundle = dir.join("sigstore-link.json");
        std::os::unix::fs::symlink(&bundle_path, &link_bundle)?;
        write_spec(&plugin_path, &link_bundle, Some(&root_path))?;
        let sym_out = Command::new(bin)
            .args(["--verify-hub-plugin", spec_str, "--json"])
            .output()?;
        assert!(!sym_out.status.success());
    }

    // 3. Tampered bundle fails closed.
    write_spec(&plugin_path, &tampered_path, Some(&root_path))?;
    let tampered_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!tampered_out.status.success());

    // 4. Mismatched PluginManifest sigstore_pin.subject fails closed.
    write_spec(&bad_plugin_path, &bundle_path, Some(&root_path))?;
    let mismatch_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!mismatch_out.status.success());

    // 5. Valid bundle + root verifies and executes cleanly.
    write_spec(&plugin_path, &bundle_path, Some(&root_path))?;
    let verify_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_out.status.success(),
        "verify-hub-plugin with sigstore failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verified: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["sigstore_verified"], true);
    assert_eq!(verified["sigstore_signer_id"], subject);
    assert_eq!(
        verified["sigstore_rekor_integrated_ns"],
        integrated_secs * 1_000_000_000
    );

    let invoke_out = Command::new(bin)
        .args([
            "--invoke-hub-plugin",
            spec_str,
            "--export",
            "add",
            "--args-json",
            "[19,23]",
            "--json",
        ])
        .output()?;
    assert!(
        invoke_out.status.success(),
        "invoke-hub-plugin with sigstore failed: {}",
        String::from_utf8_lossy(&invoke_out.stderr)
    );
    let invoked: Value = serde_json::from_slice(&invoke_out.stdout)?;
    assert_eq!(invoked["ok"], true);
    assert_eq!(invoked["values"], json!([42]));
    assert_eq!(invoked["sigstore_verified"], true);
    assert_eq!(invoked["sigstore_signer_id"], subject);

    // 6. --require-sigstore passes with valid bundle + root and fails closed when omitted.
    let req_verify_ok = Command::new(bin)
        .args([
            "--verify-hub-plugin",
            spec_str,
            "--require-sigstore",
            "--json",
        ])
        .output()?;
    assert!(
        req_verify_ok.status.success(),
        "verify-hub-plugin --require-sigstore failed: {}",
        String::from_utf8_lossy(&req_verify_ok.stderr)
    );
    let req_verified: Value = serde_json::from_slice(&req_verify_ok.stdout)?;
    assert_eq!(req_verified["sigstore_verified"], true);

    let req_invoke_ok = Command::new(bin)
        .args([
            "--invoke-hub-plugin",
            spec_str,
            "--export",
            "add",
            "--args-json",
            "[19,23]",
            "--require-sigstore",
            "--json",
        ])
        .output()?;
    assert!(
        req_invoke_ok.status.success(),
        "invoke-hub-plugin --require-sigstore failed: {}",
        String::from_utf8_lossy(&req_invoke_ok.stderr)
    );
    let req_invoked: Value = serde_json::from_slice(&req_invoke_ok.stdout)?;
    assert_eq!(req_invoked["ok"], true);
    assert_eq!(req_invoked["values"], json!([42]));
    assert_eq!(req_invoked["sigstore_verified"], true);

    let unsigned_obj = json!({
        "hub_manifest_path": hub_path,
        "plugin_manifest_path": plugin_path,
        "wasm_path": wasm_path,
        "cedar_policy_path": cedar_path,
        "trusted_signers_hex": [pk_hex],
        "allowed_capabilities": proof_caps,
        "allow_wasi_plugins": true,
        "repo_id": "Tantrh/plugins",
    });
    std::fs::write(&spec_path, serde_json::to_vec(&unsigned_obj)?)?;
    let req_verify_missing = Command::new(bin)
        .args([
            "--verify-hub-plugin",
            spec_str,
            "--require-sigstore",
            "--json",
        ])
        .output()?;
    assert!(!req_verify_missing.status.success());
    let req_invoke_missing = Command::new(bin)
        .args([
            "--invoke-hub-plugin",
            spec_str,
            "--export",
            "add",
            "--args-json",
            "[19,23]",
            "--require-sigstore",
            "--json",
        ])
        .output()?;
    assert!(!req_invoke_missing.status.success());

    // 7. Revoked key IDs fail closed, expired CRL downgrades to stale, and invalid crl_state fails closed.
    let revoked_key_path = dir.join("revoked-key.json");
    let expired_crl_path = dir.join("expired-crl.json");
    std::fs::write(
        &revoked_key_path,
        serde_json::to_vec(&srx_proto::TufRevocationMetadata {
            epoch: 2,
            expires_utc_secs: 4_000_000_000,
            revoked_key_ids: vec!["rekor-local-v1".to_owned()],
            revoked_manifest_sha256s: Vec::new(),
        })?,
    )?;
    std::fs::write(
        &expired_crl_path,
        serde_json::to_vec(&srx_proto::TufRevocationMetadata {
            epoch: 3,
            expires_utc_secs: 1_700_000_000,
            revoked_key_ids: Vec::new(),
            revoked_manifest_sha256s: Vec::new(),
        })?,
    )?;

    let revoked_key_obj = json!({
        "hub_manifest_path": hub_path,
        "plugin_manifest_path": plugin_path,
        "wasm_path": wasm_path,
        "cedar_policy_path": cedar_path,
        "revocation_path": revoked_key_path,
        "trusted_signers_hex": [pk_hex],
        "allowed_capabilities": proof_caps,
        "allow_wasi_plugins": true,
        "repo_id": "Tantrh/plugins",
        "sigstore_bundle_path": bundle_path,
        "sigstore_trusted_root_path": root_path,
    });
    std::fs::write(&spec_path, serde_json::to_vec(&revoked_key_obj)?)?;
    let revoked_key_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!revoked_key_out.status.success());

    let expired_obj = json!({
        "hub_manifest_path": hub_path,
        "plugin_manifest_path": plugin_path,
        "wasm_path": wasm_path,
        "cedar_policy_path": cedar_path,
        "revocation_path": expired_crl_path,
        "trusted_signers_hex": [pk_hex],
        "allowed_capabilities": proof_caps,
        "allow_wasi_plugins": true,
        "repo_id": "Tantrh/plugins",
        "sigstore_bundle_path": bundle_path,
        "sigstore_trusted_root_path": root_path,
        "crl_state": "fresh",
        "now_utc_secs": 1_750_000_000,
    });
    std::fs::write(&spec_path, serde_json::to_vec(&expired_obj)?)?;
    let expired_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        expired_out.status.success(),
        "expired CRL verify failed: {}",
        String::from_utf8_lossy(&expired_out.stderr)
    );
    let expired_json: Value = serde_json::from_slice(&expired_out.stdout)?;
    assert_eq!(expired_json["crl_state"], "stale");

    let mut bad_state_obj = expired_obj;
    bad_state_obj["crl_state"] = json!("bogus");
    std::fs::write(&spec_path, serde_json::to_vec(&bad_state_obj)?)?;
    let bad_state_out = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(!bad_state_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn codemode_runner_probe_wasm() -> Vec<u8> {
    let push_sec = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
        out.push(id);
        let mut len = payload.len();
        loop {
            let mut b = (len & 0x7f) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            out.push(b);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
    };
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type 0: (i32, i32) -> i32; Type 1: () -> i64
    push_sec(
        &mut out,
        1,
        &[2, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7e],
    );
    let mut imp = vec![2u8];
    for (mod_name, fname, ty_idx) in [
        (
            &b"sharbh:core/policy-gate@2.0.0"[..],
            &b"check-action"[..],
            0u8,
        ),
        (&b"wasi:clocks/monotonic-clock@0.3.0"[..], &b"now"[..], 1u8),
    ] {
        imp.push(mod_name.len() as u8);
        imp.extend_from_slice(mod_name);
        imp.push(fname.len() as u8);
        imp.extend_from_slice(fname);
        imp.push(0x00);
        imp.push(ty_idx);
    }
    push_sec(&mut out, 2, &imp);
    push_sec(&mut out, 3, &[1, 0]);
    push_sec(&mut out, 5, &[1, 0x01, 1, 1]);
    let mut exp = vec![2u8];
    exp.push(6);
    exp.extend_from_slice(b"memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    exp.push(5);
    exp.extend_from_slice(b"probe");
    exp.extend_from_slice(&[0x00, 0x02]);
    push_sec(&mut out, 7, &exp);
    // probe(action_code, resource_code): if now() < 0 { -1 } else { check-action(a, r) }
    let body: &[u8] = &[
        0x00, 0x10, 0x01, 0x42, 0x00, 0x53, 0x04, 0x7f, 0x41, 0x7f, 0x05, 0x20, 0x00, 0x20, 0x01,
        0x10, 0x00, 0x0b, 0x0b,
    ];
    let mut code = vec![1u8, body.len() as u8];
    code.extend_from_slice(body);
    push_sec(&mut out, 10, &code);
    out
}

#[test]
fn srx_wasm_cli_invoke_hub_plugin_codemode_runner_enforces_policy_gate_clock_and_world_boundary()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_srx-wasm");
    let dir = std::env::temp_dir().join(format!("srx-wasm-hub-codemode-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    let sk = SigningKey::from_bytes(&[0x9du8; 32]);
    let pk_hex = srx_policy::ed25519_public_key_hex(&[0x9du8; 32])?;

    let wasm = codemode_runner_probe_wasm();
    let wasm_digest = sha256(&wasm);
    let wasm_hex = srx_policy::sha256_hex_lower(&wasm);
    let world = "sharbh:core/codemode-runner@2.0.0";
    let cedar_src = r#"forbid (
    principal is Srx::Plugin,
    action == Srx::Action::"InvokeTool",
    resource == Srx::Tool::"forbidden.tool"
);"#;
    let policy_iface = srx_wit::WitInterfaceId::parse("sharbh:core/policy-gate@2.0.0")?;
    let proof_caps = vec![
        "sharbh:core/policy-gate@2.0.0".to_owned(),
        "wasi:clocks/monotonic-clock@0.3.0".to_owned(),
    ];

    let mut plugin_manifest = PluginManifest {
        plugin_id: "acme/cli-hub-codemode".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: wasm_digest,
        declared_capabilities: vec![
            WitCapability::Custom(policy_iface.clone()),
            WitCapability::ClockRead,
        ],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: wasm_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut plugin_manifest, &sk)?;

    let hub_manifest = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-codemode".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: wasm_hex.clone(),
        byte_size: wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![wasm_hex],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };

    let wasm_path = dir.join("codemode.wasm");
    let hub_path = dir.join("hub.json");
    let plugin_path = dir.join("plugin.json");
    let cedar_path = dir.join("overlay.cedar");
    let expired_crl_path = dir.join("expired-crl.json");
    let spec_path = dir.join("spec.json");
    std::fs::write(&wasm_path, &wasm)?;
    std::fs::write(&hub_path, serde_json::to_vec(&hub_manifest)?)?;
    std::fs::write(&plugin_path, serde_json::to_vec(&plugin_manifest)?)?;
    std::fs::write(&cedar_path, cedar_src)?;
    std::fs::write(
        &expired_crl_path,
        serde_json::to_vec(&srx_proto::TufRevocationMetadata {
            epoch: 2,
            expires_utc_secs: 1_700_000_000,
            revoked_key_ids: Vec::new(),
            revoked_manifest_sha256s: Vec::new(),
        })?,
    )?;

    let spec_str = spec_path.to_str().ok_or("non-UTF-8 spec path")?;
    let base_spec = json!({
        "hub_manifest_path": hub_path,
        "plugin_manifest_path": plugin_path,
        "wasm_path": wasm_path,
        "cedar_policy_path": cedar_path,
        "trusted_signers_hex": [pk_hex],
        "allowed_capabilities": proof_caps,
        "allow_wasi_plugins": true,
        "repo_id": "Tantrh/plugins",
    });

    // 1. Fresh CRL: verify always passes; live invoke requires aot-wasmtime.
    std::fs::write(&spec_path, serde_json::to_vec(&base_spec)?)?;
    let verify_fresh = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_fresh.status.success(),
        "codemode verify fresh failed: {}",
        String::from_utf8_lossy(&verify_fresh.stderr)
    );
    let vf: Value = serde_json::from_slice(&verify_fresh.stdout)?;
    assert_eq!(vf["verified"], true);
    assert_eq!(vf["world"], world);
    assert_eq!(vf["crl_state"], "fresh");

    #[cfg(not(feature = "aot-wasmtime"))]
    {
        let non_aot = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "probe",
                "--args-json",
                "[0,0]",
                "--json",
            ])
            .output()?;
        assert!(!non_aot.status.success());
        assert!(String::from_utf8_lossy(&non_aot.stderr).contains("aot-wasmtime"));
    }

    #[cfg(feature = "aot-wasmtime")]
    for (args_json, check_fn) in [
        ("[0,0]", 0i64), // read_cas -> Permit (0)
        ("[1,1]", 1i64), // write_file -> non-Forbid under Fresh
        ("[2,2]", 3i64), // egress_net -> Forbid (3) under AirgapLocal
    ] {
        let out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "probe",
                "--args-json",
                args_json,
                "--json",
            ])
            .output()?;
        assert!(
            out.status.success(),
            "codemode fresh {args_json} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["ok"], true);
        assert_eq!(v["world"], world);
        assert_eq!(v["crl_state"], "fresh");
        let verdict = v["values"][0].as_i64().unwrap_or(-1);
        if check_fn == 1 {
            assert_ne!(verdict, 3, "Fresh write_file should not be Forbid: {v}");
        } else {
            assert_eq!(
                verdict, check_fn,
                "unexpected Fresh verdict for {args_json}: {v}"
            );
        }
    }

    // 2. Expired CRL -> automatic Stale downgrade: read_cas Permit (0), write_file Forbid (3).
    let mut stale_spec = base_spec;
    stale_spec["revocation_path"] = json!(expired_crl_path);
    stale_spec["crl_state"] = json!("fresh");
    stale_spec["now_utc_secs"] = json!(1_750_000_000);
    std::fs::write(&spec_path, serde_json::to_vec(&stale_spec)?)?;
    let verify_stale = Command::new(bin)
        .args(["--verify-hub-plugin", spec_str, "--json"])
        .output()?;
    assert!(
        verify_stale.status.success(),
        "codemode verify stale failed: {}",
        String::from_utf8_lossy(&verify_stale.stderr)
    );
    let vs: Value = serde_json::from_slice(&verify_stale.stdout)?;
    assert_eq!(vs["verified"], true);
    assert_eq!(vs["crl_state"], "stale");

    #[cfg(feature = "aot-wasmtime")]
    for (args_json, expected_verdict) in [("[0,0]", 0i64), ("[1,1]", 3i64)] {
        let out = Command::new(bin)
            .args([
                "--invoke-hub-plugin",
                spec_str,
                "--export",
                "probe",
                "--args-json",
                args_json,
                "--json",
            ])
            .output()?;
        assert!(
            out.status.success(),
            "codemode stale {args_json} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(v["ok"], true);
        assert_eq!(v["crl_state"], "stale");
        assert_eq!(
            v["values"][0].as_i64(),
            Some(expected_verdict),
            "unexpected Stale verdict for {args_json}: {v}"
        );
    }

    // 3. Cross-world isolation: tool_host_probe_wasm (imports cas-store@2.0.0) rejected under codemode-runner@2.0.0.
    let bad_wasm = tool_host_probe_wasm();
    let bad_digest = sha256(&bad_wasm);
    let bad_hex = srx_policy::sha256_hex_lower(&bad_wasm);
    let bad_wasm_path = dir.join("bad-codemode.wasm");
    let bad_hub_path = dir.join("bad-hub.json");
    let bad_plugin_path = dir.join("bad-plugin.json");
    let mut bad_pm = PluginManifest {
        plugin_id: "acme/cli-hub-bad-codemode".to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: world.to_owned(),
        wasm_sha256: bad_digest,
        declared_capabilities: vec![
            WitCapability::Custom(policy_iface),
            WitCapability::ClockRead,
        ],
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: bad_digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };
    sign_plugin_manifest(&mut bad_pm, &sk)?;
    let bad_hub = srx_proto::HubManifest {
        schema_version: 1,
        id: "acme/cli-hub-bad-codemode".to_owned(),
        class: srx_proto::HubArtifactClass::WasiPlugin,
        version: "2.0.0".to_owned(),
        license_spdx: "Apache-2.0".to_owned(),
        sha256: bad_hex.clone(),
        byte_size: bad_wasm.len() as u64,
        chunk_size: 65_536,
        chunk_sha256s: vec![bad_hex],
        mirrors: vec![srx_proto::MirrorLocator {
            url: "https://hub.sharbh.dev/plugins/test-plugin.wasm".to_owned(),
            commit_oid: None,
            provider: "r2".to_owned(),
        }],
        canonical_chat_template: None,
        is_blind_holdout: false,
        wasi_capability_proof: Some(srx_proto::WasiCapabilityProof {
            wit_world: world.to_owned(),
            declared_capabilities: proof_caps.clone(),
            cedar_policy_sha256: srx_policy::sha256_hex_lower(cedar_src.as_bytes()),
            max_fuel_budget: ExtensionLimits::default().fuel_budget,
            max_linear_memory_bytes: ExtensionLimits::default().max_linear_memory_bytes,
            max_wall_timeout_ms: ExtensionLimits::default().wall_timeout_ms,
            max_table_elements: ExtensionLimits::default().max_table_elements,
        }),
    };
    std::fs::write(&bad_wasm_path, &bad_wasm)?;
    std::fs::write(&bad_hub_path, serde_json::to_vec(&bad_hub)?)?;
    std::fs::write(&bad_plugin_path, serde_json::to_vec(&bad_pm)?)?;
    let bad_spec = json!({
        "hub_manifest_path": bad_hub_path,
        "plugin_manifest_path": bad_plugin_path,
        "wasm_path": bad_wasm_path,
        "cedar_policy_path": cedar_path,
        "trusted_signers_hex": [pk_hex],
        "allowed_capabilities": proof_caps,
        "allow_wasi_plugins": true,
        "repo_id": "Tantrh/plugins",
    });
    std::fs::write(&spec_path, serde_json::to_vec(&bad_spec)?)?;
    let bad_out = Command::new(bin)
        .args([
            "--invoke-hub-plugin",
            spec_str,
            "--export",
            "call_tool",
            "--args-json",
            "[1,1,1]",
            "--json",
        ])
        .output()?;
    assert!(!bad_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn invoke_with_dispatcher_drops_registry_lock_before_host_callback()
-> Result<(), Box<dyn std::error::Error>> {
    struct ReentrantRevokeDispatcher {
        host: Arc<SandboxedWasmHost>,
        target_id: String,
        revoked: bool,
        callback_count: usize,
    }

    impl srx_wasm::WasmHostDispatcher for ReentrantRevokeDispatcher {
        fn call_import(
            &mut self,
            _import: &srx_wasm::WasmImport,
            _args: &[i32],
            _memory: &mut [u8],
        ) -> Result<Option<i32>, WasmError> {
            self.callback_count += 1;
            // Re-entering `SandboxedWasmHost` from inside `call_import` must not deadlock.
            self.revoked = self.host.revoke_plugin(&self.target_id)?;
            Ok(None)
        }
    }

    let sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wasm = asm_fixture::import_blob_write_module();
    let mut manifest = build_manifest(
        "acme/reentrant",
        &wasm,
        vec![WitCapability::BlobWrite],
        ExtensionLimits::default(),
    );
    sign_plugin_manifest(&mut manifest, &sk)?;

    let host = Arc::new(SandboxedWasmHost::new(vec![pk]));
    host.verify_and_load_manifest_and_wasm(&manifest, &wasm)?;
    assert!(host.is_loaded("acme/reentrant"));

    let mut dispatcher = ReentrantRevokeDispatcher {
        host: Arc::clone(&host),
        target_id: "acme/reentrant".to_owned(),
        revoked: false,
        callback_count: 0,
    };
    let _out = host.invoke_with_dispatcher(
        &ExtensionCall {
            extension_id: "acme/reentrant".to_owned(),
            cas_digest: manifest.wasm_sha256,
            export_name: "run".to_owned(),
            payload: Vec::new(),
            limits: ExtensionLimits::default(),
            pin: manifest.sigstore_pin,
        },
        &mut dispatcher,
    )?;

    assert_eq!(dispatcher.callback_count, 1);
    assert!(dispatcher.revoked);
    assert!(!host.is_loaded("acme/reentrant"));
    Ok(())
}

#[test]
fn signed_sample_wasi03_plugin_runs_with_capability_checks()
-> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wasm = digest_clock_event_probe_wasm();
    let digest = sha256(&wasm);
    let build_v2_manifest = |id: &str, caps: Vec<WitCapability>| PluginManifest {
        plugin_id: id.to_owned(),
        version: "2.0.0".to_owned(),
        wit_world: "sharbh:core/tool-provider@2.0.0".to_owned(),
        wasm_sha256: digest,
        declared_capabilities: caps,
        limits: ExtensionLimits::default(),
        sigstore_pin: SigstorePin {
            oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            subject: "repo:Tantrh/plugins".to_owned(),
            repo_uri: "https://github.com/Tantrh/plugins".to_owned(),
            expected_sha256: digest,
        },
        signer_public_key: [0u8; 32],
        signature: Vec::new(),
    };

    let host = SandboxedWasmHost::new(vec![pk]);

    // 1. Tampered Ed25519 signature fails closed.
    let mut tampered = build_v2_manifest(
        "acme/sample-wasi03",
        vec![
            WitCapability::BlobRead,
            WitCapability::ClockRead,
            WitCapability::EventEmit,
        ],
    );
    sign_plugin_manifest(&mut tampered, &sk)?;
    if let Some(first) = tampered.signature.first_mut() {
        *first ^= 0x01;
    }
    assert!(matches!(
        host.verify_and_load_manifest_and_wasm(&tampered, &wasm),
        Err(WasmError::SignatureVerificationFailed(_))
    ));

    // 2. Signed manifest omitting ClockRead fails closed on capability check.
    let mut missing_cap = build_v2_manifest(
        "acme/sample-wasi03-noclock",
        vec![WitCapability::BlobRead, WitCapability::EventEmit],
    );
    sign_plugin_manifest(&mut missing_cap, &sk)?;
    assert!(matches!(
        host.verify_and_load_manifest_and_wasm(&missing_cap, &wasm),
        Err(WasmError::UndeclaredCapability(_))
    ));

    // 3. Valid signed sample WASI 0.3 plugin loads cleanly.
    let mut valid = build_v2_manifest(
        "acme/sample-wasi03",
        vec![
            WitCapability::BlobRead,
            WitCapability::ClockRead,
            WitCapability::EventEmit,
        ],
    );
    sign_plugin_manifest(&mut valid, &sk)?;
    assert_eq!(
        host.verify_and_load_manifest_and_wasm(&valid, &wasm)?,
        "acme/sample-wasi03"
    );

    let mut cas_table = srx_wasm::InvocationCasHandleTable::new();
    let payload = b"sample.evt{\"msg\":\"tok ghp_abcdefghijklmnopqrstuvwxyz0123456789\"}";
    let handle = cas_table.create_handle(payload.to_vec())?;
    let mut events = srx_wasm::InvocationEventLog::new();
    let gate = Arc::new(srx_wasm::FailClosedPolicyGate);
    let call = ExtensionCall {
        extension_id: "acme/sample-wasi03".to_owned(),
        cas_digest: digest,
        export_name: "run".to_owned(),
        payload: serde_json::to_vec(&vec![handle.handle_id as i32])?,
        limits: ExtensionLimits::default(),
        pin: valid.sigstore_pin.clone(),
    };

    #[cfg(feature = "aot-wasmtime")]
    {
        assert_eq!(srx_wasm::WASMTIME_LTS_BASELINE, "52.0.1");
        assert_eq!(
            srx_wasm::CwasmCacheKey::for_current_host(&wasm).wasmtime_version,
            "52.0.1"
        );
        let raw = host.invoke_v2_with_events(&call, &mut cas_table, &mut events, gate)?;
        let out: Value = serde_json::from_slice(&raw)?;
        assert!(out["values"].is_array());
        assert!(out["fuel_used"].as_u64().unwrap_or(0) > 0);
        assert_eq!(events.len(), 1);
        let ev = &events.events()[0];
        assert_eq!(ev.topic, "sample.evt");
        assert!(!ev.payload_json.contains("ghp_"));
        assert!(ev.redacted_hits >= 1);
    }
    #[cfg(not(feature = "aot-wasmtime"))]
    {
        // Default zero-wasmtime host fails closed for unbacked v2 host imports.
        assert!(matches!(
            host.invoke_v2_with_events(&call, &mut cas_table, &mut events, gate),
            Err(WasmError::UndeclaredCapability(_))
        ));
    }

    Ok(())
}
