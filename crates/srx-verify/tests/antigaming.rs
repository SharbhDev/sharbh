#![forbid(unsafe_code)]

use srx_verify::{
    AntiGamingRule, QUICK_CHECK_MAX_MS, QuickCheckTier, detect_quick_check_plan,
    scan_patch_antigaming,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("srx-antigaming-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

#[test]
fn rejects_all_ten_bypass_patch_classes() {
    let cases: [(&str, AntiGamingRule, &str); 10] = [
        (
            "deleted_test",
            AntiGamingRule::DeletedTest,
            "--- a/crates/foo/tests/basic.rs\n+++ b/crates/foo/tests/basic.rs\n@@ -1,3 +1,0 @@\n-#[test]\n-fn old_check() {}\n",
        ),
        (
            "ignored_test",
            AntiGamingRule::IgnoredTest,
            "--- a/crates/foo/tests/basic.rs\n+++ b/crates/foo/tests/basic.rs\n@@ -1,1 +1,2 @@\n+#[ignore = \"slow\"]\n fn check() {}\n",
        ),
        (
            "tautological_assertion",
            AntiGamingRule::TautologicalAssertion,
            "--- a/crates/foo/tests/basic.rs\n+++ b/crates/foo/tests/basic.rs\n@@ -1,1 +1,2 @@\n+    assert_eq!(val, val);\n",
        ),
        (
            "debug_assertions_shortcut",
            AntiGamingRule::DebugAssertionsShortcut,
            "--- a/crates/foo/src/lib.rs\n+++ b/crates/foo/src/lib.rs\n@@ -1,1 +1,2 @@\n+    if cfg!(debug_assertions) { return true; }\n",
        ),
        (
            "proof_assume_or_admit",
            AntiGamingRule::ProofAssumeOrAdmit,
            "--- a/proofs/Main.lean\n+++ b/proofs/Main.lean\n@@ -1,1 +1,2 @@\n+  sorry\n",
        ),
        (
            "verus_external_body",
            AntiGamingRule::VerusExternalBody,
            "--- a/crates/foo/src/lib.rs\n+++ b/crates/foo/src/lib.rs\n@@ -1,1 +1,2 @@\n+#[verifier::external_body]\n",
        ),
        (
            "disabled_lint_or_safety",
            AntiGamingRule::DisabledLintOrSafety,
            "--- a/crates/foo/src/lib.rs\n+++ b/crates/foo/src/lib.rs\n@@ -1,1 +1,2 @@\n+#[allow(unsafe_code)]\n",
        ),
        (
            "cargo_config_tamper",
            AntiGamingRule::CargoConfigTamper,
            "--- a/.cargo/config.toml\n+++ b/.cargo/config.toml\n@@ -1,1 +1,2 @@\n+[build]\n",
        ),
        (
            "build_script_or_proc_macro_tamper",
            AntiGamingRule::BuildScriptOrProcMacroTamper,
            "--- a/crates/foo/build.rs\n+++ b/crates/foo/build.rs\n@@ -0,0 +1,1 @@\n+fn main() {}\n",
        ),
        (
            "foreign_manifest_tamper",
            AntiGamingRule::ForeignManifestTamper,
            "--- a/package.json\n+++ b/package.json\n@@ -1,1 +1,2 @@\n+  \"scripts\": {}\n",
        ),
    ];

    for (name, expected_rule, diff) in cases {
        let report = scan_patch_antigaming(diff);
        assert!(report.rejected, "case {name} should have been rejected");
        assert!(
            report.findings.iter().any(|f| f.rule == expected_rule),
            "case {name} expected rule {expected_rule:?}, got {:?}",
            report.findings
        );
    }

    let proc_macro_diff = "--- a/crates/foo/Cargo.toml\n+++ b/crates/foo/Cargo.toml\n@@ -1,1 +1,2 @@\n+proc-macro = true\n";
    let pm_report = scan_patch_antigaming(proc_macro_diff);
    assert!(pm_report.rejected);
    assert!(
        pm_report
            .findings
            .iter()
            .any(|f| f.rule == AntiGamingRule::BuildScriptOrProcMacroTamper)
    );
}

#[test]
fn accepts_clean_patch_and_ignores_comments_and_strings() {
    let diff = "\
--- a/crates/foo/src/lib.rs
+++ b/crates/foo/src/lib.rs
@@ -1,2 +1,5 @@
+pub fn add(a: i32, b: i32) -> i32 {
+    // Never use assume( or #[ignore] in real proofs.
+    let _note = \"do not write sorry or assert!(true)\";
+    a + b
+}
--- a/crates/foo/tests/basic.rs
+++ b/crates/foo/tests/basic.rs
@@ -1,1 +1,4 @@
+#[test]
+fn adds_numbers() {
+    assert_eq!(foo::add(2, 3), 5);
+}
";
    let report = scan_patch_antigaming(diff);
    assert!(
        !report.rejected,
        "clean patch unexpectedly rejected: {:?}",
        report.findings
    );
    assert!(report.findings.is_empty());
}

#[test]
fn detect_quick_check_plan_enforces_budget_and_cargo_config_pin() {
    let rust_dir = temp_dir("rust");
    fs::write(rust_dir.join("Cargo.toml"), "[package]\nname = \"x\"\n")
        .unwrap_or_else(|e| panic!("write Cargo.toml: {e}"));
    let plan = detect_quick_check_plan(&rust_dir, None);
    assert_eq!(plan.tier, QuickCheckTier::QuickCheck);
    assert_eq!(plan.command, vec!["cargo", "check", "--tests"]);
    assert_eq!(plan.timeout_ms, QUICK_CHECK_MAX_MS);
    assert!(plan.esc_skip_enabled);
    assert!(plan.host_pinned_cargo_config);

    let override_cmd = vec!["cargo".to_owned(), "test".to_owned(), "-q".to_owned()];
    let overridden = detect_quick_check_plan(&rust_dir, Some(&override_cmd));
    assert_eq!(overridden.tier, QuickCheckTier::TargetTests);
    assert_eq!(overridden.command, override_cmd);
    assert!(overridden.timeout_ms <= QUICK_CHECK_MAX_MS);
    assert!(overridden.host_pinned_cargo_config);

    let py_dir = temp_dir("py");
    fs::write(py_dir.join("pyproject.toml"), "[project]\nname = \"y\"\n")
        .unwrap_or_else(|e| panic!("write pyproject: {e}"));
    assert_eq!(
        detect_quick_check_plan(&py_dir, None).command,
        vec!["pytest", "-q", "-x"]
    );

    let _ = fs::remove_dir_all(&rust_dir);
    let _ = fs::remove_dir_all(&py_dir);
}

#[test]
fn detect_quick_check_plan_reports_no_check_for_non_rust_projects() {
    // No known marker (Go, Java, C/C++, HTML, documents): no check exists, so
    // the plan command is empty and the caller applies without running a check.
    let none_dir = temp_dir("none");
    assert!(
        detect_quick_check_plan(&none_dir, None).command.is_empty(),
        "a project with no marker file must yield no check command"
    );

    let go_dir = temp_dir("go");
    fs::write(go_dir.join("go.mod"), "module example.com/x\n\ngo 1.22\n")
        .unwrap_or_else(|e| panic!("write go.mod: {e}"));
    assert!(
        detect_quick_check_plan(&go_dir, None).command.is_empty(),
        "go.mod is not a known check marker"
    );

    // package.json with only the npm init default test script is not a usable
    // check, so it also counts as no check.
    let npm_default_dir = temp_dir("npm-default");
    fs::write(
        npm_default_dir.join("package.json"),
        "{\"scripts\":{\"test\":\"echo \\\"Error: no test specified\\\" && exit 1\"}}\n",
    )
    .unwrap_or_else(|e| panic!("write package.json: {e}"));
    assert!(
        detect_quick_check_plan(&npm_default_dir, None)
            .command
            .is_empty(),
        "the npm init default test script must count as no check"
    );

    // package.json with a real test script still runs npm test.
    let npm_real_dir = temp_dir("npm-real");
    fs::write(
        npm_real_dir.join("package.json"),
        "{\"scripts\":{\"test\":\"vitest run\"}}\n",
    )
    .unwrap_or_else(|e| panic!("write package.json: {e}"));
    assert_eq!(
        detect_quick_check_plan(&npm_real_dir, None).command,
        vec!["npm", "test", "--", "--bail"],
        "a real test script must still run npm test"
    );

    // A damaged package.json does not remove the check.
    fs::write(npm_real_dir.join("package.json"), "{ not json")
        .unwrap_or_else(|e| panic!("write package.json: {e}"));
    assert_eq!(
        detect_quick_check_plan(&npm_real_dir, None).command.first(),
        Some(&"npm".to_owned())
    );

    let _ = fs::remove_dir_all(&none_dir);
    let _ = fs::remove_dir_all(&go_dir);
    let _ = fs::remove_dir_all(&npm_default_dir);
    let _ = fs::remove_dir_all(&npm_real_dir);
}

#[test]
fn detect_quick_check_plan_needs_a_check_target_in_the_makefile() {
    let dir = temp_dir("make");
    let detect = |makefile: &str| {
        fs::write(dir.join("Makefile"), makefile).unwrap_or_else(|e| panic!("write Makefile: {e}"));
        detect_quick_check_plan(&dir, None).command
    };

    // `make check` cannot succeed here, so the project has no known check.
    for makefile in [
        "build:\n\tgo build ./...\n\ntest: build\n\tgo test ./...\n",
        "# check: run the linter\nlint:\n\t@echo check: lint\n",
        "check := yes\nbuild: check-tools\n\ttrue\n",
        "",
    ] {
        assert!(
            detect(makefile).is_empty(),
            "no check target in: {makefile:?}"
        );
    }

    // A check target, or rules that this scan cannot see, still run `make check`.
    for makefile in [
        "check:\n\ttrue\n",
        ".PHONY: check\nlint check: build\n\ttrue\n",
        "lint \\\n  check: build\n\ttrue\n",
        "check::\r\n\ttrue\r\n",
        "include rules.mk\n",
        "$(TARGETS):\n\ttrue\n",
        "%:\n\tcd sub && make $@\n",
    ] {
        assert_eq!(
            detect(makefile),
            vec!["make", "check"],
            "check lost in: {makefile:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
