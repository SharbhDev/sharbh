//! Integration coverage for the `srx app` theme slug validation.
//!
//! An unknown `srx app --theme` slug must fail closed with the same message as
//! the global `--theme` flag, before the daemon or `srx-ui` starts. A typo
//! must start nothing.
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;

fn srx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_srx")
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("srx-app-theme-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create temp home {tag}: {e}"));
    dir
}

#[test]
fn app_unknown_theme_fails_before_any_surface_starts() -> Result<(), Box<dyn Error>> {
    let home = temp_home("bad");
    let state = home.join("state");
    let out = Command::new(srx_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env_remove("SRX_THEME")
        .args(["app", "--theme", "catppuccino-typo-nope", "--state-dir"])
        .arg(&state)
        .output()
        .unwrap_or_else(|e| panic!("spawn srx app --theme: {e}"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "an unknown --theme slug must not exit 0; stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("Unknown theme slug"),
        "stderr must name the unknown slug; stderr={stderr}"
    );
    // The check runs before any launch, so a typo starts nothing: no daemon
    // state directory is created.
    assert!(
        !state.exists(),
        "a typo must start nothing; state dir must not exist; stderr={stderr}"
    );
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
