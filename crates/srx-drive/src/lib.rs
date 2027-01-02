#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Dev and CI headless UI pixeldiff, swatch audit, and `0x0E00..=0x0EFF` driver for Sharbh.

pub mod gates;
pub mod pixeldiff;
pub mod protocol;
pub mod workloads;

pub use gates::{
    DEF005_LEAK_PROBE_FRAMES, Def005GateReport, FORBIDDEN_UI_LIBS, FOUR_K_RSS_BONUS_BYTES,
    HardwareTier, HardwareTierMetadata, MAX_ACTIVE_RSS_BYTES, MAX_IDLE_RSS_BYTES,
    MAX_LEAK_BYTES_PER_1K_FRAMES, MAX_METADATA_JSON_BYTES, MAX_TYPING_P99_US, MAX_W5_FAILOVER_MS,
    MAX_W5_GZIP_BYTES, MAX_W5_RAW_PAYLOAD_BYTES, MAX_WARM_READY_MS, RssLeakSample, RssLeakVerdict,
    TARGET_GPU_LEAK_BYTES_PER_1K_FRAMES, TARGET_IDLE_RSS_BYTES, W5GateInput, W5GateReport,
    WARN_W5_GZIP_BYTES, compute_leak_bytes_per_1k_frames, compute_p99_us,
    evaluate_android_ndk_gate, evaluate_font_license_manifest, evaluate_forbidden_linkage,
    evaluate_release_exclusion, evaluate_repo_config_overrides, evaluate_rss_and_leak_budget,
    evaluate_w5_gate, measure_gzip_bytes_for_payload, parse_proc_status_vmrss_bytes,
    sample_process_rss_bytes,
};

pub use pixeldiff::{
    ALL_THEME_IDS, DiffBoundingBox, MAX_DIFF_IMAGE_BYTES, MAX_DIFF_IMAGE_DIM, PixelDiffConfig,
    PixelDiffReport, PixelDiffVisual, RgbaImage, SWATCH_CELL_WIDTH, SWATCH_SHEET_HEIGHT,
    WORKBENCH_CONTACT_SHEET_THEMES, WorkbenchContactSheetReport, WorkbenchThemeAudit, diff_images,
    diff_images_visual, render_swatch_sheet, render_workbench_contact_sheet,
};
pub use protocol::{
    BenchReport, DRIVE_OPCODE_MAX, DRIVE_OPCODE_MIN, DriveError, DriveOpcode, DriveRequest,
    DriveResponse, DriveRunner, DriveTransportGuard, MAX_DRIVE_FRAMES, MAX_DRIVE_MORPH_CYCLES,
    MAX_DRIVE_REQUEST_BYTES, MorphStabilityReport, REQUIRED_UNIX_SOCKET_MODE, SwatchAuditReport,
};
#[cfg(unix)]
pub use protocol::{DriveUdsClient, DriveUdsServer};
pub use workloads::{
    DEFAULT_COLD_START_RUNS, PluginEcosystemReport, ProcessColdStartReport, ProcessColdStartSample,
    SUBLIME_COLD_START_BUDGET_MS, SUBLIME_WARM_OPEN_BUDGET_MS, VER_SURF_RELEASE_GATE_IDS,
    VER_SURF_RELEASE_GATE_SCHEMA_VERSION, VerSurf01Report, VerSurf02Report, VerSurf03Report,
    VerSurf04Report, VerSurf05Report, VerSurf06Report, VerSurf07Report, VerSurf08Report,
    VerSurf09Report, VerSurf10Report, VerSurf11Report, VerSurf12Report, VerSurf13Report,
    VerSurf14Report, VerSurf15Report, VerSurf16Report, VerSurf17Report, VerSurf18Report,
    VerSurf19Report, VerSurf20Report, VerSurf21Report, VerSurf22Report, VerSurf23Report,
    VerSurf24Report, VerSurf25Report, VerSurf26Report, VerSurf27Report, VerSurf28Report,
    VerSurf29Report, VerSurf30Report, VerSurf31Report, VerSurf32Report, VerSurf33Report,
    VerSurf34Report, VerSurf35Report, VerSurf36Report, VerSurf37Report, VerSurf38Report,
    VerSurf39Report, VerSurf40Report, VerSurf41Report, VerSurf42Report, VerSurf43Report,
    VerSurf44Report, VerSurf45Report, VerSurf46Report, VerSurf47Report, VerSurf48Report,
    VerSurf49Report, VerSurf50Report, VerSurf51Report, VerSurf52Report, VerSurf53Report,
    VerSurf54Report, VerSurf55Report, VerSurf56Report, VerSurf57Report, VerSurf58Report,
    VerSurf59Report, VerSurf60Report, VerSurf61Report, VerSurf62Report, VerSurf63Report,
    VerSurf64Report, VerSurf65Report, VerSurf66Report, VerSurf67Report, VerSurf68Report,
    VerSurf69Report, VerSurf70Report, VerSurf71Report, VerSurf72Report, VerSurf73Report,
    VerSurf74Report, VerSurf75Report, VerSurf76Report, VerSurf77Report, VerSurf78Report,
    VerSurf79Report, VerSurf85Report, VerSurf86Report, VerSurf87Report, VerSurf88Report,
    VerSurf89Report, VerSurf90Report, VerSurf91Report, VerSurf92Report, VerSurf94Report,
    VerSurf95Report, VerSurf96Report, VerSurf97Report, VerSurf98Report, VerSurf99Report,
    VerSurf100Report, VerSurf101Report, VerSurf102Report, VerSurf103Report, VerSurf104Report,
    VerSurf105Report, VerSurf106Report, VerSurfGateEntry, VerSurfGateReport, W1Report, W2Report,
    W3Report, W4Report, WorkloadsSuiteReport, parse_wasm_export_names,
    run_ver_plug_01_plugin_ecosystem,
};
