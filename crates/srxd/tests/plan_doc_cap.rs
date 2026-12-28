#![forbid(unsafe_code)]

//! Regression tests for the `srxd` plan document size cap.
//!
//! `srxd` reads each `plan/tasks/<key>.md` document with a capped reader before it edits
//! the text and writes the result back. A document above `MAX_PLAN_DOC_BYTES` must fail
//! the request and stay byte-identical on disk. A patched document that grows past the
//! cap must also fail before the write. A document under the cap must still mutate.

use srx_kernel::{DefaultPlanEngine, MAX_PLAN_DOC_BYTES};
use srx_proto::{
    ContentDigest, PlanGetRequest, PlanItemId, PlanMutationOp, PlanOp, PlanProposalApplyRequest,
    PlanProposalApplyResponse, PlanProposalBatch, PlanProposalEntry, PlanScalarField,
};
use srxd::{DaemonConfig, DaemonError, DaemonRuntime};
use std::fs;
use std::path::{Path, PathBuf};

const BIG_KEY: &str = "t-big";
const BIG_ID: &str = "01a293eb-aab7-74c2-b52d-bb1fa1741101";
const DEP_KEY: &str = "t-dep";
const DEP_ID: &str = "01a293eb-aab7-74c2-b52d-bb1fa1741102";
const NEAR_KEY: &str = "t-near";
const NEAR_ID: &str = "01a293eb-aab7-74c2-b52d-bb1fa1741103";
const ZERO_DIGEST_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// A title that lengthens the metadata block by more than 16 bytes.
const LONG_TITLE: &str = "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT";

fn temp_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "srxd-plan-doc-cap-{label}-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ))
}

/// Builds a plan task document with valid metadata and an ASCII body padded to `total_len`.
fn plan_doc(key: &str, id: &str, total_len: usize) -> Vec<u8> {
    let meta = format!(
        "<!-- srx:plan:meta -->\n```toml\nschema_version = 1\nid = \"{id}\"\nkey = \"{key}\"\nkind = \"task\"\ntitle = \"Doc cap fixture\"\nstatus = \"todo\"\npriority = \"p2\"\ndepends_on = []\nlabels = []\n```\n\n# Doc cap fixture\n"
    );
    let mut out = meta.into_bytes();
    assert!(
        out.len() < total_len,
        "fixture meta must fit under total_len"
    );
    out.resize(total_len - 1, b'x');
    out.push(b'\n');
    out
}

fn item_id(id: &str) -> PlanItemId {
    let parsed = uuid::Uuid::parse_str(id).unwrap_or_else(|e| panic!("parse uuid {id}: {e}"));
    PlanItemId(parsed.into_bytes())
}

struct Fixture {
    state_dir: PathBuf,
    workspace: PathBuf,
    tasks_dir: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let state_dir = temp_dir(&format!("{label}-state"));
        let workspace = temp_dir(&format!("{label}-ws"));
        let tasks_dir = workspace.join("plan").join("tasks");
        fs::create_dir_all(&tasks_dir)
            .unwrap_or_else(|e| panic!("create {}: {e}", tasks_dir.display()));
        Self {
            state_dir,
            workspace,
            tasks_dir,
        }
    }

    fn write_doc(&self, key: &str, bytes: &[u8]) -> PathBuf {
        let path = self.tasks_dir.join(format!("{key}.md"));
        fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        path
    }

    fn open(&self) -> DaemonRuntime {
        DaemonRuntime::open(DaemonConfig::zero_config(
            self.state_dir.clone(),
            self.workspace.clone(),
        ))
        .unwrap_or_else(|e| panic!("DaemonRuntime::open: {e}"))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.state_dir);
        let _ = fs::remove_dir_all(&self.workspace);
    }
}

fn read_bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn assert_cap_rejection<T: std::fmt::Debug>(label: &str, res: Result<T, DaemonError>) {
    match res {
        Err(DaemonError::BadRequest(msg)) => {
            let cap = MAX_PLAN_DOC_BYTES.to_string();
            assert!(
                msg.contains("exceeds") && msg.contains(&cap),
                "{label}: unexpected BadRequest text: {msg}"
            );
        }
        Err(other) => panic!("{label}: expected BadRequest, got {other:?}"),
        Ok(resp) => panic!("{label}: accepted an oversize plan document: {resp:?}"),
    }
}

/// Builds a one-entry proposal batch with the canonical bundle digest.
fn proposal(id: &str, expected: ContentDigest, title: &str) -> PlanProposalApplyRequest {
    let value_json =
        serde_json::to_string(title).unwrap_or_else(|e| panic!("title value_json: {e}"));
    let entries = vec![PlanProposalEntry {
        expected_blake3: Some(expected),
        op: PlanOp::SetScalarField {
            id: item_id(id),
            field: PlanScalarField::Title,
            value_json,
        },
    }];
    let bundle_blake3 = DefaultPlanEngine::compute_bundle_blake3(&entries, &[])
        .unwrap_or_else(|e| panic!("bundle digest: {e}"));
    PlanProposalApplyRequest {
        batch: PlanProposalBatch {
            entries,
            tainted_sources: Vec::new(),
            bundle_blake3,
        },
        declassification: None,
    }
}

fn assert_oversized_conflict(
    label: &str,
    res: Result<PlanProposalApplyResponse, DaemonError>,
    key: &str,
) {
    match res {
        Ok(PlanProposalApplyResponse::Conflict { conflicts }) => {
            assert_eq!(conflicts.len(), 1, "{label}: {conflicts:?}");
            let Some(row) = conflicts.first() else {
                panic!("{label}: empty conflict list");
            };
            assert_eq!(row.entry_index, 0, "{label}: {row:?}");
            assert_eq!(row.key_or_path, key, "{label}: {row:?}");
            assert_eq!(row.code, "PLAN_DOC_OVERSIZED", "{label}: {row:?}");
            assert!(row.message.contains("exceeds"), "{label}: {}", row.message);
        }
        other => panic!("{label}: expected a PLAN_DOC_OVERSIZED conflict, got {other:?}"),
    }
}

#[test]
fn plan_doc_above_cap_is_rejected_and_stays_byte_identical() {
    let fx = Fixture::new("over");
    let big = plan_doc(BIG_KEY, BIG_ID, MAX_PLAN_DOC_BYTES + 40 * 1024);
    assert!(big.len() > MAX_PLAN_DOC_BYTES);
    let big_path = fx.write_doc(BIG_KEY, &big);
    let dep = plan_doc(DEP_KEY, DEP_ID, 1024);
    let dep_path = fx.write_doc(DEP_KEY, &dep);
    let rt = fx.open();

    let ops: [(&str, PlanMutationOp); 5] = [
        (
            "SetStatus",
            PlanMutationOp::SetStatus {
                key: BIG_KEY.to_owned(),
                status: "in_progress".to_owned(),
                expected_blake3_hex: None,
            },
        ),
        (
            "AddDep",
            PlanMutationOp::AddDep {
                key: BIG_KEY.to_owned(),
                blocker_key: DEP_KEY.to_owned(),
                expected_blake3_hex: None,
            },
        ),
        (
            "RemoveDep",
            PlanMutationOp::RemoveDep {
                key: BIG_KEY.to_owned(),
                blocker_key: DEP_KEY.to_owned(),
                expected_blake3_hex: None,
            },
        ),
        (
            "UpdateTask",
            PlanMutationOp::UpdateTask {
                key: BIG_KEY.to_owned(),
                title: Some("Renamed".to_owned()),
                priority: None,
                body_markdown: None,
                expected_blake3_hex: None,
            },
        ),
        (
            "DeleteTask",
            PlanMutationOp::DeleteTask {
                key: BIG_KEY.to_owned(),
                expected_blake3_hex: Some(ZERO_DIGEST_HEX.to_owned()),
            },
        ),
    ];
    for (label, op) in &ops {
        assert_cap_rejection(label, rt.handle_plan_mutate(op));
        let after = read_bytes(&big_path);
        assert_eq!(after.len(), big.len(), "{label}: file length changed");
        assert!(after == big, "{label}: file bytes changed");
    }

    assert_cap_rejection(
        "PlanGet",
        rt.handle_plan_get(&PlanGetRequest {
            key: BIG_KEY.to_owned(),
        }),
    );
    assert!(read_bytes(&big_path) == big, "PlanGet: file bytes changed");
    assert!(read_bytes(&dep_path) == dep, "blocker doc changed");
}

#[test]
fn plan_doc_edit_that_crosses_cap_is_rejected_and_stays_byte_identical() {
    let fx = Fixture::new("cross");
    let near = plan_doc(NEAR_KEY, NEAR_ID, MAX_PLAN_DOC_BYTES - 16);
    let near_path = fx.write_doc(NEAR_KEY, &near);
    let rt = fx.open();

    assert_cap_rejection(
        "UpdateTask title",
        rt.handle_plan_mutate(&PlanMutationOp::UpdateTask {
            key: NEAR_KEY.to_owned(),
            title: Some(LONG_TITLE.to_owned()),
            priority: None,
            body_markdown: None,
            expected_blake3_hex: None,
        }),
    );
    let after = read_bytes(&near_path);
    assert_eq!(after.len(), near.len(), "file length changed");
    assert!(after == near, "file bytes changed");
}

#[test]
fn plan_propose_apply_reports_oversized_conflict_rows() {
    let fx = Fixture::new("propose");
    let big = plan_doc(BIG_KEY, BIG_ID, MAX_PLAN_DOC_BYTES + 40 * 1024);
    let big_path = fx.write_doc(BIG_KEY, &big);
    let near = plan_doc(NEAR_KEY, NEAR_ID, MAX_PLAN_DOC_BYTES - 16);
    let near_path = fx.write_doc(NEAR_KEY, &near);
    let rt = fx.open();

    assert_oversized_conflict(
        "oversize read",
        rt.handle_plan_propose_apply(&proposal(BIG_ID, ContentDigest::compute(&big), "Renamed")),
        BIG_KEY,
    );
    assert!(read_bytes(&big_path) == big, "oversize doc changed");

    assert_oversized_conflict(
        "edit crosses cap",
        rt.handle_plan_propose_apply(&proposal(
            NEAR_ID,
            ContentDigest::compute(&near),
            LONG_TITLE,
        )),
        NEAR_KEY,
    );
    assert!(read_bytes(&near_path) == near, "near-cap doc changed");

    let applied = rt
        .handle_plan_propose_apply(&proposal(NEAR_ID, ContentDigest::compute(&near), "Short"))
        .unwrap_or_else(|e| panic!("shrinking edit: {e}"));
    assert!(
        matches!(
            applied,
            PlanProposalApplyResponse::Applied {
                applied_count: 1,
                ..
            }
        ),
        "shrinking edit must apply: {applied:?}"
    );
    let shrunk = read_bytes(&near_path);
    assert!(
        shrunk.len() < near.len(),
        "shrinking edit must shorten the doc"
    );
    assert!(
        shrunk.ends_with(b"xxxx\n"),
        "body tail must survive the edit"
    );
}

#[test]
fn plan_doc_under_cap_still_mutates_and_keeps_its_tail() {
    let fx = Fixture::new("under");
    let doc = plan_doc(BIG_KEY, BIG_ID, MAX_PLAN_DOC_BYTES - 64);
    let path = fx.write_doc(BIG_KEY, &doc);
    let rt = fx.open();

    let resp = rt
        .handle_plan_mutate(&PlanMutationOp::SetStatus {
            key: BIG_KEY.to_owned(),
            status: "in_progress".to_owned(),
            expected_blake3_hex: None,
        })
        .unwrap_or_else(|e| panic!("SetStatus under cap: {e}"));
    assert_eq!(resp.item.key, BIG_KEY);

    let after = read_bytes(&path);
    let grown = "in_progress".len() - "todo".len();
    assert_eq!(
        after.len(),
        doc.len() + grown,
        "edit must keep the full body"
    );
    assert!(
        after.ends_with(b"xxxx\n"),
        "body tail must survive the edit"
    );
    let text = String::from_utf8_lossy(&after);
    assert!(text.contains("status = \"in_progress\""));

    let got = rt
        .handle_plan_get(&PlanGetRequest {
            key: BIG_KEY.to_owned(),
        })
        .unwrap_or_else(|e| panic!("PlanGet under cap: {e}"));
    assert_eq!(got.item.key, BIG_KEY);
}
