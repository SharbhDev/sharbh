//! Multicall standalone focus modes (`--app <terminal|editor|chat|browser>`), runtime posture
//! disclosure, offline `.jsonl`/`.md` `chat_dag` loading, and safe `DirectSurfaceSlot` bridge
//! (`design/apps.md` §4, `ADR-0056`).

use crate::security::DropPasteGuard;
use crate::terminal::TerminalScreen;
use srx_editor::RopeBuffer;
use srx_kit::chat_dag::{
    ChatEnvelope, ChatInputEvent, ChatLayoutBudget, ConversationDag, TrustLevel,
};
use srx_kit::hooks::{LinearFallbackRedactor, NoopTelemetrySink, StaticClock};
use srx_pty_sys::shm::{DirectSurfaceSlot, FrameBuf};
use std::path::Path;
use std::sync::Arc;

/// Maximum byte size accepted for a local offline `.jsonl` or `.md` chat file (`4 MiB`).
pub const MAX_OFFLINE_CHAT_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum byte length accepted for `--allow-loopback-origin`.
pub const MAX_LOOPBACK_ORIGIN_BYTES: usize = 128;

/// Standalone multicall focus mode (`design/apps.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StandaloneAppMode {
    Terminal,
    Editor,
    Chat,
    Browser,
}

impl StandaloneAppMode {
    /// Parses a CLI `--app` value strictly without fallback guessing.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "terminal" => Some(Self::Terminal),
            "editor" => Some(Self::Editor),
            "chat" => Some(Self::Chat),
            "browser" => Some(Self::Browser),
            _ => None,
        }
    }

    /// Returns the canonical lowercase CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Editor => "editor",
            Self::Chat => "chat",
            Self::Browser => "browser",
        }
    }

    /// Returns the single engine mounted in this mode (`0 MiB` unmounted engines).
    #[must_use]
    pub const fn mounted_engine_label(self) -> &'static str {
        match self {
            Self::Terminal => "srx-pty::vt_core",
            Self::Editor => "srx-editor",
            Self::Chat => "srx-kit::chat_dag",
            Self::Browser => "srx-webview::worker",
        }
    }
}

/// Fail-closed runtime posture rendered in shell chrome (`design/apps.md` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimePosture {
    StandaloneLocalHost,
    StandalonePinnedLoopback { origin: String },
    AdeCedarSandbox,
}

impl RuntimePosture {
    /// Returns the exact chrome posture badge label required by `design/apps.md` §4.
    #[must_use]
    pub const fn badge_label(&self) -> &'static str {
        match self {
            Self::StandaloneLocalHost => "Standalone: LocalHost",
            Self::StandalonePinnedLoopback { .. } => "Standalone: PinnedLoopback",
            Self::AdeCedarSandbox => "ADE: Cedar + Sandbox",
        }
    }

    /// Returns the pinned loopback origin, if active.
    #[must_use]
    pub fn pinned_origin(&self) -> Option<&str> {
        match self {
            Self::StandalonePinnedLoopback { origin } => Some(origin.as_str()),
            _ => None,
        }
    }
}

/// Validates a strictly port-pinned loopback origin: `http://127.0.0.1:<PORT>` or
/// `http://[::1]:<PORT>` with `1 <= PORT <= 65535`. Rejects blanket loopback bypasses.
pub fn validate_pinned_loopback_origin(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.len() > MAX_LOOPBACK_ORIGIN_BYTES
        || raw
            .chars()
            .any(|c| c.is_whitespace() || srx_proto::is_invisible_or_control(c))
    {
        return Err(
            "invalid --allow-loopback-origin: empty, oversized, or control chars".to_owned(),
        );
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        return Err(
            "invalid --allow-loopback-origin: only http://127.0.0.1:<PORT> or http://[::1]:<PORT> is allowed"
                .to_owned(),
        );
    };
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(
            "invalid --allow-loopback-origin: userinfo, path, query, and fragment are forbidden"
                .to_owned(),
        );
    }
    let port_str = if let Some(p) = rest.strip_prefix("127.0.0.1:") {
        p
    } else if let Some(p) = rest.strip_prefix("[::1]:") {
        p
    } else {
        return Err(
            "invalid --allow-loopback-origin: host must be 127.0.0.1 or [::1] with explicit port"
                .to_owned(),
        );
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid --allow-loopback-origin: port must be numeric".to_owned());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid --allow-loopback-origin: port out of range".to_owned())?;
    if port == 0 {
        return Err("invalid --allow-loopback-origin: port must be 1..=65535".to_owned());
    }
    Ok(raw.to_owned())
}

/// Exclusive single-engine mount slot ensuring unmounted engines consume `0 MiB`.
pub enum MountedStandaloneEngine {
    Terminal {
        screen: Box<TerminalScreen>,
        paste_guard: DropPasteGuard,
    },
    Editor {
        buffer: RopeBuffer,
    },
    Chat {
        dag: ConversationDag<()>,
        loaded_files: Vec<String>,
    },
    Browser {
        allowed_loopback_origin: Option<String>,
        vault_enabled: bool,
    },
}

/// Mounted standalone focus session with explicit fail-closed posture.
pub struct StandaloneAppSession {
    pub mode: StandaloneAppMode,
    pub posture: RuntimePosture,
    pub mounted: MountedStandaloneEngine,
    pub attach_daemon: bool,
}

impl StandaloneAppSession {
    /// Mounts only the selected engine and resolves the explicit posture badge.
    pub fn mount(
        mode: StandaloneAppMode,
        attach_daemon: bool,
        allow_loopback_origin: Option<&str>,
        worktree_root: &str,
        chat_files: &[&Path],
    ) -> Result<Self, String> {
        let pinned = match allow_loopback_origin {
            Some(raw) => {
                if mode != StandaloneAppMode::Browser {
                    return Err(format!(
                        "--allow-loopback-origin is valid only with --app browser (got --app {})",
                        mode.as_str()
                    ));
                }
                Some(validate_pinned_loopback_origin(raw)?)
            }
            None => None,
        };
        let posture = if attach_daemon {
            RuntimePosture::AdeCedarSandbox
        } else if let Some(origin) = pinned.clone() {
            RuntimePosture::StandalonePinnedLoopback { origin }
        } else {
            RuntimePosture::StandaloneLocalHost
        };
        let mounted = match mode {
            StandaloneAppMode::Terminal => MountedStandaloneEngine::Terminal {
                screen: Box::new(TerminalScreen::new(80, 24)),
                paste_guard: DropPasteGuard,
            },
            StandaloneAppMode::Editor => MountedStandaloneEngine::Editor {
                buffer: RopeBuffer::new(),
            },
            StandaloneAppMode::Chat => {
                let mut dag: ConversationDag<()> =
                    ConversationDag::new(worktree_root, ChatLayoutBudget::default());
                let mut loaded_files = Vec::new();
                for path in chat_files {
                    ingest_offline_chat_file(&mut dag, path)?;
                    loaded_files.push(path.display().to_string());
                }
                MountedStandaloneEngine::Chat { dag, loaded_files }
            }
            StandaloneAppMode::Browser => MountedStandaloneEngine::Browser {
                allowed_loopback_origin: pinned,
                // Standalone browser mode never exposes TrustedChromeVault.
                vault_enabled: false,
            },
        };
        Ok(Self {
            mode,
            posture,
            mounted,
            attach_daemon,
        })
    }

    /// Always returns `3` (exactly one of the four engines is mounted).
    #[must_use]
    pub const fn unmounted_engine_count(&self) -> usize {
        3
    }

    /// Formats a deterministic summary line for `--smoke-render` verification.
    #[must_use]
    pub fn smoke_summary_line(&self) -> String {
        let mut line = format!(
            "srx-ui app: mode={} posture=\"{}\" engine={} unmounted={} attach_daemon={} vault=disabled",
            self.mode.as_str(),
            self.posture.badge_label(),
            self.mode.mounted_engine_label(),
            self.unmounted_engine_count(),
            self.attach_daemon,
        );
        match &self.mounted {
            MountedStandaloneEngine::Chat { dag, loaded_files } => {
                line.push_str(&format!(
                    " chat_nodes={} chat_files={} egress=airgap",
                    dag.node_count(),
                    loaded_files.len()
                ));
            }
            MountedStandaloneEngine::Browser {
                allowed_loopback_origin,
                ..
            } => {
                let origin = allowed_loopback_origin.as_deref().unwrap_or("none");
                line.push_str(&format!(" loopback={origin}"));
            }
            MountedStandaloneEngine::Terminal { .. } | MountedStandaloneEngine::Editor { .. } => {}
        }
        line
    }
}

fn read_regular_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let buf = srx_sys::read_regular_file_capped(path, max_bytes, "offline chat file")
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    String::from_utf8(buf).map_err(|e| {
        format!(
            "offline chat file '{}' is not valid UTF-8: {e}",
            path.display()
        )
    })
}

fn ingest_offline_chat_file(dag: &mut ConversationDag<()>, path: &Path) -> Result<(), String> {
    let text = read_regular_capped(path, MAX_OFFLINE_CHAT_FILE_BYTES)?;
    let is_jsonl = path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"));
    let clock = StaticClock(0);
    let redactor = LinearFallbackRedactor;
    let tel = NoopTelemetrySink;
    let mut next_seq = dag.last_seq().saturating_add(1);
    let mut parent = dag.active_tip();
    let mut next_id = u128::try_from(dag.node_count())
        .unwrap_or(0)
        .saturating_add(1);

    if is_jsonl {
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let chunk = match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(val) => val
                    .get("text")
                    .or_else(|| val.get("content"))
                    .or_else(|| val.get("message"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| trimmed.to_owned()),
                Err(_) => trimmed.to_owned(),
            };
            let turn_id = next_id;
            next_id = next_id.saturating_add(1);
            dag.apply(
                ChatEnvelope {
                    seq: next_seq,
                    event: ChatInputEvent::TurnStart {
                        turn_id,
                        parent_id: parent,
                        trust: TrustLevel::UntrustedExternal,
                        meta: (),
                    },
                },
                &clock,
                &redactor,
                None,
                &tel,
            )
            .map_err(|e| e.to_string())?;
            next_seq = next_seq.saturating_add(1);
            dag.apply(
                ChatEnvelope {
                    seq: next_seq,
                    event: ChatInputEvent::TextDelta { turn_id, chunk },
                },
                &clock,
                &redactor,
                None,
                &tel,
            )
            .map_err(|e| e.to_string())?;
            next_seq = next_seq.saturating_add(1);
            dag.apply(
                ChatEnvelope {
                    seq: next_seq,
                    event: ChatInputEvent::TurnEnd { turn_id },
                },
                &clock,
                &redactor,
                None,
                &tel,
            )
            .map_err(|e| e.to_string())?;
            next_seq = next_seq.saturating_add(1);
            parent = Some(turn_id);
        }
    } else if !text.is_empty() {
        let turn_id = next_id;
        dag.apply(
            ChatEnvelope {
                seq: next_seq,
                event: ChatInputEvent::TurnStart {
                    turn_id,
                    parent_id: parent,
                    trust: TrustLevel::WorkspaceAuthored,
                    meta: (),
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .map_err(|e| e.to_string())?;
        next_seq = next_seq.saturating_add(1);
        dag.apply(
            ChatEnvelope {
                seq: next_seq,
                event: ChatInputEvent::TextDelta {
                    turn_id,
                    chunk: text,
                },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .map_err(|e| e.to_string())?;
        next_seq = next_seq.saturating_add(1);
        dag.apply(
            ChatEnvelope {
                seq: next_seq,
                event: ChatInputEvent::TurnEnd { turn_id },
            },
            &clock,
            &redactor,
            None,
            &tel,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Safe owned-buffer bridge over [`srx_pty_sys::shm::DirectSurfaceSlot`] (`design/apps.md` §4).
///
/// Copies frames through the atomic seqlock and volatile copy-out API inside `srx-pty-sys`, so
/// GPUI element rendering never holds raw references into shared memory.
pub struct DirectSurfaceBridge {
    slot: Arc<DirectSurfaceSlot>,
    frame_buf: FrameBuf,
    width: u32,
    height: u32,
    last_generation: u64,
}

impl DirectSurfaceBridge {
    /// Creates a bridge over a validated [`DirectSurfaceSlot`].
    #[must_use]
    pub fn new(slot: Arc<DirectSurfaceSlot>, width: u32, height: u32, max_bytes: usize) -> Self {
        Self {
            slot,
            frame_buf: FrameBuf::new(max_bytes),
            width,
            height,
            last_generation: 0,
        }
    }

    /// Copies the newest frame into owned storage. Returns `Ok(true)` when generation advanced.
    pub fn poll_latest_frame(&mut self) -> Result<bool, String> {
        let generation = self
            .slot
            .copy_frame_into(&mut self.frame_buf)
            .map_err(|e| e.to_string())?;
        if generation > self.last_generation {
            self.last_generation = generation;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Returns the last copied RGBA8 frame bytes.
    #[must_use]
    pub fn frame_bytes(&self) -> &[u8] {
        self.frame_buf.as_slice()
    }

    /// Returns the last observed even seqlock generation counter.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.last_generation
    }

    /// Returns configured slot `(width, height)` in pixels.
    #[must_use]
    pub const fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_all_four_modes_and_posture_labels() {
        for (raw, expected) in [
            ("terminal", StandaloneAppMode::Terminal),
            ("editor", StandaloneAppMode::Editor),
            ("chat", StandaloneAppMode::Chat),
            ("browser", StandaloneAppMode::Browser),
            ("CHAT", StandaloneAppMode::Chat),
        ] {
            assert_eq!(StandaloneAppMode::parse_str(raw), Some(expected));
        }
        assert_eq!(StandaloneAppMode::parse_str("unknown"), None);
        assert_eq!(
            RuntimePosture::StandaloneLocalHost.badge_label(),
            "Standalone: LocalHost"
        );
        assert_eq!(
            RuntimePosture::StandalonePinnedLoopback {
                origin: "http://127.0.0.1:3000".to_owned(),
            }
            .badge_label(),
            "Standalone: PinnedLoopback"
        );
        assert_eq!(
            RuntimePosture::AdeCedarSandbox.badge_label(),
            "ADE: Cedar + Sandbox"
        );
    }

    #[test]
    fn validates_strict_pinned_loopback_origin() {
        assert_eq!(
            validate_pinned_loopback_origin("http://127.0.0.1:3000"),
            Ok("http://127.0.0.1:3000".to_owned())
        );
        assert_eq!(
            validate_pinned_loopback_origin("http://[::1]:8080"),
            Ok("http://[::1]:8080".to_owned())
        );
        for bad in [
            "",
            "https://127.0.0.1:3000",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:70000",
            "http://localhost:3000",
            "http://192.168.1.1:3000",
            "http://127.0.0.1:3000/path",
            "http://user@127.0.0.1:3000",
            "http://127.0.0.1:3000?a=1",
        ] {
            assert!(
                validate_pinned_loopback_origin(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn mount_isolates_single_engine_and_loads_offline_chat_with_redaction() {
        let err = StandaloneAppSession::mount(
            StandaloneAppMode::Editor,
            false,
            Some("http://127.0.0.1:3000"),
            "/tmp/repo",
            &[],
        );
        assert!(err.is_err());

        let browser = StandaloneAppSession::mount(
            StandaloneAppMode::Browser,
            false,
            Some("http://127.0.0.1:3000"),
            "/tmp/repo",
            &[],
        )
        .unwrap_or_else(|e| panic!("browser mount failed: {e}"));
        assert_eq!(browser.unmounted_engine_count(), 3);
        assert_eq!(browser.posture.badge_label(), "Standalone: PinnedLoopback");
        assert!(matches!(
            browser.mounted,
            MountedStandaloneEngine::Browser {
                vault_enabled: false,
                ..
            }
        ));

        let tmp =
            std::env::temp_dir().join(format!("srx-ui-app-chat-{}.jsonl", std::process::id()));
        let _ = fs::write(
            &tmp,
            "{\"text\":\"hello SRX-RK1-ABCD1234\"}\n{\"text\":\"second line\"}\n",
        );
        let chat = StandaloneAppSession::mount(
            StandaloneAppMode::Chat,
            false,
            None,
            "/tmp/repo",
            &[tmp.as_path()],
        )
        .unwrap_or_else(|e| panic!("chat mount failed: {e}"));
        let _ = fs::remove_file(&tmp);
        assert_eq!(chat.posture.badge_label(), "Standalone: LocalHost");
        if let MountedStandaloneEngine::Chat { dag, loaded_files } = &chat.mounted {
            assert_eq!(loaded_files.len(), 1);
            assert_eq!(dag.node_count(), 2);
            assert!(dag.redacted_count() >= 1);
            let node = dag.node(1).unwrap_or_else(|| panic!("node 1 missing"));
            assert_eq!(node.trust, TrustLevel::UntrustedExternal);
            assert!(!node.text.contains("SRX-RK1-"));
        } else {
            panic!("expected chat engine");
        }
    }

    #[test]
    fn direct_surface_bridge_copies_frames_via_seqlock() {
        let slot = Arc::new(
            DirectSurfaceSlot::new_in_memory(64)
                .unwrap_or_else(|e| panic!("slot init failed: {e}")),
        );
        let mut bridge = DirectSurfaceBridge::new(Arc::clone(&slot), 2, 2, 64);
        assert_eq!(bridge.poll_latest_frame(), Ok(false));
        let frame = [255u8, 0, 128, 255, 10, 20, 30, 255];
        let _ = slot
            .publish_frame(&frame)
            .unwrap_or_else(|e| panic!("publish failed: {e}"));
        assert_eq!(bridge.poll_latest_frame(), Ok(true));
        assert_eq!(bridge.frame_bytes(), &frame);
        assert_eq!(bridge.poll_latest_frame(), Ok(false));
        assert_eq!(bridge.dimensions(), (2, 2));
        assert!(bridge.generation() >= 2);
    }

    #[test]
    fn hardening_standalone_chat_mount_rejects_symlink_and_oversized_file() -> Result<(), String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-ui-app-chat-hardening-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;

        let oversized = dir.join("huge.jsonl");
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&oversized)
            .map_err(|e| format!("create {}: {e}", oversized.display()))?;
        file.set_len(MAX_OFFLINE_CHAT_FILE_BYTES + 1)
            .map_err(|e| format!("set_len {}: {e}", oversized.display()))?;
        drop(file);
        assert!(
            StandaloneAppSession::mount(
                StandaloneAppMode::Chat,
                false,
                None,
                "/tmp/repo",
                &[oversized.as_path()],
            )
            .is_err()
        );

        #[cfg(unix)]
        {
            let target = dir.join("real.jsonl");
            let link = dir.join("link.jsonl");
            fs::write(&target, "{\"text\":\"ok\"}\n")
                .map_err(|e| format!("write {}: {e}", target.display()))?;
            std::os::unix::fs::symlink(&target, &link)
                .map_err(|e| format!("symlink {}: {e}", link.display()))?;
            assert!(
                StandaloneAppSession::mount(
                    StandaloneAppMode::Chat,
                    false,
                    None,
                    "/tmp/repo",
                    &[link.as_path()],
                )
                .is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
