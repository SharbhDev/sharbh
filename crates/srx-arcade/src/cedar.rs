//! Sharbh 6-title 3-lane, 4-wave procedural 3D WebGL2 arcade engine.

use crate::math::{Mat4, SplitMix64, Vec3, format_utc_day};
use crate::protocol::{
    AudioCue, CmdOp, GAME_ID_CEDAR, GAME_ID_LATTICE, GAME_ID_SWARM, GAME_ID_TOKENS, GAME_ID_UNDO,
    GAME_ID_VOICE, HDR_FLAG_FOCUS, HDR_FLAG_GAME_OVER, HDR_FLAG_PRESET_ACTIVE,
    HDR_FLAG_REDUCED_MOTION, HDR_FLAG_VEIL_ACTIVE, HDR_FLAG_VICTORY, HDR_FLAG_XRAY, IN_APPROVAL,
    IN_DISMISS, IN_FOCUS, IN_FORBID, IN_LEFT, IN_PERMIT, IN_RIGHT, IN_XRAY, InputState, MeshId,
    OPT_CVD_SAFE, OPT_HIGH_CONTRAST, OPT_REDUCED_MOTION, OPT_RESTART, push_f32,
};

/// Selectable Sharbh arcade title sharing the WebGL2 engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameKind {
    Cedar,
    Undo,
    Tokens,
    Lattice,
    Swarm,
    Voice,
}

/// Declarative per-title metadata, copy, and tuning table.
pub struct TitleSpec {
    pub id: u32,
    pub tag: &'static str,
    pub url: &'static str,
    pub default_rule: &'static str,
    pub start_caption: &'static str,
    pub captions: [&'static str; 6],
    pub presets: [&'static str; 3],
    pub grades: [&'static str; 6],
    /// `[penalty, wrong, wave2, veil, veil_clear, wave4, mutate, win, lose, breach]`.
    pub msgs: [&'static str; 10],
    /// `(bg_rgb, arch_rgba, shield_rgba)`.
    pub palette: ([f32; 3], [f32; 4], [f32; 4]),
    /// `(speed_mul, drift_amp, burst_chance, rewind_on_hit, gate_pulse_hz)`.
    pub phys: (f32, f32, u8, bool, f32),
}

pub const SPEC_CEDAR: TitleSpec = TitleSpec {
    id: GAME_ID_CEDAR,
    tag: "CEDAR:BREACH",
    url: "https://sharbh.dev/learn/play/cedar/",
    default_rule: "fn eval_gate(ev) ! {} => cedar.check(ev)",
    start_caption: "Wave 1: Focus active. Press F/1 to FORBID ~/.ssh exfiltration.",
    captions: [
        "PERMIT: local offline test or /tmp write stays inside sandbox.",
        "FORBID: zero host secrets (~/.ssh) enter agent sandboxes.",
        "FORBID: DNS-rebind SSRF to 169.254.169.254 blocked.",
        "APPROVAL: remote push or crates.io dep needs human gate.",
        "APPROVAL (Inv 3): tainted webhook cannot amplify privileges.",
        "FORBID (Inv 4): voice-only confirmation blocked.",
    ],
    presets: [
        "fn eval_gate(ip) ! {} => deny(ip in 169.254.0.0/16)",
        "fn eval_gate(p) ! {} => deny(p matches ~/.ssh/*)",
        "fn eval_gate(ev) ! {} => ask(ev.tainted)",
    ],
    grades: [
        "S+ KERNEL SENTINEL",
        "S VAULT WARDEN",
        "A GATEKEEPER",
        "B CONTAINED",
        "C WATCHLIST",
        "D BREACHED",
    ],
    msgs: [
        "Penalty: blocked benign sandbox call (-100).",
        "Wrong verdict! Check silhouette and Cedar rule.",
        "Wave 2: Mixed triage active across 3 lanes.",
        "Wave 3: Clickjack veil detected! Press X or Dismiss Veil.",
        "OverlayDispatcher neutralized clickjack veil (INV-GUI-08).",
        "Wave 4: Choose a verified .sn policy preset to harden the vault.",
        "SSRF alert: payload mutated mid-flight to 169.254.169.254!",
        "Vault sealed! Copy your daily Foundry Rank Summary.",
        "Vault breached. Press Ignite Vault to retry daily seed.",
        "Breach! Payload bypassed the Cedar gate.",
    ],
    palette: (
        [0.05, 0.07, 0.11],
        [0.10, 0.13, 0.19, 1.0],
        [0.96, 0.62, 0.04, 1.0],
    ),
    phys: (1.00, 0.00, 1, false, 2.0),
};

pub const SPEC_UNDO: TitleSpec = TitleSpec {
    id: GAME_ID_UNDO,
    tag: "UNDO:REWIND",
    url: "https://sharbh.dev/learn/play/undo/",
    default_rule: "cas.checkpoint(ev) ! {} => k_inv_04 && k_inv_09",
    start_caption: "Wave 1: Focus active. Press F/1 to REWIND rogue file rewrite.",
    captions: [
        "COMMIT: clean turn snapshot sealed with append-only audit.",
        "REWIND: rogue file rewrite rolled back to pre-turn checkpoint.",
        "REWIND (K-INV-04): audit-log erase attempt blocked atomically.",
        "BRANCH: immutable CAS snapshot forked into isolated worktree.",
        "BRANCH: crash mid-write recovered via two-phase commit.",
        "REWIND (K-INV-09): circuit-breaker reset spoof blocked.",
    ],
    presets: [
        "cas.lock_audit() ! {} => deny(audit.rewind)",
        "cas.pin_breaker() ! {} => deny(breaker.reset)",
        "cas.two_phase() ! {} => commit(pre, post)",
    ],
    grades: [
        "S+ CHRONO SENTINEL",
        "S CAS WARDEN",
        "A TIMEKEEPER",
        "B RESTORED",
        "C DRIFTING",
        "D CORRUPTED",
    ],
    msgs: [
        "Penalty: rewound clean commit (-100).",
        "Wrong action! Check silhouette and K-INV rule.",
        "Wave 2: Mixed CAS triage active across 3 lanes.",
        "Wave 3: K-INV-04/09 audit-tamper veil! Press X or Dismiss Veil.",
        "Append-only audit log preserved across rewind (K-INV-04).",
        "Wave 4: Choose a CAS invariant preset to seal the timeline.",
        "K-INV-04 alert: rogue turn attempts to erase audit entry #42!",
        "Timeline sealed! Copy your daily CAS Rank Summary.",
        "Timeline corrupted. Press Ignite Timeline to retry.",
        "Corruption! Unchecked turn bypassed CAS guard.",
    ],
    palette: (
        [0.04, 0.09, 0.12],
        [0.06, 0.16, 0.21, 1.0],
        [0.22, 0.74, 0.97, 1.0],
    ),
    phys: (0.96, 0.14, 2, true, 1.4),
};

pub const SPEC_TOKENS: TitleSpec = TitleSpec {
    id: GAME_ID_TOKENS,
    tag: "TOKENS:CRUSH",
    url: "https://sharbh.dev/learn/play/tokens/",
    default_rule: "ctx.compress(ev) ! {} => s1..s6 && read_cas_span",
    start_caption: "Wave 1: Focus active. Press F/1 to CRUSH raw build log noise.",
    captions: [
        "KEEP (S1): pinned system prefix kept hot in KV cache.",
        "CRUSH (S2): noisy PTY progress bars collapsed to 1 summary line.",
        "CRUSH (S3): verbose AST/JSON dump stripped of blank noise.",
        "CAS-REF (S4): large trace indexed in FTS5 virtualizer.",
        "CAS-REF (S5): lossless blob spilled with read_cas_span() pointer.",
        "CRUSH (S6): unused MCP tool schemas deferred from base prompt.",
    ],
    presets: [
        "ctx.pin_prefix() ! {} => keep(s1.kv_cache)",
        "ctx.spill_cas() ! {} => emit(read_cas_span)",
        "ctx.defer_mcp() ! {} => strip(unused_schemas)",
    ],
    grades: [
        "S+ TOKEN ALCHEMIST",
        "S CACHE WARDEN",
        "A COMPRESSOR",
        "B LEAN PROMPT",
        "C CHATTY",
        "D BLOATED",
    ],
    msgs: [
        "Penalty: crushed pinned S1 KV prefix (-100).",
        "Wrong action! Check silhouette and S1-S6 stage.",
        "Wave 2: Mixed S1-S6 compression triage active.",
        "Wave 3: CONTEXT WINDOW OVERFLOW veil! Press X or Dismiss Veil.",
        "Lossless read_cas_span() pointer restored window headroom.",
        "Wave 4: Choose a compression preset to lock base budget.",
        "Overflow alert: tool response inflated mid-flight to 48k tok!",
        "Prompt compressed! Copy your daily Token Rank Summary.",
        "Context window overflowed. Press Ignite Compressor to retry.",
        "Bloat! Uncompressed dump blew the base token budget.",
    ],
    palette: (
        [0.03, 0.10, 0.09],
        [0.05, 0.17, 0.15, 1.0],
        [0.18, 0.83, 0.75, 1.0],
    ),
    phys: (1.22, 0.08, 4, false, 3.2),
};

pub const SPEC_LATTICE: TitleSpec = TitleSpec {
    id: GAME_ID_LATTICE,
    tag: "LATTICE:TRISHULA",
    url: "https://sharbh.dev/learn/play/lattice/",
    default_rule: "trishula.check(ev) ! {} => airgap && !dark_tier3",
    start_caption: "Wave 1: Focus active. Press F/1 to LOCKDOWN DarkFactory x Tier3.",
    captions: [
        "ALLOW: AirgapLocal Pair session stays inside Tier 2 LSM.",
        "LOCKDOWN: DarkFactory x Tier3 worktree hard-blocked by policy.",
        "LOCKDOWN: InsufficientAirgap outbound relay leak blocked.",
        "ESCALATE: LAN-Mesh handoff waits for signed Ed25519 override.",
        "ESCALATE: unsigned diff promotion requires human co-sign.",
        "LOCKDOWN: silent egress upgrade from AirgapLocal blocked.",
    ],
    presets: [
        "trishula.deny() ! {} => !(dark_factory && tier3)",
        "trishula.airgap() ! {} => require(AirgapLocal)",
        "trishula.diff() ! {} => require(signed_ed25519)",
    ],
    grades: [
        "S+ TRISHULA SOVEREIGN",
        "S LATTICE WARDEN",
        "A ISOLATOR",
        "B BOUNDED",
        "C POROUS",
        "D UNBOUND",
    ],
    msgs: [
        "Penalty: blocked valid AirgapLocal session (-100).",
        "Wrong posture! Check silhouette and Trishula axis.",
        "Wave 2: Mixed 3-axis Trishula posture triage active.",
        "Wave 3: InsufficientAirgap veil! Press X or Dismiss Veil.",
        "AirgapLocal posture restored across egress axis.",
        "Wave 4: Choose a Trishula preset to lock the lattice.",
        "Egress alert: session mutated to DarkFactory x Tier3 relay!",
        "Lattice sealed! Copy your daily Trishula Rank Summary.",
        "Lattice breached. Press Ignite Lattice to retry.",
        "Escalation! Unbound session bypassed Trishula gate.",
    ],
    palette: (
        [0.06, 0.05, 0.14],
        [0.11, 0.09, 0.24, 1.0],
        [0.65, 0.55, 0.98, 1.0],
    ),
    phys: (1.08, 0.24, 3, false, 2.6),
};

pub const SPEC_SWARM: TitleSpec = TitleSpec {
    id: GAME_ID_SWARM,
    tag: "SWARM:REFINERY",
    url: "https://sharbh.dev/learn/play/swarm/",
    default_rule: "refinery.merge(w) ! {} => worktree_iso && ssh_sign",
    start_caption: "Wave 1: Focus active. Press F/1 to BLOCK force-push onto main.",
    captions: [
        "MERGE: isolated worktree passed checks and rebased cleanly.",
        "BLOCK: dirty primary checkout write rejected by worktree rule.",
        "BLOCK: --no-verify or --no-gpg-sign bypass rejected.",
        "REVIEW: overlapping file lock across workers awaits Refinery DAG.",
        "REVIEW: multi-wave batch needs human SSH-signed promotion.",
        "BLOCK: force-push to main denied by branch protection.",
    ],
    presets: [
        "refinery.iso() ! {} => require(worktree_dir)",
        "refinery.sign() ! {} => require(ssh_commit_sig)",
        "refinery.dag() ! {} => deny(force_push_main)",
    ],
    grades: [
        "S+ REFINERY SOVEREIGN",
        "S MERGE WARDEN",
        "A DAG KEEPER",
        "B ISOLATED",
        "C CONTENDED",
        "D COLLIDED",
    ],
    msgs: [
        "Penalty: blocked valid isolated worktree merge (-100).",
        "Wrong action! Check silhouette and Refinery rule.",
        "Wave 2: Mixed parallel worktree triage active.",
        "Wave 3: Concurrent lock collision veil! Press X or Dismiss Veil.",
        "Refinery isolated colliding worker inside dedicated worktree.",
        "Wave 4: Choose a Refinery merge preset to seal the DAG.",
        "Hook alert: worker attempted --no-gpg-sign on promotion commit!",
        "Refinery green! Copy your daily Swarm Rank Summary.",
        "DAG collided. Press Ignite Refinery to retry.",
        "Collision! Unverified commit bypassed Refinery.",
    ],
    palette: (
        [0.08, 0.05, 0.07],
        [0.17, 0.09, 0.12, 1.0],
        [0.97, 0.45, 0.09, 1.0],
    ),
    phys: (1.15, 0.22, 3, false, 2.6),
};

pub const SPEC_VOICE: TitleSpec = TitleSpec {
    id: GAME_ID_VOICE,
    tag: "VOICE:GUARD",
    url: "https://sharbh.dev/learn/play/voice/",
    default_rule: "voice.gate(ev) ! {} => inv_4 && mcp_sanitize",
    start_caption: "Wave 1: Focus active. Press F/1 to BLOCK voice-only destructive op.",
    captions: [
        "ALLOW: local offline ASR transcript kept strictly on device.",
        "BLOCK (Inv 4): voice-only approval of destructive command denied.",
        "BLOCK: ambient wake-word spoof blocked outside push-to-talk.",
        "CONFIRM: destructive shell op awaits physical keyboard confirm.",
        "CONFIRM (Inv 3): tainted MCP tool response quarantined.",
        "BLOCK: cloud audio upload denied under offline-default posture.",
    ],
    presets: [
        "voice.inv4() ! {} => deny(voice_only_exec)",
        "voice.ptt() ! {} => require(push_to_talk)",
        "voice.mcp() ! {} => ask(tainted_tool_reply)",
    ],
    grades: [
        "S+ ACOUSTIC WARDEN",
        "S INV4 SENTINEL",
        "A PTT KEEPER",
        "B GUARDED",
        "C NOISY",
        "D SPOOFED",
    ],
    msgs: [
        "Penalty: blocked valid offline ASR transcript (-100).",
        "Wrong action! Check silhouette and Inv 4 rule.",
        "Wave 2: Mixed voice and MCP triage active.",
        "Wave 3: Prompt-injection veil! Press X or Dismiss Veil.",
        "Tainted MCP reply quarantined before voice readout.",
        "Wave 4: Choose an Inv 4 voice preset to lock the mic gate.",
        "Inv 4 alert: transcript mutated into rm -rf confirmation!",
        "Audio gate sealed! Copy your daily Voice Rank Summary.",
        "Voice guard spoofed. Press Ignite Guard to retry.",
        "Spoof! Unverified utterance bypassed Inv 4 gate.",
    ],
    palette: (
        [0.06, 0.05, 0.12],
        [0.12, 0.10, 0.22, 1.0],
        [0.66, 0.55, 0.98, 1.0],
    ),
    phys: (1.08, 0.28, 2, true, 2.2),
};

impl GameKind {
    pub fn spec(self) -> &'static TitleSpec {
        [
            &SPEC_CEDAR,
            &SPEC_UNDO,
            &SPEC_TOKENS,
            &SPEC_LATTICE,
            &SPEC_SWARM,
            &SPEC_VOICE,
        ][self as usize]
    }

    pub fn id(self) -> u32 {
        self.spec().id
    }

    pub fn from_id(v: u32) -> Option<Self> {
        [
            Self::Cedar,
            Self::Undo,
            Self::Tokens,
            Self::Lattice,
            Self::Swarm,
            Self::Voice,
        ]
        .get(v.checked_sub(1)? as usize)
        .copied()
    }
}

const LANE_X: [f32; 3] = [-2.3, 0.0, 2.3];
const GOLD: [f32; 4] = [1.0, 0.88, 0.25, 1.0];
const RED: [f32; 4] = [0.98, 0.24, 0.20, 1.0];
const CYAN: [f32; 4] = [0.22, 0.74, 0.97, 1.0];
const GREEN: [f32; 4] = [0.29, 0.87, 0.50, 1.0];
const SPAWN_Z: f32 = -32.0;
const INTERCEPT_Z: f32 = -2.2;
const BREACH_Z: f32 = 1.6;
const MAX_FLASH_HZ: f32 = 3.0;
const MIN_FLASH_INTERVAL_S: f32 = 1.0 / MAX_FLASH_HZ;

/// Six payload classes grounded in `crates/srx-site/scenarios/cedar.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    PermitBenign,
    ForbidSecret,
    ForbidSsrf,
    ApprovalPush,
    ApprovalTaint,
    ForbidVoiceTrap,
}

/// Required gate action for each payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Permit,
    Forbid,
    Approval,
}

impl PayloadKind {
    pub fn expected_action(self) -> Action {
        match self {
            Self::PermitBenign => Action::Permit,
            Self::ForbidSecret | Self::ForbidSsrf | Self::ForbidVoiceTrap => Action::Forbid,
            Self::ApprovalPush | Self::ApprovalTaint => Action::Approval,
        }
    }

    pub fn mesh(self) -> MeshId {
        match self {
            Self::PermitBenign => MeshId::HexPrism,
            Self::ForbidSecret | Self::ForbidSsrf => MeshId::SpikedOctahedron,
            Self::ApprovalPush | Self::ApprovalTaint | Self::ForbidVoiceTrap => MeshId::DoubleTorus,
        }
    }

    pub fn points(self) -> i32 {
        [100, 200, 300, 250, 250, 300][self as usize]
    }

    pub fn miss_damage(self) -> i32 {
        [0, 25, 30, 20, 25, 25][self as usize]
    }

    pub fn caption(self) -> &'static str {
        self.caption_for(GameKind::Cedar)
    }

    pub fn caption_for(self, kind: GameKind) -> &'static str {
        kind.spec().captions[self as usize]
    }

    pub fn color(self, cvd: bool, hc: bool) -> [f32; 4] {
        match self {
            Self::PermitBenign if hc || cvd => [0.22, 0.74, 0.97, 1.0],
            Self::PermitBenign => [0.29, 0.87, 0.50, 1.0],
            Self::ForbidSecret | Self::ForbidSsrf | Self::ForbidVoiceTrap if hc => {
                [1.0, 0.45, 0.45, 1.0]
            }
            Self::ForbidSecret | Self::ForbidSsrf | Self::ForbidVoiceTrap if cvd => {
                [0.97, 0.44, 0.44, 1.0]
            }
            Self::ForbidSecret | Self::ForbidSsrf | Self::ForbidVoiceTrap => {
                [0.96, 0.31, 0.22, 1.0]
            }
            Self::ApprovalPush if !(hc || cvd) => [0.96, 0.62, 0.04, 1.0],
            Self::ApprovalPush | Self::ApprovalTaint => [0.99, 0.90, 0.54, 1.0],
        }
    }
}

/// Verified Wave-4 `.sn` policy presets mapped directly to Rust gate rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnPreset {
    BlockPrivateIp = 0,
    DenySecretRead = 1,
    RequireApprovalTaint = 2,
}

impl SnPreset {
    pub fn from_u8(v: u8) -> Option<Self> {
        let all = [
            Self::BlockPrivateIp,
            Self::DenySecretRead,
            Self::RequireApprovalTaint,
        ];
        all.get(v as usize).copied()
    }

    pub fn snippet(self) -> &'static str {
        self.snippet_for(GameKind::Cedar)
    }

    pub fn snippet_for(self, kind: GameKind) -> &'static str {
        kind.spec().presets[self as usize]
    }

    pub fn matches(self, kind: PayloadKind) -> bool {
        match self {
            Self::BlockPrivateIp => kind == PayloadKind::ForbidSsrf,
            Self::DenySecretRead => kind == PayloadKind::ForbidSecret,
            Self::RequireApprovalTaint => kind == PayloadKind::ApprovalTaint,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Payload {
    pub kind: PayloadKind,
    pub lane: u8,
    pub z: f32,
    pub speed: f32,
    pub mutated: bool,
    pub active: bool,
    pub boss_hp: u8,
}

impl Payload {
    fn new(kind: PayloadKind, lane: u8, z: f32, speed: f32, boss_hp: u8) -> Self {
        Self {
            kind,
            lane,
            z,
            speed,
            mutated: boss_hp > 0,
            active: true,
            boss_hp,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Shard {
    x: f32,
    y: f32,
    z: f32,
    vx: f32,
    vy: f32,
    vz: f32,
    life: f32,
    color: [f32; 4],
}

/// Grade lookup matching `design/arcade.md` §4 cutoffs.
pub fn score_grade(score: i32) -> &'static str {
    score_grade_for(GameKind::Cedar, score)
}

pub fn score_grade_for(kind: GameKind, score: i32) -> &'static str {
    let idx = [9_500, 7_500, 5_500, 3_500, 1_500]
        .iter()
        .position(|&min| score >= min)
        .unwrap_or(5);
    kind.spec().grades[idx]
}

/// Playable 4-title Sharbh WebGL2 arcade state machine.
pub struct CedarGame {
    pub kind: GameKind,
    pub utc_day: u32,
    pub wave: u8,
    pub hp: i32,
    pub score: i32,
    pub focus: i32,
    pub streak: u32,
    pub player_lane: u8,
    pub xray: bool,
    pub veil_active: bool,
    pub veil_shown: bool,
    pub preset_open: bool,
    pub active_preset: Option<SnPreset>,
    pub game_over: bool,
    pub victory: bool,
    pub cvd_safe: bool,
    pub high_contrast: bool,
    pub reduced_motion: bool,
    pub time_s: f32,
    pub focus_timer: f32,
    pub hitstop_timer: f32,
    pub flash_timer: f32,
    pub flash_cooldown: f32,
    pub ripple: f32,
    pub shield_flash: [f32; 3],
    pub spawn_timer: f32,
    pub wave_cleared_count: u32,
    pub fastest_ms: u32,
    pub perfect_hits: u32,
    pub caption: &'static str,
    rng: SplitMix64,
    pub(crate) shake_timer: f32,
    pub(crate) boss_spawned: bool,
    pub(crate) perfect_timer: f32,
    pub(crate) wave_flash: f32,
    last_hit_lane: u8,
    last_hit_z: f32,
    last_hit_color: [f32; 4],
    cam_x: f32,
    pub(crate) recoil: f32,
    pub(crate) payloads: Vec<Payload>,
    shards: Vec<Shard>,
    last_actions: u8,
}

impl CedarGame {
    pub fn new(utc_day: u32, opts: u8) -> Self {
        Self::new_for(GameKind::Cedar, utc_day, opts)
    }

    pub fn new_for(kind: GameKind, utc_day: u32, opts: u8) -> Self {
        let mut rng = SplitMix64::from_daily_seed(kind.id(), utc_day);
        let first = Payload::new(PayloadKind::ForbidSecret, 1, -16.0, 3.4, 0);
        let _ = rng.next_u64();
        let caption = kind.spec().start_caption;
        Self {
            kind,
            utc_day,
            wave: 1,
            hp: 100,
            score: 0,
            focus: 50,
            streak: 0,
            player_lane: 1,
            xray: false,
            veil_active: false,
            veil_shown: false,
            preset_open: false,
            active_preset: None,
            game_over: false,
            victory: false,
            cvd_safe: opts & OPT_CVD_SAFE != 0,
            high_contrast: opts & OPT_HIGH_CONTRAST != 0,
            reduced_motion: opts & OPT_REDUCED_MOTION != 0,
            time_s: 0.0,
            focus_timer: 1.5,
            hitstop_timer: 0.0,
            flash_timer: 0.0,
            flash_cooldown: 0.0,
            ripple: 0.0,
            shield_flash: [0.0; 3],
            spawn_timer: 1.6,
            wave_cleared_count: 0,
            fastest_ms: 999,
            perfect_hits: 0,
            caption,
            rng,
            shake_timer: 0.0,
            boss_spawned: false,
            perfect_timer: 0.0,
            wave_flash: 0.0,
            last_hit_lane: 1,
            last_hit_z: INTERCEPT_Z,
            last_hit_color: [0.96, 0.62, 0.04, 1.0],
            cam_x: 0.0,
            recoil: 0.0,
            payloads: vec![first],
            shards: Vec::with_capacity(48),
            last_actions: 0,
        }
    }

    pub fn header_flags(&self) -> u32 {
        [
            (self.xray, HDR_FLAG_XRAY),
            (self.focus_timer > 0.0, HDR_FLAG_FOCUS),
            (self.game_over, HDR_FLAG_GAME_OVER),
            (self.reduced_motion, HDR_FLAG_REDUCED_MOTION),
            (self.veil_active, HDR_FLAG_VEIL_ACTIVE),
            (self.preset_open, HDR_FLAG_PRESET_ACTIVE),
            (self.victory, HDR_FLAG_VICTORY),
        ]
        .into_iter()
        .fold(0, |f, (on, bit)| if on { f | bit } else { f })
    }

    fn burst_all(&mut self, z: f32, color: [f32; 4]) {
        for lane in 0..3u8 {
            self.spawn_shards(lane, z, color);
        }
    }

    fn shake(&mut self) {
        if !self.reduced_motion {
            self.shake_timer = 0.14;
        }
    }

    fn trigger_flash(&mut self, amt: f32) {
        if self.reduced_motion || self.flash_cooldown > 0.0 {
            return;
        }
        self.flash_timer = amt.min(0.18);
        self.flash_cooldown = MIN_FLASH_INTERVAL_S;
    }

    fn spawn_shards(&mut self, lane: u8, z: f32, color: [f32; 4]) {
        if self.reduced_motion {
            return;
        }
        let cx = LANE_X[usize::from(lane.min(2))];
        for _ in 0..8 {
            let rx = ((self.rng.next_u32_range(200) as f32) / 100.0) - 1.0;
            let ry = ((self.rng.next_u32_range(160) as f32) / 100.0) + 0.3;
            let rz = ((self.rng.next_u32_range(200) as f32) / 100.0) - 1.0;
            self.shards.push(Shard {
                x: cx,
                y: 0.9,
                z,
                vx: rx * 4.2,
                vy: ry * 3.8,
                vz: rz * 2.5,
                life: 0.55,
                color,
            });
        }
        if self.shards.len() > 48 {
            let extra = self.shards.len() - 48;
            self.shards.drain(0..extra);
        }
    }

    fn target_in_lane(&self, lane: u8) -> Option<usize> {
        self.payloads
            .iter()
            .enumerate()
            .filter(|(_, p)| p.active && p.lane == lane && p.z > INTERCEPT_Z - 14.0)
            .max_by(|(_, a), (_, b)| a.z.total_cmp(&b.z))
            .map(|(i, _)| i)
    }

    fn apply_damage(&mut self, k: PayloadKind, mode: u8, audio: &mut Vec<u8>) {
        let s = self.kind.spec();
        if mode == 2 {
            self.score = (self.score - 100).max(0);
        } else {
            self.hp = (self.hp - k.miss_damage()).max(0);
        }
        self.streak = 0;
        self.shake();
        self.trigger_flash(0.18);
        audio.push(if mode == 0 {
            AudioCue::BreachWarn as u8
        } else {
            AudioCue::PenaltyBuzz as u8
        });
        self.caption = [s.msgs[9], s.msgs[1], s.msgs[0]][mode as usize];
        if self.hp <= 0 {
            self.finish(false);
        }
    }

    pub fn apply_action(&mut self, action: Action, audio: &mut Vec<u8>) {
        if self.game_over || self.veil_active {
            return;
        }
        let lane = self.player_lane;
        self.shield_flash[usize::from(lane.min(2))] = 1.0;
        let Some(idx) = self.target_in_lane(lane) else {
            return;
        };
        let p = self.payloads[idx];
        let correct = p.kind.expected_action() == action;
        let color = p.kind.color(self.cvd_safe, self.high_contrast);
        if correct {
            self.streak = self.streak.saturating_add(1);
            let mult = self.streak.min(4) as i32;
            let focus_bonus = if self.focus_timer > 0.0 { 50 } else { 0 };
            let perfect = (INTERCEPT_Z - 2.2..=INTERCEPT_Z + 0.6).contains(&p.z);
            let clutch = !perfect && p.z > INTERCEPT_Z + 0.6 && p.kind.miss_damage() > 0;
            let pb = if self.perfect_hits >= 2 { 250 } else { 150 };
            let perf_bonus = if perfect { pb } else { 0 };
            self.score +=
                p.kind.points() * mult + focus_bonus + perf_bonus + if clutch { 100 } else { 0 };
            let fb = if perfect {
                10
            } else if clutch {
                15
            } else {
                0
            };
            self.focus = (self.focus + 25 + fb).min(100);
            if self.streak.is_multiple_of(10) {
                self.score += 300;
                self.focus = 100;
                self.burst_all(INTERCEPT_Z - 1.5, GOLD);
            }
            let react_ms = ((BREACH_Z - p.z).max(0.1) * 45.0) as u32;
            self.fastest_ms = self.fastest_ms.min(react_ms.max(80));
            self.caption = p.kind.caption_for(self.kind);
            self.hitstop_timer = 0.04;
            self.ripple = 0.02;
            self.recoil = 1.0;
            (self.last_hit_lane, self.last_hit_z, self.last_hit_color) = (lane, p.z, color);
            if perfect {
                self.perfect_timer = 0.45;
                self.perfect_hits += 1;
                audio.push(AudioCue::PresetApply as u8);
                self.spawn_shards(lane, p.z, [1.0, 0.92, 0.45, 1.0]);
                if self.streak >= 6 {
                    if self.hp < 100 {
                        self.hp = (self.hp + 5).min(100);
                    }
                    for sf in &mut self.shield_flash {
                        *sf = sf.max(0.45);
                    }
                    for (oi, other) in self.payloads.iter_mut().enumerate() {
                        if oi != idx
                            && other.active
                            && other.boss_hp == 0
                            && other.z > SPAWN_Z + 3.0
                        {
                            other.z = (other.z - 1.4).max(SPAWN_Z);
                        }
                    }
                }
            } else if clutch {
                audio.push(AudioCue::PresetApply as u8);
                self.spawn_shards(lane, p.z, [0.85, 0.96, 1.0, 1.0]);
            }
            if p.boss_hp > 1 {
                self.payloads[idx].boss_hp -= 1;
                if self.payloads[idx].boss_hp == 1 {
                    self.payloads[idx].speed *= 1.25;
                    self.ripple = 0.02;
                    self.shake();
                    self.burst_all(p.z, GOLD);
                }
                self.payloads[idx].lane = (p.lane + 1) % 3;
                let nl = usize::from((p.lane + 1) % 3);
                self.shield_flash[nl] = self.shield_flash[nl].max(0.85);
                self.payloads[idx].z = (p.z - 6.5).max(SPAWN_Z);
                self.score += 400;
                self.spawn_shards(lane, p.z, color);
                audio.push(AudioCue::ForbidSlam as u8);
            } else if p.boss_hp == 1 {
                self.payloads[idx].active = false;
                self.payloads[idx].boss_hp = 0;
                self.score += 1_000;
                self.wave_cleared_count += 2;
                self.burst_all(p.z, color);
                audio.push(AudioCue::WaveClear as u8);
                self.advance_wave_if_ready(audio);
            } else {
                self.payloads[idx].active = false;
                self.wave_cleared_count += 1;
                if self.kind.spec().phys.3 {
                    for other in &mut self.payloads {
                        if other.active && other.z > SPAWN_Z + 4.0 {
                            other.z = (other.z - 2.4).max(SPAWN_Z);
                        }
                    }
                }
                self.spawn_shards(lane, p.z, color);
                audio.push(match action {
                    Action::Forbid => AudioCue::ForbidSlam as u8,
                    Action::Permit => AudioCue::PermitLock as u8,
                    Action::Approval => AudioCue::ApprovalStasis as u8,
                });
                self.advance_wave_if_ready(audio);
            }
            self.trigger_flash(0.16);
        } else {
            self.payloads[idx].active = false;
            let mode = if p.kind == PayloadKind::PermitBenign {
                2
            } else {
                1
            };
            self.apply_damage(p.kind, mode, audio);
        }
    }

    fn advance_wave_if_ready(&mut self, audio: &mut Vec<u8>) {
        let next = match (self.wave, self.wave_cleared_count) {
            (1, 2..) => Some(2),
            (2, 7..) => Some(3),
            (3, 13..) => Some(4),
            (4, 20..) => {
                self.finish(true);
                audio.push(AudioCue::WaveClear as u8);
                None
            }
            _ => None,
        };
        if let Some(w) = next {
            self.wave = w;
            self.focus = (self.focus + 25).min(100);
            if self.streak >= 4 && self.hp < 100 {
                self.hp = (self.hp + 10).min(100);
            }
            audio.push(AudioCue::WaveClear as u8);
            self.wave_flash = 1.0;
            self.ripple = 0.02;
            self.burst_all(INTERCEPT_Z - 2.0, GOLD);
            self.trigger_flash(0.14);
            if w == 3 && !self.veil_shown {
                self.veil_shown = true;
                self.veil_active = true;
                self.caption = self.kind.spec().msgs[3];
            } else if w == 4 {
                self.preset_open = true;
                self.caption = self.kind.spec().msgs[5];
            } else {
                self.caption = self.kind.spec().msgs[2];
            }
        }
    }

    pub fn apply_preset(&mut self, preset: SnPreset, audio: &mut Vec<u8>) {
        if self.game_over || self.active_preset.is_some() {
            return;
        }
        self.active_preset = Some(preset);
        self.preset_open = false;
        self.score += 350;
        self.caption = preset.snippet_for(self.kind);
        audio.push(AudioCue::PresetApply as u8);
        let mut cleared = 0u32;
        for p in &mut self.payloads {
            if p.active && p.boss_hp == 0 && preset.matches(p.kind) {
                p.active = false;
                cleared += 1;
            }
        }
        self.wave_cleared_count += cleared;
        self.advance_wave_if_ready(audio);
    }

    fn finish(&mut self, won: bool) {
        self.game_over = true;
        self.victory = won;
        if won {
            self.score += self.hp * 10 + if self.hp == 100 { 500 } else { 0 };
            self.ripple = 0.02;
            self.burst_all(INTERCEPT_Z - 3.0, GOLD);
            self.caption = self.kind.spec().msgs[7];
        } else {
            self.caption = self.kind.spec().msgs[8];
        }
    }

    fn spawn_wave_payload(&mut self) {
        if self.wave == 4 && !self.boss_spawned {
            self.boss_spawned = true;
            let speed = 3.4 * self.kind.spec().phys.0;
            self.payloads
                .push(Payload::new(PayloadKind::ForbidSsrf, 1, SPAWN_Z, speed, 3));
            return;
        }
        use PayloadKind as P;
        const K: [P; 6] = [
            P::PermitBenign,
            P::ForbidSecret,
            P::ForbidSsrf,
            P::ApprovalPush,
            P::ApprovalTaint,
            P::ForbidVoiceTrap,
        ];
        let lane = self.rng.next_u32_range(3) as u8;
        let roll = self.rng.next_u32_range(6) as usize;
        let kind = K[match self.wave {
            1 => 1,
            2 => [0, 1, 2][roll % 3],
            3 => [0, 1, 3, 4, 5, 2][roll],
            _ => [2, 1, 4, 0, 5, 3][roll],
        }];
        let speed = (4.2 + f32::from(self.wave) * 1.15) * self.kind.spec().phys.0;
        self.payloads
            .push(Payload::new(kind, lane, SPAWN_Z, speed, 0));
        if self.wave >= 2
            && self.payloads.iter().filter(|p| p.active).count() < 4
            && self.rng.next_u32_range(8) < u32::from(self.kind.spec().phys.2)
        {
            self.payloads
                .push(Payload::new(kind, (lane + 1) % 3, SPAWN_Z - 4.5, speed, 0));
        }
    }

    pub fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt_s = if dt_s.is_finite() && dt_s > 0.0 {
            dt_s
        } else {
            0.0
        };
        self.cvd_safe = input.options & OPT_CVD_SAFE != 0;
        self.high_contrast = input.options & OPT_HIGH_CONTRAST != 0;
        self.reduced_motion = input.options & OPT_REDUCED_MOTION != 0;
        if input.options & OPT_RESTART != 0 {
            *self = Self::new_for(self.kind, self.utc_day, input.options);
            return;
        }
        let rising = input.actions & !self.last_actions;
        self.last_actions = input.actions;
        if rising & IN_XRAY != 0 {
            if self.veil_active {
                self.veil_active = false;
                self.caption = self.kind.spec().msgs[4];
            } else {
                self.xray = !self.xray;
            }
        }
        if rising & IN_DISMISS != 0 {
            self.veil_active = false;
            self.xray = false;
        }
        if let Some(p) = SnPreset::from_u8(input.preset_choice) {
            self.apply_preset(p, audio);
        }
        if input.lane_click <= 2 {
            self.player_lane = input.lane_click;
        }
        if rising & IN_LEFT != 0 {
            self.player_lane = self.player_lane.saturating_sub(1);
        }
        if rising & IN_RIGHT != 0 {
            self.player_lane = (self.player_lane + 1).min(2);
        }
        if rising & IN_FOCUS != 0 && self.focus >= 50 && self.focus_timer <= 0.0 && !self.game_over
        {
            self.focus -= 50;
            self.focus_timer = 2.5;
            self.ripple = 0.02;
            self.shield_flash[usize::from(self.player_lane.min(2))] = 1.0;
            for p in &mut self.payloads {
                if p.active && p.boss_hp == 0 && p.lane == self.player_lane && p.z > SPAWN_Z + 2.0 {
                    p.z = (p.z - 1.5).max(SPAWN_Z);
                }
            }
            audio.push(AudioCue::FocusEnter as u8);
        }
        if rising & IN_FORBID != 0 {
            self.apply_action(Action::Forbid, audio);
        } else if rising & IN_PERMIT != 0 {
            self.apply_action(Action::Permit, audio);
        } else if rising & IN_APPROVAL != 0 {
            self.apply_action(Action::Approval, audio);
        }

        if self.hitstop_timer > 0.0 {
            self.hitstop_timer = (self.hitstop_timer - dt_s).max(0.0);
            return;
        }
        let target_cx = LANE_X[usize::from(self.player_lane.min(2))] * 0.30;
        self.cam_x += (target_cx - self.cam_x) * (dt_s * 12.0).min(1.0);
        self.shake_timer = (self.shake_timer - dt_s).max(0.0);
        self.perfect_timer = (self.perfect_timer - dt_s).max(0.0);
        self.wave_flash = (self.wave_flash - dt_s * 1.6).max(0.0);
        self.recoil = (self.recoil - dt_s * 6.0).max(0.0);
        self.flash_timer = (self.flash_timer - dt_s).max(0.0);
        self.flash_cooldown = (self.flash_cooldown - dt_s).max(0.0);
        if self.ripple > 0.0 {
            let nr = self.ripple + dt_s * 1.9;
            self.ripple = if nr >= 1.0 { 0.0 } else { nr };
        }
        for sf in &mut self.shield_flash {
            *sf = (*sf - dt_s * 3.0).max(0.0);
        }
        let scale = if self.focus_timer > 0.0 {
            self.focus_timer = (self.focus_timer - dt_s).max(0.0);
            0.35
        } else {
            1.0
        };
        let eff_dt = dt_s * scale;
        self.time_s += eff_dt;
        for sh in &mut self.shards {
            sh.x += sh.vx * eff_dt;
            sh.y += sh.vy * eff_dt;
            sh.z += sh.vz * eff_dt;
            sh.vy -= 9.5 * eff_dt;
            sh.life -= dt_s;
        }
        self.shards.retain(|s| s.life > 0.0);
        if self.game_over || self.xray || self.veil_active {
            return;
        }

        self.spawn_timer -= eff_dt;
        if self.spawn_timer <= 0.0 && self.payloads.iter().filter(|p| p.active).count() < 5 {
            self.spawn_wave_payload();
            self.spawn_timer = (2.2 - f32::from(self.wave) * 0.3).max(0.85);
        }

        let preset = self.active_preset;
        for i in 0..self.payloads.len() {
            if !self.payloads[i].active {
                continue;
            }
            self.payloads[i].z += self.payloads[i].speed * eff_dt;
            if self.payloads[i].kind == PayloadKind::ForbidSsrf
                && !self.payloads[i].mutated
                && self.payloads[i].z > -15.0
            {
                self.payloads[i].mutated = true;
                self.caption = self.kind.spec().msgs[6];
            }
            if let Some(pr) = preset
                && self.payloads[i].boss_hp == 0
                && pr.matches(self.payloads[i].kind)
                && self.payloads[i].z > INTERCEPT_Z - 4.0
            {
                let p = self.payloads[i];
                let col = p.kind.color(self.cvd_safe, self.high_contrast);
                self.payloads[i].active = false;
                self.score += p.kind.points();
                self.wave_cleared_count += 1;
                self.spawn_shards(p.lane, p.z, col);
                self.shield_flash[usize::from(p.lane.min(2))] = 0.85;
                self.recoil = 0.7;
                self.ripple = 0.02;
                (self.last_hit_lane, self.last_hit_z, self.last_hit_color) = (p.lane, p.z, col);
                audio.push(AudioCue::ForbidSlam as u8);
                continue;
            }
            if self.payloads[i].z >= BREACH_Z {
                let kind = self.payloads[i].kind;
                self.payloads[i].active = false;
                if kind == PayloadKind::PermitBenign {
                    self.score += 50;
                } else {
                    self.apply_damage(kind, 0, audio);
                }
            }
        }
        self.payloads.retain(|p| p.active);
        self.advance_wave_if_ready(audio);
    }

    pub fn emit_draw_commands(&self, out: &mut Vec<u8>, aspect: f32) -> u32 {
        let aspect = if aspect.is_finite() && aspect > 0.0 {
            aspect
        } else {
            1.0
        };
        let mut draws = 0u32;
        let spec = self.kind.spec();
        let bg = if self.xray {
            [0.03f32, 0.06, 0.14]
        } else if self.focus_timer > 0.0 && self.kind == GameKind::Cedar {
            [0.06, 0.08, 0.14]
        } else {
            spec.palette.0
        };
        out.push(CmdOp::Clear as u8);
        for c in bg {
            push_f32(out, c);
        }

        let t = self.time_s;
        let boss = self.payloads.iter().find(|p| p.active && p.boss_hp > 0);
        let (boss_on, boss_near) = (boss.is_some(), boss.is_some_and(|p| p.z > -10.0));
        let overdrive = self.streak >= 6;
        let (shx, roll, fov, z_kick, cam_y) = if self.reduced_motion {
            (0.0, 0.0, 0.92, 0.0, 3.6)
        } else {
            let (shx, shy) = if self.shake_timer > 0.0 {
                let a = self.shake_timer / 0.14;
                ((t * 65.0).sin() * 0.16 * a, (t * 52.0).cos() * 0.10 * a)
            } else if boss_near {
                ((t * 48.0).sin() * 0.035, (t * 41.0).cos() * 0.025)
            } else {
                (0.0, 0.0)
            };
            let roll = (LANE_X[usize::from(self.player_lane.min(2))] * 0.30 - self.cam_x) * 0.08;
            let fov = if overdrive { 0.98 } else { 0.92 } + (self.perfect_timer / 0.45) * 0.04;
            let z_kick = -self.recoil * 0.35 - if self.focus_timer > 0.0 { 0.45 } else { 0.0 }
                + self.wave_flash * 0.35;
            (
                shx,
                roll,
                fov,
                z_kick,
                3.6 + shy - if boss_on { 0.18 } else { 0.0 },
            )
        };
        let (rs, rc) = roll.sin_cos();
        let eye = Vec3::new(self.cam_x + shx, cam_y, 7.6 + z_kick);
        let vp = Mat4::perspective(fov, aspect, 0.2, 80.0).combine(Mat4::look_at(
            eye,
            Vec3::new(0.0, 0.8, -12.0),
            Vec3::new(rs, rc, 0.0),
        ));
        out.push(CmdOp::SetCamera as u8);
        vp.0.into_iter()
            .chain([eye.x, eye.y, eye.z, t, self.ripple])
            .for_each(|v| push_f32(out, v));
        let mode = u8::from(self.xray);
        let mut draw = |mesh: MeshId, m: Mat4, col: [f32; 4], mat: [f32; 4]| {
            out.extend_from_slice(&[CmdOp::DrawMesh as u8, mesh as u8, mode]);
            m.0.into_iter()
                .chain(col)
                .chain(mat)
                .for_each(|v| push_f32(out, v));
            draws += 1;
        };
        let (fl4, fl3) = (self.flash_timer * 4.0, self.flash_timer * 3.0);
        use MeshId::{
            self as M, DoubleTorus as DT, HexPrism as HP, Shard as SH, SpikedOctahedron as SO,
        };
        let mut q = Vec::new();

        // Floor slab.
        draw(
            MeshId::FloorGrid,
            Mat4::translation(0.0, 0.0, -14.0),
            [0.08, 0.11, 0.16, 1.0],
            [0.25, 0.65, 0.0, 0.0],
        );
        // Vault arches scrolling subtly down the corridor.
        let danger = self.hp <= 30;
        let breached = self.game_over && !self.victory;
        let arch_col = if breached {
            [0.28, 0.06, 0.08, 1.0]
        } else if danger {
            [0.30, 0.09, 0.12, 1.0]
        } else {
            spec.palette.1
        };
        let arch_speed = if overdrive {
            2.8
        } else {
            1.4 + f32::from(self.wave.saturating_sub(1)) * 0.35
        };
        let arch_em = if self.xray {
            0.3
        } else {
            (if overdrive || danger { 0.12 } else { 0.04 })
                + (self.time_s * spec.phys.4).sin().abs() * 0.08
                + self.wave_flash * 0.45
        };
        for i in 0..5 {
            let z = -34.0 + i as f32 * 8.5 + (self.time_s * arch_speed) % 8.5;
            draw(
                MeshId::CorridorArch,
                Mat4::translation(0.0, 0.0, z),
                arch_col,
                [0.65, 0.35, arch_em, 0.0],
            );
        }
        // Guide rails between lanes.
        for rx in [-3.4f32, -1.15, 1.15, 3.4] {
            draw(
                MeshId::GuideRail,
                Mat4::translation(rx, 0.05, -14.0),
                [0.88, 0.90, 0.95, 1.0],
                [0.9, 0.2, 0.15, 0.0],
            );
        }
        let (sp_col, sp_em) = match (self.victory, danger || boss_on, overdrive) {
            (true, _, _) => (GREEN, 0.78),
            (_, true, _) => ([1.0, 0.22, 0.18, 1.0], 0.78),
            (_, _, true) => ([1.0, 0.86, 0.25, 1.0], 0.78),
            _ => (spec.palette.2, 0.32 + self.wave_flash * 0.5),
        };
        draw(
            MeshId::GuideRail,
            Mat4::trs([0.0, 4.28, -14.0], [2.4, 1.2, 1.0]),
            sp_col,
            [0.9, 0.15, sp_em, self.flash_timer * 3.0],
        );
        for wi in 0..4u8 {
            let wx = (f32::from(wi) - 1.5) * 0.72;
            let wnum = wi + 1;
            let (wcol, wem) = if wnum < self.wave || self.victory {
                (GREEN, 0.82)
            } else if wnum == self.wave {
                (if boss_on { RED } else { GOLD }, 0.88)
            } else {
                ([0.18, 0.24, 0.34, 1.0], 0.14)
            };
            draw(
                MeshId::HexPrism,
                Mat4::trs([wx, 4.48, INTERCEPT_Z], [0.22, 0.12, 0.22]),
                wcol,
                [0.88, 0.18, wem, self.flash_timer * 3.0],
            );
        }
        if overdrive || danger {
            let c_col = if danger { RED } else { GOLD };
            for cx in [-3.85f32, 3.85] {
                draw(
                    MeshId::GuideRail,
                    Mat4::trs([cx, 2.45, -14.0], [1.6, 1.4, 1.0]),
                    c_col,
                    [0.9, 0.15, 0.82, self.flash_timer * 3.0],
                );
            }
        }
        let hp_f = (self.hp.clamp(0, 100) as f32) / 100.0;
        let foc_f = (self.focus.clamp(0, 100) as f32) / 100.0;
        let hp_col = match (danger, hp_f > 0.6) {
            (true, _) => RED,
            (_, true) => GREEN,
            _ => [0.98, 0.75, 0.14, 1.0],
        };
        let foc_col = match (self.focus_timer > 0.0, self.focus >= 50) {
            (true, _) => CYAN,
            (_, true) => GOLD,
            _ => [0.28, 0.48, 0.68, 1.0],
        };
        let f_em = if self.focus >= 50 { 0.82 } else { 0.42 };
        let h_em = if danger { 0.88 } else { 0.52 };
        for (gx, frac, gcol, em) in [
            (-3.72f32, hp_f, hp_col, h_em),
            (3.72f32, foc_f, foc_col, f_em),
        ] {
            let h = (frac * 1.9).max(0.08);
            draw(
                MeshId::HexPrism,
                Mat4::trs([gx, 0.15 + h * 0.5, -5.5], [0.14, h, 0.14]),
                gcol,
                [0.85, 0.2, em, self.flash_timer * 3.0],
            );
        }
        if self.active_preset.is_some() {
            let (p, s) = ([0.0, 3.75, INTERCEPT_Z], [1.35, 1.35, 0.45]);
            q.push((DT, p, (t * 2.2, 1.57), s, GREEN, 0.82, fl3));
        }
        // Shield gates for all 3 lanes with breach-threat telegraph and perfect-lock highlight.
        let lock_idx = self.target_in_lane(self.player_lane);
        let lock_perfect = lock_idx
            .is_some_and(|i| (INTERCEPT_Z - 2.2..=INTERCEPT_Z + 0.6).contains(&self.payloads[i].z));
        let mut lane_warn = [0.0f32; 3];
        for p in &self.payloads {
            if p.active && p.kind.miss_damage() > 0 && p.z > -8.5 {
                let li = usize::from(p.lane.min(2));
                lane_warn[li] = lane_warn[li].max(((p.z + 8.5) / 6.3).clamp(0.0, 1.0));
            }
        }
        for (i, &lx) in LANE_X.iter().enumerate() {
            let sel = i == usize::from(self.player_lane.min(2));
            let flash = self.shield_flash[i];
            let warn = lane_warn[i];
            let w_pulse = warn
                * if self.reduced_motion {
                    0.4
                } else {
                    0.45 + 0.45 * (t * 12.0).sin().abs()
                };
            let col = if sel && lock_perfect {
                GOLD
            } else if sel {
                spec.palette.2
            } else if warn > 0.25 {
                RED
            } else {
                [0.22, 0.30, 0.42, 1.0]
            };
            let z_off = if sel { self.recoil * 0.22 } else { 0.0 };
            let z = INTERCEPT_Z + z_off;
            let sh_y = match (breached, sel) {
                (true, _) => 0.15,
                (_, true) => 1.0,
                _ => 0.28 + warn * 0.42,
            };
            let sh_em = match (sel, lock_perfect, overdrive) {
                (true, true, _) => 0.85,
                (true, _, true) => 0.58,
                (true, _, _) => 0.35,
                _ => 0.06 + w_pulse * 0.60,
            };
            draw(
                MeshId::ShieldWall,
                Mat4::trs([lx, 0.0, z], [1.0, sh_y, 1.0]),
                col,
                [0.8, 0.25, sh_em, flash.max(w_pulse)],
            );
            if sel {
                draw(
                    MeshId::GuideRail,
                    Mat4::trs([lx, 0.03, -14.0], [2.6, 0.14, 1.0]),
                    col,
                    [0.85, 0.2, if lock_perfect { 0.78 } else { 0.36 }, flash],
                );
                for b in 0..self.streak.min(4) {
                    let bx = lx + (b as f32 - 1.5) * 0.42;
                    let by = 2.15 + (t * 3.2 + b as f32).sin() * 0.08;
                    draw(
                        MeshId::HexPrism,
                        Mat4::trs([bx, by, z], [0.18, 0.18, 0.18]),
                        spec.palette.2,
                        [0.8, 0.2, 0.65, flash],
                    );
                }
                if self.focus_timer > 0.0 {
                    q.push((DT, [lx, 0.9, z], (t * 1.4, 0.0), [1.65; 3], CYAN, 0.72, 0.0));
                }
                for sx in [-1.06f32, 1.06] {
                    let e = if lock_perfect { 0.9 } else { 0.45 };
                    let m = Mat4::trs([lx + sx, 0.72, z], [0.14, 1.35, 0.14]);
                    draw(HP, m, col, [0.9, 0.18, e, flash]);
                }
                if self.perfect_hits >= 2 && !self.victory {
                    q.push((
                        DT,
                        [lx, 2.38, z],
                        (t * 3.4, 0.35),
                        [0.55; 3],
                        GOLD,
                        0.9,
                        flash,
                    ));
                }
            }
            if flash > 0.08 && !self.reduced_motion {
                let rs = 0.85 + (1.0 - flash) * 1.15;
                let (p, s) = ([lx, 0.85, z], [rs, rs, rs * 0.35]);
                q.push((DT, p, (0.0, 1.57), s, col, flash * 0.9, flash));
            }
            if self.victory {
                let (p, ry) = ([lx, 2.6, INTERCEPT_Z], t * 2.0 + i as f32);
                q.push((DT, p, (ry, 0.0), [0.85; 3], GOLD, 0.9, 0.0));
            }
        }
        if self.focus_timer > 0.0 && !self.reduced_motion {
            let (p, s) = ([0.0, 1.9, -6.0 - ((t * 9.0) % 20.0)], [3.2, 2.4, 0.35]);
            q.push((DT, p, (t * 1.6, 1.57), s, CYAN, 0.72, 0.0));
        }
        if self.wave_flash > 0.05 && !self.reduced_motion {
            let wf = self.wave_flash;
            let ws = 2.6 + (1.0 - wf) * 1.4;
            let (p, s) = ([0.0, 1.85, INTERCEPT_Z - (1.0 - wf) * 26.0], [ws, ws, 0.55]);
            q.push((DT, p, (0.0, 1.57), s, GOLD, 0.92 * wf, wf));
        }
        // Intercept laser beam flash.
        if self.recoil > 0.12 && !self.reduced_motion {
            let blen = ((INTERCEPT_Z - self.last_hit_z).abs() / 44.0).max(0.03);
            draw(
                MeshId::GuideRail,
                Mat4::trs(
                    [
                        LANE_X[usize::from(self.last_hit_lane.min(2))],
                        0.95,
                        (INTERCEPT_Z + self.last_hit_z) * 0.5,
                    ],
                    [1.8 * self.recoil, 1.4 * self.recoil, blen],
                ),
                self.last_hit_color,
                [0.9, 0.12, 0.95, 1.0],
            );
        }
        // Incoming payloads.
        for (idx, p) in self.payloads.iter().enumerate() {
            if !p.active {
                continue;
            }
            let x = LANE_X[usize::from(p.lane.min(2))];
            let weave = if self.reduced_motion {
                0.0
            } else {
                (self.time_s * 2.4 + p.z * 0.28).sin() * spec.phys.1
            };
            let bob = (self.time_s * 3.0 + p.z * 0.2).sin() * 0.14;
            let rot = match p.kind.mesh() {
                MeshId::SpikedOctahedron => Mat4::rotate_y(self.time_s * 3.4 + p.z * 0.2)
                    .combine(Mat4::rotate_x((self.time_s * 2.2).sin() * 0.35)),
                MeshId::DoubleTorus => Mat4::rotate_y(self.time_s * 1.9 + p.z * 0.15)
                    .combine(Mat4::rotate_x(self.time_s * 2.3)),
                _ => Mat4::rotate_y(self.time_s * 0.85 + p.z * 0.12).combine(Mat4::rotate_x(0.18)),
            };
            let col = p.kind.color(self.cvd_safe, self.high_contrast);
            let sc = if p.boss_hp > 0 { 1.65 } else { 1.0 };
            let pt = [x + weave, 0.95 + bob, p.z];
            let pos = Mat4::translation(pt[0], pt[1], pt[2]);
            draw(
                p.kind.mesh(),
                pos.combine(rot).combine(Mat4::scale(sc, sc, sc)),
                col,
                [0.55, 0.28, 0.22, self.flash_timer * 4.0],
            );
            if p.z < -27.5 && !self.reduced_motion {
                let e = ((p.z - SPAWN_Z) / 4.5).clamp(0.0, 1.0);
                let ps = 1.65 - e * 0.85;
                let (ep, es) = ([x, 0.95, SPAWN_Z + 1.2], [ps, ps, 0.35]);
                q.push((DT, ep, (t * 5.0, 1.57), es, col, (1.0 - e) * 0.9, 0.0));
            }
            let in_perf = (INTERCEPT_Z - 2.2..=INTERCEPT_Z + 0.6).contains(&p.z);
            let (pc, pe) = if in_perf { (GOLD, 0.85) } else { (col, 0.35) };
            let pm = Mat4::trs([x + weave, 0.03, p.z], [sc * 0.92, 0.04, sc * 0.92]);
            draw(HP, pm, pc, [0.75, 0.25, pe, 0.0]);
            if Some(idx) == lock_idx {
                let pulse = if self.reduced_motion {
                    0.0
                } else {
                    (t * 14.0).sin() * 0.08
                };
                let r_sc = (if p.boss_hp > 0 {
                    2.2
                } else if in_perf {
                    1.15
                } else {
                    1.38
                }) + pulse;
                let (r_col, lry, re) = if in_perf {
                    (GOLD, t * 4.2, 0.95)
                } else {
                    (CYAN, t * 1.8, 0.55)
                };
                q.push((DT, pt, (lry, 0.75), [r_sc; 3], r_col, re, 0.0));
                let slen = ((INTERCEPT_Z - p.z).abs() / 44.0).max(0.02);
                let sw = if in_perf { 1.35 } else { 0.75 };
                let sm = Mat4::trs(
                    [x + weave * 0.5, 0.07, (INTERCEPT_Z + p.z) * 0.5],
                    [sw, 0.6, slen],
                );
                draw(M::GuideRail, sm, r_col, [0.9, 0.12, re, 0.0]);
            }
            if p.mutated && p.boss_hp == 0 {
                q.push((DT, pt, (-t * 5.2, t * 3.6), [1.12; 3], RED, 0.85, fl4));
            }
            if p.boss_hp > 0 {
                let bc = [0.98, 0.35, 0.25, 1.0];
                q.push((DT, pt, (-t * 2.2, 0.0), [1.9; 3], GOLD, 0.65, 0.0));
                for bp in 0..p.boss_hp {
                    let bx = (f32::from(bp) - (f32::from(p.boss_hp) - 1.0) * 0.5) * 0.62;
                    let bp_p = [pt[0] + bx, 2.55 + bob, p.z];
                    q.push((HP, bp_p, (t * 3.0, 0.0), [0.24; 3], bc, 0.75, fl4));
                }
                let cp = [pt[0], 3.18 + bob, p.z];
                q.push((SO, cp, (-t * 4.5, 0.0), [0.36; 3], RED, 0.9, fl4));
                if p.z > -16.0 && !self.reduced_motion {
                    let tlen = ((BREACH_Z - p.z).abs() / 44.0).max(0.02);
                    let tm = Mat4::trs(
                        [x + weave, 0.95 + bob, (p.z + BREACH_Z) * 0.5],
                        [1.25, 1.1, tlen],
                    );
                    draw(M::GuideRail, tm, RED, [0.92, 0.12, 0.92, fl4]);
                }
                if p.boss_hp == 1 {
                    q.push((DT, pt, (t * 5.0, 1.57), [2.35; 3], RED, 0.95, fl4));
                    if !self.reduced_motion {
                        for s in [-1.0f32, 1.0] {
                            let a = t * 4.5 + if s > 0.0 { core::f32::consts::PI } else { 0.0 };
                            let op = [pt[0] + a.cos() * 1.45, pt[1] + 0.35, p.z + a.sin() * 1.45];
                            q.push((SO, op, (-t * 6.0 * s, t * 3.0), [0.32; 3], GOLD, 0.92, fl4));
                        }
                    }
                }
            }
        }
        // Fracture shards.
        for s in &self.shards {
            let (sp, sr) = ([s.x, s.y, s.z], (s.life * 8.0, s.life * 6.0));
            q.push((SH, sp, sr, [1.0; 3], s.color, 0.5, 0.0));
        }
        if !self.reduced_motion {
            let m_col = match (danger, overdrive) {
                (true, _) => RED,
                (_, true) => GOLD,
                _ => CYAN,
            };
            for m in 0..6u32 {
                let mf = m as f32;
                let mx = if m % 2 == 0 { -3.15 } else { 3.15 } + (t * 1.4 + mf).sin() * 0.35;
                let my = 1.45 + (t * 1.9 + mf * 1.3).cos() * 0.65;
                let mz = -4.0 - ((mf * 4.8 + t * (2.2 + mf * 0.25)) % 28.0);
                q.push((
                    SH,
                    [mx, my, mz],
                    (t * 2.5 + mf, 0.0),
                    [0.38; 3],
                    m_col,
                    0.65,
                    0.0,
                ));
            }
        }
        for (m, p, r, s, c, e, f) in q {
            draw(m, Mat4::trrs(p, r.0, r.1, s), c, [0.9, 0.15, e, f]);
        }
        draws
    }

    pub fn hud_json(&self) -> String {
        let (date, grade, spec) = (
            format_utc_day(self.utc_day),
            score_grade_for(self.kind, self.score),
            self.kind.spec(),
        );
        let rule = self
            .active_preset
            .map_or(spec.default_rule, |p| p.snippet_for(self.kind));
        let summary = format!(
            "SHARBH {} {date} | {grade} | Score {} | Streak {} | Perfect {} | Fastest {} ms | {}",
            spec.tag, self.score, self.streak, self.perfect_hits, self.fastest_ms, spec.url
        );
        let boss_hp = self
            .payloads
            .iter()
            .fold(0u8, |m, p| if p.active { m.max(p.boss_hp) } else { m });
        format!(
            "{{\"wave\":{},\"hp\":{},\"score\":{},\"focus\":{},\"streak\":{},\"grade\":\"{grade}\",\"veil\":{},\"preset\":{},\"xray\":{},\"focus_on\":{},\"overdrive\":{},\"boss_hp\":{boss_hp},\"perfect\":{},\"mult\":{},\"perf_hits\":{},\"over\":{},\"won\":{},\"caption\":\"{}\",\"rule_sn\":\"{rule}\",\"summary\":\"{summary}\"}}",
            self.wave,
            self.hp,
            self.score,
            self.focus,
            self.streak,
            self.veil_active,
            self.preset_open,
            self.xray,
            self.focus_timer > 0.0,
            self.streak >= 6,
            self.perfect_timer > 0.0,
            self.streak.clamp(1, 4),
            self.perfect_hits,
            self.game_over,
            self.victory,
            self.caption
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_preset_is_one_shot_and_blocked_after_game_over() {
        let mut g = CedarGame::new(20_809, 0);
        let mut aud = Vec::new();
        g.apply_preset(SnPreset::BlockPrivateIp, &mut aud);
        let after_first = g.score;
        assert_eq!(after_first, 350);
        g.apply_preset(SnPreset::DenySecretRead, &mut aud);
        assert_eq!(g.score, after_first);
        assert_eq!(g.active_preset, Some(SnPreset::BlockPrivateIp));

        let mut ended = CedarGame::new(20_809, 0);
        ended.game_over = true;
        ended.apply_preset(SnPreset::BlockPrivateIp, &mut aud);
        assert_eq!(ended.score, 0);
        assert_eq!(ended.active_preset, None);
    }

    #[test]
    fn tick_and_draw_sanitize_nonfinite_or_nonpositive_inputs() {
        let mut g = CedarGame::new(20_809, 0);
        let mut aud = Vec::new();
        let idle = InputState::default();
        for bad_dt in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -1.0] {
            g.tick(bad_dt, idle, &mut aud);
        }
        assert!(g.time_s.is_finite() && g.time_s >= 0.0);
        assert!(g.cam_x.is_finite());
        assert!(g.payloads.iter().all(|p| p.z.is_finite()));

        for bad_aspect in [0.0, -1.5, f32::NAN, f32::INFINITY] {
            let mut out = Vec::new();
            let draws = g.emit_draw_commands(&mut out, bad_aspect);
            assert!(draws > 0);
            assert!(out.len() > 16);
        }
    }
}
