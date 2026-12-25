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

/// Declarative per-title metadata, copy, and palette table.
pub struct TitleSpec {
    pub id: u32,
    pub tag: &'static str,
    pub url: &'static str,
    pub default_rule: &'static str,
    pub start_caption: &'static str,
    pub captions: [&'static str; 6],
    pub presets: [&'static str; 3],
    pub grades: [&'static str; 6],
    pub penalty_caption: &'static str,
    pub wrong_caption: &'static str,
    pub wave2_caption: &'static str,
    pub veil_caption: &'static str,
    pub veil_clear_caption: &'static str,
    pub wave4_caption: &'static str,
    pub mutate_caption: &'static str,
    pub win_caption: &'static str,
    pub lose_caption: &'static str,
    pub breach_caption: &'static str,
    pub bg_rgb: [f32; 3],
    pub arch_rgba: [f32; 4],
    pub shield_rgba: [f32; 4],
    pub speed_mul: f32,
    pub drift_amp: f32,
    pub burst_chance: u8,
    pub rewind_on_hit: bool,
    pub gate_pulse_hz: f32,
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
    penalty_caption: "Penalty: blocked benign sandbox call (-100).",
    wrong_caption: "Wrong verdict! Check silhouette and Cedar rule.",
    wave2_caption: "Wave 2: Mixed triage active across 3 lanes.",
    veil_caption: "Wave 3: Clickjack veil detected! Press X or Dismiss Veil.",
    veil_clear_caption: "OverlayDispatcher neutralized clickjack veil (INV-GUI-08).",
    wave4_caption: "Wave 4: Choose a verified .sn policy preset to harden the vault.",
    mutate_caption: "SSRF alert: payload mutated mid-flight to 169.254.169.254!",
    win_caption: "Vault sealed! Copy your daily Foundry Rank Summary.",
    lose_caption: "Vault breached. Press Ignite Vault to retry daily seed.",
    breach_caption: "Breach! Payload bypassed the Cedar gate.",
    bg_rgb: [0.05, 0.07, 0.11],
    arch_rgba: [0.10, 0.13, 0.19, 1.0],
    shield_rgba: [0.96, 0.62, 0.04, 1.0],
    speed_mul: 1.00,
    drift_amp: 0.00,
    burst_chance: 1,
    rewind_on_hit: false,
    gate_pulse_hz: 2.0,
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
    penalty_caption: "Penalty: rewound clean commit (-100).",
    wrong_caption: "Wrong action! Check silhouette and K-INV rule.",
    wave2_caption: "Wave 2: Mixed CAS triage active across 3 lanes.",
    veil_caption: "Wave 3: K-INV-04/09 audit-tamper veil! Press X or Dismiss Veil.",
    veil_clear_caption: "Append-only audit log preserved across rewind (K-INV-04).",
    wave4_caption: "Wave 4: Choose a CAS invariant preset to seal the timeline.",
    mutate_caption: "K-INV-04 alert: rogue turn attempts to erase audit entry #42!",
    win_caption: "Timeline sealed! Copy your daily CAS Rank Summary.",
    lose_caption: "Timeline corrupted. Press Ignite Timeline to retry.",
    breach_caption: "Corruption! Unchecked turn bypassed CAS guard.",
    bg_rgb: [0.04, 0.09, 0.12],
    arch_rgba: [0.06, 0.16, 0.21, 1.0],
    shield_rgba: [0.22, 0.74, 0.97, 1.0],
    speed_mul: 0.96,
    drift_amp: 0.14,
    burst_chance: 2,
    rewind_on_hit: true,
    gate_pulse_hz: 1.4,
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
    penalty_caption: "Penalty: crushed pinned S1 KV prefix (-100).",
    wrong_caption: "Wrong action! Check silhouette and S1-S6 stage.",
    wave2_caption: "Wave 2: Mixed S1-S6 compression triage active.",
    veil_caption: "Wave 3: CONTEXT WINDOW OVERFLOW veil! Press X or Dismiss Veil.",
    veil_clear_caption: "Lossless read_cas_span() pointer restored window headroom.",
    wave4_caption: "Wave 4: Choose a compression preset to lock base budget.",
    mutate_caption: "Overflow alert: tool response inflated mid-flight to 48k tok!",
    win_caption: "Prompt compressed! Copy your daily Token Rank Summary.",
    lose_caption: "Context window overflowed. Press Ignite Compressor to retry.",
    breach_caption: "Bloat! Uncompressed dump blew the base token budget.",
    bg_rgb: [0.03, 0.10, 0.09],
    arch_rgba: [0.05, 0.17, 0.15, 1.0],
    shield_rgba: [0.18, 0.83, 0.75, 1.0],
    speed_mul: 1.22,
    drift_amp: 0.08,
    burst_chance: 4,
    rewind_on_hit: false,
    gate_pulse_hz: 3.2,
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
    penalty_caption: "Penalty: blocked valid AirgapLocal session (-100).",
    wrong_caption: "Wrong posture! Check silhouette and Trishula axis.",
    wave2_caption: "Wave 2: Mixed 3-axis Trishula posture triage active.",
    veil_caption: "Wave 3: InsufficientAirgap veil! Press X or Dismiss Veil.",
    veil_clear_caption: "AirgapLocal posture restored across egress axis.",
    wave4_caption: "Wave 4: Choose a Trishula preset to lock the lattice.",
    mutate_caption: "Egress alert: session mutated to DarkFactory x Tier3 relay!",
    win_caption: "Lattice sealed! Copy your daily Trishula Rank Summary.",
    lose_caption: "Lattice breached. Press Ignite Lattice to retry.",
    breach_caption: "Escalation! Unbound session bypassed Trishula gate.",
    bg_rgb: [0.06, 0.05, 0.14],
    arch_rgba: [0.11, 0.09, 0.24, 1.0],
    shield_rgba: [0.65, 0.55, 0.98, 1.0],
    speed_mul: 1.08,
    drift_amp: 0.24,
    burst_chance: 3,
    rewind_on_hit: false,
    gate_pulse_hz: 2.6,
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
    penalty_caption: "Penalty: blocked valid isolated worktree merge (-100).",
    wrong_caption: "Wrong action! Check silhouette and Refinery rule.",
    wave2_caption: "Wave 2: Mixed parallel worktree triage active.",
    veil_caption: "Wave 3: Concurrent lock collision veil! Press X or Dismiss Veil.",
    veil_clear_caption: "Refinery isolated colliding worker inside dedicated worktree.",
    wave4_caption: "Wave 4: Choose a Refinery merge preset to seal the DAG.",
    mutate_caption: "Hook alert: worker attempted --no-gpg-sign on promotion commit!",
    win_caption: "Refinery green! Copy your daily Swarm Rank Summary.",
    lose_caption: "DAG collided. Press Ignite Refinery to retry.",
    breach_caption: "Collision! Unverified commit bypassed Refinery.",
    bg_rgb: [0.08, 0.05, 0.07],
    arch_rgba: [0.17, 0.09, 0.12, 1.0],
    shield_rgba: [0.97, 0.45, 0.09, 1.0],
    speed_mul: 1.15,
    drift_amp: 0.22,
    burst_chance: 3,
    rewind_on_hit: false,
    gate_pulse_hz: 2.6,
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
    penalty_caption: "Penalty: blocked valid offline ASR transcript (-100).",
    wrong_caption: "Wrong action! Check silhouette and Inv 4 rule.",
    wave2_caption: "Wave 2: Mixed voice and MCP triage active.",
    veil_caption: "Wave 3: Prompt-injection veil! Press X or Dismiss Veil.",
    veil_clear_caption: "Tainted MCP reply quarantined before voice readout.",
    wave4_caption: "Wave 4: Choose an Inv 4 voice preset to lock the mic gate.",
    mutate_caption: "Inv 4 alert: transcript mutated into rm -rf confirmation!",
    win_caption: "Audio gate sealed! Copy your daily Voice Rank Summary.",
    lose_caption: "Voice guard spoofed. Press Ignite Guard to retry.",
    breach_caption: "Spoof! Unverified utterance bypassed Inv 4 gate.",
    bg_rgb: [0.06, 0.05, 0.12],
    arch_rgba: [0.12, 0.10, 0.22, 1.0],
    shield_rgba: [0.66, 0.55, 0.98, 1.0],
    speed_mul: 1.08,
    drift_amp: 0.28,
    burst_chance: 2,
    rewind_on_hit: true,
    gate_pulse_hz: 2.2,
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
        if !self.reduced_motion {
            self.shake_timer = 0.14;
        }
        self.trigger_flash(0.18);
        audio.push(if mode == 0 {
            AudioCue::BreachWarn as u8
        } else {
            AudioCue::PenaltyBuzz as u8
        });
        self.caption = [s.breach_caption, s.wrong_caption, s.penalty_caption][mode as usize];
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
            let pb = if self.perfect_hits >= 2 { 250 } else { 150 };
            let perf_bonus = if perfect { pb } else { 0 };
            self.score += p.kind.points() * mult + focus_bonus + perf_bonus;
            self.focus = (self.focus + 25 + if perfect { 10 } else { 0 }).min(100);
            let react_ms = ((BREACH_Z - p.z).max(0.1) * 45.0) as u32;
            self.fastest_ms = self.fastest_ms.min(react_ms.max(80));
            self.caption = p.kind.caption_for(self.kind);
            self.hitstop_timer = 0.04;
            self.ripple = 0.02;
            self.recoil = 1.0;
            self.last_hit_lane = lane;
            self.last_hit_z = p.z;
            self.last_hit_color = color;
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
            }
            if p.boss_hp > 1 {
                self.payloads[idx].boss_hp -= 1;
                if self.payloads[idx].boss_hp == 1 {
                    self.payloads[idx].speed *= 1.25;
                }
                self.payloads[idx].lane = (p.lane + 1) % 3;
                self.payloads[idx].z = (p.z - 6.5).max(SPAWN_Z);
                self.score += 400;
                self.spawn_shards(lane, p.z, color);
                audio.push(AudioCue::ForbidSlam as u8);
            } else if p.boss_hp == 1 {
                self.payloads[idx].active = false;
                self.payloads[idx].boss_hp = 0;
                self.score += 1_000;
                self.wave_cleared_count += 2;
                for bl in 0..3u8 {
                    self.spawn_shards(bl, p.z, color);
                }
                audio.push(AudioCue::WaveClear as u8);
                self.advance_wave_if_ready(audio);
            } else {
                self.payloads[idx].active = false;
                self.wave_cleared_count += 1;
                if self.kind.spec().rewind_on_hit {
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
            audio.push(AudioCue::WaveClear as u8);
            self.wave_flash = 1.0;
            self.ripple = 0.02;
            for wl in 0..3u8 {
                self.spawn_shards(wl, INTERCEPT_Z - 2.0, [1.0, 0.88, 0.25, 1.0]);
            }
            self.trigger_flash(0.14);
            if w == 3 && !self.veil_shown {
                self.veil_shown = true;
                self.veil_active = true;
                self.caption = self.kind.spec().veil_caption;
            } else if w == 4 {
                self.preset_open = true;
                self.caption = self.kind.spec().wave4_caption;
            } else {
                self.caption = self.kind.spec().wave2_caption;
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
            self.score += self.hp * 10;
            self.ripple = 0.02;
            for lane in 0..3u8 {
                self.spawn_shards(lane, INTERCEPT_Z - 3.0, [1.0, 0.88, 0.25, 1.0]);
            }
            self.caption = self.kind.spec().win_caption;
        } else {
            self.caption = self.kind.spec().lose_caption;
        }
    }

    fn spawn_wave_payload(&mut self) {
        if self.wave == 4 && !self.boss_spawned {
            self.boss_spawned = true;
            let speed = 3.4 * self.kind.spec().speed_mul;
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
        let speed = (4.2 + f32::from(self.wave) * 1.15) * self.kind.spec().speed_mul;
        self.payloads
            .push(Payload::new(kind, lane, SPAWN_Z, speed, 0));
        if self.wave >= 2
            && self.payloads.iter().filter(|p| p.active).count() < 4
            && self.rng.next_u32_range(8) < u32::from(self.kind.spec().burst_chance)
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
                self.caption = self.kind.spec().veil_clear_caption;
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
            self.ripple = (self.ripple + dt_s * 1.9) % 1.0;
            if self.ripple < dt_s * 1.9 {
                self.ripple = 0.0;
            }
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
                self.caption = self.kind.spec().mutate_caption;
            }
            if let Some(pr) = preset
                && self.payloads[i].boss_hp == 0
                && pr.matches(self.payloads[i].kind)
                && self.payloads[i].z > INTERCEPT_Z - 4.0
            {
                let lane = self.payloads[i].lane;
                let z = self.payloads[i].z;
                let col = self.payloads[i]
                    .kind
                    .color(self.cvd_safe, self.high_contrast);
                self.payloads[i].active = false;
                self.score += self.payloads[i].kind.points();
                self.wave_cleared_count += 1;
                self.spawn_shards(lane, z, col);
                self.shield_flash[usize::from(lane.min(2))] = 0.85;
                self.recoil = 0.7;
                self.ripple = 0.02;
                self.last_hit_lane = lane;
                self.last_hit_z = z;
                self.last_hit_color = col;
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
            spec.bg_rgb
        };
        out.push(CmdOp::Clear as u8);
        for c in bg {
            push_f32(out, c);
        }

        let t = self.time_s;
        let boss = self.payloads.iter().find(|p| p.active && p.boss_hp > 0);
        let (boss_on, boss_near) = (boss.is_some(), boss.is_some_and(|p| p.z > -10.0));
        let (shx, shy) = if self.reduced_motion {
            (0.0, 0.0)
        } else if self.shake_timer > 0.0 {
            let amp = self.shake_timer / 0.14;
            ((t * 65.0).sin() * 0.16 * amp, (t * 52.0).cos() * 0.10 * amp)
        } else if boss_near {
            ((t * 48.0).sin() * 0.035, (t * 41.0).cos() * 0.025)
        } else {
            (0.0, 0.0)
        };
        let roll = if self.reduced_motion {
            0.0
        } else {
            (LANE_X[usize::from(self.player_lane.min(2))] * 0.30 - self.cam_x) * 0.08
        };
        let (rs, rc) = roll.sin_cos();
        let overdrive = self.streak >= 6;
        let perf_fov = if self.reduced_motion {
            0.0
        } else {
            (self.perfect_timer / 0.45) * 0.04
        };
        let fov = (if overdrive && !self.reduced_motion {
            0.98
        } else {
            0.92
        }) + perf_fov;
        let z_kick = if self.reduced_motion {
            0.0
        } else {
            -self.recoil * 0.35 - if self.focus_timer > 0.0 { 0.45 } else { 0.0 }
                + self.wave_flash * 0.35
        };
        let cam_y = 3.6 + shy
            - if boss_on && !self.reduced_motion {
                0.18
            } else {
                0.0
            };
        let eye = Vec3::new(self.cam_x + shx, cam_y, 7.6 + z_kick);
        let vp = Mat4::perspective(fov, aspect, 0.2, 80.0).combine(Mat4::look_at(
            eye,
            Vec3::new(0.0, 0.8, -12.0),
            Vec3::new(rs, rc, 0.0),
        ));
        out.push(CmdOp::SetCamera as u8);
        for v in vp.0 {
            push_f32(out, v);
        }
        for v in [eye.x, eye.y, eye.z, self.time_s, self.ripple] {
            push_f32(out, v);
        }

        let mode = if self.xray { 1u8 } else { 0u8 };
        let mut draw = |mesh: MeshId, m: Mat4, col: [f32; 4], mat: [f32; 4]| {
            out.push(CmdOp::DrawMesh as u8);
            out.push(mesh as u8);
            out.push(mode);
            for v in m.0 {
                push_f32(out, v);
            }
            for v in col {
                push_f32(out, v);
            }
            for v in mat {
                push_f32(out, v);
            }
            draws += 1;
        };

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
            spec.arch_rgba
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
                + (self.time_s * spec.gate_pulse_hz).sin().abs() * 0.08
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
            (true, _, _) => ([0.29, 0.87, 0.50, 1.0], 0.78),
            (_, true, _) => ([1.0, 0.22, 0.18, 1.0], 0.78),
            (_, _, true) => ([1.0, 0.86, 0.25, 1.0], 0.78),
            _ => (spec.shield_rgba, 0.32 + self.wave_flash * 0.5),
        };
        draw(
            MeshId::GuideRail,
            Mat4::trs([0.0, 4.28, -14.0], [2.4, 1.2, 1.0]),
            sp_col,
            [0.9, 0.15, sp_em, self.flash_timer * 3.0],
        );
        if overdrive || danger {
            let c_col = if danger {
                [0.98, 0.24, 0.20, 1.0]
            } else {
                [1.0, 0.84, 0.24, 1.0]
            };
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
        let hp_col = if danger {
            [0.98, 0.24, 0.20, 1.0]
        } else if hp_f > 0.6 {
            [0.29, 0.87, 0.50, 1.0]
        } else {
            [0.98, 0.75, 0.14, 1.0]
        };
        let foc_col = if self.focus_timer > 0.0 {
            [0.22, 0.74, 0.97, 1.0]
        } else if self.focus >= 50 {
            [1.0, 0.88, 0.25, 1.0]
        } else {
            [0.28, 0.48, 0.68, 1.0]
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
            draw(
                MeshId::DoubleTorus,
                Mat4::trrs([0.0, 3.75, INTERCEPT_Z], t * 2.2, 1.57, [1.35, 1.35, 0.45]),
                [0.29, 0.87, 0.50, 1.0],
                [0.9, 0.14, 0.82, self.flash_timer * 3.0],
            );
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
            let w_pulse = if self.reduced_motion {
                warn * 0.4
            } else {
                warn * (0.45 + 0.45 * (self.time_s * 12.0).sin().abs())
            };
            let col = if sel && lock_perfect {
                [1.0, 0.88, 0.25, 1.0]
            } else if sel {
                spec.shield_rgba
            } else if warn > 0.25 {
                [0.96, 0.28, 0.22, 1.0]
            } else {
                [0.22, 0.30, 0.42, 1.0]
            };
            let z_off = if sel { self.recoil * 0.22 } else { 0.0 };
            let z = INTERCEPT_Z + z_off;
            let sh_y = if breached {
                0.15
            } else if sel {
                1.0
            } else {
                0.28 + warn * 0.42
            };
            draw(
                MeshId::ShieldWall,
                Mat4::trs([lx, 0.0, z], [1.0, sh_y, 1.0]),
                col,
                [
                    0.8,
                    0.25,
                    if sel {
                        if lock_perfect {
                            0.85
                        } else if overdrive {
                            0.58
                        } else {
                            0.35
                        }
                    } else {
                        0.06 + w_pulse * 0.60
                    },
                    flash.max(w_pulse),
                ],
            );
            if sel {
                for b in 0..self.streak.min(4) {
                    let bx = lx + (b as f32 - 1.5) * 0.42;
                    let by = 2.15 + (self.time_s * 3.2 + b as f32).sin() * 0.08;
                    draw(
                        MeshId::HexPrism,
                        Mat4::trs([bx, by, z], [0.18, 0.18, 0.18]),
                        spec.shield_rgba,
                        [0.8, 0.2, 0.65, flash],
                    );
                }
                if self.focus_timer > 0.0 {
                    draw(
                        MeshId::DoubleTorus,
                        Mat4::trrs([lx, 0.9, z], t * 1.4, 0.0, [1.65; 3]),
                        [0.22, 0.74, 0.97, 1.0],
                        [0.85, 0.18, 0.72, 0.0],
                    );
                }
                for sx in [-1.06f32, 1.06] {
                    draw(
                        MeshId::HexPrism,
                        Mat4::trs([lx + sx, 0.72, z], [0.14, 1.35, 0.14]),
                        col,
                        [0.9, 0.18, if lock_perfect { 0.9 } else { 0.45 }, flash],
                    );
                }
            }
            if flash > 0.08 && !self.reduced_motion {
                let rs = 0.85 + (1.0 - flash) * 1.15;
                draw(
                    MeshId::DoubleTorus,
                    Mat4::trrs([lx, 0.85, z], 0.0, 1.57, [rs, rs, rs * 0.35]),
                    col,
                    [0.9, 0.15, flash * 0.9, flash],
                );
            }
            if self.victory {
                draw(
                    MeshId::DoubleTorus,
                    Mat4::trrs([lx, 2.6, INTERCEPT_Z], t * 2.0 + i as f32, 0.0, [0.85; 3]),
                    [1.0, 0.88, 0.25, 1.0],
                    [0.92, 0.14, 0.9, 0.0],
                );
            }
        }
        if self.wave_flash > 0.05 && !self.reduced_motion {
            let wf = self.wave_flash;
            let wz = INTERCEPT_Z - (1.0 - wf) * 26.0;
            let ws = 2.6 + (1.0 - wf) * 1.4;
            draw(
                MeshId::DoubleTorus,
                Mat4::trrs([0.0, 1.85, wz], 0.0, 1.57, [ws, ws, 0.55]),
                [1.0, 0.88, 0.25, 1.0],
                [0.92, 0.14, 0.92 * wf, wf],
            );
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
                (self.time_s * 2.4 + p.z * 0.28).sin() * spec.drift_amp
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
            let in_perf = (INTERCEPT_Z - 2.2..=INTERCEPT_Z + 0.6).contains(&p.z);
            draw(
                MeshId::HexPrism,
                Mat4::trs([x + weave, 0.03, p.z], [sc * 0.92, 0.04, sc * 0.92]),
                if in_perf { [1.0, 0.88, 0.25, 1.0] } else { col },
                [0.75, 0.25, if in_perf { 0.85 } else { 0.35 }, 0.0],
            );
            if Some(idx) == lock_idx {
                let pulse = if self.reduced_motion {
                    0.0
                } else {
                    (self.time_s * 14.0).sin() * 0.08
                };
                let r_sc = (if p.boss_hp > 0 {
                    2.2
                } else if in_perf {
                    1.15
                } else {
                    1.38
                }) + pulse;
                let r_col = if in_perf {
                    [1.0, 0.88, 0.25, 1.0]
                } else {
                    [0.22, 0.74, 0.97, 1.0]
                };
                let lry = self.time_s * if in_perf { 4.2 } else { 1.8 };
                draw(
                    MeshId::DoubleTorus,
                    Mat4::trrs(pt, lry, 0.75, [r_sc; 3]),
                    r_col,
                    [0.9, 0.15, if in_perf { 0.95 } else { 0.55 }, 0.0],
                );
                let slen = ((INTERCEPT_Z - p.z).abs() / 44.0).max(0.02);
                draw(
                    MeshId::GuideRail,
                    Mat4::trs(
                        [x + weave * 0.5, 0.07, (INTERCEPT_Z + p.z) * 0.5],
                        [if in_perf { 1.35 } else { 0.75 }, 0.6, slen],
                    ),
                    r_col,
                    [0.9, 0.12, if in_perf { 0.92 } else { 0.55 }, 0.0],
                );
            }
            if p.mutated && p.boss_hp == 0 {
                draw(
                    MeshId::DoubleTorus,
                    Mat4::trrs(pt, -self.time_s * 5.2, self.time_s * 3.6, [1.12; 3]),
                    [0.98, 0.35, 0.22, 1.0],
                    [0.9, 0.16, 0.85, self.flash_timer * 4.0],
                );
            }
            if p.boss_hp > 0 {
                draw(
                    MeshId::DoubleTorus,
                    Mat4::trrs(pt, -self.time_s * 2.2, 0.0, [1.9; 3]),
                    [0.98, 0.78, 0.22, 1.0],
                    [0.9, 0.15, 0.65, 0.0],
                );
                for bp in 0..p.boss_hp {
                    let bx = (f32::from(bp) - (f32::from(p.boss_hp) - 1.0) * 0.5) * 0.62;
                    draw(
                        MeshId::HexPrism,
                        Mat4::trrs([pt[0] + bx, 2.55 + bob, p.z], t * 3.0, 0.0, [0.24; 3]),
                        [0.98, 0.35, 0.25, 1.0],
                        [0.85, 0.2, 0.75, self.flash_timer * 4.0],
                    );
                }
                draw(
                    MeshId::SpikedOctahedron,
                    Mat4::trrs([pt[0], 3.18 + bob, p.z], -self.time_s * 4.5, 0.0, [0.36; 3]),
                    [1.0, 0.28, 0.22, 1.0],
                    [0.92, 0.14, 0.9, self.flash_timer * 4.0],
                );
                if p.z > -16.0 && !self.reduced_motion {
                    let tlen = ((BREACH_Z - p.z).abs() / 44.0).max(0.02);
                    draw(
                        MeshId::GuideRail,
                        Mat4::trs(
                            [x + weave, 0.95 + bob, (p.z + BREACH_Z) * 0.5],
                            [1.25, 1.1, tlen],
                        ),
                        [1.0, 0.22, 0.18, 1.0],
                        [0.92, 0.12, 0.92, self.flash_timer * 4.0],
                    );
                }
                if p.boss_hp == 1 {
                    draw(
                        MeshId::DoubleTorus,
                        Mat4::trrs(pt, self.time_s * 5.0, 1.57, [2.35; 3]),
                        [1.0, 0.24, 0.18, 1.0],
                        [0.92, 0.12, 0.95, self.flash_timer * 4.0],
                    );
                }
            }
        }
        // Fracture shards.
        for s in &self.shards {
            let rot = Mat4::rotate_y(s.life * 8.0).combine(Mat4::rotate_x(s.life * 6.0));
            draw(
                MeshId::Shard,
                Mat4::translation(s.x, s.y, s.z).combine(rot),
                s.color,
                [0.8, 0.2, 0.5, 0.0],
            );
        }
        if !self.reduced_motion {
            let m_col = if danger {
                [0.98, 0.30, 0.24, 1.0]
            } else if overdrive {
                [1.0, 0.86, 0.28, 1.0]
            } else {
                [0.22, 0.74, 0.97, 1.0]
            };
            for m in 0..6u32 {
                let mf = m as f32;
                let mx =
                    if m % 2 == 0 { -3.15 } else { 3.15 } + (self.time_s * 1.4 + mf).sin() * 0.35;
                let my = 1.45 + (self.time_s * 1.9 + mf * 1.3).cos() * 0.65;
                let mz = -4.0 - ((mf * 4.8 + self.time_s * (2.2 + mf * 0.25)) % 28.0);
                draw(
                    MeshId::Shard,
                    Mat4::trrs([mx, my, mz], self.time_s * 2.5 + mf, 0.0, [0.38; 3]),
                    m_col,
                    [0.85, 0.2, 0.65, 0.0],
                );
            }
        }
        draws
    }

    pub fn hud_json(&self) -> String {
        let date = format_utc_day(self.utc_day);
        let grade = score_grade_for(self.kind, self.score);
        let spec = self.kind.spec();
        let (tag, url, default_rule) = (spec.tag, spec.url, spec.default_rule);
        let rule = self
            .active_preset
            .map(|p| p.snippet_for(self.kind))
            .unwrap_or(default_rule);
        let summary = format!(
            "SHARBH {tag} {date} | {grade} | Score {} | Streak {} | Perfect {} | Fastest {} ms | {url}",
            self.score, self.streak, self.perfect_hits, self.fastest_ms
        );
        let boss_hp = self
            .payloads
            .iter()
            .filter(|p| p.active)
            .map(|p| p.boss_hp)
            .max()
            .unwrap_or(0);
        let focus_on = self.focus_timer > 0.0;
        let overdrive = self.streak >= 6;
        let perfect = self.perfect_timer > 0.0;
        let mult = self.streak.clamp(1, 4);
        format!(
            "{{\"wave\":{},\"hp\":{},\"score\":{},\"focus\":{},\"streak\":{},\"grade\":\"{grade}\",\"veil\":{},\"preset\":{},\"xray\":{},\"focus_on\":{focus_on},\"overdrive\":{overdrive},\"boss_hp\":{boss_hp},\"perfect\":{perfect},\"mult\":{mult},\"perf_hits\":{},\"over\":{},\"won\":{},\"caption\":\"{}\",\"rule_sn\":\"{rule}\",\"summary\":\"{summary}\"}}",
            self.wave,
            self.hp,
            self.score,
            self.focus,
            self.streak,
            self.veil_active,
            self.preset_open,
            self.xray,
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
