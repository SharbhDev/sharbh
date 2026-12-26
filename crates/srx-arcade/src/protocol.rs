//! Shared binary protocol and layout constants for `srx-arcade`.

/// Magic constant (`"SRXA"`) at the start of every command buffer.
pub const ARCADE_MAGIC: u32 = 0x5352_5841;
/// Command-buffer ABI version.
pub const ARCADE_ABI_VERSION: u32 = 1;

/// ABI return code: success.
pub const RC_OK: u32 = 0;
/// ABI return code: unsupported `game_id`.
pub const RC_INVALID_GAME: u32 = 1;
/// ABI return code: engine not initialized.
pub const RC_UNINIT: u32 = 2;
/// ABI return code: output buffer overflow.
pub const RC_OVERFLOW: u32 = 3;

/// Supported game identifier for Title 1 (`CEDAR: BREACH`).
pub const GAME_ID_CEDAR: u32 = 1;
/// Supported game identifier for Title 2 (`UNDO: REWIND`).
pub const GAME_ID_UNDO: u32 = 2;
/// Supported game identifier for Title 3 (`TOKENS: CRUSH`).
pub const GAME_ID_TOKENS: u32 = 3;
/// Supported game identifier for Title 4 (`LATTICE: TRISHULA`).
pub const GAME_ID_LATTICE: u32 = 4;
/// Supported game identifier for Title 5 (`SWARM: REFINERY`).
pub const GAME_ID_SWARM: u32 = 5;
/// Supported game identifier for Title 6 (`VOICE: GUARD`).
pub const GAME_ID_VOICE: u32 = 6;

/// Size of the fixed input buffer exposed by `arcade_input_ptr`.
pub const INPUT_BUF_LEN: usize = 64;
/// Maximum capacity of the command buffer exposed by `arcade_cmd_ptr`.
pub const CMD_BUF_CAP: usize = 256 * 1024;
/// Maximum viewport width or height accepted by `ArcadeEngine`.
pub const MAX_VIEWPORT_DIM: u32 = 16_384;
/// Maximum number of 1-byte audio cue events emitted per frame.
pub const MAX_AUDIO_EVENTS: usize = 16;

/// Header flag: X-Ray wireframe mode is active.
pub const HDR_FLAG_XRAY: u32 = 1 << 0;
/// Header flag: Focus slow-motion is active.
pub const HDR_FLAG_FOCUS: u32 = 1 << 1;
/// Header flag: Run finished (victory or breach).
pub const HDR_FLAG_GAME_OVER: u32 = 1 << 2;
/// Header flag: Reduced motion mode active.
pub const HDR_FLAG_REDUCED_MOTION: u32 = 1 << 3;
/// Header flag: Wave-3 clickjack veil active.
pub const HDR_FLAG_VEIL_ACTIVE: u32 = 1 << 4;
/// Header flag: Wave-4 `.sn` preset selector active.
pub const HDR_FLAG_PRESET_ACTIVE: u32 = 1 << 5;
/// Header flag: Victory (all 4 waves cleared with HP > 0).
pub const HDR_FLAG_VICTORY: u32 = 1 << 6;

/// Input bitmask flags written to byte 0 of the input buffer.
pub const IN_LEFT: u8 = 1 << 0;
pub const IN_RIGHT: u8 = 1 << 1;
pub const IN_FORBID: u8 = 1 << 2;
pub const IN_PERMIT: u8 = 1 << 3;
pub const IN_APPROVAL: u8 = 1 << 4;
pub const IN_FOCUS: u8 = 1 << 5;
pub const IN_XRAY: u8 = 1 << 6;
pub const IN_DISMISS: u8 = 1 << 7;

/// Input option flags written to byte 3 of the input buffer.
pub const OPT_REDUCED_MOTION: u8 = 1 << 0;
pub const OPT_CVD_SAFE: u8 = 1 << 1;
pub const OPT_HIGH_CONTRAST: u8 = 1 << 2;
pub const OPT_RESTART: u8 = 1 << 3;

/// One-byte WebAudio synth cue IDs emitted after [`ArcadeHeader`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCue {
    ForbidSlam = 1,
    PermitLock = 2,
    ApprovalStasis = 3,
    BreachWarn = 4,
    FocusEnter = 5,
    WaveClear = 6,
    PenaltyBuzz = 7,
    PresetApply = 8,
}

/// Draw command opcodes written into the command stream after audio cues.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdOp {
    Clear = 1,
    SetCamera = 2,
    DrawMesh = 3,
    UploadShaders = 4,
    UploadMesh = 5,
}

/// Mesh identifiers shared between Rust geometry builder and WebGL2 VBO uploader.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshId {
    CorridorArch = 0,
    GuideRail = 1,
    HexPrism = 2,
    SpikedOctahedron = 3,
    DoubleTorus = 4,
    ShieldWall = 5,
    Shard = 6,
    FloorGrid = 7,
}

/// Fixed 32-byte header at offset 0 of the WASM command buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ArcadeHeader {
    pub magic: u32,
    pub abi_version: u32,
    pub cmd_bytes: u32,
    pub audio_event_count: u32,
    pub hud_offset: u32,
    pub hud_bytes: u32,
    pub flags: u32,
    pub draw_calls: u32,
}

/// Compile-time and test verification of header size.
pub const HEADER_SIZE: usize = core::mem::size_of::<ArcadeHeader>();

/// Decoded single-frame input snapshot read from linear memory.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InputState {
    pub actions: u8,
    pub lane_click: u8,
    pub preset_choice: u8,
    pub options: u8,
    pub aim_x: f32,
    pub aim_y: f32,
    pub gamepad_buttons: u32,
}

impl Default for InputState {
    fn default() -> Self {
        Self {
            actions: 0,
            lane_click: 255,
            preset_choice: 255,
            options: 0,
            aim_x: 0.0,
            aim_y: 0.0,
            gamepad_buttons: 0,
        }
    }
}

impl InputState {
    pub fn decode(buf: &[u8; INPUT_BUF_LEN]) -> Self {
        let aim_x = f32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let aim_y = f32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let gamepad_buttons = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        Self {
            actions: buf[0],
            lane_click: buf[1],
            preset_choice: buf[2],
            options: buf[3],
            aim_x: if aim_x.is_finite() {
                aim_x.clamp(-1.0, 1.0)
            } else {
                0.0
            },
            aim_y: if aim_y.is_finite() {
                aim_y.clamp(-1.0, 1.0)
            } else {
                0.0
            },
            gamepad_buttons,
        }
    }
}

/// Helper to push little-endian primitives into a bounded byte buffer.
pub fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Helper to push little-endian `f32` into a bounded byte buffer.
pub fn push_f32(out: &mut Vec<u8>, v: f32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_input_state_uses_idle_sentinels() {
        let input = InputState::default();
        assert_eq!(input.actions, 0);
        assert_eq!(input.lane_click, 255);
        assert_eq!(input.preset_choice, 255);
        assert_eq!(input.options, 0);
        assert_eq!(input.aim_x, 0.0);
        assert_eq!(input.aim_y, 0.0);
        assert_eq!(input.gamepad_buttons, 0);
    }

    #[test]
    fn decode_sanitizes_non_finite_and_out_of_range_aim() {
        let mut buf = [0u8; INPUT_BUF_LEN];
        buf[1] = 255;
        buf[2] = 255;
        buf[4..8].copy_from_slice(&f32::NAN.to_le_bytes());
        buf[8..12].copy_from_slice(&5.0f32.to_le_bytes());
        let decoded = InputState::decode(&buf);
        assert_eq!(decoded.lane_click, 255);
        assert_eq!(decoded.preset_choice, 255);
        assert_eq!(decoded.aim_x, 0.0);
        assert_eq!(decoded.aim_y, 1.0);
    }
}
