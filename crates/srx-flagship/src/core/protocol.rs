//! Shared C-ABI protocol constants, headers, input layout, and opcodes.

pub const FLAGSHIP_MAGIC: u32 = 0x5346_4C32; // "SFL2"
pub const FLAGSHIP_ABI_VERSION: u32 = 1;
pub const HEADER_SIZE: usize = 32;

pub const GAME_ID_METRO: u32 = 1;
pub const GAME_ID_VAULT: u32 = 2;
pub const GAME_ID_BREAKER: u32 = 3;
pub const GAME_ID_TOWER: u32 = 4;
pub const GAME_ID_PINBALL: u32 = 5;

pub const CMD_INIT_CAP: usize = 1_048_576; // 1 MiB init buffer
pub const CMD_FRAME_CAP: usize = 262_144; // 256 KiB per-frame buffer
pub const MAX_AUDIO_EVENTS: usize = 32;

pub const RC_OK: u32 = 0;
pub const RC_UNINIT: u32 = 0xFFFF_0001;
pub const RC_INVALID_GAME: u32 = 0xFFFF_0002;
pub const RC_OVERFLOW: u32 = 0xFFFF_0003;

// Input action bitmask.
pub const IN_LEFT: u32 = 1 << 0;
pub const IN_RIGHT: u32 = 1 << 1;
pub const IN_JUMP: u32 = 1 << 2;
pub const IN_ROLL: u32 = 1 << 3;
pub const IN_BOARD: u32 = 1 << 4;
pub const IN_SWAP: u32 = 1 << 5;
pub const IN_STAGE_NEXT: u32 = 1 << 6;

// Option flags.
pub const OPT_CVD_SAFE: u32 = 1 << 0;
pub const OPT_HIGH_CONTRAST: u32 = 1 << 1;
pub const OPT_REDUCED_MOTION: u32 = 1 << 2;
pub const OPT_RESTART: u32 = 1 << 3;

// Header status flags.
pub const HDR_FLAG_GAME_OVER: u32 = 1 << 0;
pub const HDR_FLAG_VICTORY: u32 = 1 << 1;
pub const HDR_FLAG_REDUCED_MOTION: u32 = 1 << 2;
pub const HDR_FLAG_IS_MATCH3: u32 = 1 << 3;
pub const HDR_FLAG_BOARD_ACTIVE: u32 = 1 << 4;
pub const HDR_FLAG_MAGNET_ACTIVE: u32 = 1 << 5;

/// Wire header written at byte 0 of every rendered command buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FlagshipHeader {
    pub magic: u32,
    pub abi_version: u32,
    pub cmd_bytes: u32,
    pub audio_event_count: u32,
    pub hud_offset: u32,
    pub hud_bytes: u32,
    pub flags: u32,
    pub draw_calls: u32,
}

/// Fixed 64-byte input mailbox written by `boot.js` each frame.
#[derive(Debug, Clone, Copy)]
pub struct InputState {
    pub actions: u32,
    pub options: u32,
    pub ptr_x: f32,
    pub ptr_y: f32,
    pub from_row: u8,
    pub from_col: u8,
    pub to_row: u8,
    pub to_col: u8,
    pub stage_idx: u8,
    pub sel_row: u8,
    pub sel_col: u8,
}

impl Default for InputState {
    fn default() -> Self {
        Self {
            actions: 0,
            options: 0,
            ptr_x: 0.0,
            ptr_y: 0.0,
            from_row: 0,
            from_col: 0,
            to_row: 0,
            to_col: 0,
            stage_idx: 0,
            sel_row: 255,
            sel_col: 255,
        }
    }
}

impl InputState {
    /// Decode safely from the 64-byte WASM input mailbox, clamping non-finite floats.
    pub fn decode(bytes: &[u8; 64]) -> Self {
        let read_u32 =
            |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let read_f32 = |o: usize| {
            let v = f32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
            if v.is_finite() {
                v.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        };
        Self {
            actions: read_u32(0),
            options: read_u32(4),
            ptr_x: read_f32(8),
            ptr_y: read_f32(12),
            from_row: bytes[16],
            from_col: bytes[17],
            to_row: bytes[18],
            to_col: bytes[19],
            stage_idx: bytes[20],
            sel_row: bytes[21],
            sel_col: bytes[22],
        }
    }
}

/// Procedural mesh identifiers uploaded once during startup.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshId {
    Slab = 0,
    Rail = 1,
    TrainCar = 2,
    Ramp = 3,
    LowBarrier = 4,
    HighBarrier = 5,
    BevelCube = 6,
    CapsuleLimb = 7,
    Hoverboard = 8,
    Orb = 9,
    OctaGem = 10,
    HexPrismGem = 11,
    CutDiamond = 12,
    PrismTeardrop = 13,
    StarFacet = 14,
    BoardFrame = 15,
}

pub const MESH_COUNT: usize = 16;

/// Multi-pass WebGL2 command opcodes read by `boot.js`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdOp {
    UploadShaders = 1,
    BakeTextures = 2,
    UploadMesh = 3,
    BeginShadow = 4,
    BeginPbr = 5,
    DrawInstanced = 6,
    BeginRefract = 7,
    DrawRefract = 8,
    EndComposite = 9,
}

/// Zero-asset WebAudio synthesis cue IDs.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCue {
    Step = 1,
    LaneShift = 2,
    Jump = 3,
    Roll = 4,
    Pickup = 5,
    BoardOn = 6,
    Stumble = 7,
    Crash = 8,
    GemSwap = 9,
    GemReject = 10,
    GemMatch = 11,
    Cascade = 12,
    SpecialBlast = 13,
    StageClear = 14,
}

#[inline]
pub fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn push_f32(out: &mut Vec<u8>, v: f32) {
    let safe = if v.is_finite() { v } else { 0.0 };
    out.extend_from_slice(&safe.to_le_bytes());
}

#[inline]
pub fn push_mat4(out: &mut Vec<u8>, m: &[f32; 16]) {
    for &v in m {
        push_f32(out, v);
    }
}
