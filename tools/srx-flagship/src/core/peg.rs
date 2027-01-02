//! Pure-Rust 3D Neon Peg Solitaire (`gid = 55`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, PegMutator, WorldPack};

const MAX_STAGE: u8 = 2;
const GRID: usize = 5;
const BOARD_MASK: u32 = (1u32 << (GRID * GRID)) - 1;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

struct StageDef {
    pegs: &'static [(usize, usize)],
    cursor: (usize, usize),
    par: u32,
}

const STAGES: [StageDef; MAX_STAGE as usize] = [
    StageDef {
        pegs: &[(0, 2), (1, 0), (2, 1), (3, 1)],
        cursor: (3, 1),
        par: 3,
    },
    StageDef {
        pegs: &[(0, 3), (0, 4), (1, 0), (2, 1), (3, 2), (1, 3), (2, 3)],
        cursor: (0, 4),
        par: 6,
    },
];

const DIRS: [(i32, i32); 4] = [(1, 0), (-1, 0), (0, 1), (0, -1)];

/// Zero-alloc 5x5 bitmask Peg Solitaire puzzle state.
pub struct PegGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    board: u32,
    selected: Option<(usize, usize)>,
    cx: usize,
    cy: usize,
    stage: u8,
    moves: u32,
    par: u32,
    score: u32,
    mutator_used: bool,
    mut_t: f32,
    time_s: f32,
    won: bool,
    prev_act: u32,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> PegGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x919E_0055;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            board: 0,
            selected: None,
            cx: 0,
            cy: 0,
            stage: stage.min(MAX_STAGE - 1),
            moves: 0,
            par: STAGES[0].par,
            score: 0,
            mutator_used: false,
            mut_t: 0.0,
            time_s: 0.0,
            won: false,
            prev_act: 0,
            caption: world.peg_caption_start(),
            sparks: Vec::new(),
            rings: Vec::new(),
        };
        let s = g.stage;
        g.load_stage(s);
        g
    }

    pub fn stage(&self) -> u8 {
        self.stage
    }

    pub fn board(&self) -> u32 {
        self.board
    }

    pub fn peg_count(&self) -> u32 {
        (self.board & BOARD_MASK).count_ones()
    }

    pub fn selected(&self) -> Option<(usize, usize)> {
        self.selected
    }

    pub fn cursor(&self) -> (usize, usize) {
        (self.cx, self.cy)
    }

    pub fn moves(&self) -> u32 {
        self.moves
    }

    pub fn par_moves(&self) -> u32 {
        self.par
    }

    pub fn score(&self) -> u32 {
        self.score
    }

    pub fn mutator_used(&self) -> bool {
        self.mutator_used
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    pub fn won(&self) -> bool {
        self.won
    }

    #[inline]
    fn bit(x: usize, y: usize) -> u32 {
        1u32 << (y * GRID + x)
    }

    #[inline]
    fn has_peg(board: u32, x: usize, y: usize) -> bool {
        x < GRID && y < GRID && (board & Self::bit(x, y)) != 0
    }

    fn world_pos(x: usize, y: usize) -> [f32; 3] {
        let half = (GRID as f32 - 1.0) * 0.5;
        [(x as f32 - half) * 2.1, 0.0, (y as f32 - half) * 2.1]
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        let s = stage.min(MAX_STAGE - 1);
        let def = &STAGES[s as usize];
        self.stage = s;
        self.par = def.par;
        self.board = 0;
        for &(x, y) in def.pegs {
            self.board |= Self::bit(x, y);
        }
        self.selected = None;
        self.cx = def.cursor.0;
        self.cy = def.cursor.1;
        self.moves = 0;
        self.mutator_used = false;
        self.mut_t = 0.0;
        self.caption = self.world.peg_caption_start();
    }

    fn is_valid_jump(&self, src: (usize, usize), dst: (usize, usize)) -> bool {
        if src.0 >= GRID || src.1 >= GRID || dst.0 >= GRID || dst.1 >= GRID {
            return false;
        }
        let orth = (src.0.abs_diff(dst.0) == 2 && src.1 == dst.1)
            || (src.0 == dst.0 && src.1.abs_diff(dst.1) == 2);
        if !orth {
            return false;
        }
        let mid = ((src.0 + dst.0) / 2, (src.1 + dst.1) / 2);
        Self::has_peg(self.board, src.0, src.1)
            && Self::has_peg(self.board, mid.0, mid.1)
            && !Self::has_peg(self.board, dst.0, dst.1)
    }

    fn apply_jump(&mut self, src: (usize, usize), dst: (usize, usize)) -> bool {
        if !self.is_valid_jump(src, dst) {
            return false;
        }
        let mid = ((src.0 + dst.0) / 2, (src.1 + dst.1) / 2);
        self.board &= !Self::bit(src.0, src.1);
        self.board &= !Self::bit(mid.0, mid.1);
        self.board |= Self::bit(dst.0, dst.1);
        self.moves = self.moves.saturating_add(1);
        self.score = self.score.saturating_add(40);
        let p = Self::world_pos(dst.0, dst.1);
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            8,
            [0.24, 0.96, 0.88],
            [p[0], 0.72, p[2]],
            MAX_SPARKS,
        );
        true
    }

    fn first_legal_jump(
        &self,
        prefer: Option<(usize, usize)>,
    ) -> Option<((usize, usize), (usize, usize))> {
        if let Some((sx, sy)) = prefer {
            for (dx, dy) in DIRS {
                let nx = sx as i32 + dx * 2;
                let ny = sy as i32 + dy * 2;
                if (0..GRID as i32).contains(&nx) && (0..GRID as i32).contains(&ny) {
                    let dst = (nx as usize, ny as usize);
                    if self.is_valid_jump((sx, sy), dst) {
                        return Some(((sx, sy), dst));
                    }
                }
            }
        }
        for sy in 0..GRID {
            for sx in 0..GRID {
                for (dx, dy) in DIRS {
                    let nx = sx as i32 + dx * 2;
                    let ny = sy as i32 + dy * 2;
                    if (0..GRID as i32).contains(&nx) && (0..GRID as i32).contains(&ny) {
                        let dst = (nx as usize, ny as usize);
                        if self.is_valid_jump((sx, sy), dst) {
                            return Some(((sx, sy), dst));
                        }
                    }
                }
            }
        }
        None
    }

    fn handle_action(&mut self, audio: &mut Vec<u8>) {
        let cur = (self.cx, self.cy);
        if let Some(src) = self.selected {
            if cur == src {
                self.selected = None;
                self.caption = "Peg deselected.";
                self.push_audio(audio, AudioCue::LaneShift);
            } else if self.apply_jump(src, cur) {
                self.selected = None;
                self.caption = "Peg jumped and captured.";
                self.push_audio(audio, AudioCue::GemSwap);
            } else if Self::has_peg(self.board, cur.0, cur.1) {
                self.selected = Some(cur);
                self.caption = "Selected peg. Choose jump landing cell.";
                self.push_audio(audio, AudioCue::LaneShift);
            } else {
                self.caption = "Jump two cells over one peg.";
                self.push_audio(audio, AudioCue::GemReject);
            }
        } else if Self::has_peg(self.board, cur.0, cur.1) {
            self.selected = Some(cur);
            self.caption = "Selected peg. Choose jump landing cell.";
            self.push_audio(audio, AudioCue::LaneShift);
        } else {
            self.caption = "No peg on selected cell.";
        }
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        self.selected = None;
        self.mutator_used = true;
        self.mut_t = 3.0;
        match self.world.peg_mutator() {
            PegMutator::CedarJump => {
                if let Some((src, dst)) = self.first_legal_jump(None) {
                    let _ = self.apply_jump(src, dst);
                }
                self.caption = "Cedar Jump executed one legal capture.";
            }
            PegMutator::SlagClear => {
                if let Some((src, dst)) = self.first_legal_jump(Some((self.cx, self.cy))) {
                    let _ = self.apply_jump(src, dst);
                }
                self.caption = "Slag Clear jumped from focus or board.";
            }
            PegMutator::PrismPair => {
                for _ in 0..2 {
                    if self.peg_count() <= 1 {
                        break;
                    }
                    if let Some((src, dst)) = self.first_legal_jump(None) {
                        let _ = self.apply_jump(src, dst);
                    } else {
                        break;
                    }
                }
                self.caption = "Prism Pair executed up to two captures.";
            }
        }
        let p = Self::world_pos(self.cx, self.cy);
        push_ring(
            &mut self.rings,
            [p[0], 0.55, p[2]],
            [0.24, 0.96, 0.84],
            MAX_RINGS,
            self.reduced_motion,
        );
        self.score = self.score.saturating_add(100);
        self.push_audio(audio, AudioCue::StageClear);
    }

    fn check_clear(&mut self, audio: &mut Vec<u8>) {
        if self.peg_count() == 1 {
            let bonus = self.par.saturating_sub(self.moves).saturating_mul(50);
            self.score = self.score.saturating_add(300 + bonus);
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                let next = self.stage + 1;
                self.load_stage(next);
                self.caption = "Board cleared! Advancing to seven pegs.";
            } else {
                self.won = true;
                self.caption = "Both peg boards cleared to one peg.";
            }
        }
    }
}

impl<W: WorldPack> FlagshipGame for PegGame<W> {
    fn tick(&mut self, dt: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt = dt.clamp(0.0, 0.05);
        self.time_s += dt;
        step_sparks(&mut self.sparks, dt, 0.0);
        step_rings(&mut self.rings, dt, 0.6);
        let fresh = input.actions & !self.prev_act;
        self.prev_act = input.actions;
        if (input.options & OPT_RESTART) != 0 {
            self.score = 0;
            self.won = false;
            return self.load_stage(0);
        }
        if (fresh & IN_STAGE_NEXT) != 0 && self.stage + 1 < MAX_STAGE {
            return self.load_stage(self.stage + 1);
        }
        if self.won {
            return;
        }
        self.mut_t = (self.mut_t - dt).max(0.0);
        if (fresh & IN_LEFT) != 0 && self.cx > 0 {
            self.cx -= 1;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_RIGHT) != 0 && self.cx + 1 < GRID {
            self.cx += 1;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_JUMP) != 0 && self.cy > 0 {
            self.cy -= 1;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_ROLL) != 0 && self.cy + 1 < GRID {
            self.cy += 1;
            self.push_audio(audio, AudioCue::LaneShift);
        }
        if (fresh & IN_SWAP) != 0 {
            self.handle_action(audio);
        }
        if (fresh & IN_BOARD) != 0 && !self.mutator_used {
            self.trigger_mutator(audio);
        }
        self.check_clear(audio);
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        let pulse = 0.5 + 0.5 * (self.time_s * 5.0).sin();
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, 14.5, 9.8], [0.0, 0.0, 0.0], 0.56);
        frame.set_env(
            [0.012, 0.016, 0.036],
            0.01,
            [0.86, 0.94, 1.0],
            o.primary,
            0.14,
        );
        frame.mat_trs(
            MeshId::Slab,
            [0.0, -0.22, 0.0],
            [11.6, 0.36, 11.6],
            [0.06, 0.09, 0.16],
            0.12,
            MAT_CHROME,
        );
        for y in 0..GRID {
            for x in 0..GRID {
                let p = Self::world_pos(x, y);
                let is_center = x == 2 && y == 2;
                frame.mat_trs(
                    MeshId::Slab,
                    [p[0], 0.04, p[2]],
                    [1.76, 0.08, 1.76],
                    if is_center {
                        [0.14, 0.32, 0.28]
                    } else {
                        [0.09, 0.13, 0.22]
                    },
                    if is_center { 0.35 } else { 0.12 },
                    MAT_LACQUER,
                );
                if Self::has_peg(self.board, x, y) {
                    let is_sel = self.selected == Some((x, y));
                    let py = if is_sel { 0.98 + 0.12 * pulse } else { 0.58 };
                    frame.mat_trs(
                        MeshId::Orb,
                        [p[0], py, p[2]],
                        if is_sel {
                            [0.62, 0.62, 0.62]
                        } else {
                            [0.52, 0.52, 0.52]
                        },
                        if is_sel { [0.98, 0.86, 0.28] } else { o.iso },
                        if is_sel { 1.3 } else { 1.0 },
                        MAT_ENERGY,
                    );
                }
            }
        }
        let cp = Self::world_pos(self.cx, self.cy);
        frame.mat_trs(
            MeshId::Ring,
            [cp[0], 0.86 + 0.05 * pulse, cp[2]],
            [1.06, 0.16, 1.06],
            [0.98, 0.98, 1.0],
            1.35,
            MAT_ENERGY,
        );
        frame.emit_rings(&self.rings, 0.22, 0.22, 1.35);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let ex = format!(
            "Board {}/{MAX_STAGE} | Moves {}/{}",
            self.stage + 1,
            self.moves,
            self.par
        );
        HudSnapshot::make(
            self.world.peg_title(),
            self.utc_day,
            i64::from(self.score),
            ("Pegs", i64::from(self.peg_count())),
            ("Moves", i64::from(self.moves)),
            self.caption,
            [false, self.won, self.mutator_active(), false],
            ex,
        )
    }

    fn header_flags(&self) -> u32 {
        pack_header_flags(
            true,
            false,
            self.won,
            self.reduced_motion,
            self.mutator_active(),
            false,
        )
    }
}
