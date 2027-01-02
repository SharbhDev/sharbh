//! Pure-Rust 3D Neon Flip Relay Matrix (`gid = 51`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, FlipMutator, WorldPack};

const MAX_STAGE: u8 = 4;
const GRID: usize = 5;
const CELLS: usize = GRID * GRID;
const MUT_CD: f32 = 8.0;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

const STAGE_0: &[(usize, usize)] = &[(2, 2), (0, 0), (4, 4)];
const STAGE_1: &[(usize, usize)] = &[(1, 1), (3, 1), (1, 3), (3, 3), (2, 2)];
const STAGE_2: &[(usize, usize)] = &[(0, 2), (4, 2), (2, 0), (2, 4), (1, 1), (3, 3), (2, 2)];
const STAGE_3: &[(usize, usize)] = &[
    (0, 0),
    (4, 0),
    (0, 4),
    (4, 4),
    (1, 2),
    (3, 2),
    (2, 1),
    (2, 3),
    (2, 2),
];

/// Deterministic 3D 5x5 Lights-Out relay matrix toggle puzzle.
pub struct FlipGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    stage: u8,
    score: u32,
    moves: u32,
    par: u32,
    cx: usize,
    cy: usize,
    mask: u32,
    time_s: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    victory: bool,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> FlipGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x919E_0051;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            stage: stage.min(MAX_STAGE - 1),
            score: 0,
            moves: 0,
            par: STAGE_0.len() as u32,
            cx: 2,
            cy: 2,
            mask: 0,
            time_s: 0.0,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            victory: false,
            caption: world.flip_caption_start(),
            sparks: Vec::new(),
            rings: Vec::new(),
        };
        let s = g.stage;
        g.load_stage(s);
        g
    }

    pub fn grid_size(&self) -> usize {
        GRID
    }

    pub fn lit_count(&self) -> u32 {
        self.mask.count_ones()
    }

    pub fn is_lit(&self, x: usize, y: usize) -> bool {
        x < GRID && y < GRID && (self.mask & (1u32 << (y * GRID + x))) != 0
    }

    pub fn moves(&self) -> u32 {
        self.moves
    }

    pub fn par_moves(&self) -> u32 {
        self.par
    }

    pub fn cursor(&self) -> (usize, usize) {
        (self.cx, self.cy)
    }

    pub fn stage(&self) -> u8 {
        self.stage
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    fn toggle_bit(&mut self, x: i32, y: i32) {
        if (0..GRID as i32).contains(&x) && (0..GRID as i32).contains(&y) {
            self.mask ^= 1u32 << ((y as usize) * GRID + (x as usize));
        }
    }

    fn apply_cross(&mut self, x: usize, y: usize) {
        let (ix, iy) = (x as i32, y as i32);
        for (dx, dy) in [(0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)] {
            self.toggle_bit(ix + dx, iy + dy);
        }
    }

    fn stage_pattern(stage: u8) -> &'static [(usize, usize)] {
        match stage {
            0 => STAGE_0,
            1 => STAGE_1,
            2 => STAGE_2,
            _ => STAGE_3,
        }
    }

    fn world_pos(x: usize, y: usize) -> [f32; 3] {
        let half = (GRID - 1) as f32 * 0.5;
        [(x as f32 - half) * 2.2, 0.0, (y as f32 - half) * 2.2]
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.mask = 0;
        let pat = Self::stage_pattern(self.stage);
        for &(x, y) in pat {
            self.apply_cross(x, y);
        }
        self.par = pat.len() as u32;
        self.moves = 0;
        (self.cx, self.cy) = (2, 2);
        self.mut_t = 0.0;
    }

    fn move_cursor(&mut self, dx: i32, dy: i32, audio: &mut Vec<u8>) {
        let nx = (self.cx as i32 + dx).clamp(0, GRID as i32 - 1) as usize;
        let ny = (self.cy as i32 + dy).clamp(0, GRID as i32 - 1) as usize;
        if (nx, ny) != (self.cx, self.cy) {
            (self.cx, self.cy) = (nx, ny);
            self.push_audio(audio, AudioCue::Step);
        }
    }

    fn trigger_flip(&mut self, audio: &mut Vec<u8>) {
        self.apply_cross(self.cx, self.cy);
        self.moves += 1;
        self.score += 10;
        let p = Self::world_pos(self.cx, self.cy);
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            [p[0], 0.5, p[2]],
            [0.24, 0.94, 1.0],
            8,
        );
        self.push_audio(audio, AudioCue::LaneShift);
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        (self.mut_cd, self.mut_t) = (MUT_CD, 3.0);
        let (ix, iy) = (self.cx as i32, self.cy as i32);
        match self.world.flip_mutator() {
            FlipMutator::CedarLock => {
                self.toggle_bit(ix, iy);
                self.caption = "Cedar Lock toggled the single focused relay!";
            }
            FlipMutator::SlagDiag => {
                for (dx, dy) in [(0, 0), (-1, -1), (1, -1), (-1, 1), (1, 1)] {
                    self.toggle_bit(ix + dx, iy + dy);
                }
                self.caption = "Slag Diag flipped the diagonal relay cross!";
            }
            FlipMutator::PrismRow => {
                for x in 0..GRID as i32 {
                    self.toggle_bit(x, iy);
                }
                self.caption = "Prism Row inverted the full horizontal bank!";
            }
        }
        let p = Self::world_pos(self.cx, self.cy);
        push_ring(
            &mut self.rings,
            [p[0], 0.35, p[2]],
            [0.22, 0.94, 1.0],
            MAX_RINGS,
            self.reduced_motion,
        );
        self.score += 75;
        self.push_audio(audio, AudioCue::StageClear);
    }
}

impl<W: WorldPack> FlagshipGame for FlipGame<W> {
    fn tick(&mut self, dt: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt = dt.clamp(0.0, 0.05);
        self.time_s += dt;
        step_sparks(&mut self.sparks, dt, 0.0);
        step_rings(&mut self.rings, dt, 0.6);
        let fresh = input.actions & !self.prev_actions;
        self.prev_actions = input.actions;
        if (input.options & OPT_RESTART) != 0 {
            (self.score, self.mut_cd, self.victory) = (0, 0.0, false);
            return self.load_stage(0);
        }
        if (fresh & IN_STAGE_NEXT) != 0 && self.stage + 1 < MAX_STAGE {
            return self.load_stage(self.stage + 1);
        }
        if self.victory {
            return;
        }
        (self.mut_cd, self.mut_t) = ((self.mut_cd - dt).max(0.0), (self.mut_t - dt).max(0.0));
        if (fresh & IN_LEFT) != 0 {
            self.move_cursor(-1, 0, audio);
        } else if (fresh & IN_RIGHT) != 0 {
            self.move_cursor(1, 0, audio);
        } else if (fresh & IN_JUMP) != 0 {
            self.move_cursor(0, -1, audio);
        } else if (fresh & IN_ROLL) != 0 {
            self.move_cursor(0, 1, audio);
        }
        if (fresh & IN_SWAP) != 0 {
            self.trigger_flip(audio);
        }
        if (fresh & IN_BOARD) != 0 && self.mut_cd <= 0.0 {
            self.trigger_mutator(audio);
        }
        if self.mask == 0 {
            let par_bonus = self.par.saturating_sub(self.moves) * 50;
            self.score += 500 + par_bonus;
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                let next = self.stage + 1;
                self.load_stage(next);
                self.caption = "Relay matrix dark! Advancing sector.";
            } else {
                self.victory = true;
                self.caption = "All 4 relay matrices dark! Parity achieved.";
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, 14.5, 9.5], [0.0, 0.0, 0.0], 0.56);
        frame.set_env(
            [0.012, 0.016, 0.036],
            0.01,
            [0.86, 0.94, 1.0],
            o.primary,
            0.14,
        );
        frame.mat_trs(
            MeshId::Slab,
            [0.0, -0.18, 0.0],
            [11.8, 0.36, 11.8],
            [0.06, 0.09, 0.16],
            0.12,
            MAT_CHROME,
        );
        let pulse = 0.5 + 0.5 * (self.time_s * 5.0).sin();
        for y in 0..GRID {
            for x in 0..GRID {
                let p = Self::world_pos(x, y);
                let lit = (self.mask & (1u32 << (y * GRID + x))) != 0;
                let (h, col, em, mat) = if lit {
                    (0.56, o.primary, 0.95 + 0.25 * pulse, MAT_ENERGY)
                } else {
                    (0.24, [0.09, 0.13, 0.22], 0.12, MAT_LACQUER)
                };
                frame.mat_trs(
                    MeshId::BevelCube,
                    [p[0], h * 0.5, p[2]],
                    [1.76, h, 1.76],
                    col,
                    em,
                    mat,
                );
            }
        }
        let cp = Self::world_pos(self.cx, self.cy);
        frame.mat_trs(
            MeshId::Ring,
            [cp[0], 0.72 + 0.06 * pulse, cp[2]],
            [1.15, 0.16, 1.15],
            o.iso,
            1.35,
            MAT_ENERGY,
        );
        frame.emit_rings(&self.rings, 0.22, 0.22, 1.35);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let ex = format!(
            "Sector {}/{MAX_STAGE} | Moves {}/{}",
            self.stage + 1,
            self.moves,
            self.par
        );
        HudSnapshot::make(
            self.world.flip_title(),
            self.utc_day,
            i64::from(self.score),
            ("Lit", i64::from(self.lit_count())),
            ("Par", i64::from(self.par)),
            self.caption,
            [false, self.victory, self.mutator_active(), false],
            ex,
        )
    }

    fn header_flags(&self) -> u32 {
        pack_header_flags(
            true,
            false,
            self.victory,
            self.reduced_motion,
            self.mutator_active(),
            false,
        )
    }
}

#[allow(dead_code)]
const _CELLS_FIT_IN_U32: () = assert!(CELLS <= 32);
