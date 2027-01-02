//! Pure-Rust 3D Neon Pair Memory Match Matrix (`gid = 56`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, PairMutator, WorldPack};

const MAX_STAGE: u8 = 2;
const COLS: usize = 4;
const MAX_TILES: usize = 16;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

struct StageDef {
    rows: usize,
    par: u32,
}

const STAGES: [StageDef; MAX_STAGE as usize] =
    [StageDef { rows: 3, par: 9 }, StageDef { rows: 4, par: 12 }];

const SYM_COLORS: [[f32; 3]; 8] = [
    [0.22, 0.96, 0.72],
    [0.24, 0.80, 0.98],
    [0.98, 0.62, 0.24],
    [0.92, 0.36, 0.88],
    [0.98, 0.90, 0.26],
    [0.98, 0.34, 0.42],
    [0.52, 0.98, 0.36],
    [0.58, 0.52, 0.98],
];

/// Fixed zero-allocation state for the 3D Memory Pair-Match puzzle.
pub struct PairGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    symbols: [u8; MAX_TILES],
    matched: u16,
    rows: usize,
    first: Option<usize>,
    second: Option<usize>,
    cx: usize,
    cy: usize,
    stage: u8,
    moves: u32,
    par: u32,
    score: u32,
    mutator_used: bool,
    mut_t: f32,
    peek_t: f32,
    reveal_t: f32,
    time_s: f32,
    won: bool,
    prev_act: u32,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> PairGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x919E_0056;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            symbols: [0; MAX_TILES],
            matched: 0,
            rows: STAGES[0].rows,
            first: None,
            second: None,
            cx: 0,
            cy: 0,
            stage: stage.min(MAX_STAGE - 1),
            moves: 0,
            par: STAGES[0].par,
            score: 0,
            mutator_used: false,
            mut_t: 0.0,
            peek_t: 0.0,
            reveal_t: 0.0,
            time_s: 0.0,
            won: false,
            prev_act: 0,
            caption: world.pair_caption_start(),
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

    pub fn total_tiles(&self) -> usize {
        COLS * self.rows
    }

    pub fn total_pairs(&self) -> u32 {
        (self.total_tiles() / 2) as u32
    }

    pub fn matched_mask(&self) -> u16 {
        self.matched
    }

    pub fn matched_pairs(&self) -> u32 {
        let n = self.total_tiles();
        let mask = if n >= 16 { u16::MAX } else { (1u16 << n) - 1 };
        (self.matched & mask).count_ones() / 2
    }

    pub fn symbol_at(&self, idx: usize) -> Option<u8> {
        if idx < self.total_tiles() {
            Some(self.symbols[idx])
        } else {
            None
        }
    }

    pub fn cursor(&self) -> (usize, usize) {
        (self.cx, self.cy)
    }

    pub fn first_flip(&self) -> Option<usize> {
        self.first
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

    pub fn reveal_active(&self) -> bool {
        self.reveal_t > 0.0
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    pub fn won(&self) -> bool {
        self.won
    }

    fn world_pos(&self, x: usize, y: usize) -> [f32; 3] {
        let hx = (COLS as f32 - 1.0) * 0.5;
        let hy = (self.rows as f32 - 1.0) * 0.5;
        [(x as f32 - hx) * 2.6, 0.0, (y as f32 - hy) * 2.6]
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        let s = stage.min(MAX_STAGE - 1);
        let def = &STAGES[s as usize];
        let seed = u64::from(self.utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(s) << 32)
            ^ 0x919E_0056;
        self.rng = SplitMix64::new(seed.max(1));
        self.stage = s;
        self.rows = def.rows;
        self.par = def.par;
        self.matched = 0;
        self.symbols = [0; MAX_TILES];
        let count = self.total_tiles();
        for (i, slot) in self.symbols.iter_mut().enumerate().take(count) {
            *slot = (i / 2) as u8;
        }
        for i in (1..count).rev() {
            let j = self.rng.draw_index(i + 1);
            self.symbols.swap(i, j);
        }
        self.first = None;
        self.second = None;
        self.cx = 0;
        self.cy = 0;
        self.moves = 0;
        self.mutator_used = false;
        self.mut_t = 0.0;
        self.peek_t = 0.0;
        self.reveal_t = 0.0;
        self.caption = self.world.pair_caption_start();
    }

    fn is_matched(&self, idx: usize) -> bool {
        (self.matched & (1u16 << idx)) != 0
    }

    fn mark_pair(&mut self, a: usize, b: usize) {
        self.matched |= (1u16 << a) | (1u16 << b);
        self.score = self.score.saturating_add(80);
        let p = self.world_pos(b % COLS, b / COLS);
        let col = SYM_COLORS[usize::from(self.symbols[b]) % SYM_COLORS.len()];
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            8,
            col,
            [p[0], 0.72, p[2]],
            MAX_SPARKS,
        );
    }

    fn find_unmatched_pair(&self, prefer: Option<usize>) -> Option<(usize, usize)> {
        let count = self.total_tiles();
        if let Some(a) = prefer
            && a < count
            && !self.is_matched(a)
            && let Some(b) = (0..count)
                .find(|&i| i != a && !self.is_matched(i) && self.symbols[i] == self.symbols[a])
        {
            return Some((a, b));
        }
        for a in 0..count {
            if self.is_matched(a) {
                continue;
            }
            if let Some(b) = ((a + 1)..count)
                .find(|&i| !self.is_matched(i) && self.symbols[i] == self.symbols[a])
            {
                return Some((a, b));
            }
        }
        None
    }

    fn handle_flip(&mut self, audio: &mut Vec<u8>) {
        if self.second.is_some() {
            self.first = None;
            self.second = None;
            self.peek_t = 0.0;
        }
        let idx = self.cy * COLS + self.cx;
        if self.is_matched(idx) || self.first == Some(idx) {
            self.caption = "Select a hidden tile.";
            return;
        }
        if let Some(a) = self.first {
            self.moves = self.moves.saturating_add(1);
            if self.symbols[a] == self.symbols[idx] {
                self.first = None;
                self.mark_pair(a, idx);
                self.caption = "Pair matched and locked.";
                self.push_audio(audio, AudioCue::GemSwap);
            } else {
                self.second = Some(idx);
                self.peek_t = 0.75;
                self.caption = "Mismatch. Memorize both symbols.";
                self.push_audio(audio, AudioCue::GemReject);
            }
        } else {
            self.first = Some(idx);
            self.caption = "First tile flipped. Choose its match.";
            self.push_audio(audio, AudioCue::LaneShift);
        }
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        self.first = None;
        self.second = None;
        self.peek_t = 0.0;
        self.mutator_used = true;
        self.mut_t = 3.0;
        match self.world.pair_mutator() {
            PairMutator::CedarScan => {
                let cur = self.cy * COLS + self.cx;
                if let Some((a, b)) = self.find_unmatched_pair(Some(cur)) {
                    self.mark_pair(a, b);
                }
                self.caption = "Cedar Scan locked one matching pair.";
            }
            PairMutator::SlagMatch => {
                if let Some((a, b)) = self.find_unmatched_pair(None) {
                    self.mark_pair(a, b);
                }
                self.caption = "Slag Match locked the first unmatched pair.";
            }
            PairMutator::PrismReveal => {
                if let Some((a, b)) = self.find_unmatched_pair(None) {
                    self.mark_pair(a, b);
                }
                self.reveal_t = 2.5;
                self.caption = "Prism Reveal matched one pair and flashed board.";
            }
        }
        let p = self.world_pos(self.cx, self.cy);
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
        if self.matched_pairs() == self.total_pairs() {
            let bonus = self.par.saturating_sub(self.moves).saturating_mul(50);
            self.score = self.score.saturating_add(300 + bonus);
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                let next = self.stage + 1;
                self.load_stage(next);
                self.caption = "Matrix cleared! Advancing to 4x4 grid.";
            } else {
                self.won = true;
                self.caption = "Both memory matrices matched completely.";
            }
        }
    }
}

impl<W: WorldPack> FlagshipGame for PairGame<W> {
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
        self.reveal_t = (self.reveal_t - dt).max(0.0);
        if self.peek_t > 0.0 {
            self.peek_t = (self.peek_t - dt).max(0.0);
            if self.peek_t == 0.0 {
                self.first = None;
                self.second = None;
            }
        }
        if (fresh & IN_LEFT) != 0 && self.cx > 0 {
            self.cx -= 1;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_RIGHT) != 0 && self.cx + 1 < COLS {
            self.cx += 1;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_JUMP) != 0 && self.cy > 0 {
            self.cy -= 1;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_ROLL) != 0 && self.cy + 1 < self.rows {
            self.cy += 1;
            self.push_audio(audio, AudioCue::LaneShift);
        }
        if (fresh & IN_SWAP) != 0 {
            self.handle_flip(audio);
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
            [11.8, 0.36, 11.4],
            [0.06, 0.09, 0.16],
            0.12,
            MAT_CHROME,
        );
        for y in 0..self.rows {
            for x in 0..COLS {
                let idx = y * COLS + x;
                let p = self.world_pos(x, y);
                let matched = self.is_matched(idx);
                let face_up = matched
                    || self.first == Some(idx)
                    || self.second == Some(idx)
                    || self.reveal_t > 0.0;
                let sym_col = SYM_COLORS[usize::from(self.symbols[idx]) % SYM_COLORS.len()];
                let tile_col = if face_up { sym_col } else { [0.12, 0.16, 0.28] };
                let py = if matched {
                    0.18
                } else if face_up {
                    0.46 + 0.05 * pulse
                } else {
                    0.26
                };
                frame.mat_trs(
                    MeshId::BevelCube,
                    [p[0], py, p[2]],
                    [1.95, 0.36, 1.95],
                    tile_col,
                    if matched {
                        0.45
                    } else if face_up {
                        1.15
                    } else {
                        0.15
                    },
                    if face_up { MAT_ENERGY } else { MAT_LACQUER },
                );
            }
        }
        let cp = self.world_pos(self.cx, self.cy);
        frame.mat_trs(
            MeshId::Ring,
            [cp[0], 0.86 + 0.05 * pulse, cp[2]],
            [1.18, 0.16, 1.18],
            [0.98, 0.98, 1.0],
            1.35,
            MAT_ENERGY,
        );
        frame.emit_rings(&self.rings, 0.22, 0.22, 1.35);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let ex = format!(
            "Grid {}/{MAX_STAGE} | Moves {}/{}",
            self.stage + 1,
            self.moves,
            self.par
        );
        HudSnapshot::make(
            self.world.pair_title(),
            self.utc_day,
            i64::from(self.score),
            ("Pairs", i64::from(self.matched_pairs())),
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
