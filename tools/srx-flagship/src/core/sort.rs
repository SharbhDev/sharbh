//! Pure-Rust 3D Neon Sort Tower of Hanoi (`gid = 54`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_STAGE_NEXT, IN_SWAP, InputState, MeshId,
    OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, SortMutator, WorldPack};

const MAX_STAGE: u8 = 2;
const PEGS: usize = 3;
const MAX_DISKS: usize = 4;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

const STAGE_DISKS: [u8; MAX_STAGE as usize] = [3, 4];
const STAGE_PAR: [u32; MAX_STAGE as usize] = [7, 15];

/// Fixed zero-allocation state for the 3-peg 3D Tower of Hanoi puzzle.
pub struct SortGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    pegs: [[u8; MAX_DISKS]; PEGS],
    lens: [usize; PEGS],
    held: Option<(u8, usize)>,
    cursor: usize,
    disks: u8,
    stage: u8,
    moves: u32,
    par: u32,
    score: u32,
    mutator_used: bool,
    mut_t: f32,
    time_s: f32,
    won: bool,
    over: bool,
    prev_act: u32,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> SortGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x919E_0054;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            pegs: [[0; MAX_DISKS]; PEGS],
            lens: [0; PEGS],
            held: None,
            cursor: 0,
            disks: STAGE_DISKS[0],
            stage: stage.min(MAX_STAGE - 1),
            moves: 0,
            par: STAGE_PAR[0],
            score: 0,
            mutator_used: false,
            mut_t: 0.0,
            time_s: 0.0,
            won: false,
            over: false,
            prev_act: 0,
            caption: world.sort_caption_start(),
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

    pub fn disks(&self) -> u8 {
        self.disks
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn held(&self) -> Option<(u8, usize)> {
        self.held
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

    pub fn peg_len(&self, peg: usize) -> usize {
        self.lens.get(peg).copied().unwrap_or(0)
    }

    pub fn peg_top(&self, peg: usize) -> Option<u8> {
        let len = self.peg_len(peg);
        if len == 0 {
            None
        } else {
            Some(self.pegs[peg][len - 1])
        }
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

    fn peg_x(peg: usize) -> f32 {
        (peg as f32 - 1.0) * 4.4
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        let s = stage.min(MAX_STAGE - 1);
        self.stage = s;
        self.disks = STAGE_DISKS[s as usize];
        self.par = STAGE_PAR[s as usize];
        self.pegs = [[0; MAX_DISKS]; PEGS];
        self.lens = [0; PEGS];
        for i in 0..self.disks as usize {
            self.pegs[0][i] = self.disks - i as u8;
        }
        self.lens[0] = self.disks as usize;
        self.held = None;
        self.cursor = 0;
        self.moves = 0;
        self.mutator_used = false;
        self.mut_t = 0.0;
        self.over = false;
        self.caption = self.world.sort_caption_start();
    }

    fn push_disk(&mut self, peg: usize, disk: u8) {
        let len = self.lens[peg];
        if len < MAX_DISKS {
            self.pegs[peg][len] = disk;
            self.lens[peg] = len + 1;
        }
    }

    fn pop_disk(&mut self, peg: usize) -> Option<u8> {
        let len = self.lens[peg];
        if len == 0 {
            return None;
        }
        let disk = self.pegs[peg][len - 1];
        self.pegs[peg][len - 1] = 0;
        self.lens[peg] = len - 1;
        Some(disk)
    }

    fn return_held(&mut self) {
        if let Some((disk, src)) = self.held.take() {
            self.push_disk(src, disk);
        }
    }

    fn smallest_peg(&self) -> Option<usize> {
        (0..PEGS).find(|&p| self.peg_top(p) == Some(1))
    }

    fn step_smallest(&mut self) {
        let Some(p) = self.smallest_peg() else {
            return;
        };
        let dir = if self.disks % 2 == 1 { 2 } else { 1 };
        let next = (p + dir) % PEGS;
        if let Some(d) = self.pop_disk(p) {
            self.push_disk(next, d);
        }
    }

    fn step_non_smallest(&mut self) -> bool {
        let Some(sp) = self.smallest_peg() else {
            return false;
        };
        let mut others = [0usize; 2];
        let mut idx = 0;
        for p in 0..PEGS {
            if p != sp {
                others[idx] = p;
                idx += 1;
            }
        }
        let (a, b) = (others[0], others[1]);
        match (self.peg_top(a), self.peg_top(b)) {
            (Some(da), None) => {
                if let Some(d) = self.pop_disk(a) {
                    self.push_disk(b, d);
                }
                let _ = da;
                true
            }
            (None, Some(db)) => {
                if let Some(d) = self.pop_disk(b) {
                    self.push_disk(a, d);
                }
                let _ = db;
                true
            }
            (Some(da), Some(db)) => {
                if da < db {
                    if let Some(d) = self.pop_disk(a) {
                        self.push_disk(b, d);
                    }
                } else if let Some(d) = self.pop_disk(b) {
                    self.push_disk(a, d);
                }
                true
            }
            (None, None) => false,
        }
    }

    fn pick_or_drop(&mut self, audio: &mut Vec<u8>) {
        let c = self.cursor;
        if let Some((disk, src)) = self.held {
            let dest_top = self.peg_top(c);
            if dest_top.is_none_or(|top| disk < top) {
                self.push_disk(c, disk);
                self.held = None;
                if c != src {
                    self.moves = self.moves.saturating_add(1);
                    self.score = self.score.saturating_add(20);
                    let px = Self::peg_x(c);
                    let py = self.lens[c] as f32 * 0.52;
                    emit_sparks(
                        &mut self.sparks,
                        &mut self.rng,
                        self.reduced_motion,
                        8,
                        [0.24, 0.96, 0.88],
                        [px, py, 0.0],
                        MAX_SPARKS,
                    );
                    self.caption = "Disk placed on pillar.";
                    self.push_audio(audio, AudioCue::GemSwap);
                } else {
                    self.caption = "Disk returned to origin pillar.";
                    self.push_audio(audio, AudioCue::LaneShift);
                }
            } else {
                self.caption = "Place smaller disk on larger.";
                self.push_audio(audio, AudioCue::GemReject);
            }
        } else if let Some(disk) = self.pop_disk(c) {
            self.held = Some((disk, c));
            self.caption = "Select destination pillar and drop.";
            self.push_audio(audio, AudioCue::LaneShift);
        } else {
            self.caption = "No disk on selected pillar.";
        }
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        self.return_held();
        self.mutator_used = true;
        self.mut_t = 3.0;
        match self.world.sort_mutator() {
            SortMutator::CedarLift => {
                self.step_smallest();
                self.caption = "Cedar Lift moved disk 1 along optimal path.";
            }
            SortMutator::SlagStack => {
                if !self.step_non_smallest() {
                    self.step_smallest();
                }
                self.caption = "Slag Stack shifted the non-smallest disk.";
            }
            SortMutator::PrismPivot => {
                self.step_smallest();
                if self.lens[2] != self.disks as usize {
                    let _ = self.step_non_smallest();
                }
                self.caption = "Prism Pivot ran two optimal tower steps.";
            }
        }
        let px = Self::peg_x(self.cursor);
        push_ring(
            &mut self.rings,
            [px, 0.6, 0.0],
            [0.24, 0.96, 0.84],
            MAX_RINGS,
            self.reduced_motion,
        );
        self.score = self.score.saturating_add(100);
        self.push_audio(audio, AudioCue::StageClear);
    }

    fn check_clear(&mut self, audio: &mut Vec<u8>) {
        if self.lens[2] == self.disks as usize && self.held.is_none() {
            let bonus = self.par.saturating_sub(self.moves).saturating_mul(30);
            self.score = self.score.saturating_add(300 + bonus);
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                let next = self.stage + 1;
                self.load_stage(next);
                self.caption = "Tower sorted! Advancing to four disks.";
            } else {
                self.won = true;
                self.caption = "Both towers sorted on target pillar.";
            }
        }
    }
}

impl<W: WorldPack> FlagshipGame for SortGame<W> {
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
        if (fresh & IN_LEFT) != 0 && self.cursor > 0 {
            self.cursor -= 1;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_RIGHT) != 0 && self.cursor + 1 < PEGS {
            self.cursor += 1;
            self.push_audio(audio, AudioCue::LaneShift);
        }
        if (fresh & (IN_SWAP | IN_JUMP)) != 0 {
            self.pick_or_drop(audio);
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
        frame.setup_top(self.time_s, 1.0, [0.0, 7.6, 14.5], [0.0, 1.5, 0.0], 0.58);
        frame.set_env(
            [0.012, 0.016, 0.036],
            0.01,
            [0.86, 0.94, 1.0],
            o.primary,
            0.14,
        );
        frame.mat_trs(
            MeshId::Slab,
            [0.0, -0.25, 0.0],
            [14.0, 0.45, 5.2],
            [0.06, 0.09, 0.16],
            0.14,
            MAT_CHROME,
        );
        let palette: [[f32; 3]; 4] = [
            [0.22, 0.96, 0.72],
            [0.24, 0.80, 0.98],
            o.iso,
            [0.98, 0.62, 0.24],
        ];
        for p in 0..PEGS {
            let px = Self::peg_x(p);
            let is_target = p == 2;
            frame.mat_trs(
                MeshId::BevelCube,
                [px, 1.7, 0.0],
                [0.28, 3.6, 0.28],
                if is_target {
                    [0.22, 0.96, 0.72]
                } else {
                    [0.36, 0.44, 0.58]
                },
                if is_target { 0.75 + 0.25 * pulse } else { 0.2 },
                if is_target { MAT_ENERGY } else { MAT_CHROME },
            );
            frame.mat_trs(
                MeshId::Slab,
                [px, 0.04, 0.0],
                [3.4, 0.12, 3.4],
                if p == self.cursor {
                    o.primary
                } else {
                    [0.10, 0.14, 0.24]
                },
                if p == self.cursor { 0.55 } else { 0.1 },
                MAT_LACQUER,
            );
            for (slot, &disk) in self.pegs[p].iter().enumerate().take(self.lens[p]) {
                let d = disk as usize;
                let width = 0.85 + d as f32 * 0.55;
                let y = 0.34 + slot as f32 * 0.56;
                let col = palette[(d - 1).min(3)];
                frame.mat_trs(
                    MeshId::BevelCube,
                    [px, y, 0.0],
                    [width, 0.46, width * 0.75],
                    col,
                    0.95,
                    MAT_ENERGY,
                );
            }
        }
        if let Some((disk, _)) = self.held {
            let d = disk as usize;
            let width = 0.85 + d as f32 * 0.55;
            let px = Self::peg_x(self.cursor);
            let col = palette[(d - 1).min(3)];
            frame.mat_trs(
                MeshId::BevelCube,
                [px, 4.15 + 0.1 * pulse, 0.0],
                [width, 0.46, width * 0.75],
                col,
                1.25,
                MAT_ENERGY,
            );
        }
        let cx = Self::peg_x(self.cursor);
        frame.mat_trs(
            MeshId::Ring,
            [cx, 3.75 + 0.08 * pulse, 0.0],
            [1.15, 0.14, 1.15],
            [0.98, 0.98, 1.0],
            1.35,
            MAT_ENERGY,
        );
        frame.emit_rings(&self.rings, 0.22, 0.22, 1.35);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let ex = format!(
            "Tower {}/{MAX_STAGE} | Moves {}/{}",
            self.stage + 1,
            self.moves,
            self.par
        );
        HudSnapshot::make(
            self.world.sort_title(),
            self.utc_day,
            i64::from(self.score),
            ("Target", self.lens[2] as i64),
            ("Disks", i64::from(self.disks)),
            self.caption,
            [self.over, self.won, self.mutator_active(), false],
            ex,
        )
    }

    fn header_flags(&self) -> u32 {
        pack_header_flags(
            true,
            self.over,
            self.won,
            self.reduced_motion,
            self.mutator_active(),
            false,
        )
    }
}
