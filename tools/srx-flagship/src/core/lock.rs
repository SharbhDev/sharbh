//! Pure-Rust 3D Neon Lock Tumbler Dial (`gid = 52`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, LockMutator, WorldPack};

const MAX_STAGE: u8 = 4;
const RINGS: usize = 4;
const SLOTS: u8 = 8;
const MUT_CD: f32 = 8.0;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

const STAGE_0: &[(usize, i8)] = &[(0, 1), (1, 1), (2, 1), (3, 1)];
const STAGE_1: &[(usize, i8)] = &[(0, 1), (1, 1), (2, 1), (3, 1), (0, 1)];
const STAGE_2: &[(usize, i8)] = &[(0, 1), (1, -1), (2, 1), (3, -1), (0, 1), (2, -1)];
const STAGE_3: &[(usize, i8)] = &[(0, 1), (1, 1), (2, -1), (3, 1), (0, -1), (1, 1), (2, 1)];

/// Deterministic 3D 4-ring coupled tumbler lock puzzle.
pub struct LockGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    stage: u8,
    score: u32,
    moves: u32,
    par: u32,
    active: usize,
    pos: [u8; RINGS],
    time_s: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    victory: bool,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> LockGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x919E_0052;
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
            active: 0,
            pos: [0; RINGS],
            time_s: 0.0,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            victory: false,
            caption: world.lock_caption_start(),
            sparks: Vec::new(),
            rings: Vec::new(),
        };
        let s = g.stage;
        g.load_stage(s);
        g
    }

    pub fn ring_count(&self) -> usize {
        RINGS
    }

    pub fn slot_count(&self) -> u8 {
        SLOTS
    }

    pub fn aligned_count(&self) -> u32 {
        self.pos.iter().filter(|&&p| p == 0).count() as u32
    }

    pub fn active_ring(&self) -> usize {
        self.active
    }

    pub fn ring_pos(&self, r: usize) -> u8 {
        self.pos.get(r).copied().unwrap_or(0)
    }

    pub fn moves(&self) -> u32 {
        self.moves
    }

    pub fn par_moves(&self) -> u32 {
        self.par
    }

    pub fn stage(&self) -> u8 {
        self.stage
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    fn shift_slot(v: u8, delta: i8) -> u8 {
        ((i32::from(v) + i32::from(delta)).rem_euclid(i32::from(SLOTS))) as u8
    }

    fn apply_turn(&mut self, ring: usize, delta: i8) {
        let r = ring % RINGS;
        self.pos[r] = Self::shift_slot(self.pos[r], delta);
        match self.stage {
            1 => self.pos[(r + 1) % RINGS] = Self::shift_slot(self.pos[(r + 1) % RINGS], delta),
            2 => self.pos[(r + 1) % RINGS] = Self::shift_slot(self.pos[(r + 1) % RINGS], -delta),
            3 => {
                self.pos[(r + 1) % RINGS] = Self::shift_slot(self.pos[(r + 1) % RINGS], delta);
                self.pos[(r + RINGS - 1) % RINGS] =
                    Self::shift_slot(self.pos[(r + RINGS - 1) % RINGS], -delta);
            }
            _ => {}
        }
    }

    fn stage_pattern(stage: u8) -> &'static [(usize, i8)] {
        match stage {
            0 => STAGE_0,
            1 => STAGE_1,
            2 => STAGE_2,
            _ => STAGE_3,
        }
    }

    fn ring_radius(r: usize) -> f32 {
        2.0 + r as f32 * 1.45
    }

    fn slot_world_pos(r: usize, slot: u8) -> [f32; 3] {
        let rad = Self::ring_radius(r);
        let ang = (f32::from(slot) / f32::from(SLOTS)) * core::f32::consts::TAU;
        [ang.sin() * rad, 0.48, -ang.cos() * rad]
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.pos = [0; RINGS];
        let pat = Self::stage_pattern(self.stage);
        for &(r, d) in pat {
            self.apply_turn(r, d);
        }
        self.par = pat.len() as u32;
        (self.moves, self.active, self.mut_t) = (0, 0, 0.0);
    }

    fn rotate_active(&mut self, delta: i8, audio: &mut Vec<u8>) {
        self.apply_turn(self.active, delta);
        self.moves += 1;
        self.score += 15;
        let p = Self::slot_world_pos(self.active, self.pos[self.active]);
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            p,
            [0.24, 0.94, 1.0],
            8,
        );
        self.push_audio(audio, AudioCue::LaneShift);
    }

    fn half_turn_active(&mut self, audio: &mut Vec<u8>) {
        self.pos[self.active] = Self::shift_slot(self.pos[self.active], 4);
        self.moves += 1;
        self.score += 15;
        let p = Self::slot_world_pos(self.active, self.pos[self.active]);
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            p,
            [0.98, 0.78, 0.24],
            8,
        );
        self.push_audio(audio, AudioCue::Step);
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        (self.mut_cd, self.mut_t) = (MUT_CD, 3.0);
        match self.world.lock_mutator() {
            LockMutator::CedarPin => {
                self.pos[self.active] = 0;
                self.caption = "Cedar Pin locked the active tumbler at datum!";
            }
            LockMutator::SlagShim => {
                if let Some(i) = self.pos.iter().position(|&p| p != 0) {
                    self.pos[i] = 0;
                }
                self.caption = "Slag Shim snapped an unaligned ring to zero!";
            }
            LockMutator::PrismPhase => {
                self.pos[self.active] = 0;
                for slot in &mut self.pos {
                    let cur = *slot;
                    if cur != 0 {
                        let step = if cur <= SLOTS / 2 { -1 } else { 1 };
                        *slot = Self::shift_slot(cur, step);
                    }
                }
                self.caption = "Prism Phase aligned active ring and nudged others!";
            }
        }
        let p = Self::slot_world_pos(self.active, 0);
        push_ring(
            &mut self.rings,
            [p[0], 0.55, p[2]],
            [0.24, 0.96, 0.84],
            MAX_RINGS,
            self.reduced_motion,
        );
        self.score += 100;
        self.push_audio(audio, AudioCue::StageClear);
    }
}

impl<W: WorldPack> FlagshipGame for LockGame<W> {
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
        if (fresh & IN_JUMP) != 0 {
            self.active = (self.active + RINGS - 1) % RINGS;
            self.push_audio(audio, AudioCue::Step);
        } else if (fresh & IN_ROLL) != 0 {
            self.active = (self.active + 1) % RINGS;
            self.push_audio(audio, AudioCue::Step);
        }
        if (fresh & IN_LEFT) != 0 {
            self.rotate_active(-1, audio);
        } else if (fresh & IN_RIGHT) != 0 {
            self.rotate_active(1, audio);
        }
        if (fresh & IN_SWAP) != 0 {
            self.half_turn_active(audio);
        }
        if (fresh & IN_BOARD) != 0 && self.mut_cd <= 0.0 {
            self.trigger_mutator(audio);
        }
        if self.aligned_count() == RINGS as u32 {
            let par_bonus = self.par.saturating_sub(self.moves) * 50;
            self.score += 500 + par_bonus;
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                let next = self.stage + 1;
                self.load_stage(next);
                self.caption = "Tumbler dial unlocked! Advancing vault.";
            } else {
                self.victory = true;
                self.caption = "All 4 tumbler vaults unlocked! Master locksmith.";
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, 16.5, 11.5], [0.0, 0.0, 0.0], 0.56);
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
            [15.6, 0.4, 15.6],
            [0.06, 0.09, 0.16],
            0.12,
            MAT_CHROME,
        );
        // 12-o'clock datum laser rail.
        frame.mat_trs(
            MeshId::BevelCube,
            [0.0, 0.25, -4.4],
            [0.24, 0.26, 6.2],
            [0.24, 0.96, 0.84],
            0.95,
            MAT_ENERGY,
        );
        let pulse = 0.5 + 0.5 * (self.time_s * 5.0).sin();
        for r in 0..RINGS {
            let rad = Self::ring_radius(r);
            let is_act = r == self.active;
            let aligned = self.pos[r] == 0;
            let ring_col = if aligned {
                [0.22, 0.96, 0.72]
            } else if is_act {
                o.iso
            } else {
                [0.14, 0.20, 0.34]
            };
            frame.mat_trs(
                MeshId::Ring,
                [0.0, 0.18 + if is_act { 0.12 } else { 0.0 }, 0.0],
                [rad, 0.18, rad],
                ring_col,
                if is_act {
                    0.9 + 0.25 * pulse
                } else if aligned {
                    0.65
                } else {
                    0.2
                },
                if is_act || aligned {
                    MAT_ENERGY
                } else {
                    MAT_LACQUER
                },
            );
            for s in 0..SLOTS {
                let p = Self::slot_world_pos(r, s);
                let is_key = s == self.pos[r];
                if is_key {
                    frame.mat_trs(
                        MeshId::BevelCube,
                        [p[0], 0.54, p[2]],
                        [0.64, 0.58, 0.64],
                        if aligned {
                            [0.22, 0.96, 0.72]
                        } else {
                            o.primary
                        },
                        1.15,
                        MAT_ENERGY,
                    );
                } else {
                    frame.mat_trs(
                        MeshId::Orb,
                        [p[0], 0.32, p[2]],
                        [0.18, 0.18, 0.18],
                        [0.18, 0.24, 0.36],
                        0.15,
                        MAT_LACQUER,
                    );
                }
            }
        }
        frame.emit_rings(&self.rings, 0.24, 0.24, 1.4);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let ex = format!(
            "Vault {}/{MAX_STAGE} | Ring {} | Moves {}/{}",
            self.stage + 1,
            self.active + 1,
            self.moves,
            self.par
        );
        HudSnapshot::make(
            self.world.lock_title(),
            self.utc_day,
            i64::from(self.score),
            ("Aligned", i64::from(self.aligned_count())),
            ("Goal", RINGS as i64),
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
