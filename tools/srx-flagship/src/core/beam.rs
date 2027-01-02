//! Pure-Rust 3D Neon Beam Optical Table (`gid = 53`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{BeamMutator, FlagshipGame, WorldPack};

const MAX_STAGE: u8 = 4;
const GRID: usize = 6;
const MAX_STEPS: usize = 36;
const MUT_CD: f32 = 8.0;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

const DIR_E: u8 = 0;
const DIR_S: u8 = 1;
const DIR_W: u8 = 2;
const DIR_N: u8 = 3;
const MIRROR_SLASH: u8 = 1;
const MIRROR_BACK: u8 = 2;

#[derive(Clone, Copy)]
struct Mirror {
    x: usize,
    y: usize,
    target: u8,
    orient: u8,
}

struct StageDef {
    emitter_y: usize,
    target: (usize, usize),
    blockers: &'static [(usize, usize)],
    posts: &'static [(usize, usize, u8, u8)],
    par: u32,
}

const STAGES: [StageDef; MAX_STAGE as usize] = [
    StageDef {
        emitter_y: 1,
        target: (5, 4),
        blockers: &[(4, 1)],
        posts: &[
            (3, 1, MIRROR_BACK, MIRROR_SLASH),
            (3, 4, MIRROR_BACK, MIRROR_SLASH),
        ],
        par: 2,
    },
    StageDef {
        emitter_y: 4,
        target: (5, 3),
        blockers: &[(3, 4), (5, 1)],
        posts: &[
            (2, 4, MIRROR_SLASH, MIRROR_BACK),
            (2, 1, MIRROR_SLASH, MIRROR_BACK),
            (4, 1, MIRROR_BACK, MIRROR_SLASH),
            (4, 3, MIRROR_BACK, MIRROR_BACK),
        ],
        par: 3,
    },
    StageDef {
        emitter_y: 0,
        target: (5, 5),
        blockers: &[(5, 0), (3, 3)],
        posts: &[
            (4, 0, MIRROR_BACK, MIRROR_SLASH),
            (4, 2, MIRROR_SLASH, MIRROR_BACK),
            (1, 2, MIRROR_SLASH, MIRROR_BACK),
            (1, 5, MIRROR_BACK, MIRROR_SLASH),
        ],
        par: 4,
    },
    StageDef {
        emitter_y: 5,
        target: (5, 0),
        blockers: &[(4, 5), (4, 2)],
        posts: &[
            (3, 5, MIRROR_SLASH, MIRROR_BACK),
            (3, 3, MIRROR_BACK, MIRROR_SLASH),
            (1, 3, MIRROR_BACK, MIRROR_SLASH),
            (1, 0, MIRROR_SLASH, MIRROR_BACK),
        ],
        par: 4,
    },
];

/// Deterministic 3D 6x6 laser-mirror optical routing puzzle.
pub struct BeamGame<W: WorldPack> {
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
    emitter_y: usize,
    target: (usize, usize),
    blockers: Vec<(usize, usize)>,
    mirrors: Vec<Mirror>,
    beam_path: Vec<(usize, usize, u8)>,
    target_hit: bool,
    time_s: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    victory: bool,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> BeamGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x919E_0053;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            stage: stage.min(MAX_STAGE - 1),
            score: 0,
            moves: 0,
            par: STAGES[0].par,
            cx: 3,
            cy: 1,
            emitter_y: STAGES[0].emitter_y,
            target: STAGES[0].target,
            blockers: Vec::new(),
            mirrors: Vec::new(),
            beam_path: Vec::new(),
            target_hit: false,
            time_s: 0.0,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            victory: false,
            caption: world.beam_caption_start(),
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

    pub fn mirror_count(&self) -> usize {
        self.mirrors.len()
    }

    pub fn aligned_mirrors(&self) -> usize {
        self.mirrors.iter().filter(|m| m.orient == m.target).count()
    }

    pub fn beam_len(&self) -> usize {
        self.beam_path.len()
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

    pub fn stage(&self) -> u8 {
        self.stage
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    fn world_pos(x: usize, y: usize) -> [f32; 3] {
        let half = (GRID - 1) as f32 * 0.5;
        [(x as f32 - half) * 2.0, 0.0, (y as f32 - half) * 2.0]
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn reflect(dir: u8, mirror: u8) -> u8 {
        match mirror {
            MIRROR_SLASH => dir ^ 3,
            MIRROR_BACK => dir ^ 1,
            _ => dir,
        }
    }

    fn step_dir(x: usize, y: usize, dir: u8) -> Option<(usize, usize)> {
        let (dx, dy): (isize, isize) = match dir {
            DIR_E => (1, 0),
            DIR_S => (0, 1),
            DIR_W => (-1, 0),
            DIR_N => (0, -1),
            _ => return None,
        };
        let nx = x.checked_add_signed(dx)?;
        let ny = y.checked_add_signed(dy)?;
        if nx < GRID && ny < GRID {
            Some((nx, ny))
        } else {
            None
        }
    }

    fn trace_beam(&mut self) {
        self.beam_path.clear();
        self.target_hit = false;
        let (mut x, mut y, mut dir) = (0usize, self.emitter_y, DIR_E);
        for _ in 0..MAX_STEPS {
            self.beam_path.push((x, y, dir));
            if (x, y) == self.target {
                self.target_hit = true;
                break;
            }
            if self.blockers.contains(&(x, y)) {
                break;
            }
            if let Some(m) = self.mirrors.iter().find(|m| m.x == x && m.y == y) {
                dir = Self::reflect(dir, m.orient);
            }
            let Some((nx, ny)) = Self::step_dir(x, y, dir) else {
                break;
            };
            (x, y) = (nx, ny);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        let def = &STAGES[self.stage as usize];
        self.emitter_y = def.emitter_y;
        self.target = def.target;
        self.blockers = def.blockers.to_vec();
        self.mirrors = def
            .posts
            .iter()
            .map(|&(x, y, target, orient)| Mirror {
                x,
                y,
                target,
                orient,
            })
            .collect();
        self.par = def.par;
        (self.cx, self.cy) = self.mirrors.first().map_or((0, 0), |m| (m.x, m.y));
        (self.moves, self.mut_t) = (0, 0.0);
        self.trace_beam();
    }

    fn move_cursor(&mut self, dx: i32, dy: i32, audio: &mut Vec<u8>) {
        let nx = (self.cx as i32 + dx).clamp(0, GRID as i32 - 1) as usize;
        let ny = (self.cy as i32 + dy).clamp(0, GRID as i32 - 1) as usize;
        if (nx, ny) != (self.cx, self.cy) {
            (self.cx, self.cy) = (nx, ny);
            self.push_audio(audio, AudioCue::Step);
        }
    }

    fn rotate_mirror(&mut self, audio: &mut Vec<u8>) {
        let Some(m) = self
            .mirrors
            .iter_mut()
            .find(|m| m.x == self.cx && m.y == self.cy)
        else {
            return;
        };
        m.orient = if m.orient == MIRROR_SLASH {
            MIRROR_BACK
        } else {
            MIRROR_SLASH
        };
        self.moves += 1;
        self.score += 15;
        self.trace_beam();
        let p = Self::world_pos(self.cx, self.cy);
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            [p[0], 0.55, p[2]],
            [0.24, 0.94, 1.0],
            8,
        );
        self.push_audio(audio, AudioCue::LaneShift);
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        (self.mut_cd, self.mut_t) = (MUT_CD, 3.0);
        match self.world.beam_mutator() {
            BeamMutator::CedarAlign => {
                if let Some(m) = self.mirrors.iter_mut().find(|m| m.orient != m.target) {
                    m.orient = m.target;
                }
                self.caption = "Cedar Align locked one mirror onto the laser path!";
            }
            BeamMutator::SlagFocus => {
                let (cx, cy) = (self.cx, self.cy);
                if let Some(m) = self
                    .mirrors
                    .iter_mut()
                    .find(|m| m.x == cx && m.y == cy && m.orient != m.target)
                {
                    m.orient = m.target;
                } else if let Some(m) = self.mirrors.iter_mut().find(|m| m.orient != m.target) {
                    m.orient = m.target;
                }
                self.caption = "Slag Focus snapped a misaligned mirror into phase!";
            }
            BeamMutator::PrismSplit => {
                for m in self
                    .mirrors
                    .iter_mut()
                    .filter(|m| m.orient != m.target)
                    .take(2)
                {
                    m.orient = m.target;
                }
                self.caption = "Prism Split aligned two mirrors simultaneously!";
            }
        }
        self.trace_beam();
        let p = Self::world_pos(self.cx, self.cy);
        push_ring(
            &mut self.rings,
            [p[0], 0.5, p[2]],
            [0.24, 0.96, 0.84],
            MAX_RINGS,
            self.reduced_motion,
        );
        self.score += 100;
        self.push_audio(audio, AudioCue::StageClear);
    }
}

impl<W: WorldPack> FlagshipGame for BeamGame<W> {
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
            self.rotate_mirror(audio);
        }
        if (fresh & IN_BOARD) != 0 && self.mut_cd <= 0.0 {
            self.trigger_mutator(audio);
        }
        if self.target_hit {
            let par_bonus = self.par.saturating_sub(self.moves) * 50;
            self.score += 500 + par_bonus;
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                let next = self.stage + 1;
                self.load_stage(next);
                self.caption = "Receptor locked! Advancing optical bench.";
            } else {
                self.victory = true;
                self.caption = "All 4 optical benches aligned! Master photonics.";
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, 15.5, 10.5], [0.0, 0.0, 0.0], 0.56);
        frame.set_env(
            [0.012, 0.016, 0.036],
            0.01,
            [0.86, 0.94, 1.0],
            o.primary,
            0.14,
        );
        frame.mat_trs(
            MeshId::Slab,
            [0.0, -0.2, 0.0],
            [13.4, 0.36, 13.4],
            [0.06, 0.09, 0.16],
            0.12,
            MAT_CHROME,
        );
        for y in 0..GRID {
            for x in 0..GRID {
                let p = Self::world_pos(x, y);
                frame.mat_trs(
                    MeshId::Slab,
                    [p[0], 0.04, p[2]],
                    [1.72, 0.08, 1.72],
                    [0.09, 0.13, 0.22],
                    0.12,
                    MAT_LACQUER,
                );
            }
        }
        let ep = Self::world_pos(0, self.emitter_y);
        frame.mat_trs(
            MeshId::Orb,
            [ep[0], 0.62, ep[2]],
            [0.52, 0.52, 0.52],
            [0.98, 0.78, 0.24],
            1.15,
            MAT_ENERGY,
        );
        let tp = Self::world_pos(self.target.0, self.target.1);
        frame.mat_trs(
            MeshId::BevelCube,
            [tp[0], 0.62, tp[2]],
            [0.9, 0.9, 0.9],
            if self.target_hit {
                [0.22, 0.96, 0.72]
            } else {
                o.primary
            },
            1.1,
            MAT_ENERGY,
        );
        for &(bx, by) in &self.blockers {
            let p = Self::world_pos(bx, by);
            frame.mat_trs(
                MeshId::BevelCube,
                [p[0], 0.62, p[2]],
                [1.42, 1.1, 1.42],
                [0.18, 0.22, 0.34],
                0.22,
                MAT_CHROME,
            );
        }
        for &(x, y, dir) in &self.beam_path {
            let p = Self::world_pos(x, y);
            let sc = if dir == DIR_E || dir == DIR_W {
                [1.85, 0.18, 0.22]
            } else {
                [0.22, 0.18, 1.85]
            };
            frame.mat_trs(
                MeshId::BevelCube,
                [p[0], 0.48, p[2]],
                sc,
                [0.24, 0.96, 0.88],
                1.25,
                MAT_ENERGY,
            );
        }
        for m in &self.mirrors {
            let p = Self::world_pos(m.x, m.y);
            let sgn = if m.orient == MIRROR_SLASH {
                -1.0_f32
            } else {
                1.0_f32
            };
            for k in [-1_i32, 0, 1] {
                let off = k as f32 * 0.42;
                frame.mat_trs(
                    MeshId::BevelCube,
                    [p[0] + off, 0.68, p[2] + off * sgn],
                    [0.42, 0.62, 0.42],
                    if m.orient == m.target {
                        [0.22, 0.96, 0.72]
                    } else {
                        o.iso
                    },
                    0.95,
                    MAT_ENERGY,
                );
            }
        }
        let pulse = 0.5 + 0.5 * (self.time_s * 5.0).sin();
        let cp = Self::world_pos(self.cx, self.cy);
        frame.mat_trs(
            MeshId::Ring,
            [cp[0], 0.85 + 0.05 * pulse, cp[2]],
            [1.05, 0.16, 1.05],
            [0.98, 0.98, 1.0],
            1.35,
            MAT_ENERGY,
        );
        frame.emit_rings(&self.rings, 0.22, 0.22, 1.35);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let ex = format!(
            "Bench {}/{MAX_STAGE} | Moves {}/{}",
            self.stage + 1,
            self.moves,
            self.par
        );
        HudSnapshot::make(
            self.world.beam_title(),
            self.utc_day,
            i64::from(self.score),
            ("Aligned", self.aligned_mirrors() as i64),
            ("Mirrors", self.mirror_count() as i64),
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
