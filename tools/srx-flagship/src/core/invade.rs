//! Pure-Rust 3D Neon Formation Invaders (`gid = 19`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_STAGE_NEXT, IN_SWAP, InputState, MeshId,
    OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, InstanceDraw, MAT_ASPHALT_WET, MAT_BRUSHED_STEEL, MAT_CARBON, MAT_CHROME,
    MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks, pack_header_flags,
    push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, InvadeMutator, WorldPack};
use core::f32::consts::PI;

pub const ROWS: usize = 5;
pub const COLS: usize = 8;
pub const INVADERS: usize = ROWS * COLS;
pub const BUNKERS: usize = 4;
const BUNKER_COLS: usize = 3;
const BUNKER_ROWS: usize = 2;
const BUNKER_CELLS: usize = BUNKERS * BUNKER_COLS * BUNKER_ROWS;
const MAX_STAGE: u8 = 3;
const START_LIVES: i32 = 3;
const DECK_HALF_W: f32 = 7.4;
const PLAYER_Z: f32 = 6.2;
const BUNKER_Z: f32 = 4.1;
const FORM_X0: f32 = -4.9;
const FORM_Z0: f32 = -5.6;
const COL_SPACING: f32 = 1.4;
const ROW_SPACING: f32 = 1.15;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 10;

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    friendly: bool,
    pierce: bool,
}

#[derive(Clone, Copy)]
struct Raider {
    idx: usize,
    x: f32,
    z: f32,
    t: f32,
    phase: f32,
}

/// Deterministic pure-Rust 3D Neon Formation Invaders simulation.
pub struct InvadeGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    stage: u8,
    rng: SplitMix64,
    time_s: f32,
    player_x: f32,
    alive: [bool; INVADERS],
    bunkers: [u8; BUNKER_CELLS],
    form_ox: f32,
    form_oz: f32,
    form_dir: f32,
    step_cd: f32,
    fire_cd: f32,
    enemy_cd: f32,
    dive_cd: f32,
    ufo_cd: f32,
    ufo_x: Option<f32>,
    ufo_dir: f32,
    raider: Option<Raider>,
    bolts: Vec<Bolt>,
    lives: i32,
    score: i64,
    charge: f32,
    mut_t: f32,
    shield_t: f32,
    flash_t: f32,
    last_actions: u32,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
    game_over: bool,
    victory: bool,
    cvd_safe: bool,
    reduced_motion: bool,
    caption: &'static str,
}

fn bunker_pos(b: usize, r: usize, c: usize) -> [f32; 2] {
    let bx = -5.1 + (b as f32) * 3.4;
    let cx = (c as f32 - 1.0) * 0.56;
    let rz = (r as f32 - 0.5) * 0.48;
    [bx + cx, BUNKER_Z + rz]
}

fn inv_pts(r: usize) -> i64 {
    if r == 0 {
        30
    } else if r <= 2 {
        20
    } else {
        10
    }
}

impl<W: WorldPack> InvadeGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, flags: u32) -> Self {
        let s = stage % MAX_STAGE;
        let seed =
            (u64::from(utc_day) << 16) ^ (u64::from(s) * 0x9E37_79B9_7F4A_7C15) ^ 0x494E_5631;
        Self {
            world,
            utc_day,
            stage: s,
            rng: SplitMix64::new(seed),
            time_s: 0.0,
            player_x: 0.0,
            alive: [true; INVADERS],
            bunkers: [2u8; BUNKER_CELLS],
            form_ox: 0.0,
            form_oz: f32::from(s) * 0.55,
            form_dir: 1.0,
            step_cd: 0.42,
            fire_cd: 0.0,
            enemy_cd: 0.85,
            dive_cd: 3.4,
            ufo_cd: 6.5,
            ufo_x: None,
            ufo_dir: 1.0,
            raider: None,
            bolts: Vec::with_capacity(32),
            lives: START_LIVES,
            score: 0,
            charge: 100.0,
            mut_t: 0.0,
            shield_t: 0.0,
            flash_t: 0.0,
            last_actions: 0,
            sparks: Vec::with_capacity(MAX_SPARKS),
            rings: Vec::with_capacity(MAX_RINGS),
            game_over: false,
            victory: false,
            cvd_safe: (flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (flags & OPT_REDUCED_MOTION) != 0,
            caption: world.invade_caption_start(),
        }
    }

    pub fn remaining(&self) -> usize {
        self.alive.iter().filter(|&&a| a).count()
    }

    pub fn active_bolts(&self) -> usize {
        self.bolts.len()
    }

    pub fn score(&self) -> i64 {
        self.score
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    fn inv_pos(&self, idx: usize) -> [f32; 2] {
        let r = idx / COLS;
        let c = idx % COLS;
        [
            FORM_X0 + self.form_ox + (c as f32) * COL_SPACING,
            FORM_Z0 + self.form_oz + (r as f32) * ROW_SPACING,
        ]
    }

    fn fire_player(&mut self, audio: &mut Vec<u8>) {
        if self.fire_cd > 0.0 || self.bolts.iter().filter(|b| b.friendly).count() >= 9 {
            return;
        }
        let m = self.world.invade_mutator();
        if self.mut_t > 0.0 && m == InvadeMutator::SlagBarrage {
            for ox in [-0.45_f32, 0.0, 0.45] {
                self.bolts.push(Bolt {
                    x: self.player_x + ox,
                    z: PLAYER_Z - 0.6,
                    vx: 0.0,
                    vz: -18.5,
                    friendly: true,
                    pierce: true,
                });
            }
            self.fire_cd = 0.24;
        } else if self.mut_t > 0.0 && m == InvadeMutator::PrismSplit {
            for ang in [-0.31_f32, 0.0, 0.31] {
                let (s, c) = ang.sin_cos();
                self.bolts.push(Bolt {
                    x: self.player_x,
                    z: PLAYER_Z - 0.6,
                    vx: s * 16.5,
                    vz: -c * 16.5,
                    friendly: true,
                    pierce: false,
                });
            }
            self.fire_cd = 0.22;
        } else {
            self.bolts.push(Bolt {
                x: self.player_x,
                z: PLAYER_Z - 0.6,
                vx: 0.0,
                vz: -16.5,
                friendly: true,
                pierce: false,
            });
            self.fire_cd = 0.22;
        }
        audio.push(AudioCue::GemSwap as u8);
    }

    fn palette(&self) -> [[f32; 3]; 4] {
        let o = self.world.optics(self.cvd_safe);
        [o.primary, o.secondary, o.hazard, o.iso]
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.charge < 100.0 || self.mut_t > 0.0 {
            return;
        }
        let pal = self.palette();
        self.charge = 0.0;
        self.mut_t = 4.2;
        match self.world.invade_mutator() {
            InvadeMutator::CedarAegis => {
                for cell in &mut self.bunkers {
                    if *cell < 2 {
                        *cell = (*cell).saturating_add(1);
                    }
                }
                self.caption = "Cedar Aegis active! Enemy bolts intercepted and bunkers patched.";
            }
            InvadeMutator::SlagBarrage => {
                self.caption = "Slag Barrage active! Piercing 3-beam volleys online.";
            }
            InvadeMutator::PrismSplit => {
                self.caption = "Prism Split active! Triple-angle fan shots online.";
            }
        }
        push_ring(
            &mut self.rings,
            [self.player_x, 0.35, PLAYER_Z],
            pal[0],
            MAX_RINGS,
            self.reduced_motion,
        );
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            [self.player_x, 0.5, PLAYER_Z],
            pal[0],
            12,
        );
        audio.push(AudioCue::BoardOn as u8);
    }

    fn hurt(&mut self, audio: &mut Vec<u8>) {
        if self.shield_t > 0.0 {
            return;
        }
        let pal = self.palette();
        self.lives -= 1;
        self.shield_t = 1.6;
        self.flash_t = 0.28;
        push_ring(
            &mut self.rings,
            [self.player_x, 0.4, PLAYER_Z],
            pal[2],
            MAX_RINGS,
            self.reduced_motion,
        );
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            [self.player_x, 0.5, PLAYER_Z],
            pal[2],
            14,
        );
        audio.push(AudioCue::Crash as u8);
        if self.lives <= 0 {
            self.game_over = true;
            self.caption = "Carrier breached! Press R or Restart.";
        } else {
            self.caption = "Shield hit! Regroup and clear the formation.";
        }
    }

    fn step_formation(&mut self, dt_s: f32) {
        let left = self.remaining();
        if left == 0 {
            return;
        }
        self.step_cd -= dt_s;
        if self.step_cd > 0.0 {
            return;
        }
        let ratio = (left as f32) / (INVADERS as f32);
        self.step_cd = (0.11 + ratio * 0.36 - f32::from(self.stage) * 0.03).max(0.085);
        let dx = self.form_dir * 0.46;
        let mut min_x = f32::MAX;
        let mut max_x = f32::MIN;
        for i in 0..INVADERS {
            if self.alive[i] {
                let p = self.inv_pos(i);
                let nx = p[0] + dx;
                min_x = min_x.min(nx);
                max_x = max_x.max(nx);
            }
        }
        if min_x < -DECK_HALF_W + 0.65 || max_x > DECK_HALF_W - 0.65 {
            self.form_dir = -self.form_dir;
            self.form_oz += 0.42;
            let mut max_z = f32::MIN;
            for i in 0..INVADERS {
                if self.alive[i] {
                    max_z = max_z.max(self.inv_pos(i)[1]);
                }
            }
            if max_z >= BUNKER_Z - 0.35 {
                self.game_over = true;
                self.caption = "Formation overran the bunkers! Press R.";
            }
        } else {
            self.form_ox += dx;
        }
    }

    fn advance_stage(&mut self, audio: &mut Vec<u8>) {
        let bonus = 250 + i64::from(self.stage) * 150;
        self.score += bonus;
        if self.stage + 1 >= MAX_STAGE {
            self.victory = true;
            self.caption = "All 3 formations cleared! Victory!";
            audio.push(AudioCue::SpecialBlast as u8);
            return;
        }
        let keep_score = self.score;
        let keep_lives = self.lives;
        let keep_opts = (u32::from(self.cvd_safe) * OPT_CVD_SAFE)
            | (u32::from(self.reduced_motion) * OPT_REDUCED_MOTION);
        *self = Self::new(self.world, self.utc_day, self.stage + 1, keep_opts);
        self.score = keep_score;
        self.lives = keep_lives.min(START_LIVES);
        self.caption = "Wave cleared! Next formation incoming.";
        audio.push(AudioCue::StageClear as u8);
    }

    fn step_bolts(&mut self, dt_s: f32, audio: &mut Vec<u8>) {
        let pal = self.palette();
        let aegis = self.mut_t > 0.0 && self.world.invade_mutator() == InvadeMutator::CedarAegis;
        let bolts = core::mem::take(&mut self.bolts);
        let mut next = Vec::with_capacity(bolts.len());
        for mut b in bolts {
            b.x += b.vx * dt_s;
            b.z += b.vz * dt_s;
            if b.z < -8.2 || b.z > 8.0 || b.x.abs() > DECK_HALF_W + 1.0 {
                continue;
            }
            if !b.friendly && aegis && (b.x - self.player_x).hypot(b.z - PLAYER_Z) < 1.9 {
                emit_sparks(
                    &mut self.sparks,
                    &mut self.rng,
                    self.reduced_motion,
                    MAX_SPARKS,
                    [b.x, 0.45, b.z],
                    pal[0],
                    4,
                );
                continue;
            }
            let mut hit = false;
            for bi in 0..BUNKERS {
                for r in 0..BUNKER_ROWS {
                    for c in 0..BUNKER_COLS {
                        let idx = (bi * BUNKER_ROWS + r) * BUNKER_COLS + c;
                        if self.bunkers[idx] == 0 {
                            continue;
                        }
                        let bp = bunker_pos(bi, r, c);
                        if (b.x - bp[0]).abs() < 0.34 && (b.z - bp[1]).abs() < 0.30 && !b.pierce {
                            self.bunkers[idx] -= 1;
                            hit = true;
                            emit_sparks(
                                &mut self.sparks,
                                &mut self.rng,
                                self.reduced_motion,
                                MAX_SPARKS,
                                [bp[0], 0.45, bp[1]],
                                pal[1],
                                5,
                            );
                            break;
                        }
                    }
                    if hit {
                        break;
                    }
                }
                if hit {
                    break;
                }
            }
            if hit {
                continue;
            }
            if b.friendly {
                if let Some(ux) = self.ufo_x
                    && (b.x - ux).abs() < 0.85
                    && (b.z + 6.9).abs() < 0.72
                {
                    self.ufo_x = None;
                    self.score += 150;
                    self.charge = (self.charge + 35.0).min(100.0);
                    push_ring(
                        &mut self.rings,
                        [ux, 0.65, -6.9],
                        pal[1],
                        MAX_RINGS,
                        self.reduced_motion,
                    );
                    emit_sparks(
                        &mut self.sparks,
                        &mut self.rng,
                        self.reduced_motion,
                        MAX_SPARKS,
                        [ux, 0.65, -6.9],
                        pal[1],
                        14,
                    );
                    self.caption = "Command UFO destroyed! +150";
                    audio.push(AudioCue::Pickup as u8);
                    if !b.pierce {
                        continue;
                    }
                }
                if let Some(rd) = self.raider
                    && (b.x - rd.x).abs() < 0.58
                    && (b.z - rd.z).abs() < 0.58
                {
                    self.alive[rd.idx] = false;
                    self.raider = None;
                    self.score += 50;
                    self.charge = (self.charge + 18.0).min(100.0);
                    push_ring(
                        &mut self.rings,
                        [rd.x, 0.55, rd.z],
                        pal[2],
                        MAX_RINGS,
                        self.reduced_motion,
                    );
                    emit_sparks(
                        &mut self.sparks,
                        &mut self.rng,
                        self.reduced_motion,
                        MAX_SPARKS,
                        [rd.x, 0.55, rd.z],
                        pal[2],
                        10,
                    );
                    audio.push(AudioCue::Cascade as u8);
                    if !b.pierce {
                        continue;
                    }
                }
                let mut struck = false;
                for i in 0..INVADERS {
                    if !self.alive[i] {
                        continue;
                    }
                    let p = self.inv_pos(i);
                    if (b.x - p[0]).abs() < 0.52 && (b.z - p[1]).abs() < 0.52 {
                        self.alive[i] = false;
                        self.score += inv_pts(i / COLS);
                        self.charge = (self.charge + 8.0).min(100.0);
                        push_ring(
                            &mut self.rings,
                            [p[0], 0.55, p[1]],
                            pal[0],
                            MAX_RINGS,
                            self.reduced_motion,
                        );
                        emit_sparks(
                            &mut self.sparks,
                            &mut self.rng,
                            self.reduced_motion,
                            MAX_SPARKS,
                            [p[0], 0.55, p[1]],
                            pal[2],
                            8,
                        );
                        audio.push(AudioCue::Cascade as u8);
                        struck = true;
                        if !b.pierce {
                            break;
                        }
                    }
                }
                if struck && !b.pierce {
                    continue;
                }
                next.push(b);
            } else if (b.x - self.player_x).abs() < 0.58 && (b.z - PLAYER_Z).abs() < 0.55 {
                self.hurt(audio);
            } else {
                next.push(b);
            }
        }
        self.bolts = next;
    }

    fn step_enemies(&mut self, dt_s: f32, audio: &mut Vec<u8>) {
        self.enemy_cd -= dt_s;
        if self.enemy_cd <= 0.0 && self.bolts.len() < 28 {
            let mut shooters = [0usize; COLS];
            let mut count = 0usize;
            for c in 0..COLS {
                for r in (0..ROWS).rev() {
                    let idx = r * COLS + c;
                    if self.alive[idx] {
                        shooters[count] = idx;
                        count += 1;
                        break;
                    }
                }
            }
            if count > 0 {
                let pick = shooters[self.rng.draw_index(count)];
                let p = self.inv_pos(pick);
                self.bolts.push(Bolt {
                    x: p[0],
                    z: p[1] + 0.45,
                    vx: 0.0,
                    vz: 8.6 + f32::from(self.stage) * 1.1,
                    friendly: false,
                    pierce: false,
                });
            }
            self.enemy_cd = (1.15 - f32::from(self.stage) * 0.16).max(0.55);
        }

        self.dive_cd -= dt_s;
        if self.raider.is_none() && self.dive_cd <= 0.0 {
            for r in (0..ROWS).rev() {
                let start = self.rng.draw_index(COLS);
                for off in 0..COLS {
                    let idx = r * COLS + ((start + off) % COLS);
                    if self.alive[idx] {
                        let p = self.inv_pos(idx);
                        self.raider = Some(Raider {
                            idx,
                            x: p[0],
                            z: p[1],
                            t: 0.0,
                            phase: self.rng.next_f32() * PI,
                        });
                        break;
                    }
                }
                if self.raider.is_some() {
                    break;
                }
            }
            self.dive_cd = (4.6 - f32::from(self.stage) * 0.5).max(2.6);
        }
        if let Some(mut rd) = self.raider {
            if !self.alive[rd.idx] {
                self.raider = None;
            } else {
                rd.t += dt_s;
                let home = self.inv_pos(rd.idx);
                rd.x = (home[0] + (rd.t * 3.8 + rd.phase).sin() * 2.4)
                    .clamp(-DECK_HALF_W + 0.6, DECK_HALF_W - 0.6);
                rd.z = home[1] + (rd.t * 1.05).sin() * (PLAYER_Z - home[1] + 0.5);
                if (rd.x - self.player_x).hypot(rd.z - PLAYER_Z) < 0.72 {
                    self.raider = None;
                    self.hurt(audio);
                } else if rd.t >= PI / 1.05 {
                    self.raider = None;
                } else {
                    self.raider = Some(rd);
                }
            }
        }

        if let Some(ux) = self.ufo_x {
            let nx = ux + self.ufo_dir * 4.4 * dt_s;
            if nx.abs() > DECK_HALF_W + 1.8 {
                self.ufo_x = None;
                self.ufo_cd = 8.5;
            } else {
                self.ufo_x = Some(nx);
            }
        } else {
            self.ufo_cd -= dt_s;
            if self.ufo_cd <= 0.0 {
                self.ufo_dir = if (self.rng.next_u64() & 1) == 0 {
                    1.0
                } else {
                    -1.0
                };
                self.ufo_x = Some(-self.ufo_dir * (DECK_HALF_W + 1.4));
            }
        }
    }
}

impl<W: WorldPack> FlagshipGame for InvadeGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        self.cvd_safe = (input.options & OPT_CVD_SAFE) != 0;
        self.reduced_motion = (input.options & OPT_REDUCED_MOTION) != 0;
        if (input.options & OPT_RESTART) != 0 {
            *self = Self::new(self.world, self.utc_day, self.stage, input.options);
            return;
        }
        let rising = input.actions & !self.last_actions;
        self.last_actions = input.actions;
        if (rising & IN_STAGE_NEXT) != 0 {
            *self = Self::new(
                self.world,
                self.utc_day,
                (self.stage + 1) % MAX_STAGE,
                input.options,
            );
            return;
        }
        if self.game_over || self.victory {
            return;
        }
        self.time_s += dt_s;
        self.fire_cd = (self.fire_cd - dt_s).max(0.0);
        self.mut_t = (self.mut_t - dt_s).max(0.0);
        self.shield_t = (self.shield_t - dt_s).max(0.0);
        self.flash_t = (self.flash_t - dt_s).max(0.0);
        step_sparks(&mut self.sparks, dt_s, 9.0);
        step_rings(&mut self.rings, dt_s, 0.48);

        let move_dir = (if (input.actions & IN_RIGHT) != 0 {
            1.0_f32
        } else {
            0.0
        }) - (if (input.actions & IN_LEFT) != 0 {
            1.0_f32
        } else {
            0.0
        });
        self.player_x =
            (self.player_x + move_dir * 9.8 * dt_s).clamp(-DECK_HALF_W + 0.65, DECK_HALF_W - 0.65);
        if (input.actions & (IN_SWAP | IN_JUMP)) != 0 {
            self.fire_player(audio);
        }
        if (rising & IN_BOARD) != 0 {
            self.trigger_mutator(audio);
        }
        self.step_formation(dt_s);
        if !self.game_over {
            self.step_enemies(dt_s, audio);
            self.step_bolts(dt_s, audio);
            if self.remaining() == 0 {
                self.advance_stage(audio);
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let pal = self.palette();
        frame.setup_top(self.time_s, 1.0, [0.0, 11.4, 15.6], [0.0, 0.4, 0.2], 0.62);
        frame.set_env(
            [0.025, 0.032, 0.068],
            0.022,
            self.world.runner_light(),
            [-0.36, 0.88, 0.32],
            0.82,
        );
        frame.ortho_light(
            [-11.0, 11.0, -10.0, 10.0, 0.5, 36.0],
            [-5.0, 13.0, 9.0],
            [0.0, 0.4, 0.0],
        );
        frame.set_fx(self.reduced_motion, self.flash_t * 0.4, false);
        frame.mirror_floor_y = Some(-0.10);
        frame.push_light([self.player_x, 1.6, PLAYER_Z], 8.5, pal[0], 1.7);
        if let Some(ux) = self.ufo_x {
            frame.push_light([ux, 1.8, -6.9], 7.0, pal[1], 1.4);
        } else {
            frame.push_light([0.0, 4.5, -2.5], 12.0, pal[2], 1.2);
        }
        frame.mat_trs(
            MeshId::Slab,
            [0.0, -0.10, 0.2],
            [(DECK_HALF_W * 2.0 + 0.8) / 9.6, 1.0, 15.6 / 8.4],
            [0.016, 0.022, 0.036],
            0.0,
            MAT_ASPHALT_WET,
        );
        for sx in [-DECK_HALF_W - 0.2, DECK_HALF_W + 0.2] {
            frame.mat_trs(
                MeshId::Rail,
                [sx, 0.08, 0.2],
                [1.0, 1.6, 15.6 / 8.4],
                pal[0],
                0.72,
                MAT_BRUSHED_STEEL,
            );
        }
        for i in 0..INVADERS {
            if !self.alive[i] || self.raider.is_some_and(|rd| rd.idx == i) {
                continue;
            }
            let r = i / COLS;
            let p = self.inv_pos(i);
            let bob = (self.time_s * 3.0 + (i as f32) * 0.35).sin() * 0.08;
            let roll = (self.time_s * 2.2 + (i as f32)).sin() * 0.14;
            frame.instances.push(InstanceDraw::contact_shadow(
                [p[0], -0.086, p[1]],
                0.48,
                0.44,
                [0.04, 0.05, 0.09],
                0.62,
            ));
            if r == 0 {
                frame.mat_trrs(
                    MeshId::Starfighter,
                    [p[0], 0.56 + bob, p[1]],
                    [PI, 0.0, roll],
                    [0.52, 0.44, 0.52],
                    pal[1],
                    0.78,
                    MAT_LACQUER,
                );
                frame.mat_trs(
                    MeshId::Orb,
                    [p[0], 0.56 + bob, p[1] - 0.42],
                    [0.14; 3],
                    pal[1],
                    1.25,
                    MAT_ENERGY,
                );
            } else {
                let (mesh, col) = if r <= 2 {
                    (MeshId::OctaGem, pal[2])
                } else {
                    (MeshId::CutDiamond, pal[3])
                };
                frame.gem_trrs(
                    mesh,
                    [p[0], 0.56 + bob, p[1]],
                    [PI, 0.0, roll],
                    [0.52, 0.44, 0.52],
                    col,
                    0.94,
                );
            }
        }
        if let Some(rd) = self.raider {
            frame.instances.push(InstanceDraw::contact_shadow(
                [rd.x, -0.086, rd.z],
                0.56,
                0.50,
                [0.04, 0.05, 0.09],
                0.72,
            ));
            frame.mat_trrs(
                MeshId::Starfighter,
                [rd.x, 0.72, rd.z],
                [PI, 0.0, (rd.t * 8.0).sin() * 0.35],
                [0.62, 0.50, 0.62],
                pal[2],
                1.25,
                MAT_ENERGY,
            );
        }
        if let Some(ux) = self.ufo_x {
            frame.instances.push(InstanceDraw::contact_shadow(
                [ux, -0.086, -6.9],
                0.92,
                0.72,
                [0.04, 0.05, 0.09],
                0.66,
            ));
            frame.mat_trs(
                MeshId::Ring,
                [ux, 0.85, -6.9],
                [1.1, 0.25, 0.85],
                pal[1],
                1.35,
                MAT_CHROME,
            );
            frame.gem_trrs(
                MeshId::CutDiamond,
                [ux, 0.98, -6.9],
                [self.time_s * 3.0, 0.0, 0.0],
                [0.48, 0.36, 0.48],
                pal[0],
                0.94,
            );
        }
        for bi in 0..BUNKERS {
            for r in 0..BUNKER_ROWS {
                for c in 0..BUNKER_COLS {
                    let hp = self.bunkers[(bi * BUNKER_ROWS + r) * BUNKER_COLS + c];
                    if hp == 0 {
                        continue;
                    }
                    let bp = bunker_pos(bi, r, c);
                    frame.instances.push(InstanceDraw::contact_shadow(
                        [bp[0], -0.086, bp[1]],
                        0.42,
                        0.36,
                        [0.04, 0.05, 0.09],
                        0.64,
                    ));
                    frame.mat_trs(
                        MeshId::BevelCube,
                        [bp[0], if hp == 2 { 0.15 } else { 0.05 }, bp[1]],
                        [0.48, if hp == 2 { 0.52 } else { 0.30 }, 0.38],
                        if hp == 2 { pal[3] } else { pal[1] },
                        if hp == 2 { 0.55 } else { 0.95 },
                        MAT_CARBON,
                    );
                }
            }
        }
        frame.instances.push(InstanceDraw::contact_shadow(
            [self.player_x, -0.086, PLAYER_Z],
            0.82,
            0.70,
            [0.04, 0.05, 0.09],
            0.76,
        ));
        frame.mat_trs(
            MeshId::Starfighter,
            [self.player_x, 0.48, PLAYER_Z],
            [0.72, 0.46, 0.72],
            if self.shield_t > 0.0 { pal[1] } else { pal[0] },
            if self.mut_t > 0.0 { 1.35 } else { 0.85 },
            MAT_CHROME,
        );
        frame.mat_trs(
            MeshId::BevelCube,
            [self.player_x, 0.64, PLAYER_Z - 0.06],
            [0.24, 0.14, 0.42],
            [0.04, 0.06, 0.11],
            0.04,
            MAT_LACQUER,
        );
        for sx in [-0.52_f32, 0.52_f32] {
            frame.mat_trs(
                MeshId::CapsuleLimb,
                [self.player_x + sx, 0.46, PLAYER_Z - 0.18],
                [0.10, 0.22, 0.10],
                pal[0],
                1.20,
                MAT_ENERGY,
            );
            if !self.reduced_motion {
                frame.streak_v3(
                    [self.player_x + sx * 0.48, 0.46, PLAYER_Z + 0.56],
                    [0.0, 0.0, 2.2],
                    0.12,
                    pal[0],
                    1.35,
                );
            }
        }
        if self.mut_t > 0.0 && self.world.invade_mutator() == InvadeMutator::CedarAegis {
            frame.mat_trs(
                MeshId::Ring,
                [self.player_x, 0.48, PLAYER_Z],
                [1.8, 0.16, 1.8],
                pal[0],
                1.25,
                MAT_ENERGY,
            );
        }
        for b in &self.bolts {
            let bcol = if b.friendly { pal[0] } else { pal[2] };
            frame.mat_trs(
                MeshId::Orb,
                [b.x, 0.48, b.z],
                if b.pierce {
                    [0.18, 0.18, 0.65]
                } else {
                    [0.14, 0.14, 0.42]
                },
                bcol,
                1.55,
                MAT_ENERGY,
            );
            if !self.reduced_motion {
                frame.streak_v3(
                    [b.x, 0.48, b.z],
                    [-b.vx * 0.08, 0.0, -b.vz * 0.08],
                    0.10,
                    bcol,
                    1.45,
                );
            }
        }
        frame.emit_rain(
            [0.0, 0.0, 0.2],
            self.time_s,
            self.world.optics(self.cvd_safe).rain,
            self.reduced_motion,
        );
        frame.emit_rings(&self.rings, 0.48, 0.35, 1.85);
        frame.emit_streaks(&self.sparks, 0.09, 0.42, 1.5);
    }

    fn hud(&self) -> HudSnapshot {
        let left = self.remaining() as i64;
        let f = [
            self.game_over,
            self.victory,
            self.mut_t > 0.0,
            self.ufo_x.is_some(),
        ];
        let ex = format!(
            "Wave {}/{MAX_STAGE} | Left {left}/{INVADERS} | Lives {}",
            self.stage + 1,
            self.lives
        );
        HudSnapshot::make(
            self.world.invade_title(),
            self.utc_day,
            self.score,
            ("Wave", i64::from(self.stage + 1)),
            ("Left", left),
            self.caption,
            f,
            ex,
        )
    }

    fn header_flags(&self) -> u32 {
        pack_header_flags(
            true,
            self.game_over,
            self.victory,
            self.reduced_motion,
            self.mut_t > 0.0,
            self.ufo_x.is_some(),
        )
    }
}
