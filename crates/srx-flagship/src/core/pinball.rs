//! Pure-Rust 3D Tactical Pinball / Neon Slingshot simulation (`gid = 5`) across the Trinity.

use crate::core::math::{Mat4, SplitMix64, Vec3, format_utc_day};
use crate::core::protocol::{
    AudioCue, HDR_FLAG_BOARD_ACTIVE, HDR_FLAG_GAME_OVER, HDR_FLAG_IS_MATCH3,
    HDR_FLAG_MAGNET_ACTIVE, HDR_FLAG_REDUCED_MOTION, HDR_FLAG_VICTORY, IN_BOARD, IN_JUMP, IN_LEFT,
    IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, InputState, MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION,
    OPT_RESTART,
};
use crate::core::scene::{HudSnapshot, InstanceDraw, ParticleDraw, RefractiveGemDraw, SceneFrame};
use crate::core::sim::{FlagshipGame, PinballMutator, WorldPack};

const X_MIN: f32 = -3.20;
const X_MAX: f32 = 3.20;
const Z_MIN: f32 = -4.80;
const Z_MAX: f32 = 4.80;
const DIV_X: f32 = 2.48;
const DIV_TOP_Z: f32 = -2.45;
const PLAY_CX: f32 = (X_MIN + DIV_X) * 0.5; // -0.36
const ARCH_CZ: f32 = -1.60;
const ARCH_R: f32 = 3.20;

const BALL_R: f32 = 0.21;
const GRAVITY_Z: f32 = 9.8;
const MAX_SPEED: f32 = 22.0;
const MAX_BALLS_LIVE: usize = 3;
const START_BALLS: i32 = 3;
const MAX_PARTICLES: usize = 64;
const SUBSTEPS: usize = 4;

const SHOOTER_X: f32 = 2.84;
const SHOOTER_Z: f32 = 3.85;

const FLIP_LEN: f32 = 1.16;
const FLIP_R: f32 = 0.13;
const FLIP_Z: f32 = 3.55;
const FLIP_L_X: f32 = PLAY_CX - 1.38; // -1.74
const FLIP_R_X: f32 = PLAY_CX + 1.38; // +1.02
const FLIP_REST_ANGLE: f32 = 0.46; // radians downward toward center
const FLIP_ACTIVE_ANGLE: f32 = -0.52; // radians upward toward center
const FLIP_UP_SPEED: f32 = 19.0;
const FLIP_DOWN_SPEED: f32 = 12.0;

const BUMPER_R: f32 = 0.42;
const CORE_POS: (f32, f32) = (PLAY_CX, -2.55);
const CORE_R: f32 = 0.34;
const BALL_SAVE_S: f32 = 10.0;
const OVERDRIVE_S: f32 = 6.0;

#[derive(Debug, Clone, Copy)]
pub struct Ball {
    pub x: f32,
    pub z: f32,
    pub vx: f32,
    pub vz: f32,
    pub in_shooter: bool,
    pub stuck_t: f32,
    pub trail: [(f32, f32); 4],
}

impl Ball {
    fn at_shooter() -> Self {
        Self {
            x: SHOOTER_X,
            z: SHOOTER_Z,
            vx: 0.0,
            vz: 0.0,
            in_shooter: true,
            stuck_t: 0.0,
            trail: [(SHOOTER_X, SHOOTER_Z); 4],
        }
    }

    fn speed(&self) -> f32 {
        (self.vx * self.vx + self.vz * self.vz).sqrt()
    }
}

#[derive(Debug, Clone, Copy)]
struct Bumper {
    x: f32,
    z: f32,
    r: f32,
    flash: f32,
    hue: usize,
}

#[derive(Debug, Clone, Copy)]
struct DropTarget {
    x: f32,
    z: f32,
    down: bool,
    flash: f32,
    bank: u8,
}

#[derive(Debug, Clone, Copy)]
struct Rollover {
    x: f32,
    z: f32,
    lit: bool,
    cd: f32,
}

#[derive(Debug, Clone, Copy)]
struct Slingshot {
    ax: f32,
    az: f32,
    bx: f32,
    bz: f32,
    flash: f32,
}

/// Deterministic pure-Rust 3D Tactical Pinball simulation.
pub struct PinballGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    stage: u8,
    rng: SplitMix64,
    time_s: f32,
    score: i64,
    balls_left: i32,
    multiplier: i32,
    balls: Vec<Ball>,
    bumpers: [Bumper; 3],
    targets: [DropTarget; 6],
    rollovers: [Rollover; 3],
    slings: [Slingshot; 2],
    flip_l_ang: f32,
    flip_r_ang: f32,
    flip_l_vel: f32,
    flip_r_vel: f32,
    plunger: f32,
    was_charging: bool,
    last_actions: u32,
    ball_save_t: f32,
    seals_lit: u8,
    overdrive_t: f32,
    core_flash: f32,
    core_cd: f32,
    nudge_cd: f32,
    nudge_count: u8,
    nudge_decay_t: f32,
    flash_t: f32,
    particles: Vec<(Vec3, Vec3, f32, [f32; 3])>,
    game_over: bool,
    victory: bool,
    cvd_safe: bool,
    reduced_motion: bool,
    caption: &'static str,
}

impl<W: WorldPack> PinballGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, flags: u32) -> Self {
        let s = stage % 3;
        let seed =
            (u64::from(utc_day) << 16) ^ (u64::from(s) * 0x9E37_79B9_7F4A_7C15) ^ 0x5049_4E42;
        let bumpers = stage_bumpers(s);
        let targets = [
            DropTarget {
                x: X_MIN + 0.24,
                z: -0.95,
                down: false,
                flash: 0.0,
                bank: 0,
            },
            DropTarget {
                x: X_MIN + 0.24,
                z: -0.05,
                down: false,
                flash: 0.0,
                bank: 0,
            },
            DropTarget {
                x: X_MIN + 0.24,
                z: 0.85,
                down: false,
                flash: 0.0,
                bank: 0,
            },
            DropTarget {
                x: DIV_X - 0.24,
                z: -0.95,
                down: false,
                flash: 0.0,
                bank: 1,
            },
            DropTarget {
                x: DIV_X - 0.24,
                z: -0.05,
                down: false,
                flash: 0.0,
                bank: 1,
            },
            DropTarget {
                x: DIV_X - 0.24,
                z: 0.85,
                down: false,
                flash: 0.0,
                bank: 1,
            },
        ];
        let rollovers = [
            Rollover {
                x: PLAY_CX - 1.0,
                z: -3.70,
                lit: false,
                cd: 0.0,
            },
            Rollover {
                x: PLAY_CX,
                z: -3.70,
                lit: false,
                cd: 0.0,
            },
            Rollover {
                x: PLAY_CX + 1.0,
                z: -3.70,
                lit: false,
                cd: 0.0,
            },
        ];
        let slings = [
            Slingshot {
                ax: PLAY_CX - 1.92,
                az: 1.45,
                bx: PLAY_CX - 1.18,
                bz: 2.55,
                flash: 0.0,
            },
            Slingshot {
                ax: PLAY_CX + 1.92,
                az: 1.45,
                bx: PLAY_CX + 1.18,
                bz: 2.55,
                flash: 0.0,
            },
        ];
        Self {
            world,
            utc_day,
            stage: s,
            rng: SplitMix64::new(seed),
            time_s: 0.0,
            score: 0,
            balls_left: START_BALLS,
            multiplier: 1,
            balls: vec![Ball::at_shooter()],
            bumpers,
            targets,
            rollovers,
            slings,
            flip_l_ang: FLIP_REST_ANGLE,
            flip_r_ang: -FLIP_REST_ANGLE,
            flip_l_vel: 0.0,
            flip_r_vel: 0.0,
            plunger: 0.0,
            was_charging: false,
            last_actions: 0,
            ball_save_t: 0.0,
            seals_lit: 0,
            overdrive_t: 0.0,
            core_flash: 0.0,
            core_cd: 0.0,
            nudge_cd: 0.0,
            nudge_count: 0,
            nudge_decay_t: 0.0,
            flash_t: 0.0,
            particles: Vec::with_capacity(MAX_PARTICLES),
            game_over: false,
            victory: false,
            cvd_safe: (flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (flags & OPT_REDUCED_MOTION) != 0,
            caption: world.pinball_caption_start(),
        }
    }

    pub fn score(&self) -> i64 {
        self.score
    }

    pub fn live_balls(&self) -> usize {
        self.balls.len()
    }

    pub fn balls_left(&self) -> i32 {
        self.balls_left
    }

    pub fn left_flipper_angle(&self) -> f32 {
        self.flip_l_ang
    }

    pub fn right_flipper_angle(&self) -> f32 {
        self.flip_r_ang
    }

    fn multiball_mult(&self) -> i64 {
        if self.balls.len() > 1 { 2 } else { 1 }
    }

    fn overdrive_points(&self, base: i64) -> i64 {
        let boosted = if self.overdrive_t > 0.0 {
            (base * 145) / 100
        } else {
            base
        };
        boosted * i64::from(self.multiplier) * self.multiball_mult()
    }

    fn spawn_burst(&mut self, x: f32, z: f32, count: usize, rgb: [f32; 3]) {
        for _ in 0..count {
            if self.particles.len() >= MAX_PARTICLES {
                break;
            }
            let vx = (self.rng.next_f32() - 0.5) * 5.2;
            let vy = 1.4 + self.rng.next_f32() * 3.0;
            let vz = (self.rng.next_f32() - 0.5) * 5.2;
            self.particles
                .push((Vec3::new(x, 0.25, z), Vec3::new(vx, vy, vz), 0.36, rgb));
        }
    }

    fn launch_shooter_ball(&mut self, audio: &mut Vec<u8>) {
        let vz = -(15.5 + self.plunger * 5.0);
        let vx = -0.35 - self.rng.next_f32() * 0.45;
        let mut launched = false;
        for b in &mut self.balls {
            if b.in_shooter {
                b.in_shooter = false;
                b.vx = vx;
                b.vz = vz;
                b.stuck_t = 0.0;
                launched = true;
            }
        }
        if launched {
            self.ball_save_t = BALL_SAVE_S;
            self.plunger = 0.0;
            self.caption = "Ball away! Keep it alive with flippers & slingshots.";
            audio.push(AudioCue::Jump as u8);
            self.spawn_burst(SHOOTER_X, SHOOTER_Z - 0.3, 8, [0.22, 0.90, 1.0]);
        }
    }

    fn trigger_mutator_core(&mut self, hit_pos: (f32, f32), audio: &mut Vec<u8>) {
        self.core_flash = 0.85;
        self.core_cd = 0.75;
        self.score += self.overdrive_points(200);
        let pal = self.world.match3_gem_palette(self.cvd_safe);
        match self.world.pinball_mutator() {
            PinballMutator::CedarLock => {
                self.seals_lit = (self.seals_lit + 1).min(3);
                self.spawn_burst(CORE_POS.0, CORE_POS.1, 10, pal[1]);
                if self.seals_lit >= 3 {
                    self.seals_lit = 0;
                    self.caption = "Cedar Lock Vault opened — 3-Ball Multiball (2x)!";
                    self.flash_t = 0.20;
                    audio.push(AudioCue::SpecialBlast as u8);
                    while self.balls.len() < MAX_BALLS_LIVE {
                        let sign = if self.balls.len() == 1 { -1.0 } else { 1.0 };
                        self.balls.push(Ball {
                            x: CORE_POS.0 + sign * 0.45,
                            z: CORE_POS.1 + 0.55,
                            vx: sign * (3.4 + self.rng.next_f32() * 1.8),
                            vz: 2.8 + self.rng.next_f32() * 2.0,
                            in_shooter: false,
                            stuck_t: 0.0,
                            trail: [(CORE_POS.0, CORE_POS.1); 4],
                        });
                    }
                } else {
                    self.caption = "Vault Seal locked! Light 3 seals for Multiball.";
                    audio.push(AudioCue::BoardOn as u8);
                }
            }
            PinballMutator::MagmaBoost => {
                self.overdrive_t = OVERDRIVE_S;
                self.flash_t = 0.16;
                self.caption = "Molten Overdrive active (6s) — +45% bumper score!";
                audio.push(AudioCue::SpecialBlast as u8);
                self.spawn_burst(CORE_POS.0, CORE_POS.1, 12, [1.0, 0.48, 0.12]);
            }
            PinballMutator::ChromaticSplit => {
                if self.balls.len() < MAX_BALLS_LIVE {
                    self.balls.push(Ball {
                        x: hit_pos.0 + 0.28,
                        z: hit_pos.1 + 0.40,
                        vx: 3.8 + self.rng.next_f32() * 1.8,
                        vz: 3.0,
                        in_shooter: false,
                        stuck_t: 0.0,
                        trail: [hit_pos; 4],
                    });
                    self.caption = "Chromatic Split — Twin optical ball deployed!";
                    self.flash_t = 0.14;
                    audio.push(AudioCue::Cascade as u8);
                    self.spawn_burst(CORE_POS.0, CORE_POS.1, 12, [0.36, 0.94, 1.0]);
                } else {
                    self.caption = "Chromatic resonance surge (+200)!";
                    audio.push(AudioCue::GemMatch as u8);
                }
            }
        }
    }

    fn apply_nudge(&mut self, audio: &mut Vec<u8>) {
        if self.nudge_cd > 0.0 || self.nudge_count >= 3 {
            self.caption = "Tilt warning! Wait for cabinet stabilizer.";
            return;
        }
        self.nudge_cd = 0.45;
        self.nudge_count += 1;
        self.nudge_decay_t = 4.0;
        let dir = if self.rng.next_f32() > 0.5 { 1.0 } else { -1.0 };
        for b in &mut self.balls {
            if !b.in_shooter {
                b.vx += dir * 2.2;
                b.vz -= 2.4;
            }
        }
        self.caption = "Cabinet nudged!";
        self.flash_t = 0.08;
        audio.push(AudioCue::LaneShift as u8);
    }

    fn step_flippers(&mut self, dt_s: f32, left_held: bool, right_held: bool) {
        let l_target = if left_held {
            FLIP_ACTIVE_ANGLE
        } else {
            FLIP_REST_ANGLE
        };
        let l_spd = if left_held {
            FLIP_UP_SPEED
        } else {
            FLIP_DOWN_SPEED
        };
        let dl = l_target - self.flip_l_ang;
        let l_step = dl.clamp(-l_spd * dt_s, l_spd * dt_s);
        self.flip_l_ang += l_step;
        self.flip_l_vel = l_step / dt_s.max(1e-4);

        let r_target = if right_held {
            -FLIP_ACTIVE_ANGLE
        } else {
            -FLIP_REST_ANGLE
        };
        let r_spd = if right_held {
            FLIP_UP_SPEED
        } else {
            FLIP_DOWN_SPEED
        };
        let dr = r_target - self.flip_r_ang;
        let r_step = dr.clamp(-r_spd * dt_s, r_spd * dt_s);
        self.flip_r_ang += r_step;
        self.flip_r_vel = r_step / dt_s.max(1e-4);
    }

    fn step_ball_physics(&mut self, dt: f32, audio: &mut Vec<u8>) {
        let pal = self.world.match3_gem_palette(self.cvd_safe);
        let mut pending_bursts: Vec<(f32, f32, usize, [f32; 3])> = Vec::new();
        let mut trigger_core: Option<(f32, f32)> = None;
        let mut banked_cleared: Option<u8> = None;
        let mut add_score = 0i64;
        let mut bumped = false;

        let f_l_ang = self.flip_l_ang;
        let f_r_ang = self.flip_r_ang;
        let f_l_vel = self.flip_l_vel;
        let f_r_vel = self.flip_r_vel;
        let overdrive = self.overdrive_t > 0.0;
        let b_kick = if overdrive { 12.6 } else { 10.6 };

        for b in &mut self.balls {
            if b.in_shooter {
                b.x = SHOOTER_X;
                b.z = SHOOTER_Z;
                b.vx = 0.0;
                b.vz = 0.0;
                continue;
            }
            b.vz += GRAVITY_Z * dt;
            let spd = b.speed();
            if spd > MAX_SPEED {
                let s = MAX_SPEED / spd;
                b.vx *= s;
                b.vz *= s;
            }
            b.x += b.vx * dt;
            b.z += b.vz * dt;

            // Left / right cabinet walls.
            if b.x < X_MIN + BALL_R {
                b.x = X_MIN + BALL_R;
                b.vx = b.vx.abs() * 0.72;
            }
            if b.x > X_MAX - BALL_R {
                b.x = X_MAX - BALL_R;
                b.vx = -b.vx.abs() * 0.72;
            }
            // Shooter lane inner divider (blocks re-entry from playfield side).
            if b.z > DIV_TOP_Z {
                if b.x > DIV_X - BALL_R && b.x < DIV_X + 0.08 && b.vx > 0.0 {
                    b.x = DIV_X - BALL_R;
                    b.vx = -b.vx.abs() * 0.72;
                } else if b.x >= DIV_X + 0.08 && b.x < DIV_X + BALL_R && b.vx < 0.0 {
                    b.x = DIV_X + BALL_R;
                    b.vx = b.vx.abs() * 0.65;
                }
            }
            // Smooth top semicircular arch guiding plunged balls into upper playfield.
            if b.z < ARCH_CZ {
                let dx = b.x;
                let dz = b.z - ARCH_CZ;
                let dist = (dx * dx + dz * dz).sqrt();
                let limit = ARCH_R - BALL_R;
                if dist > limit && dist > 1e-4 {
                    let nx = dx / dist;
                    let nz = dz / dist;
                    b.x = nx * limit;
                    b.z = ARCH_CZ + nz * limit;
                    let vn = b.vx * nx + b.vz * nz;
                    if vn > 0.0 {
                        b.vx -= 1.72 * vn * nx;
                        b.vz -= 1.72 * vn * nz;
                    }
                    // Gentle kick leftward if climbing the right side of the arch.
                    if b.x > 1.8 && b.vz < 0.0 {
                        b.vx -= 2.4 * dt * 10.0;
                    }
                }
            }
            if b.z < Z_MIN + BALL_R {
                b.z = Z_MIN + BALL_R;
                b.vz = b.vz.abs() * 0.72;
            }

            // Bottom apron angled walls flanking the drain gap.
            collide_segment(b, X_MIN, 4.10, PLAY_CX - 0.84, 4.82, 0.55, 0.0);
            collide_segment(b, DIV_X, 4.10, PLAY_CX + 0.84, 4.82, 0.55, 0.0);

            // Inlane guides feeding ball onto flippers.
            collide_segment(b, -2.95, 2.35, FLIP_L_X, FLIP_Z, 0.45, 0.0);
            collide_segment(b, 2.23, 2.35, FLIP_R_X, FLIP_Z, 0.45, 0.0);

            // Twin slingshots with neon kick.
            for sling in &mut self.slings {
                if collide_segment(b, sling.ax, sling.az, sling.bx, sling.bz, 0.90, 9.2) {
                    sling.flash = 0.25;
                    add_score += 50;
                    bumped = true;
                    pending_bursts.push((
                        (sling.ax + sling.bx) * 0.5,
                        (sling.az + sling.bz) * 0.5,
                        5,
                        pal[2],
                    ));
                }
            }

            // Articulated left and right flippers with tangential tip velocity.
            collide_flipper(b, FLIP_L_X, FLIP_Z, f_l_ang, 1.0, f_l_vel);
            collide_flipper(b, FLIP_R_X, FLIP_Z, f_r_ang, -1.0, f_r_vel);

            // Pop Bumpers.
            for bm in &mut self.bumpers {
                let dx = b.x - bm.x;
                let dz = b.z - bm.z;
                let min_d = bm.r + BALL_R;
                let d2 = dx * dx + dz * dz;
                if d2 < min_d * min_d && d2 > 1e-6 {
                    let d = d2.sqrt();
                    let nx = dx / d;
                    let nz = dz / d;
                    b.x = bm.x + nx * min_d;
                    b.z = bm.z + nz * min_d;
                    b.vx = nx * b_kick + (b.vx * 0.25);
                    b.vz = nz * b_kick + (b.vz * 0.25);
                    bm.flash = 0.30;
                    add_score += 100;
                    bumped = true;
                    pending_bursts.push((bm.x, bm.z, 6, pal[bm.hue % 6]));
                }
            }

            // Upper rollover lanes.
            for ro in &mut self.rollovers {
                if ro.cd <= 0.0 && (b.x - ro.x).abs() < 0.34 && (b.z - ro.z).abs() < 0.30 {
                    ro.lit = true;
                    ro.cd = 0.70;
                    add_score += 120;
                    bumped = true;
                    pending_bursts.push((ro.x, ro.z, 4, [0.24, 0.94, 0.76]));
                }
            }

            // Drop target banks (left = 0, right = 1).
            for t in &mut self.targets {
                if t.down {
                    continue;
                }
                if (b.x - t.x).abs() < 0.22 + BALL_R && (b.z - t.z).abs() < 0.30 + BALL_R {
                    t.down = true;
                    t.flash = 0.35;
                    b.vx = if t.bank == 0 {
                        b.vx.abs().max(4.5)
                    } else {
                        -b.vx.abs().max(4.5)
                    };
                    add_score += 150;
                    bumped = true;
                    pending_bursts.push((t.x, t.z, 6, pal[3]));
                    banked_cleared = Some(t.bank);
                }
            }

            // Center Mutator Core.
            if self.core_cd <= 0.0 {
                let dx = b.x - CORE_POS.0;
                let dz = b.z - CORE_POS.1;
                let min_d = CORE_R + BALL_R;
                let d2 = dx * dx + dz * dz;
                if d2 < min_d * min_d && d2 > 1e-6 {
                    let d = d2.sqrt();
                    let nx = dx / d;
                    let nz = dz / d;
                    b.x = CORE_POS.0 + nx * min_d;
                    b.z = CORE_POS.1 + nz * min_d;
                    b.vx = nx * 9.5;
                    b.vz = nz * 9.5;
                    trigger_core = Some((b.x, b.z));
                }
            }

            // Anti-stuck watchdog for any stalled non-shooter ball.
            if b.speed() < 0.65 && b.z < 3.4 {
                b.stuck_t += dt;
                if b.stuck_t > 1.4 {
                    b.vx = if b.x < PLAY_CX { 3.5 } else { -3.5 };
                    b.vz = -4.2;
                    b.stuck_t = 0.0;
                }
            } else {
                b.stuck_t = 0.0;
            }
        }

        if add_score > 0 {
            self.score += self.overdrive_points(add_score);
        }
        if bumped {
            audio.push(AudioCue::GemMatch as u8);
        }
        for (x, z, n, rgb) in pending_bursts {
            self.spawn_burst(x, z, n, rgb);
        }
        if let Some(bank) = banked_cleared {
            let all_down = self
                .targets
                .iter()
                .filter(|t| t.bank == bank)
                .all(|t| t.down);
            if all_down {
                self.multiplier = match self.multiplier {
                    1 => 2,
                    2 => 3,
                    _ => 5,
                };
                self.score += self.overdrive_points(600);
                for t in &mut self.targets {
                    if t.bank == bank {
                        t.down = false;
                        t.flash = 0.45;
                    }
                }
                self.caption = "Target bank cleared! Table multiplier increased.";
                audio.push(AudioCue::StageClear as u8);
            }
        }
        if self.rollovers.iter().all(|r| r.lit) {
            for r in &mut self.rollovers {
                r.lit = false;
            }
            self.score += self.overdrive_points(450);
            if self.world.pinball_mutator() == PinballMutator::CedarLock && self.core_cd <= 0.0 {
                trigger_core = Some((PLAY_CX, -3.70));
            } else {
                self.caption = "Rollover lanes complete (+450)!";
                audio.push(AudioCue::Cascade as u8);
            }
        }
        if let Some(pos) = trigger_core {
            self.trigger_mutator_core(pos, audio);
        }
    }
}

fn stage_bumpers(stage: u8) -> [Bumper; 3] {
    match stage % 3 {
        1 => [
            Bumper {
                x: PLAY_CX - 1.15,
                z: -1.15,
                r: BUMPER_R,
                flash: 0.0,
                hue: 0,
            },
            Bumper {
                x: PLAY_CX + 1.15,
                z: -1.15,
                r: BUMPER_R,
                flash: 0.0,
                hue: 1,
            },
            Bumper {
                x: PLAY_CX,
                z: 0.25,
                r: BUMPER_R,
                flash: 0.0,
                hue: 2,
            },
        ],
        2 => [
            Bumper {
                x: PLAY_CX,
                z: -1.75,
                r: BUMPER_R,
                flash: 0.0,
                hue: 3,
            },
            Bumper {
                x: PLAY_CX - 1.05,
                z: -0.45,
                r: BUMPER_R,
                flash: 0.0,
                hue: 1,
            },
            Bumper {
                x: PLAY_CX + 1.05,
                z: -0.45,
                r: BUMPER_R,
                flash: 0.0,
                hue: 4,
            },
        ],
        _ => [
            Bumper {
                x: PLAY_CX - 0.95,
                z: -1.65,
                r: BUMPER_R,
                flash: 0.0,
                hue: 0,
            },
            Bumper {
                x: PLAY_CX + 0.95,
                z: -1.65,
                r: BUMPER_R,
                flash: 0.0,
                hue: 1,
            },
            Bumper {
                x: PLAY_CX,
                z: -0.35,
                r: BUMPER_R,
                flash: 0.0,
                hue: 2,
            },
        ],
    }
}

fn collide_segment(
    b: &mut Ball,
    ax: f32,
    az: f32,
    bx: f32,
    bz: f32,
    restitution: f32,
    kick_speed: f32,
) -> bool {
    let abx = bx - ax;
    let abz = bz - az;
    let len2 = abx * abx + abz * abz;
    if len2 < 1e-6 {
        return false;
    }
    let t = (((b.x - ax) * abx + (b.z - az) * abz) / len2).clamp(0.0, 1.0);
    let cx = ax + abx * t;
    let cz = az + abz * t;
    let dx = b.x - cx;
    let dz = b.z - cz;
    let d2 = dx * dx + dz * dz;
    if d2 >= BALL_R * BALL_R || d2 < 1e-8 {
        return false;
    }
    let d = d2.sqrt();
    let nx = dx / d;
    let nz = dz / d;
    b.x = cx + nx * BALL_R;
    b.z = cz + nz * BALL_R;
    let vn = b.vx * nx + b.vz * nz;
    if vn < 0.0 {
        b.vx -= (1.0 + restitution) * vn * nx;
        b.vz -= (1.0 + restitution) * vn * nz;
    }
    if kick_speed > 0.0 {
        b.vx += nx * kick_speed;
        b.vz += nz * kick_speed;
    }
    true
}

fn collide_flipper(b: &mut Ball, px: f32, pz: f32, angle: f32, dir: f32, ang_vel: f32) {
    let ex = px + dir * FLIP_LEN * angle.cos();
    let ez = pz + FLIP_LEN * angle.sin();
    let abx = ex - px;
    let abz = ez - pz;
    let len2 = abx * abx + abz * abz;
    let t = (((b.x - px) * abx + (b.z - pz) * abz) / len2).clamp(0.0, 1.0);
    let cx = px + abx * t;
    let cz = pz + abz * t;
    let dx = b.x - cx;
    let dz = b.z - cz;
    let min_d = BALL_R + FLIP_R;
    let d2 = dx * dx + dz * dz;
    if d2 >= min_d * min_d || d2 < 1e-8 {
        return;
    }
    let d = d2.sqrt();
    let nx = dx / d;
    let nz = dz / d;
    b.x = cx + nx * min_d;
    b.z = cz + nz * min_d;
    // Flipper surface velocity at contact radius `t * FLIP_LEN`.
    let rx = cx - px;
    let rz = cz - pz;
    let fvx = -rz * ang_vel * dir;
    let fvz = rx * ang_vel * dir;
    let rvx = b.vx - fvx;
    let rvz = b.vz - fvz;
    let vn = rvx * nx + rvz * nz;
    if vn < 0.0 {
        let rest = if (dir > 0.0 && ang_vel < -2.0) || (dir < 0.0 && ang_vel > 2.0) {
            0.88
        } else {
            0.48
        };
        b.vx -= (1.0 + rest) * vn * nx;
        b.vz -= (1.0 + rest) * vn * nz;
        if (dir > 0.0 && ang_vel < -2.0) || (dir < 0.0 && ang_vel > 2.0) {
            let boost = 5.5 + t * 8.5;
            b.vz = b.vz.min(-boost * 0.72);
            b.vx += (t - 0.35) * 3.8 * dir;
        }
    }
}

impl<W: WorldPack> FlagshipGame for PinballGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        if (input.options & OPT_RESTART) != 0 {
            let opt = (input.options & (OPT_CVD_SAFE | OPT_REDUCED_MOTION))
                | if self.cvd_safe { OPT_CVD_SAFE } else { 0 };
            *self = Self::new(self.world, self.utc_day, self.stage, opt);
            return;
        }
        if (input.actions & IN_STAGE_NEXT) != 0 {
            let next = (self.stage + 1) % 3;
            let opt = if self.cvd_safe { OPT_CVD_SAFE } else { 0 }
                | if self.reduced_motion {
                    OPT_REDUCED_MOTION
                } else {
                    0
                };
            *self = Self::new(self.world, self.utc_day, next, opt);
            return;
        }
        self.cvd_safe = (input.options & OPT_CVD_SAFE) != 0;
        self.reduced_motion = (input.options & OPT_REDUCED_MOTION) != 0;

        let rising = input.actions & !self.last_actions;
        self.last_actions = input.actions;

        if self.game_over || self.victory || dt_s <= 0.0 || !dt_s.is_finite() {
            return;
        }
        let dt = dt_s.min(0.05);
        self.time_s += dt;
        self.flash_t = (self.flash_t - dt).max(0.0);
        self.ball_save_t = (self.ball_save_t - dt).max(0.0);
        self.overdrive_t = (self.overdrive_t - dt).max(0.0);
        self.core_flash = (self.core_flash - dt * 2.2).max(0.0);
        self.core_cd = (self.core_cd - dt).max(0.0);
        self.nudge_cd = (self.nudge_cd - dt).max(0.0);
        if self.nudge_count > 0 {
            self.nudge_decay_t -= dt;
            if self.nudge_decay_t <= 0.0 {
                self.nudge_count = self.nudge_count.saturating_sub(1);
                self.nudge_decay_t = 4.0;
            }
        }
        for bm in &mut self.bumpers {
            bm.flash = (bm.flash - dt * 2.5).max(0.0);
        }
        for t in &mut self.targets {
            t.flash = (t.flash - dt * 2.5).max(0.0);
        }
        for ro in &mut self.rollovers {
            ro.cd = (ro.cd - dt).max(0.0);
        }
        for sl in &mut self.slings {
            sl.flash = (sl.flash - dt * 2.8).max(0.0);
        }

        // Plunger charge/release (single Space tap launches immediately).
        let has_shooter = self.balls.iter().any(|b| b.in_shooter);
        let charging = (input.actions & (IN_JUMP | IN_ROLL)) != 0;
        if has_shooter {
            if charging {
                self.plunger = (self.plunger + dt * 1.45).min(1.0);
                self.was_charging = true;
            } else if self.was_charging {
                self.was_charging = false;
                self.launch_shooter_ball(audio);
            }
        } else {
            self.was_charging = false;
            self.plunger = 0.0;
        }
        if has_shooter && (rising & (IN_JUMP | IN_ROLL)) != 0 && self.plunger > 0.05 {
            self.launch_shooter_ball(audio);
            self.was_charging = false;
        }

        if (rising & IN_BOARD) != 0 {
            self.apply_nudge(audio);
        }

        let left_held = (input.actions & IN_LEFT) != 0;
        let right_held = (input.actions & IN_RIGHT) != 0;
        let sub_dt = dt / (SUBSTEPS as f32);
        for _ in 0..SUBSTEPS {
            self.step_flippers(sub_dt, left_held, right_held);
            self.step_ball_physics(sub_dt, audio);
        }

        // Shift ball trails once per frame.
        for b in &mut self.balls {
            b.trail[3] = b.trail[2];
            b.trail[2] = b.trail[1];
            b.trail[1] = b.trail[0];
            b.trail[0] = (b.x, b.z);
        }

        // Drain check.
        let mut drained = 0usize;
        self.balls.retain(|b| {
            if !b.in_shooter && b.z > Z_MAX + 0.35 {
                drained += 1;
                false
            } else {
                true
            }
        });
        if drained > 0 && self.balls.is_empty() {
            if self.ball_save_t > 0.0 {
                self.balls.push(Ball::at_shooter());
                self.caption = "Ball Save! Press Space or Down to relaunch.";
                audio.push(AudioCue::BoardOn as u8);
            } else if self.balls_left > 1 {
                self.balls_left -= 1;
                self.multiplier = 1;
                self.balls.push(Ball::at_shooter());
                self.caption = "Ball drained! Press Space or Down to launch next ball.";
                audio.push(AudioCue::Stumble as u8);
            } else {
                self.balls_left = 0;
                self.game_over = true;
                self.caption = "Game Over! Press R or Restart to play again.";
                audio.push(AudioCue::Crash as u8);
            }
        }

        self.particles.retain_mut(|p| {
            p.0 = p.0.add(p.1.scale(dt));
            p.1.y -= 7.8 * dt;
            p.2 -= dt;
            p.2 > 0.0
        });
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let diag = core::f32::consts::FRAC_PI_4;
        let pal = self.world.match3_gem_palette(self.cvd_safe);
        let rail_rgb = self.world.runner_rail_color();
        let accent = self.world.runner_courier_visor();

        frame.clear();
        frame.time_s = self.time_s;
        frame.camera.eye = Vec3::new(0.0, 10.2, 8.8);
        frame.camera.target = Vec3::new(0.0, 0.0, 0.35);
        frame.camera.fov_y_rad = 0.72;
        frame.fog_color = self.world.runner_bg_fog();
        frame.fog_density = 0.011;
        frame.light_dir = Vec3::new(-0.34, 0.86, 0.38).normalize();
        frame.light_color = self.world.runner_light();
        frame.puddle_strength = 0.16;
        frame.light_vp = Mat4::ortho(-6.5, 6.5, -7.0, 7.0, 0.5, 28.0).mul(Mat4::look_at(
            Vec3::new(-3.8, 12.0, 5.2),
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(0.0, 1.0, 0.0),
        ));
        frame.post_fx.is_match3 = true;
        frame.post_fx.reduced_motion = self.reduced_motion;
        frame.post_fx.flash_intensity = if self.reduced_motion {
            0.0
        } else {
            self.flash_t * 0.28
        };

        // Main playfield deck (Slab local: 9.6 x 0.2 x 8.4).
        frame.instances.push(InstanceDraw::new(
            MeshId::Slab,
            Mat4::trs([0.0, -0.14, 0.0], [0.72, 1.4, 1.22]),
            [0.09, 0.12, 0.19],
            0.0,
        ));

        // Perimeter cabinet rails (Rail local length = 8.4).
        frame.instances.push(InstanceDraw::new(
            MeshId::Rail,
            Mat4::trs([-3.32, -0.02, 0.0], [1.15, 1.35, 1.19]),
            rail_rgb,
            0.14,
        ));
        frame.instances.push(InstanceDraw::new(
            MeshId::Rail,
            Mat4::trs([3.32, -0.02, 0.0], [1.15, 1.35, 1.19]),
            rail_rgb,
            0.14,
        ));
        frame.instances.push(InstanceDraw::new(
            MeshId::Rail,
            Mat4::trrs(
                [0.0, -0.02, -4.96],
                core::f32::consts::FRAC_PI_2,
                0.0,
                0.0,
                [1.15, 1.35, 0.80],
            ),
            rail_rgb,
            0.14,
        ));
        // Bottom apron flanking rails.
        for x in [-2.35_f32, 2.35_f32] {
            frame.instances.push(InstanceDraw::new(
                MeshId::Rail,
                Mat4::trrs(
                    [x, -0.02, 4.88],
                    core::f32::consts::FRAC_PI_2,
                    0.0,
                    0.0,
                    [1.1, 1.2, 0.24],
                ),
                rail_rgb,
                0.14,
            ));
        }
        // Shooter divider rail.
        frame.instances.push(InstanceDraw::new(
            MeshId::Rail,
            Mat4::trs([DIV_X, -0.02, 1.05], [0.85, 1.2, 0.86]),
            accent,
            0.22,
        ));

        // Decorative glowing lane chevron pads + top rollover indicators.
        for i in 0..3 {
            let z = 1.65 - (i as f32) * 0.90;
            let glow = if self.overdrive_t > 0.0 {
                0.55
            } else {
                0.14 + 0.08 * ((self.time_s * 3.0 + i as f32).sin() * 0.5 + 0.5)
            };
            let c = if self.overdrive_t > 0.0 {
                [1.0, 0.48, 0.12]
            } else {
                accent
            };
            frame.instances.push(InstanceDraw::new(
                MeshId::BevelCube,
                Mat4::trrs([PLAY_CX, -0.10, z], diag, 0.0, 0.0, [0.55, 0.06, 0.42]),
                c,
                glow,
            ));
        }
        for ro in &self.rollovers {
            let em = if ro.lit { 0.88 } else { 0.12 };
            let col = if ro.lit {
                [0.24, 0.96, 0.72]
            } else {
                [0.18, 0.26, 0.36]
            };
            frame.instances.push(InstanceDraw::new(
                MeshId::BevelCube,
                Mat4::trrs([ro.x, -0.06, ro.z], diag, 0.0, 0.0, [0.46, 0.10, 0.68]),
                col,
                em,
            ));
        }

        // Angled inlane guide rails.
        push_rail_segment(frame, -2.95, 2.35, FLIP_L_X, FLIP_Z, rail_rgb, 0.18);
        push_rail_segment(frame, 2.23, 2.35, FLIP_R_X, FLIP_Z, rail_rgb, 0.18);

        // Twin slingshots.
        for sl in &self.slings {
            let col = if sl.flash > 0.0 {
                [1.0, 0.94, 0.46]
            } else {
                pal[2]
            };
            let em = 0.28 + sl.flash * 2.2;
            push_rail_segment(frame, sl.ax, sl.az, sl.bx, sl.bz, col, em);
        }

        // Drop targets.
        for t in &self.targets {
            let (y, sy, em) = if t.down {
                (-0.11, 0.06, 0.04)
            } else {
                (0.08, 0.38, 0.35 + t.flash * 1.4)
            };
            frame.instances.push(InstanceDraw::new(
                MeshId::BevelCube,
                Mat4::trrs([t.x, y, t.z], diag, 0.0, 0.0, [0.34, sy, 0.56]),
                pal[3],
                em,
            ));
        }

        // 3 Pop Bumpers (pedestal + refractive CutDiamond dome).
        for bm in &self.bumpers {
            let col = pal[bm.hue % 6];
            let em = 0.24 + bm.flash * 2.0 + if self.overdrive_t > 0.0 { 0.35 } else { 0.0 };
            frame.instances.push(InstanceDraw::new(
                MeshId::BevelCube,
                Mat4::trrs(
                    [bm.x, 0.04, bm.z],
                    diag,
                    0.0,
                    0.0,
                    [0.92 + bm.flash * 0.22, 0.28, 0.92 + bm.flash * 0.22],
                ),
                col,
                em,
            ));
            frame.refractive.push(RefractiveGemDraw::new(
                MeshId::CutDiamond,
                Mat4::trrs(
                    [bm.x, 0.38, bm.z],
                    self.time_s * 1.5,
                    0.0,
                    0.0,
                    [0.64 + bm.flash * 0.18; 3],
                ),
                col,
                0.92,
            ));
        }

        // Center Mutator Core.
        let core_col = match self.world.pinball_mutator() {
            PinballMutator::CedarLock => accent,
            PinballMutator::MagmaBoost => [1.0, 0.48, 0.12],
            PinballMutator::ChromaticSplit => [0.84, 0.38, 1.0],
        };
        frame.refractive.push(RefractiveGemDraw::new(
            MeshId::StarFacet,
            Mat4::trrs(
                [CORE_POS.0, 0.38 + self.core_flash * 0.14, CORE_POS.1],
                self.time_s * 2.1,
                0.0,
                0.0,
                [0.72 + self.core_flash * 0.20; 3],
            ),
            core_col,
            0.94,
        ));

        // Articulated plunger rod in shooter lane.
        frame.instances.push(InstanceDraw::new(
            MeshId::CapsuleLimb,
            Mat4::trrs(
                [SHOOTER_X, 0.14, SHOOTER_Z + 0.46 + self.plunger * 0.45],
                0.0,
                core::f32::consts::FRAC_PI_2,
                0.0,
                [0.55, 0.72, 0.55],
            ),
            accent,
            0.25 + self.plunger * 0.7,
        ));

        // Twin flippers (pivot cap + scaled Rail blade).
        push_flipper_mesh(
            frame,
            FLIP_L_X,
            FLIP_Z,
            self.flip_l_ang,
            1.0,
            accent,
            rail_rgb,
        );
        push_flipper_mesh(
            frame,
            FLIP_R_X,
            FLIP_Z,
            self.flip_r_ang,
            -1.0,
            accent,
            rail_rgb,
        );

        // Pinballs + subtle emissive trails.
        for b in &self.balls {
            let ball_col = if self.overdrive_t > 0.0 {
                [1.0, 0.62, 0.18]
            } else if self.balls.len() > 1 {
                accent
            } else {
                [0.92, 0.96, 1.0]
            };
            frame.instances.push(InstanceDraw::new(
                MeshId::Orb,
                Mat4::trs([b.x, 0.20, b.z], [0.54; 3]),
                ball_col,
                0.55,
            ));
            for (i, &(tx, tz)) in b.trail.iter().enumerate().skip(1) {
                let s = 0.28 - (i as f32) * 0.06;
                if s > 0.05 {
                    frame.instances.push(InstanceDraw::new(
                        MeshId::Orb,
                        Mat4::trs([tx, 0.16, tz], [s; 3]),
                        ball_col,
                        0.28,
                    ));
                }
            }
        }

        for p in &self.particles {
            frame.particles.push(ParticleDraw {
                pos: p.0,
                scale: 0.07 * (p.2 / 0.36).clamp(0.25, 1.0),
                rgb: p.3,
                emissive: 0.95,
            });
        }
    }

    fn hud(&self) -> HudSnapshot {
        HudSnapshot {
            title: self.world.pinball_title(),
            date_utc: format_utc_day(self.utc_day),
            score: self.score,
            metric_a_label: "Balls",
            metric_a: i64::from(self.balls_left),
            metric_b_label: "Mult",
            metric_b: i64::from(self.multiplier) * self.multiball_mult(),
            status: self.caption,
            game_over: self.game_over,
            victory: self.victory,
            board_active: self.overdrive_t > 0.0 || self.ball_save_t > 0.0,
            magnet_active: self.balls.len() > 1,
            share_line: format!(
                "{} {} | Score {} | Balls {} | {}x | Stage {}",
                self.world.pinball_title(),
                format_utc_day(self.utc_day),
                self.score,
                self.balls_left,
                i64::from(self.multiplier) * self.multiball_mult(),
                self.stage + 1
            ),
        }
    }

    fn header_flags(&self) -> u32 {
        let mut f = HDR_FLAG_IS_MATCH3;
        if self.game_over {
            f |= HDR_FLAG_GAME_OVER;
        }
        if self.victory {
            f |= HDR_FLAG_VICTORY;
        }
        if self.reduced_motion {
            f |= HDR_FLAG_REDUCED_MOTION;
        }
        if self.overdrive_t > 0.0 || self.ball_save_t > 0.0 {
            f |= HDR_FLAG_BOARD_ACTIVE;
        }
        if self.balls.len() > 1 {
            f |= HDR_FLAG_MAGNET_ACTIVE;
        }
        f
    }
}

fn push_rail_segment(
    frame: &mut SceneFrame,
    ax: f32,
    az: f32,
    bx: f32,
    bz: f32,
    rgb: [f32; 3],
    em: f32,
) {
    let dx = bx - ax;
    let dz = bz - az;
    let len = (dx * dx + dz * dz).sqrt().max(0.05);
    let yaw = dx.atan2(dz);
    frame.instances.push(InstanceDraw::new(
        MeshId::Rail,
        Mat4::trrs(
            [(ax + bx) * 0.5, 0.02, (az + bz) * 0.5],
            yaw,
            0.0,
            0.0,
            [0.85, 0.90, len / 8.4],
        ),
        rgb,
        em,
    ));
}

fn push_flipper_mesh(
    frame: &mut SceneFrame,
    px: f32,
    pz: f32,
    angle: f32,
    dir: f32,
    blade_rgb: [f32; 3],
    cap_rgb: [f32; 3],
) {
    let ex = px + dir * FLIP_LEN * angle.cos();
    let ez = pz + FLIP_LEN * angle.sin();
    let dx = ex - px;
    let dz = ez - pz;
    let yaw = dx.atan2(dz);
    frame.instances.push(InstanceDraw::new(
        MeshId::Orb,
        Mat4::trs([px, 0.14, pz], [0.40; 3]),
        cap_rgb,
        0.25,
    ));
    frame.instances.push(InstanceDraw::new(
        MeshId::Rail,
        Mat4::trrs(
            [(px + ex) * 0.5, 0.08, (pz + ez) * 0.5],
            yaw,
            0.0,
            0.0,
            [1.15, 1.05, FLIP_LEN / 8.4],
        ),
        blade_rgb,
        0.48,
    ));
}
