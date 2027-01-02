//! Pure-Rust 3D Neon Grid Bomber (`gid = 20`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, InstanceDraw, MAT_ASPHALT_WET, MAT_BRUSHED_STEEL, MAT_CARBON, MAT_CHROME,
    MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks, pack_header_flags,
    push_ring, step_rings, step_sparks,
};
use crate::core::sim::{BomberMutator, FlagshipGame, WorldPack};
use core::f32::consts::{FRAC_PI_2, TAU};

pub const COLS: usize = 11;
pub const ROWS: usize = 9;
const CELLS: usize = COLS * ROWS;
const MAX_STAGE: u8 = 3;
const START_LIVES: i32 = 3;
const CELL_SIZE: f32 = 1.24;
const BOMB_FUSE_S: f32 = 2.1;
const FLAME_LIFE_S: f32 = 0.45;
const MAX_SPARKS: usize = 72;
const MAX_RINGS: usize = 12;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cell {
    Empty = 0,
    Pillar = 1,
    Crate = 2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PowerKind {
    Range,
    Bomb,
    Speed,
}

#[derive(Clone, Copy)]
struct PowerUp {
    r: usize,
    c: usize,
    kind: PowerKind,
}

#[derive(Clone, Copy)]
struct Bomb {
    r: usize,
    c: usize,
    fuse: f32,
    range: usize,
    pass_through: bool,
    prism_diag: bool,
}

#[derive(Clone, Copy)]
struct Flame {
    r: usize,
    c: usize,
    ttl: f32,
    prism: bool,
}

#[derive(Clone, Copy)]
struct Drone {
    x: f32,
    z: f32,
    dir: u8, // 0=+x, 1=-x, 2=+z, 3=-z
    speed: f32,
    phase: f32,
}

fn cell_idx(r: usize, c: usize) -> usize {
    r * COLS + c
}

fn cell_world(r: usize, c: usize) -> [f32; 2] {
    let x = (c as f32 - (COLS as f32 - 1.0) * 0.5) * CELL_SIZE;
    let z = (r as f32 - (ROWS as f32 - 1.0) * 0.5) * CELL_SIZE;
    [x, z]
}

fn world_to_cell(x: f32, z: f32) -> (usize, usize) {
    let c = ((x / CELL_SIZE) + (COLS as f32 - 1.0) * 0.5)
        .round()
        .clamp(0.0, (COLS - 1) as f32) as usize;
    let r = ((z / CELL_SIZE) + (ROWS as f32 - 1.0) * 0.5)
        .round()
        .clamp(0.0, (ROWS - 1) as f32) as usize;
    (r, c)
}

fn dir_vec(dir: u8) -> (f32, f32) {
    match dir {
        0 => (1.0, 0.0),
        1 => (-1.0, 0.0),
        2 => (0.0, 1.0),
        _ => (0.0, -1.0),
    }
}

/// Deterministic pure-Rust 3D Neon Grid Bomber simulation.
pub struct BomberGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    stage: u8,
    rng: SplitMix64,
    time_s: f32,
    grid: [Cell; CELLS],
    px: f32,
    pz: f32,
    move_phase: f32,
    facing: f32,
    lives: i32,
    score: i64,
    bomb_cap: usize,
    blast_range: usize,
    speed_bonus: f32,
    bombs: Vec<Bomb>,
    flames: Vec<Flame>,
    drones: Vec<Drone>,
    powers: Vec<PowerUp>,
    portal_open: bool,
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

impl<W: WorldPack> BomberGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, flags: u32) -> Self {
        let s = stage % MAX_STAGE;
        let seed =
            (u64::from(utc_day) << 16) ^ (u64::from(s) * 0x9E37_79B9_7F4A_7C15) ^ 0x424F_4D42;
        let mut rng = SplitMix64::new(seed);
        let mut grid = [Cell::Empty; CELLS];
        for r in 0..ROWS {
            for c in 0..COLS {
                if r % 2 == 1 && c % 2 == 1 {
                    grid[cell_idx(r, c)] = Cell::Pillar;
                } else {
                    let safe_spawn = (r <= 1 && c <= 1) || (r >= ROWS - 2 && c >= COLS - 2);
                    let crate_pct = 52 + u64::from(s) * 6;
                    if !safe_spawn && (rng.next_u64() % 100) < crate_pct {
                        grid[cell_idx(r, c)] = Cell::Crate;
                    }
                }
            }
        }
        let drone_count = 3 + usize::from(s);
        let spots = [
            (0, COLS - 1),
            (ROWS - 1, 0),
            (ROWS - 1, COLS - 1),
            (4, 6),
            (2, 8),
        ];
        let mut drones = Vec::with_capacity(drone_count);
        for (i, &(r, c)) in spots.iter().take(drone_count).enumerate() {
            grid[cell_idx(r, c)] = Cell::Empty;
            if c > 0 && grid[cell_idx(r, c - 1)] != Cell::Pillar {
                grid[cell_idx(r, c - 1)] = Cell::Empty;
            }
            if r > 0 && grid[cell_idx(r - 1, c)] != Cell::Pillar {
                grid[cell_idx(r - 1, c)] = Cell::Empty;
            }
            let w = cell_world(r, c);
            drones.push(Drone {
                x: w[0],
                z: w[1],
                dir: ((i + usize::from(s)) % 4) as u8,
                speed: 2.1 + f32::from(s) * 0.35 + (i as f32) * 0.12,
                phase: rng.next_f32() * TAU,
            });
        }
        let spawn = cell_world(0, 0);
        Self {
            world,
            utc_day,
            stage: s,
            rng,
            time_s: 0.0,
            grid,
            px: spawn[0],
            pz: spawn[1],
            move_phase: 0.0,
            facing: 0.0,
            lives: START_LIVES,
            score: 0,
            bomb_cap: 1,
            blast_range: 2,
            speed_bonus: 0.0,
            bombs: Vec::with_capacity(6),
            flames: Vec::with_capacity(64),
            drones,
            powers: Vec::with_capacity(8),
            portal_open: false,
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
            caption: world.bomber_caption_start(),
        }
    }

    pub fn active_bombs(&self) -> usize {
        self.bombs.len()
    }

    pub fn drone_count(&self) -> usize {
        self.drones.len()
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    pub fn score(&self) -> i64 {
        self.score
    }

    pub fn player_cell(&self) -> (usize, usize) {
        world_to_cell(self.px, self.pz)
    }

    fn cell_blocked(&self, r: isize, c: isize, allow_bomb: Option<(usize, usize)>) -> bool {
        if r < 0 || c < 0 || r >= ROWS as isize || c >= COLS as isize {
            return true;
        }
        let (ru, cu) = (r as usize, c as usize);
        if self.grid[cell_idx(ru, cu)] != Cell::Empty {
            return true;
        }
        if allow_bomb != Some((ru, cu)) && self.bombs.iter().any(|b| b.r == ru && b.c == cu) {
            return true;
        }
        false
    }

    fn point_solid(&self, x: f32, z: f32, ignore_pass_through: bool) -> bool {
        let half_w = (COLS as f32) * CELL_SIZE * 0.5 - 0.36;
        let half_h = (ROWS as f32) * CELL_SIZE * 0.5 - 0.36;
        if x.abs() > half_w || z.abs() > half_h {
            return true;
        }
        let (r, c) = world_to_cell(x, z);
        if self.grid[cell_idx(r, c)] != Cell::Empty {
            return true;
        }
        for b in &self.bombs {
            if b.r == r && b.c == c && !(ignore_pass_through && b.pass_through) {
                return true;
            }
        }
        false
    }

    fn drop_bomb(&mut self, audio: &mut Vec<u8>) {
        if self.bombs.len() >= self.bomb_cap {
            return;
        }
        let (r, c) = world_to_cell(self.px, self.pz);
        if self.bombs.iter().any(|b| b.r == r && b.c == c) {
            return;
        }
        let extra = if self.mut_t > 0.0 && self.world.bomber_mutator() == BomberMutator::CedarBlast
        {
            1
        } else {
            0
        };
        let prism = self.mut_t > 0.0 && self.world.bomber_mutator() == BomberMutator::PrismCross;
        self.bombs.push(Bomb {
            r,
            c,
            fuse: BOMB_FUSE_S,
            range: (self.blast_range + extra).min(6),
            pass_through: true,
            prism_diag: prism,
        });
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
        match self.world.bomber_mutator() {
            BomberMutator::CedarBlast => {
                self.charge = 0.0;
                self.mut_t = 3.5;
                self.caption = "Cedar Blast active! Self-blast immune and +1 reach.";
                push_ring(
                    &mut self.rings,
                    [self.px, 0.25, self.pz],
                    pal[0],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                audio.push(AudioCue::BoardOn as u8);
            }
            BomberMutator::SlagChain => {
                if self.bombs.is_empty() {
                    return;
                }
                self.charge = 0.0;
                self.mut_t = 1.6;
                self.caption = "Slag Chain overcharge! All bombs detonate (+50% chain).";
                let queued = core::mem::take(&mut self.bombs);
                self.detonate_batch(queued, 1.5, audio);
            }
            BomberMutator::PrismCross => {
                self.charge = 0.0;
                self.mut_t = 4.0;
                self.caption = "Prism Cross active! Diagonal blasts and speed boost.";
                push_ring(
                    &mut self.rings,
                    [self.px, 0.25, self.pz],
                    pal[3],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                audio.push(AudioCue::BoardOn as u8);
            }
        }
    }

    fn detonate_batch(&mut self, initial: Vec<Bomb>, bonus_mul: f32, audio: &mut Vec<u8>) {
        let pal = self.palette();
        let mut queue = initial;
        let mut chain: i64 = 0;
        let mut head = 0usize;
        while head < queue.len() {
            let b = queue[head];
            head += 1;
            chain += 1;
            let bw = cell_world(b.r, b.c);
            self.flash_t = 0.35;
            push_ring(
                &mut self.rings,
                [bw[0], 0.24, bw[1]],
                pal[1],
                MAX_RINGS,
                self.reduced_motion,
            );
            emit_sparks(
                &mut self.sparks,
                &mut self.rng,
                self.reduced_motion,
                MAX_SPARKS,
                [bw[0], 0.45, bw[1]],
                pal[1],
                10,
            );
            self.add_flame(b.r, b.c, b.prism_diag, &mut queue);
            let dirs: &[(isize, isize)] = if b.prism_diag {
                &[
                    (1, 0),
                    (-1, 0),
                    (0, 1),
                    (0, -1),
                    (1, 1),
                    (1, -1),
                    (-1, 1),
                    (-1, -1),
                ]
            } else {
                &[(1, 0), (-1, 0), (0, 1), (0, -1)]
            };
            for &(dr, dc) in dirs {
                let reach = if dr != 0 && dc != 0 {
                    b.range.saturating_sub(1).max(1)
                } else {
                    b.range
                };
                for step in 1..=reach {
                    let nr = b.r as isize + dr * step as isize;
                    let nc = b.c as isize + dc * step as isize;
                    if nr < 0 || nc < 0 || nr >= ROWS as isize || nc >= COLS as isize {
                        break;
                    }
                    let (ru, cu) = (nr as usize, nc as usize);
                    let idx = cell_idx(ru, cu);
                    if self.grid[idx] == Cell::Pillar {
                        break;
                    }
                    self.add_flame(ru, cu, b.prism_diag, &mut queue);
                    if self.grid[idx] == Cell::Crate {
                        self.grid[idx] = Cell::Empty;
                        let cw = cell_world(ru, cu);
                        self.score += ((25 * chain) as f32 * bonus_mul) as i64;
                        self.charge = (self.charge + 12.0).min(100.0);
                        emit_sparks(
                            &mut self.sparks,
                            &mut self.rng,
                            self.reduced_motion,
                            MAX_SPARKS,
                            [cw[0], 0.5, cw[1]],
                            pal[0],
                            8,
                        );
                        if (self.rng.next_u64() % 100) < 34 && self.powers.len() < 6 {
                            let kind = match self.rng.next_u64() % 3 {
                                0 => PowerKind::Range,
                                1 => PowerKind::Bomb,
                                _ => PowerKind::Speed,
                            };
                            self.powers.push(PowerUp { r: ru, c: cu, kind });
                        }
                        break;
                    }
                }
            }
        }
        if chain > 1 {
            self.score += (((chain - 1) * 50) as f32 * bonus_mul) as i64;
        }
        audio.push(AudioCue::SpecialBlast as u8);
    }

    fn add_flame(&mut self, r: usize, c: usize, prism: bool, chain_q: &mut Vec<Bomb>) {
        if let Some(pos) = self.bombs.iter().position(|b| b.r == r && b.c == c) {
            chain_q.push(self.bombs.remove(pos));
        }
        if let Some(f) = self.flames.iter_mut().find(|f| f.r == r && f.c == c) {
            f.ttl = FLAME_LIFE_S;
            f.prism |= prism;
        } else {
            self.flames.push(Flame {
                r,
                c,
                ttl: FLAME_LIFE_S,
                prism,
            });
        }
    }

    fn hurt(&mut self, audio: &mut Vec<u8>) {
        if self.shield_t > 0.0 || self.game_over || self.victory {
            return;
        }
        self.lives -= 1;
        self.shield_t = 2.0;
        self.flash_t = 0.45;
        if self.lives <= 0 {
            self.game_over = true;
            self.caption = "Out of lives! Press R or Restart to retry sector.";
            audio.push(AudioCue::Crash as u8);
        } else {
            let spawn = cell_world(0, 0);
            self.px = spawn[0];
            self.pz = spawn[1];
            self.caption = "Hull damaged! Spawn shield active.";
            audio.push(AudioCue::Stumble as u8);
        }
    }

    fn step_drones(&mut self, dt_s: f32) {
        let drones = core::mem::take(&mut self.drones);
        let mut next = Vec::with_capacity(drones.len());
        for mut d in drones {
            d.phase += dt_s * 5.0;
            let (vx, vz) = dir_vec(d.dir);
            let nx = d.x + vx * d.speed * dt_s;
            let nz = d.z + vz * d.speed * dt_s;
            if self.point_solid(nx + vx * 0.34, nz + vz * 0.34, false) {
                let (r, c) = world_to_cell(d.x, d.z);
                let mut opts = [0u8; 4];
                let mut cnt = 0usize;
                let deltas = [(0, 1, 0u8), (0, -1, 1), (1, 0, 2), (-1, 0, 3)];
                for (dr, dc, dd) in deltas {
                    if !self.cell_blocked(r as isize + dr, c as isize + dc, None) {
                        opts[cnt] = dd;
                        cnt += 1;
                    }
                }
                if cnt > 0 {
                    d.dir = opts[self.rng.draw_index(cnt)];
                } else {
                    d.dir ^= 1;
                }
            } else {
                d.x = nx;
                d.z = nz;
            }
            next.push(d);
        }
        self.drones = next;
    }

    fn step_hazards(&mut self, audio: &mut Vec<u8>) {
        let pal = self.palette();
        let self_immune =
            self.mut_t > 0.0 && self.world.bomber_mutator() == BomberMutator::CedarBlast;
        let (pr, pc) = world_to_cell(self.px, self.pz);
        if !self_immune && self.flames.iter().any(|f| f.r == pr && f.c == pc) {
            self.hurt(audio);
        }
        let drones = core::mem::take(&mut self.drones);
        let mut kept = Vec::with_capacity(drones.len());
        let mut killed = 0i64;
        for d in drones {
            let (dr, dc) = world_to_cell(d.x, d.z);
            if self.flames.iter().any(|f| f.r == dr && f.c == dc) {
                killed += 1;
                self.score += 200 * killed;
                self.charge = (self.charge + 28.0).min(100.0);
                push_ring(
                    &mut self.rings,
                    [d.x, 0.35, d.z],
                    pal[2],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                emit_sparks(
                    &mut self.sparks,
                    &mut self.rng,
                    self.reduced_motion,
                    MAX_SPARKS,
                    [d.x, 0.5, d.z],
                    pal[2],
                    10,
                );
                audio.push(AudioCue::Cascade as u8);
            } else {
                if (d.x - self.px).hypot(d.z - self.pz) < 0.68 {
                    self.hurt(audio);
                }
                kept.push(d);
            }
        }
        self.drones = kept;
        if self.drones.is_empty() && !self.portal_open {
            self.portal_open = true;
            self.score += 300;
            self.caption = "Sector clear! Reach the exit portal at the far corner.";
            audio.push(AudioCue::StageClear as u8);
        }
        let (pr, pc) = world_to_cell(self.px, self.pz);
        if let Some(pos) = self.powers.iter().position(|p| p.r == pr && p.c == pc) {
            let pu = self.powers.remove(pos);
            match pu.kind {
                PowerKind::Range => self.blast_range = (self.blast_range + 1).min(5),
                PowerKind::Bomb => self.bomb_cap = (self.bomb_cap + 1).min(4),
                PowerKind::Speed => self.speed_bonus = (self.speed_bonus + 0.55).min(1.65),
            }
            self.score += 100;
            audio.push(AudioCue::Pickup as u8);
        }
        if self.portal_open && pr == ROWS - 1 && pc == COLS - 1 {
            if self.stage + 1 >= MAX_STAGE {
                self.victory = true;
                self.score += 1_000;
                self.caption = "Victory! All three grid sectors cleared.";
                audio.push(AudioCue::StageClear as u8);
            } else {
                let next_s = self.stage + 1;
                let keep_score = self.score;
                let keep_lives = self.lives;
                let flags = if self.cvd_safe { OPT_CVD_SAFE } else { 0 }
                    | if self.reduced_motion {
                        OPT_REDUCED_MOTION
                    } else {
                        0
                    };
                *self = Self::new(self.world, self.utc_day, next_s, flags);
                self.score = keep_score + 500;
                self.lives = keep_lives;
                audio.push(AudioCue::StageClear as u8);
            }
        }
    }
}

impl<W: WorldPack> FlagshipGame for BomberGame<W> {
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
        self.mut_t = (self.mut_t - dt_s).max(0.0);
        self.shield_t = (self.shield_t - dt_s).max(0.0);
        self.flash_t = (self.flash_t - dt_s).max(0.0);
        step_sparks(&mut self.sparks, dt_s, 10.0);
        step_rings(&mut self.rings, dt_s, FLAME_LIFE_S);

        let mut mx = 0.0_f32;
        let mut mz = 0.0_f32;
        if (input.actions & IN_RIGHT) != 0 {
            mx += 1.0;
        }
        if (input.actions & IN_LEFT) != 0 {
            mx -= 1.0;
        }
        if (input.actions & IN_ROLL) != 0 {
            mz += 1.0;
        }
        if (input.actions & IN_JUMP) != 0 {
            mz -= 1.0;
        }
        if mx != 0.0 || mz != 0.0 {
            let len = mx.hypot(mz);
            mx /= len;
            mz /= len;
            let spd = (4.2 + self.speed_bonus)
                * if self.mut_t > 0.0 && self.world.bomber_mutator() == BomberMutator::PrismCross {
                    1.28
                } else {
                    1.0
                };
            let nx = self.px + mx * spd * dt_s;
            let nz = self.pz + mz * spd * dt_s;
            if !self.point_solid(nx, self.pz, true) {
                self.px = nx;
            }
            if !self.point_solid(self.px, nz, true) {
                self.pz = nz;
            }
            self.facing = mx.atan2(mz);
            self.move_phase += dt_s * 12.0;
        }
        let (pr, pc) = world_to_cell(self.px, self.pz);
        for b in &mut self.bombs {
            if b.pass_through && (b.r != pr || b.c != pc) {
                b.pass_through = false;
            }
        }
        if (rising & IN_SWAP) != 0 {
            self.drop_bomb(audio);
        }
        if (rising & IN_BOARD) != 0 {
            self.trigger_mutator(audio);
        }
        self.flames.retain_mut(|f| {
            f.ttl -= dt_s;
            f.ttl > 0.0
        });
        let mut ready = Vec::new();
        let mut keep = Vec::with_capacity(self.bombs.len());
        for mut b in self.bombs.drain(..) {
            b.fuse -= dt_s;
            if b.fuse <= 0.0 {
                ready.push(b);
            } else {
                keep.push(b);
            }
        }
        self.bombs = keep;
        if !ready.is_empty() {
            self.detonate_batch(ready, 1.0, audio);
        }
        self.step_drones(dt_s);
        self.step_hazards(audio);
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let pal = self.palette();
        let deck_w = (COLS as f32) * CELL_SIZE + 0.6;
        let deck_d = (ROWS as f32) * CELL_SIZE + 0.6;
        frame.setup_top(self.time_s, 1.0, [0.0, 13.6, 12.2], [0.0, 0.1, 0.35], 0.58);
        frame.set_env(
            [0.024, 0.032, 0.064],
            0.02,
            self.world.runner_light(),
            [-0.38, 0.90, 0.34],
            0.82,
        );
        frame.ortho_light(
            [-10.5, 10.5, -9.5, 9.5, 0.5, 34.0],
            [-4.5, 14.0, 8.0],
            [0.0, 0.2, 0.0],
        );
        frame.set_fx(self.reduced_motion, self.flash_t * 0.42, false);
        frame.mirror_floor_y = Some(-0.10);
        frame.push_light([self.px, 1.8, self.pz], 7.5, pal[0], 1.5);
        if let Some(f) = self.flames.first() {
            let fw = cell_world(f.r, f.c);
            frame.push_light([fw[0], 1.4, fw[1]], 9.5, pal[1], 2.1);
        } else if let Some(b) = self.bombs.first() {
            let bw = cell_world(b.r, b.c);
            frame.push_light([bw[0], 1.1, bw[1]], 7.5, pal[1], 1.7);
        } else {
            frame.push_light([0.0, 4.0, 0.0], 11.0, pal[2], 1.1);
        }
        frame.mat_trs(
            MeshId::Slab,
            [0.0, -0.10, 0.0],
            [deck_w / 9.6, 1.0, deck_d / 8.4],
            [0.016, 0.022, 0.036],
            0.0,
            MAT_ASPHALT_WET,
        );
        for sx in [-deck_w * 0.5, deck_w * 0.5] {
            frame.mat_trs(
                MeshId::Rail,
                [sx, -0.10, 0.0],
                [0.95, 1.8, deck_d / 8.4],
                pal[0],
                0.68,
                MAT_BRUSHED_STEEL,
            );
        }
        for sz in [-deck_d * 0.5, deck_d * 0.5] {
            frame.mat_trrs(
                MeshId::Rail,
                [0.0, -0.10, sz],
                [FRAC_PI_2, 0.0, 0.0],
                [0.95, 1.8, deck_w / 8.4],
                pal[0],
                0.68,
                MAT_BRUSHED_STEEL,
            );
        }
        for sx in [-deck_w * 0.5, deck_w * 0.5] {
            for sz in [-deck_d * 0.5, deck_d * 0.5] {
                frame.mat_trs(
                    MeshId::BevelCube,
                    [sx, 0.24, sz],
                    [0.42, 0.70, 0.42],
                    [0.22, 0.28, 0.38],
                    0.12,
                    MAT_CHROME,
                );
                frame.mat_trs(
                    MeshId::BevelCube,
                    [sx, 0.60, sz],
                    [0.36, 0.08, 0.36],
                    pal[0],
                    1.15,
                    MAT_ENERGY,
                );
            }
        }
        for r in 0..ROWS {
            for c in 0..COLS {
                let w = cell_world(r, c);
                match self.grid[cell_idx(r, c)] {
                    Cell::Pillar => {
                        frame.instances.push(InstanceDraw::contact_shadow(
                            [w[0], -0.086, w[1]],
                            0.62,
                            0.62,
                            [0.03, 0.04, 0.08],
                            0.74,
                        ));
                        frame.mat_trs(
                            MeshId::BevelCube,
                            [w[0], 0.44, w[1]],
                            [1.04, 1.12, 1.04],
                            [0.26, 0.31, 0.42],
                            0.08,
                            MAT_BRUSHED_STEEL,
                        );
                        frame.mat_trs(
                            MeshId::BevelCube,
                            [w[0], 0.94, w[1]],
                            [0.88, 0.06, 0.88],
                            pal[0],
                            0.85,
                            MAT_ENERGY,
                        );
                        frame.mat_trs(
                            MeshId::BevelCube,
                            [w[0], 1.01, w[1]],
                            [0.76, 0.09, 0.76],
                            [0.78, 0.84, 0.94],
                            0.18,
                            MAT_CHROME,
                        );
                    }
                    Cell::Crate => {
                        frame.instances.push(InstanceDraw::contact_shadow(
                            [w[0], -0.086, w[1]],
                            0.56,
                            0.56,
                            [0.04, 0.04, 0.08],
                            0.62,
                        ));
                        frame.mat_trs(
                            MeshId::BevelCube,
                            [w[0], 0.32, w[1]],
                            [0.88, 0.88, 0.88],
                            [0.42, 0.24, 0.16],
                            0.18,
                            MAT_LACQUER,
                        );
                        frame.mat_trs(
                            MeshId::BevelCube,
                            [w[0], 0.32, w[1]],
                            [0.93, 0.12, 0.93],
                            pal[1],
                            0.82,
                            MAT_ENERGY,
                        );
                        frame.mat_trs(
                            MeshId::BevelCube,
                            [w[0], 0.75, w[1]],
                            [0.66, 0.06, 0.66],
                            [0.32, 0.38, 0.48],
                            0.10,
                            MAT_BRUSHED_STEEL,
                        );
                    }
                    Cell::Empty => {}
                }
            }
        }
        if self.portal_open {
            let pw = cell_world(ROWS - 1, COLS - 1);
            frame.instances.push(InstanceDraw::contact_shadow(
                [pw[0], -0.086, pw[1]],
                0.66,
                0.66,
                [0.03, 0.04, 0.08],
                0.68,
            ));
            frame.mat_trrs(
                MeshId::Ring,
                [pw[0], 0.02, pw[1]],
                [self.time_s * 2.4, 0.0, 0.0],
                [0.92, 0.20, 0.92],
                pal[3],
                1.45,
                MAT_ENERGY,
            );
            frame.gem_trrs(
                MeshId::OctaGem,
                [pw[0], 0.68 + (self.time_s * 3.0).sin() * 0.12, pw[1]],
                [self.time_s * 2.0, 0.0, 0.0],
                [0.38; 3],
                pal[3],
                0.95,
            );
        }
        for pu in &self.powers {
            let pw = cell_world(pu.r, pu.c);
            let pcol = match pu.kind {
                PowerKind::Range => pal[1],
                PowerKind::Bomb => pal[0],
                PowerKind::Speed => pal[3],
            };
            frame.instances.push(InstanceDraw::contact_shadow(
                [pw[0], -0.086, pw[1]],
                0.38,
                0.38,
                [0.03, 0.04, 0.08],
                0.60,
            ));
            frame.mat_trs(
                MeshId::Ring,
                [pw[0], -0.04, pw[1]],
                [0.44, 0.08, 0.44],
                pcol,
                1.05,
                MAT_ENERGY,
            );
            frame.gem_trrs(
                MeshId::CutDiamond,
                [pw[0], 0.54 + (self.time_s * 4.0).sin() * 0.10, pw[1]],
                [self.time_s * 2.8, 0.0, 0.0],
                [0.38; 3],
                pcol,
                0.94,
            );
        }
        for b in &self.bombs {
            let bw = cell_world(b.r, b.c);
            let pulse = 1.0 + (self.time_s * (14.0 - b.fuse * 4.0)).sin() * 0.12;
            frame.instances.push(InstanceDraw::contact_shadow(
                [bw[0], -0.086, bw[1]],
                0.50,
                0.50,
                [0.03, 0.04, 0.08],
                0.72,
            ));
            frame.mat_trs(
                MeshId::Orb,
                [bw[0], -0.10 + 0.27 * pulse, bw[1]],
                [0.64 * pulse; 3],
                [0.12, 0.15, 0.22],
                0.15,
                MAT_CARBON,
            );
            frame.mat_trs(
                MeshId::Ring,
                [bw[0], -0.10 + 0.52 * pulse, bw[1]],
                [0.24, 0.10, 0.24],
                [0.84, 0.88, 0.95],
                0.20,
                MAT_CHROME,
            );
            frame.mat_trs(
                MeshId::Orb,
                [bw[0], -0.10 + 0.60 * pulse, bw[1]],
                [0.18; 3],
                pal[1],
                1.85,
                MAT_ENERGY,
            );
            frame.mat_trs(
                MeshId::Ring,
                [bw[0], -0.06, bw[1]],
                [0.58 * pulse, 0.08, 0.58 * pulse],
                if b.prism_diag { pal[3] } else { pal[1] },
                1.20,
                MAT_ENERGY,
            );
        }
        for f in &self.flames {
            let fw = cell_world(f.r, f.c);
            let k = (f.ttl / FLAME_LIFE_S).clamp(0.15, 1.0);
            frame.mat_trs(
                MeshId::BevelCube,
                [fw[0], 0.24, fw[1]],
                [0.96 * k, 0.70 * k, 0.96 * k],
                if f.prism { pal[3] } else { pal[1] },
                1.85 * k,
                MAT_ENERGY,
            );
            frame.mat_trs(
                MeshId::Orb,
                [fw[0], 0.28, fw[1]],
                [0.78 * k, 0.82 * k, 0.78 * k],
                [1.0, 0.92, 0.72],
                2.20 * k,
                MAT_ENERGY,
            );
        }
        for d in &self.drones {
            let bob = (d.phase).sin() * 0.09;
            let (dx, dz) = dir_vec(d.dir);
            frame.instances.push(InstanceDraw::contact_shadow(
                [d.x, -0.086, d.z],
                0.46,
                0.46,
                [0.03, 0.04, 0.08],
                0.66,
            ));
            frame.gem_trrs(
                MeshId::OctaGem,
                [d.x, 0.60 + bob, d.z],
                [d.phase * 0.6, 0.0, 0.0],
                [0.44, 0.40, 0.44],
                pal[2],
                0.92,
            );
            frame.mat_trrs(
                MeshId::Ring,
                [d.x, 0.52 + bob, d.z],
                [-d.phase, 0.0, 0.0],
                [0.58, 0.10, 0.58],
                pal[2],
                1.2,
                MAT_ENERGY,
            );
            frame.mat_trs(
                MeshId::Orb,
                [d.x + dx * 0.22, 0.62 + bob, d.z + dz * 0.22],
                [0.16; 3],
                [1.0, 0.34, 0.26],
                1.65,
                MAT_ENERGY,
            );
        }
        // Properly yawed and grounded articulated hero rig.
        let bob = self.move_phase.sin().abs() * 0.06;
        let stride = self.move_phase.sin() * 0.14;
        let (fx, fz) = self.facing.sin_cos();
        let (rx, rz) = (fz, -fx);
        frame.instances.push(InstanceDraw::contact_shadow(
            [self.px, -0.086, self.pz],
            0.50,
            0.50,
            [0.03, 0.04, 0.08],
            0.76,
        ));
        for side in [-0.14_f32, 0.14_f32] {
            let leg_s = if side < 0.0 { stride } else { -stride };
            frame.mat_trrs(
                MeshId::CapsuleLimb,
                [
                    self.px + rx * side + fx * leg_s * 0.65,
                    0.10,
                    self.pz + rz * side + fz * leg_s * 0.65,
                ],
                [self.facing, leg_s * 1.6, 0.0],
                [0.22, 0.36, 0.22],
                [0.14, 0.18, 0.26],
                0.08,
                MAT_CARBON,
            );
        }
        for side in [-0.27_f32, 0.27_f32] {
            let arm_s = if side < 0.0 { -stride } else { stride };
            frame.mat_trrs(
                MeshId::CapsuleLimb,
                [
                    self.px + rx * side + fx * arm_s * 0.45,
                    0.52 + bob,
                    self.pz + rz * side + fz * arm_s * 0.45,
                ],
                [self.facing, arm_s * 1.4, 0.0],
                [0.17, 0.28, 0.17],
                [0.24, 0.30, 0.40],
                0.12,
                MAT_BRUSHED_STEEL,
            );
        }
        let body_col = if self.shield_t > 0.0 { pal[1] } else { pal[0] };
        frame.mat_trrs(
            MeshId::BevelCube,
            [self.px, 0.50 + bob, self.pz],
            [self.facing, 0.0, 0.0],
            [0.46, 0.48, 0.34],
            body_col,
            0.45,
            MAT_LACQUER,
        );
        frame.mat_trs(
            MeshId::Orb,
            [self.px, 0.90 + bob, self.pz],
            [0.42; 3],
            [0.88, 0.92, 0.98],
            0.18,
            MAT_CHROME,
        );
        frame.mat_trrs(
            MeshId::BevelCube,
            [self.px + fx * 0.15, 0.91 + bob, self.pz + fz * 0.15],
            [self.facing, 0.0, 0.0],
            [0.26, 0.10, 0.10],
            [0.92, 0.98, 1.0],
            1.45,
            MAT_ENERGY,
        );
        if self.mut_t > 0.0 && self.world.bomber_mutator() == BomberMutator::CedarBlast {
            frame.mat_trs(
                MeshId::Ring,
                [self.px, 0.56, self.pz],
                [0.95, 0.14, 0.95],
                pal[0],
                1.35,
                MAT_ENERGY,
            );
        }
        frame.emit_rain(
            [0.0, 0.0, 0.0],
            self.time_s,
            self.world.optics(self.cvd_safe).rain,
            self.reduced_motion,
        );
        frame.emit_rings(&self.rings, FLAME_LIFE_S, 0.30, 1.9);
        frame.emit_streaks(&self.sparks, 0.09, 0.42, 1.5);
    }

    fn hud(&self) -> HudSnapshot {
        let f = [
            self.game_over,
            self.victory,
            self.mut_t > 0.0,
            self.portal_open,
        ];
        let ex = format!(
            "Sector {}/{MAX_STAGE} | Drones {} | Lives {}",
            self.stage + 1,
            self.drones.len(),
            self.lives
        );
        HudSnapshot::make(
            self.world.bomber_title(),
            self.utc_day,
            self.score,
            ("Sector", i64::from(self.stage + 1)),
            ("Drones", self.drones.len() as i64),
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
            self.portal_open,
        )
    }
}
