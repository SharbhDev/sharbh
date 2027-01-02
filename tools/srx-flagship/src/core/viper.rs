//! Pure-Rust 3D Neon Fungal Viper (`gid = 24`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_ASPHALT_WET, MAT_BRUSHED_STEEL, MAT_CHROME, MAT_ENERGY, MAT_LACQUER,
    SceneFrame, ShockRing, Spark, emit_sparks, pack_header_flags, push_ring, step_rings,
    step_sparks,
};
use crate::core::sim::{FlagshipGame, ViperMutator, WorldPack};

const COLS: usize = 15;
const ROWS: usize = 16;
const PLAYER_MIN_ROW: usize = 12;
const CELL: f32 = 1.0;
const HALF_W: f32 = (COLS as f32) * CELL * 0.5;
const Z_TOP: f32 = -((ROWS as f32) * CELL * 0.5);
const MAX_STAGE: u8 = 3;
const START_LIVES: i32 = 3;
const MAX_BOLTS: usize = 10;
const MAX_SPARKS: usize = 72;
const MAX_RINGS: usize = 14;
const FIRE_CD: f32 = 0.14;
const MUT_CD: f32 = 8.0;

#[inline]
fn col_x(col: usize) -> f32 {
    -HALF_W + (col as f32 + 0.5) * CELL
}

#[inline]
fn row_z(row: usize) -> f32 {
    Z_TOP + (row as f32 + 0.5) * CELL
}

#[inline]
fn x_to_col(x: f32) -> usize {
    let raw = ((x + HALF_W) / CELL).floor() as i32;
    raw.clamp(0, (COLS - 1) as i32) as usize
}

#[inline]
fn z_to_row(z: f32) -> usize {
    let raw = ((z - Z_TOP) / CELL).floor() as i32;
    raw.clamp(0, (ROWS - 1) as i32) as usize
}

#[derive(Clone, Copy)]
struct Crystal {
    col: usize,
    row: usize,
    hp: u8,
    poisoned: bool,
}

#[derive(Clone, Copy)]
struct ViperSeg {
    col: usize,
    row: usize,
    prev_col: usize,
    prev_row: usize,
    dir: i32,
    is_head: bool,
    poison_dive: bool,
}

#[derive(Clone, Copy)]
struct Bolt {
    x: f32,
    z: f32,
    pierce: bool,
}

#[derive(Clone, Copy)]
struct Spider {
    active: bool,
    x: f32,
    z: f32,
    vx: f32,
    vz: f32,
    turn_t: f32,
}

/// Deterministic pure-Rust 3D Neon Fungal Viper / Centipede Shooter simulation.
pub struct ViperGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    stage: u8,
    score: i64,
    lives: i32,
    px: f32,
    pz: f32,
    last_ptr_x: f32,
    last_ptr_y: f32,
    fire_cd: f32,
    move_t: f32,
    move_interval: f32,
    crystals: Vec<Crystal>,
    chains: Vec<Vec<ViperSeg>>,
    bolts: Vec<Bolt>,
    spider: Spider,
    spider_cd: f32,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
    mut_t: f32,
    mut_cd: f32,
    prev_actions: u32,
    time_s: f32,
    flash_t: f32,
    cvd_safe: bool,
    reduced_motion: bool,
    game_over: bool,
    victory: bool,
    caption: &'static str,
}

impl<W: WorldPack> ViperGame<W> {
    pub fn new(world: W, utc_day: u32, start_stage: u8, flags: u32) -> Self {
        let stage = start_stage.min(MAX_STAGE - 1);
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x5649_5045),
            stage,
            score: 0,
            lives: START_LIVES,
            px: 0.0,
            pz: row_z(ROWS - 2),
            last_ptr_x: 0.0,
            last_ptr_y: 0.0,
            fire_cd: 0.0,
            move_t: 0.0,
            move_interval: 0.22,
            crystals: Vec::with_capacity(64),
            chains: Vec::with_capacity(8),
            bolts: Vec::with_capacity(MAX_BOLTS),
            spider: Spider {
                active: false,
                x: -HALF_W,
                z: row_z(ROWS - 3),
                vx: 3.4,
                vz: 2.0,
                turn_t: 0.4,
            },
            spider_cd: 5.5,
            sparks: Vec::with_capacity(MAX_SPARKS),
            rings: Vec::with_capacity(MAX_RINGS),
            mut_t: 0.0,
            mut_cd: 0.0,
            prev_actions: 0,
            time_s: 0.0,
            flash_t: 0.0,
            cvd_safe: (flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (flags & OPT_REDUCED_MOTION) != 0,
            game_over: false,
            victory: false,
            caption: world.viper_caption_start(),
        };
        g.load_sector(stage, true);
        g
    }

    pub fn bolt_count(&self) -> usize {
        self.bolts.len()
    }

    pub fn segment_count(&self) -> usize {
        self.chains.iter().map(Vec::len).sum()
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    fn load_sector(&mut self, stage: u8, reset_crystals: bool) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.px = 0.0;
        self.pz = row_z(ROWS - 2);
        self.bolts.clear();
        self.chains.clear();
        self.move_t = 0.0;
        self.move_interval = match self.stage {
            0 => 0.21,
            1 => 0.165,
            _ => 0.13,
        };
        self.spider.active = false;
        self.spider_cd = 4.5 - f32::from(self.stage) * 0.6;
        if reset_crystals {
            self.crystals.clear();
            let count = 24usize + usize::from(self.stage) * 5;
            for idx in 0..count {
                let col = self.rng.draw_index(COLS);
                let row = 1 + self.rng.draw_index(PLAYER_MIN_ROW - 2);
                if !self.crystals.iter().any(|c| c.col == col && c.row == row) {
                    let poisoned = self.stage > 0 && idx.is_multiple_of(9);
                    self.crystals.push(Crystal {
                        col,
                        row,
                        hp: 3,
                        poisoned,
                    });
                }
            }
        }
        let segs = 10usize + usize::from(self.stage) * 2;
        let start_col = COLS / 2;
        let mut chain = Vec::with_capacity(segs);
        for i in 0..segs {
            let col = start_col.saturating_sub(i);
            chain.push(ViperSeg {
                col,
                row: 0,
                prev_col: col,
                prev_row: 0,
                dir: 1,
                is_head: i == 0,
                poison_dive: false,
            });
        }
        self.chains.push(chain);
        self.caption = self.world.viper_caption_start();
    }

    fn reset(&mut self) {
        self.score = 0;
        self.lives = START_LIVES;
        self.game_over = false;
        self.victory = false;
        self.mut_t = 0.0;
        self.mut_cd = 0.0;
        self.flash_t = 0.0;
        self.sparks.clear();
        self.rings.clear();
        self.load_sector(0, true);
    }

    fn crystal_at(&self, col: usize, row: usize) -> Option<usize> {
        self.crystals
            .iter()
            .position(|c| c.col == col && c.row == row)
    }

    fn petrify_crystal(&mut self, col: usize, row: usize) {
        if row >= ROWS - 1 {
            return;
        }
        if let Some(i) = self.crystal_at(col, row) {
            self.crystals[i].hp = 3;
        } else if self.crystals.len() < 64 {
            let poisoned = self.stage >= 2 && self.crystals.len().is_multiple_of(8);
            self.crystals.push(Crystal {
                col,
                row,
                hp: 3,
                poisoned,
            });
        }
    }

    fn palette(&self) -> [[f32; 3]; 4] {
        let o = self.world.optics(self.cvd_safe);
        [o.primary, o.secondary, o.hazard, o.iso]
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.mut_cd > 0.0 || self.mut_t > 0.0 {
            return;
        }
        let pal = self.palette();
        match self.world.viper_mutator() {
            ViperMutator::CedarSweep => {
                self.mut_t = 3.2;
                let mut cleared = 0u64;
                self.crystals.retain(|c| {
                    if c.hp < 3 || c.poisoned {
                        cleared += 1;
                        false
                    } else {
                        true
                    }
                });
                self.score += i64::try_from(cleared * 25).unwrap_or(0);
                push_ring(
                    &mut self.rings,
                    [self.px, 0.35, self.pz],
                    pal[0],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                self.caption = "Cedar Sweep cleared damaged crystals!";
            }
            ViperMutator::SlagPierce => {
                self.mut_t = 3.8;
                push_ring(
                    &mut self.rings,
                    [self.px, 0.35, self.pz],
                    pal[1],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                self.caption = "Slag Pierce active — molten bolts cut crystals!";
            }
            ViperMutator::PrismTwin => {
                self.mut_t = 4.0;
                push_ring(
                    &mut self.rings,
                    [self.px, 0.35, self.pz],
                    pal[2],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                self.caption = "Prism Twin active — dual-beam blaster engaged!";
            }
        }
        self.mut_cd = MUT_CD;
        audio.push(AudioCue::BoardOn as u8);
    }

    fn fire_bolt(&mut self, audio: &mut Vec<u8>) {
        if self.fire_cd > 0.0 || self.bolts.len() >= MAX_BOLTS {
            return;
        }
        let pierce = self.mut_t > 0.0 && self.world.viper_mutator() == ViperMutator::SlagPierce;
        let twin = self.mut_t > 0.0 && self.world.viper_mutator() == ViperMutator::PrismTwin;
        if twin && self.bolts.len() + 2 <= MAX_BOLTS {
            self.bolts.push(Bolt {
                x: self.px - 0.24,
                z: self.pz - 0.45,
                pierce,
            });
            self.bolts.push(Bolt {
                x: self.px + 0.24,
                z: self.pz - 0.45,
                pierce,
            });
        } else {
            self.bolts.push(Bolt {
                x: self.px,
                z: self.pz - 0.48,
                pierce,
            });
        }
        self.fire_cd = FIRE_CD;
        audio.push(AudioCue::Jump as u8);
    }

    fn step_chains(&mut self) {
        let mut crystals_snapshot = Vec::with_capacity(self.crystals.len());
        for c in &self.crystals {
            crystals_snapshot.push((c.col, c.row, c.poisoned));
        }
        for chain in &mut self.chains {
            if chain.is_empty() {
                continue;
            }
            for seg in chain.iter_mut() {
                seg.prev_col = seg.col;
                seg.prev_row = seg.row;
            }
            let head = chain[0];
            let (mut nc, mut nr, mut nd, mut dive) =
                (head.col as i32, head.row, head.dir, head.poison_dive);
            if dive {
                nr = (nr + 1).min(ROWS - 1);
                nd = -nd;
                if nr >= ROWS - 1 {
                    dive = false;
                }
            } else {
                let try_col = nc + nd;
                let blocked_wall = try_col < 0 || try_col >= COLS as i32;
                let hit_crystal = if !blocked_wall {
                    crystals_snapshot
                        .iter()
                        .find(|(cc, cr, _)| *cc == try_col as usize && *cr == nr)
                        .copied()
                } else {
                    None
                };
                if blocked_wall || hit_crystal.is_some() {
                    if let Some((_, _, true)) = hit_crystal {
                        dive = true;
                    }
                    nd = -nd;
                    if nr + 1 < ROWS {
                        nr += 1;
                    } else {
                        nr = PLAYER_MIN_ROW;
                    }
                } else {
                    nc = try_col;
                }
            }
            chain[0].col = nc.clamp(0, (COLS - 1) as i32) as usize;
            chain[0].row = nr;
            chain[0].dir = nd;
            chain[0].poison_dive = dive;
            for i in 1..chain.len() {
                chain[i].col = chain[i - 1].prev_col;
                chain[i].row = chain[i - 1].prev_row;
                chain[i].dir = chain[i - 1].dir;
            }
        }
    }

    fn hit_viper(&mut self, ci: usize, si: usize, audio: &mut Vec<u8>) {
        let pal = self.palette();
        let seg = self.chains[ci][si];
        let pos = [col_x(seg.col), 0.45, row_z(seg.row)];
        self.score += if seg.is_head { 100 } else { 20 };
        self.petrify_crystal(seg.col, seg.row);
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            pos,
            pal[0],
            10,
        );
        push_ring(&mut self.rings, pos, pal[1], MAX_RINGS, self.reduced_motion);
        audio.push(AudioCue::GemMatch as u8);

        let mut chain = self.chains.swap_remove(ci);
        let back = chain.split_off(si + 1);
        chain.pop(); // remove hit segment
        if !chain.is_empty() {
            chain[0].is_head = true;
            self.chains.push(chain);
        }
        if !back.is_empty() {
            let mut rear = back;
            rear[0].is_head = true;
            rear[0].dir = -rear[0].dir;
            self.chains.push(rear);
        }
    }

    fn handle_life_loss(&mut self, audio: &mut Vec<u8>) {
        let pal = self.palette();
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            [self.px, 0.5, self.pz],
            pal[1],
            18,
        );
        push_ring(
            &mut self.rings,
            [self.px, 0.35, self.pz],
            pal[1],
            MAX_RINGS,
            self.reduced_motion,
        );
        self.flash_t = 0.25;
        self.lives -= 1;
        audio.push(AudioCue::Crash as u8);
        if self.lives <= 0 {
            self.game_over = true;
            self.caption = "Turret breached! Press R to restart.";
        } else {
            self.load_sector(self.stage, false);
            self.caption = "Viper breached turret! Sector reset.";
        }
    }
}

impl<W: WorldPack> FlagshipGame for ViperGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt = dt_s.clamp(0.0, 0.05);
        self.time_s += dt;
        self.cvd_safe = (input.options & OPT_CVD_SAFE) != 0;
        self.reduced_motion = (input.options & OPT_REDUCED_MOTION) != 0;
        self.flash_t = (self.flash_t - dt).max(0.0);
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.mut_t = (self.mut_t - dt).max(0.0);
        self.mut_cd = (self.mut_cd - dt).max(0.0);
        step_rings(&mut self.rings, dt, 0.35);
        step_sparks(&mut self.sparks, dt, 4.5);

        let rising = input.actions & !self.prev_actions;
        self.prev_actions = input.actions;
        if (input.options & OPT_RESTART) != 0 {
            self.reset();
            return;
        }
        if (rising & IN_STAGE_NEXT) != 0 {
            let next = (self.stage + 1) % MAX_STAGE;
            self.game_over = false;
            self.victory = false;
            self.lives = START_LIVES;
            self.load_sector(next, true);
            return;
        }
        if self.game_over || self.victory {
            return;
        }
        if (rising & IN_BOARD) != 0 {
            self.trigger_mutator(audio);
        }

        // Turret movement (keyboard + pointer tracking).
        let speed = 8.4;
        if (input.actions & IN_LEFT) != 0 {
            self.px -= speed * dt;
        }
        if (input.actions & IN_RIGHT) != 0 {
            self.px += speed * dt;
        }
        if (input.actions & IN_JUMP) != 0 {
            self.pz -= speed * 0.85 * dt;
        }
        if (input.actions & IN_ROLL) != 0 {
            self.pz += speed * 0.85 * dt;
        }
        if (input.ptr_x - self.last_ptr_x).abs() > 0.002
            || (input.ptr_y - self.last_ptr_y).abs() > 0.002
        {
            self.last_ptr_x = input.ptr_x;
            self.last_ptr_y = input.ptr_y;
            self.px = input.ptr_x * (HALF_W - 0.55);
            let t = ((input.ptr_y + 1.0) * 0.5).clamp(0.0, 1.0);
            self.pz = row_z(PLAYER_MIN_ROW) + t * (row_z(ROWS - 1) - row_z(PLAYER_MIN_ROW));
        }
        self.px = self.px.clamp(-HALF_W + 0.55, HALF_W - 0.55);
        self.pz = self.pz.clamp(row_z(PLAYER_MIN_ROW), row_z(ROWS - 1) - 0.15);

        if (input.actions & IN_SWAP) != 0 {
            self.fire_bolt(audio);
        }

        // Step blaster bolts.
        let pal = self.palette();
        let mut bi = 0;
        while bi < self.bolts.len() {
            self.bolts[bi].z -= 19.5 * dt;
            let b = self.bolts[bi];
            if b.z < Z_TOP - 0.3 {
                self.bolts.swap_remove(bi);
                continue;
            }
            let mut consumed = false;

            // Hit viper segment?
            'viper_hit: for ci in 0..self.chains.len() {
                for si in 0..self.chains[ci].len() {
                    let s = self.chains[ci][si];
                    if (b.x - col_x(s.col)).abs() < 0.52 && (b.z - row_z(s.row)).abs() < 0.52 {
                        self.hit_viper(ci, si, audio);
                        consumed = true;
                        break 'viper_hit;
                    }
                }
            }

            // Hit spider?
            if !consumed
                && self.spider.active
                && (b.x - self.spider.x).abs() < 0.72
                && (b.z - self.spider.z).abs() < 0.65
            {
                let dist = ((b.x - self.px).powi(2) + (b.z - self.pz).powi(2)).sqrt();
                let bonus = if dist <= 2.0 {
                    900
                } else if dist <= 5.0 {
                    600
                } else {
                    300
                };
                self.score += bonus;
                self.spider.active = false;
                self.spider_cd = 6.0;
                emit_sparks(
                    &mut self.sparks,
                    &mut self.rng,
                    self.reduced_motion,
                    MAX_SPARKS,
                    [b.x, 0.45, b.z],
                    pal[2],
                    14,
                );
                push_ring(
                    &mut self.rings,
                    [b.x, 0.35, b.z],
                    pal[2],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                audio.push(AudioCue::SpecialBlast as u8);
                consumed = true;
            }

            // Hit fungal crystal?
            if !consumed {
                let ccol = x_to_col(b.x);
                let crow = z_to_row(b.z);
                if let Some(ci) = self.crystal_at(ccol, crow) {
                    let dmg = if b.pierce { 2 } else { 1 };
                    self.crystals[ci].hp = self.crystals[ci].hp.saturating_sub(dmg);
                    emit_sparks(
                        &mut self.sparks,
                        &mut self.rng,
                        self.reduced_motion,
                        MAX_SPARKS,
                        [b.x, 0.38, b.z],
                        pal[3],
                        5,
                    );
                    if self.crystals[ci].hp == 0 {
                        self.crystals.swap_remove(ci);
                        self.score += 10;
                    }
                    audio.push(AudioCue::Stumble as u8);
                    if !b.pierce {
                        consumed = true;
                    }
                }
            }

            if consumed {
                self.bolts.swap_remove(bi);
            } else {
                bi += 1;
            }
        }

        // Step viper chains on discrete cadence.
        let slow_mul = if self.mut_t > 0.0 && self.world.viper_mutator() == ViperMutator::CedarSweep
        {
            1.45
        } else {
            1.0
        };
        self.move_t += dt;
        if self.move_t >= self.move_interval * slow_mul {
            self.move_t = 0.0;
            self.step_chains();
        }

        // Step spider.
        if self.spider.active {
            let sp_mul =
                if self.mut_t > 0.0 && self.world.viper_mutator() == ViperMutator::CedarSweep {
                    0.55
                } else {
                    1.0
                };
            self.spider.turn_t -= dt;
            if self.spider.turn_t <= 0.0 {
                self.spider.vz = if (self.rng.next_u64() & 1) == 0 {
                    2.5
                } else {
                    -2.5
                };
                self.spider.turn_t = 0.55;
            }
            self.spider.x += self.spider.vx * sp_mul * dt;
            self.spider.z = (self.spider.z + self.spider.vz * sp_mul * dt)
                .clamp(row_z(PLAYER_MIN_ROW - 1), row_z(ROWS - 1));
            if self.spider.x.abs() > HALF_W + 0.8 {
                self.spider.active = false;
                self.spider_cd = 5.5;
            } else if (self.spider.x - self.px).abs() < 0.72
                && (self.spider.z - self.pz).abs() < 0.65
            {
                self.handle_life_loss(audio);
                return;
            }
        } else {
            self.spider_cd -= dt;
            if self.spider_cd <= 0.0 {
                let left = (self.rng.next_u64() & 1) == 0;
                self.spider = Spider {
                    active: true,
                    x: if left { -HALF_W - 0.5 } else { HALF_W + 0.5 },
                    z: row_z(PLAYER_MIN_ROW + 1),
                    vx: if left { 3.6 } else { -3.6 },
                    vz: 2.2,
                    turn_t: 0.45,
                };
            }
        }

        // Viper collision with player turret.
        let hit_player = self.chains.iter().flatten().any(|s| {
            (col_x(s.col) - self.px).abs() < 0.62 && (row_z(s.row) - self.pz).abs() < 0.62
        });
        if hit_player {
            self.handle_life_loss(audio);
            return;
        }

        // Sector clear!
        if self.chains.is_empty() {
            self.score += 500 * i64::from(self.stage + 1);
            audio.push(AudioCue::StageClear as u8);
            if self.stage + 1 >= MAX_STAGE {
                self.victory = true;
                self.caption = "All 3 Fungal Sectors purged! Press R to replay.";
            } else {
                self.load_sector(self.stage + 1, true);
                self.caption = "Sector cleared! Next viper deployed.";
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let pal = self.palette();
        frame.clear();
        frame.setup_top(self.time_s, 0.32, [0.0, 17.5, 13.8], [0.0, 0.0, 1.0], 0.72);
        frame.set_env(
            [0.05, 0.06, 0.11],
            0.014,
            [0.95, 0.92, 1.0],
            [0.22, 0.92, 0.32],
            0.82,
        );
        frame.set_fx(self.reduced_motion, self.flash_t, false);
        frame.mirror_floor_y = Some(-0.22);
        frame.ortho_light(
            [-10.0, 10.0, -10.0, 10.0, 1.0, 36.0],
            [4.0, 18.0, 8.0],
            [0.0, 0.0, 0.0],
        );
        frame.push_light([self.px, 2.0, self.pz], 6.5, pal[0], 1.45);
        if let Some(head) = self.chains.first().and_then(|c| c.first()) {
            frame.push_light([col_x(head.col), 1.6, row_z(head.row)], 5.5, pal[1], 1.15);
        }

        // Arena floor deck & rails.
        frame.mat_trs(
            MeshId::Slab,
            [0.0, -0.22, 0.0],
            [
                (HALF_W * 2.0 + 1.0) / 9.6,
                1.0,
                (ROWS as f32 * CELL + 0.8) / 8.4,
            ],
            [0.016, 0.022, 0.036],
            0.0,
            MAT_ASPHALT_WET,
        );
        frame.mat_trs(
            MeshId::Rail,
            [-HALF_W - 0.25, 0.12, 0.0],
            [0.28, 0.36, (ROWS as f32 * CELL + 0.8) / 4.2],
            pal[0],
            0.35,
            MAT_BRUSHED_STEEL,
        );
        frame.mat_trs(
            MeshId::Rail,
            [HALF_W + 0.25, 0.12, 0.0],
            [0.28, 0.36, (ROWS as f32 * CELL + 0.8) / 4.2],
            pal[0],
            0.35,
            MAT_BRUSHED_STEEL,
        );
        frame.mat_trs(
            MeshId::BevelCube,
            [0.0, 0.02, row_z(PLAYER_MIN_ROW) - 0.5],
            [HALF_W * 2.0, 0.04, 0.08],
            pal[2],
            0.85,
            MAT_ENERGY,
        );

        // Fungal crystal columns (beveled stem + cap, scaled by HP).
        for c in &self.crystals {
            let x = col_x(c.col);
            let z = row_z(c.row);
            let h = 0.22 + f32::from(c.hp) * 0.14;
            let col = if c.poisoned { pal[1] } else { pal[3] };
            frame.mat_trs(
                MeshId::HexPrismGem,
                [x, h * 0.5, z],
                [0.26, h, 0.26],
                [0.22, 0.28, 0.34],
                0.12,
                MAT_BRUSHED_STEEL,
            );
            frame.mat_trs(
                MeshId::OctaGem,
                [x, h + 0.16, z],
                [0.40, 0.22 + f32::from(c.hp) * 0.05, 0.40],
                col,
                if c.poisoned { 1.35 } else { 0.85 },
                MAT_LACQUER,
            );
        }

        // Articulated 3D viper chains (mandibled head + pulsing dorsal segments).
        let lerp_a = (self.move_t / self.move_interval.max(0.05)).clamp(0.0, 1.0);
        for chain in &self.chains {
            for (idx, s) in chain.iter().enumerate() {
                let x = col_x(s.prev_col) + (col_x(s.col) - col_x(s.prev_col)) * lerp_a;
                let z = row_z(s.prev_row) + (row_z(s.row) - row_z(s.prev_row)) * lerp_a;
                let bob = if self.reduced_motion {
                    0.0
                } else {
                    (self.time_s * 7.5 + idx as f32 * 0.7).sin() * 0.06
                };
                let rgb = if s.is_head {
                    pal[1]
                } else if s.poison_dive {
                    pal[2]
                } else {
                    pal[0]
                };
                let em = if s.is_head { 1.45 } else { 0.8 };
                frame.mat_trs(
                    MeshId::Orb,
                    [x, 0.44 + bob, z],
                    [if s.is_head { 0.46 } else { 0.38 }; 3],
                    rgb,
                    em,
                    MAT_LACQUER,
                );
                frame.mat_trs(
                    MeshId::BevelCube,
                    [x, 0.68 + bob, z],
                    [0.16, 0.18, 0.24],
                    [0.9, 0.94, 1.0],
                    0.45,
                    MAT_CHROME,
                );
                if s.is_head {
                    let fx = s.dir as f32 * 0.38;
                    frame.mat_trs(
                        MeshId::CutDiamond,
                        [x + fx, 0.42 + bob, z + 0.18],
                        [0.13, 0.11, 0.22],
                        [1.0, 0.95, 0.85],
                        1.5,
                        MAT_ENERGY,
                    );
                    frame.mat_trs(
                        MeshId::CutDiamond,
                        [x + fx, 0.42 + bob, z - 0.18],
                        [0.13, 0.11, 0.22],
                        [1.0, 0.95, 0.85],
                        1.5,
                        MAT_ENERGY,
                    );
                }
            }
        }

        // Darting bottom-zone neon spider.
        if self.spider.active {
            let sy = 0.42 + (self.time_s * 14.0).sin().abs() * 0.18;
            frame.mat_trs(
                MeshId::OctaGem,
                [self.spider.x, sy, self.spider.z],
                [0.42, 0.30, 0.36],
                pal[2],
                1.3,
                MAT_LACQUER,
            );
            for side in [-1.0f32, 1.0] {
                for leg in [-1.0f32, 1.0] {
                    frame.mat_trs(
                        MeshId::CapsuleLimb,
                        [
                            self.spider.x + side * 0.42,
                            sy * 0.65,
                            self.spider.z + leg * 0.28,
                        ],
                        [0.14, 0.38, 0.14],
                        pal[1],
                        0.6,
                        MAT_CHROME,
                    );
                }
            }
        }

        // Energy bolts.
        for b in &self.bolts {
            let rgb = if b.pierce { pal[1] } else { pal[0] };
            frame.mat_trs(
                MeshId::CapsuleLimb,
                [b.x, 0.44, b.z],
                [0.11, 0.11, 0.56],
                rgb,
                1.9,
                MAT_ENERGY,
            );
        }

        // Player twin-barrel hover turret.
        frame.mat_trs(
            MeshId::Turret,
            [self.px, 0.36, self.pz],
            [0.58, 0.42, 0.68],
            [0.78, 0.85, 0.94],
            0.25,
            MAT_BRUSHED_STEEL,
        );
        frame.mat_trs(
            MeshId::CapsuleLimb,
            [self.px - 0.18, 0.46, self.pz - 0.44],
            [0.09, 0.09, 0.44],
            pal[0],
            1.15,
            MAT_ENERGY,
        );
        frame.mat_trs(
            MeshId::CapsuleLimb,
            [self.px + 0.18, 0.46, self.pz - 0.44],
            [0.09, 0.09, 0.44],
            pal[0],
            1.15,
            MAT_ENERGY,
        );
        if self.mut_t > 0.0 {
            frame.mat_trs(
                MeshId::Ring,
                [self.px, 0.18, self.pz],
                [0.92, 0.16, 0.92],
                pal[2],
                1.4,
                MAT_ENERGY,
            );
        }

        frame.emit_rings(&self.rings, 0.35, 0.32, 1.8);
        frame.emit_streaks(&self.sparks, 0.08, 0.42, 1.4);
        frame.emit_rain(
            [0.0, 0.0, 0.0],
            self.time_s,
            self.world.optics(self.cvd_safe).rain,
            self.reduced_motion,
        );
    }

    fn hud(&self) -> HudSnapshot {
        let segs = self.segment_count();
        let f = [
            self.game_over,
            self.victory,
            self.mut_t > 0.0,
            self.spider.active,
        ];
        let ex = format!(
            "Sector {}/{MAX_STAGE} | Segs {segs} | Lives {}",
            self.stage + 1,
            self.lives
        );
        HudSnapshot::make(
            self.world.viper_title(),
            self.utc_day,
            self.score,
            ("Sector", i64::from(self.stage + 1)),
            ("Segs", segs as i64),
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
            self.spider.active,
        )
    }
}
