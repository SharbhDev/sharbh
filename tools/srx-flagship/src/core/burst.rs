//! Pure-Rust 3D Neon Orb Burst (`gid = 32`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_STAGE_NEXT, IN_SWAP, InputState, MeshId,
    OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{BurstMutator, FlagshipGame, WorldPack};

const COLS: usize = 8;
const ROWS: usize = 10;
const CELLS: usize = COLS * ROWS;
const ORB_R: f32 = 0.50;
const ROW_STEP: f32 = 0.88;
const COL_STEP: f32 = 1.04;
const BOARD_LEFT: f32 = -((COLS - 1) as f32) * COL_STEP * 0.5;
const CEIL_BASE_Y: f32 = 4.65;
const FLOOR_Y: f32 = -3.85;
const CANNON_Y: f32 = -4.65;
const SHOT_SPEED: f32 = 12.8;
const AIM_MIN: f32 = -1.32;
const AIM_MAX: f32 = 1.32;
const MAX_STAGE: u8 = 3;
const START_LIVES: i32 = 3;
const SHOTS_PER_DROP: u8 = 6;
const MUT_CD: f32 = 8.0;
const MAX_SPARKS: usize = 72;
const MAX_RINGS: usize = 14;

#[inline]
fn row_cols(row: usize) -> usize {
    if row.is_multiple_of(2) {
        COLS
    } else {
        COLS - 1
    }
}

#[inline]
fn cell_idx(col: usize, row: usize) -> usize {
    row * COLS + col
}

fn hex_neighbors(col: usize, row: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(6);
    if col >= row_cols(row) || row >= ROWS {
        return out;
    }
    let deltas: [(isize, isize); 6] = if row.is_multiple_of(2) {
        [(-1, 0), (1, 0), (-1, -1), (0, -1), (-1, 1), (0, 1)]
    } else {
        [(-1, 0), (1, 0), (0, -1), (1, -1), (0, 1), (1, 1)]
    };
    for (dc, dr) in deltas {
        let nc = col as isize + dc;
        let nr = row as isize + dr;
        if nr >= 0 && (nr as usize) < ROWS {
            let r = nr as usize;
            if nc >= 0 && (nc as usize) < row_cols(r) {
                out.push((nc as usize, r));
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
struct FlyingOrb {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    color: u8,
    wild: bool,
    bomb: bool,
}

#[derive(Clone, Copy)]
struct FallingOrb {
    x: f32,
    y: f32,
    vy: f32,
    color: u8,
}

/// Pure-Rust 3D odd-r hex orb-cannon game shared across Sharbh, Shulni, and Prangri.
pub struct BurstGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    stage: u8,
    score: u32,
    lives: i32,
    grid: [Option<u8>; CELLS],
    ceil_drop: f32,
    shots_since_drop: u8,
    aim_ang: f32,
    cur_color: u8,
    next_color: u8,
    shot: Option<FlyingOrb>,
    falling: Vec<FallingOrb>,
    mut_cd: f32,
    mut_t: f32,
    wild_armed: bool,
    bomb_armed: bool,
    laser_x: Option<f32>,
    laser_t: f32,
    cvd_safe: bool,
    reduced_motion: bool,
    game_over: bool,
    victory: bool,
    time_s: f32,
    prev_swap: bool,
    prev_board: bool,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
    caption: &'static str,
}

impl<W: WorldPack> BurstGame<W> {
    pub fn new(world: W, utc_day: u32, stage_idx: u8, flags: u32) -> Self {
        let seed = u64::from(utc_day)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u64::from(stage_idx) * 4099)
            ^ 0x4255_5253;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed),
            stage: stage_idx.min(MAX_STAGE - 1),
            score: 0,
            lives: START_LIVES,
            grid: [None; CELLS],
            ceil_drop: 0.0,
            shots_since_drop: 0,
            aim_ang: 0.0,
            cur_color: 0,
            next_color: 1,
            shot: None,
            falling: Vec::with_capacity(24),
            mut_cd: 0.0,
            mut_t: 0.0,
            wild_armed: false,
            bomb_armed: false,
            laser_x: None,
            laser_t: 0.0,
            cvd_safe: (flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (flags & OPT_REDUCED_MOTION) != 0,
            game_over: false,
            victory: false,
            time_s: 0.0,
            prev_swap: false,
            prev_board: false,
            sparks: Vec::with_capacity(MAX_SPARKS),
            rings: Vec::with_capacity(MAX_RINGS),
            caption: world.burst_caption_start(),
        };
        g.load_stage(g.stage);
        g
    }

    pub fn orb_count(&self) -> usize {
        self.grid.iter().filter(|c| c.is_some()).count()
    }

    pub fn shot_active(&self) -> bool {
        self.shot.is_some()
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0 || self.wild_armed || self.bomb_armed || self.laser_t > 0.0
    }

    fn num_colors(&self) -> u8 {
        (4 + self.stage).min(6)
    }

    fn pick_color(&mut self) -> u8 {
        let mut present = [false; 6];
        let mut count = 0usize;
        for col in self.grid.iter().flatten() {
            let idx = usize::from(*col) % 6;
            if !present[idx] {
                present[idx] = true;
                count += 1;
            }
        }
        if count > 0 {
            let target = self.rng.draw_index(count);
            let mut seen = 0usize;
            for (i, &p) in present.iter().enumerate() {
                if p {
                    if seen == target {
                        return i as u8;
                    }
                    seen += 1;
                }
            }
        }
        (self.rng.next_u64() as u8) % self.num_colors()
    }

    fn slot_xy(&self, col: usize, row: usize) -> (f32, f32) {
        let shift = if row.is_multiple_of(2) {
            0.0
        } else {
            COL_STEP * 0.5
        };
        let x = BOARD_LEFT + col as f32 * COL_STEP + shift;
        let y = CEIL_BASE_Y - self.ceil_drop - row as f32 * ROW_STEP;
        (x, y)
    }

    fn wall_half_w(&self) -> f32 {
        (COLS as f32) * COL_STEP * 0.5 + 0.05
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.grid = [None; CELLS];
        self.ceil_drop = 0.0;
        self.shots_since_drop = 0;
        self.shot = None;
        self.falling.clear();
        self.aim_ang = 0.0;
        self.wild_armed = false;
        self.bomb_armed = false;
        self.laser_x = None;
        self.laser_t = 0.0;
        let init_rows = 3 + usize::from(self.stage);
        let ncolors = self.num_colors();
        for row in 0..init_rows {
            let cols = row_cols(row);
            for col in 0..cols {
                let c = ((row * 2 + col / 2) as u8 + (self.rng.next_u64() as u8) % 2) % ncolors;
                self.grid[cell_idx(col, row)] = Some(c);
            }
        }
        self.cur_color = self.pick_color();
        self.next_color = self.pick_color();
        self.caption = self.world.burst_caption_start();
    }

    fn palette(&self) -> [[f32; 3]; 4] {
        let o = self.world.optics(self.cvd_safe);
        [o.primary, o.secondary, o.hazard, o.iso]
    }

    fn gem_color(&self, idx: u8) -> [f32; 3] {
        let pal = self.world.match3_gem_palette(self.cvd_safe);
        pal[usize::from(idx) % 6]
    }

    fn fire_shot(&mut self, audio: &mut Vec<u8>) {
        if self.shot.is_some() {
            return;
        }
        let vx = self.aim_ang.sin() * SHOT_SPEED;
        let vy = self.aim_ang.cos() * SHOT_SPEED;
        self.shot = Some(FlyingOrb {
            x: 0.0,
            y: CANNON_Y + 0.55,
            vx,
            vy,
            color: self.cur_color,
            wild: self.wild_armed,
            bomb: self.bomb_armed,
        });
        self.wild_armed = false;
        self.bomb_armed = false;
        self.cur_color = self.next_color;
        self.next_color = self.pick_color();
        self.push_audio(audio, AudioCue::Jump);
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn snap_and_resolve(&mut self, orb: FlyingOrb, audio: &mut Vec<u8>) {
        let mut best: Option<(usize, usize, f32)> = None;
        for row in 0..ROWS {
            let cols = row_cols(row);
            for col in 0..cols {
                if self.grid[cell_idx(col, row)].is_some() {
                    continue;
                }
                let (sx, sy) = self.slot_xy(col, row);
                let d2 = (sx - orb.x) * (sx - orb.x) + (sy - orb.y) * (sy - orb.y);
                if best.is_none_or(|(_, _, bd)| d2 < bd) {
                    best = Some((col, row, d2));
                }
            }
        }
        let Some((col, row, _)) = best else {
            self.lose_life(audio);
            return;
        };
        let (wx, wy) = self.slot_xy(col, row);
        let mut cleared = 0u32;

        if orb.bomb {
            self.grid[cell_idx(col, row)] = None;
            cleared += 1;
            for (nc, nr) in hex_neighbors(col, row) {
                if self.grid[cell_idx(nc, nr)].take().is_some() {
                    cleared += 1;
                }
            }
            push_ring(
                &mut self.rings,
                [wx, wy, 0.5],
                [1.0, 0.55, 0.16],
                MAX_RINGS,
                self.reduced_motion,
            );
            emit_sparks(
                &mut self.sparks,
                &mut self.rng,
                self.reduced_motion,
                MAX_SPARKS,
                [wx, wy, 0.4],
                [1.0, 0.55, 0.16],
                18,
            );
            self.push_audio(audio, AudioCue::SpecialBlast);
        } else if orb.wild {
            let mut matched = Vec::new();
            for (nc, nr) in hex_neighbors(col, row) {
                if let Some(c) = self.grid[cell_idx(nc, nr)] {
                    matched.extend(self.collect_cluster(nc, nr, c));
                }
            }
            if !matched.is_empty() {
                for (mc, mr) in matched {
                    if self.grid[cell_idx(mc, mr)].take().is_some() {
                        cleared += 1;
                    }
                }
                push_ring(
                    &mut self.rings,
                    [wx, wy, 0.5],
                    [0.95, 0.95, 1.0],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                self.push_audio(audio, AudioCue::SpecialBlast);
            } else {
                self.grid[cell_idx(col, row)] = Some(orb.color);
            }
        } else {
            self.grid[cell_idx(col, row)] = Some(orb.color);
            let cluster = self.collect_cluster(col, row, orb.color);
            if cluster.len() >= 3 {
                let gcol = self.gem_color(orb.color);
                for (mc, mr) in cluster {
                    self.grid[cell_idx(mc, mr)] = None;
                    cleared += 1;
                }
                push_ring(
                    &mut self.rings,
                    [wx, wy, 0.5],
                    gcol,
                    MAX_RINGS,
                    self.reduced_motion,
                );
                emit_sparks(
                    &mut self.sparks,
                    &mut self.rng,
                    self.reduced_motion,
                    MAX_SPARKS,
                    [wx, wy, 0.4],
                    gcol,
                    14,
                );
                self.push_audio(audio, AudioCue::GemMatch);
            } else {
                self.push_audio(audio, AudioCue::GemSwap);
            }
        }

        let dropped = self.drop_floating();
        self.score += cleared * 100 + dropped * 180;
        if dropped > 0 {
            self.push_audio(audio, AudioCue::Cascade);
        }

        self.shots_since_drop = self.shots_since_drop.saturating_add(1);
        if self.shots_since_drop >= SHOTS_PER_DROP && self.orb_count() > 0 {
            self.shots_since_drop = 0;
            self.ceil_drop += ROW_STEP * 0.65;
        }

        if self.orb_count() == 0 {
            self.score += 1_000 * u32::from(self.stage + 1);
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 >= MAX_STAGE {
                self.victory = true;
                self.caption = "All 3 orb chambers cleared! Press R to replay.";
            } else {
                self.load_stage(self.stage + 1);
                self.caption = "Chamber cleared! Next crystal rack deployed.";
            }
            return;
        }

        if self.lowest_orb_y() <= FLOOR_Y {
            self.lose_life(audio);
        }
    }

    fn collect_cluster(&self, sc: usize, sr: usize, color: u8) -> Vec<(usize, usize)> {
        let mut seen = [false; CELLS];
        let mut stack = Vec::with_capacity(24);
        let mut out = Vec::with_capacity(24);
        seen[cell_idx(sc, sr)] = true;
        stack.push((sc, sr));
        while let Some((c, r)) = stack.pop() {
            out.push((c, r));
            for (nc, nr) in hex_neighbors(c, r) {
                let ni = cell_idx(nc, nr);
                if !seen[ni] && self.grid[ni] == Some(color) {
                    seen[ni] = true;
                    stack.push((nc, nr));
                }
            }
        }
        out
    }

    fn drop_floating(&mut self) -> u32 {
        let mut anchored = [false; CELLS];
        let mut stack = Vec::with_capacity(CELLS);
        for col in 0..row_cols(0) {
            let idx = cell_idx(col, 0);
            if self.grid[idx].is_some() {
                anchored[idx] = true;
                stack.push((col, 0));
            }
        }
        while let Some((c, r)) = stack.pop() {
            for (nc, nr) in hex_neighbors(c, r) {
                let ni = cell_idx(nc, nr);
                if !anchored[ni] && self.grid[ni].is_some() {
                    anchored[ni] = true;
                    stack.push((nc, nr));
                }
            }
        }
        let mut dropped = 0u32;
        for row in 0..ROWS {
            for col in 0..row_cols(row) {
                let idx = cell_idx(col, row);
                if !anchored[idx]
                    && let Some(color) = self.grid[idx].take()
                {
                    let (x, y) = self.slot_xy(col, row);
                    if self.falling.len() < 48 {
                        self.falling.push(FallingOrb {
                            x,
                            y,
                            vy: -1.5,
                            color,
                        });
                    }
                    dropped += 1;
                }
            }
        }
        dropped
    }

    fn lowest_orb_y(&self) -> f32 {
        let mut low = CEIL_BASE_Y;
        for row in 0..ROWS {
            for col in 0..row_cols(row) {
                if self.grid[cell_idx(col, row)].is_some() {
                    let (_, y) = self.slot_xy(col, row);
                    if y < low {
                        low = y;
                    }
                }
            }
        }
        low
    }

    fn lose_life(&mut self, audio: &mut Vec<u8>) {
        self.lives -= 1;
        self.push_audio(audio, AudioCue::Crash);
        if self.lives <= 0 {
            self.game_over = true;
            self.caption = "Orb rack breached floor! Press R to restart.";
        } else {
            self.load_stage(self.stage);
            self.caption = "Ceiling dropped! Chamber reset.";
        }
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.mut_cd > 0.0 {
            return;
        }
        self.mut_cd = MUT_CD;
        self.mut_t = 3.5;
        match self.world.burst_mutator() {
            BurstMutator::CedarPrism => {
                self.wild_armed = true;
                self.caption = "Cedar Prism armed — next orb matches all neighbors!";
            }
            BurstMutator::SlagBomb => {
                self.bomb_armed = true;
                self.caption = "Slag Bomb armed — detonates 1-ring hex blast!";
            }
            BurstMutator::PrismLaser => {
                let lx = (self.aim_ang.sin() * 4.2)
                    .clamp(-self.wall_half_w() + 0.5, self.wall_half_w() - 0.5);
                self.laser_x = Some(lx);
                self.laser_t = 0.45;
                let mut cleared = 0u32;
                for row in 0..ROWS {
                    for col in 0..row_cols(row) {
                        let (sx, _) = self.slot_xy(col, row);
                        if (sx - lx).abs() <= ORB_R * 1.15
                            && self.grid[cell_idx(col, row)].take().is_some()
                        {
                            cleared += 1;
                        }
                    }
                }
                let dropped = self.drop_floating();
                self.score += cleared * 100 + dropped * 180;
                self.caption = "Prism Laser sliced column!";
            }
        }
        self.push_audio(audio, AudioCue::BoardOn);
    }
}

impl<W: WorldPack> FlagshipGame for BurstGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt = dt_s.clamp(0.0, 0.05);
        self.time_s += dt;
        self.cvd_safe = (input.options & OPT_CVD_SAFE) != 0;
        self.reduced_motion = (input.options & OPT_REDUCED_MOTION) != 0;
        self.mut_cd = (self.mut_cd - dt).max(0.0);
        self.mut_t = (self.mut_t - dt).max(0.0);
        self.laser_t = (self.laser_t - dt).max(0.0);
        if self.laser_t <= 0.0 {
            self.laser_x = None;
        }
        step_sparks(&mut self.sparks, dt, 10.0);
        step_rings(&mut self.rings, dt, 0.45);

        for fo in &mut self.falling {
            fo.vy -= 14.0 * dt;
            fo.y += fo.vy * dt;
        }
        self.falling.retain(|fo| fo.y > -7.0);

        if (input.options & OPT_RESTART) != 0 {
            self.score = 0;
            self.lives = START_LIVES;
            self.game_over = false;
            self.victory = false;
            self.mut_cd = 0.0;
            self.mut_t = 0.0;
            self.load_stage(0);
            return;
        }
        if (input.actions & IN_STAGE_NEXT) != 0 {
            self.game_over = false;
            self.victory = false;
            self.load_stage((self.stage + 1) % MAX_STAGE);
            return;
        }
        if self.game_over || self.victory {
            return;
        }

        let swap_edge = (input.actions & IN_SWAP) != 0 && !self.prev_swap;
        self.prev_swap = (input.actions & IN_SWAP) != 0;
        let board_edge = (input.actions & IN_BOARD) != 0 && !self.prev_board;
        self.prev_board = (input.actions & IN_BOARD) != 0;

        let mut aim_dir = 0.0f32;
        if (input.actions & IN_LEFT) != 0 {
            aim_dir -= 1.0;
        }
        if (input.actions & IN_RIGHT) != 0 {
            aim_dir += 1.0;
        }
        self.aim_ang = (self.aim_ang + aim_dir * 1.65 * dt).clamp(AIM_MIN, AIM_MAX);

        if board_edge {
            self.trigger_mutator(audio);
        }
        if swap_edge || (input.actions & IN_JUMP) != 0 {
            self.fire_shot(audio);
        }

        if let Some(mut orb) = self.shot {
            orb.x += orb.vx * dt;
            orb.y += orb.vy * dt;
            let hw = self.wall_half_w() - ORB_R * 0.72;
            if orb.x < -hw {
                orb.x = -hw + (-hw - orb.x);
                orb.vx = orb.vx.abs();
                self.push_audio(audio, AudioCue::LaneShift);
            } else if orb.x > hw {
                orb.x = hw - (orb.x - hw);
                orb.vx = -orb.vx.abs();
                self.push_audio(audio, AudioCue::LaneShift);
            }
            let mut hit = orb.y >= CEIL_BASE_Y - self.ceil_drop;
            if !hit {
                'outer: for row in 0..ROWS {
                    for col in 0..row_cols(row) {
                        if self.grid[cell_idx(col, row)].is_some() {
                            let (sx, sy) = self.slot_xy(col, row);
                            let dx = orb.x - sx;
                            let dy = orb.y - sy;
                            if dx * dx + dy * dy <= (ORB_R * 1.82) * (ORB_R * 1.82) {
                                hit = true;
                                break 'outer;
                            }
                        }
                    }
                }
            }
            if hit {
                self.shot = None;
                self.snap_and_resolve(orb, audio);
            } else {
                self.shot = Some(orb);
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let pal = self.palette();
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, 0.0, 21.0], [0.0, 0.4, 0.0], 0.56);
        frame.set_env(
            [0.024, 0.032, 0.072],
            0.011,
            [0.95, 0.94, 1.0],
            pal[0],
            0.16,
        );

        let hw = self.wall_half_w();
        // Backboard and containment walls.
        frame.mat_trs(
            MeshId::Slab,
            [0.0, 0.4, -0.55],
            [hw * 2.0 + 0.8, 10.6, 0.22],
            [0.025, 0.034, 0.062],
            0.0,
            MAT_LACQUER,
        );
        for side in [-1.0f32, 1.0f32] {
            frame.mat_trs(
                MeshId::Rail,
                [side * (hw + 0.14), 0.4, 0.2],
                [0.24, 10.4, 0.6],
                pal[0],
                0.7,
                MAT_CHROME,
            );
        }
        // Pressure bar and floor danger line.
        frame.mat_trs(
            MeshId::BevelCube,
            [0.0, CEIL_BASE_Y - self.ceil_drop + ORB_R + 0.15, 0.25],
            [hw * 2.0, 0.26, 0.5],
            pal[1],
            0.9,
            MAT_CHROME,
        );
        frame.mat_trs(
            MeshId::BevelCube,
            [0.0, FLOOR_Y, 0.18],
            [hw * 2.0, 0.12, 0.25],
            pal[2],
            1.1,
            MAT_ENERGY,
        );

        // Staggered hex crystal orbs.
        for row in 0..ROWS {
            for col in 0..row_cols(row) {
                if let Some(c) = self.grid[cell_idx(col, row)] {
                    let (x, y) = self.slot_xy(col, row);
                    frame.mat_trs(
                        MeshId::Orb,
                        [x, y, 0.35],
                        [ORB_R * 0.94, ORB_R * 0.94, ORB_R * 0.94],
                        self.gem_color(c),
                        0.65,
                        MAT_LACQUER,
                    );
                }
            }
        }

        // Falling unanchored orbs.
        for fo in &self.falling {
            frame.mat_trs(
                MeshId::Orb,
                [fo.x, fo.y, 0.35],
                [ORB_R * 0.88, ORB_R * 0.88, ORB_R * 0.88],
                self.gem_color(fo.color),
                0.9,
                MAT_ENERGY,
            );
        }

        // Dotted bank-shot aim guide.
        let mut ax = 0.0f32;
        let mut ay = CANNON_Y + 0.65;
        let mut avx = self.aim_ang.sin() * 0.65;
        let avy = self.aim_ang.cos() * 0.65;
        let bw = hw - ORB_R * 0.72;
        for _ in 0..11 {
            ax += avx;
            ay += avy;
            if ax < -bw {
                ax = -bw + (-bw - ax);
                avx = avx.abs();
            } else if ax > bw {
                ax = bw - (ax - bw);
                avx = -avx.abs();
            }
            if ay >= CEIL_BASE_Y - self.ceil_drop {
                break;
            }
            frame.mat_trs(
                MeshId::Orb,
                [ax, ay, 0.32],
                [0.10, 0.10, 0.10],
                pal[0],
                1.5,
                MAT_ENERGY,
            );
        }

        // Prism laser beam FX.
        if let Some(lx) = self.laser_x
            && self.laser_t > 0.0
        {
            frame.mat_trs(
                MeshId::BevelCube,
                [lx, 0.4, 0.42],
                [0.42, 9.8, 0.25],
                pal[3],
                2.0,
                MAT_ENERGY,
            );
        }

        // Active flying shot.
        if let Some(s) = self.shot {
            let col = if s.wild {
                [0.98, 0.98, 1.0]
            } else if s.bomb {
                [1.0, 0.50, 0.10]
            } else {
                self.gem_color(s.color)
            };
            frame.mat_trs(
                MeshId::Orb,
                [s.x, s.y, 0.42],
                [ORB_R * 0.96, ORB_R * 0.96, ORB_R * 0.96],
                col,
                1.25,
                MAT_ENERGY,
            );
        }

        // Turret ring, loaded orb, and next preview orb.
        frame.mat_trs(
            MeshId::Ring,
            [0.0, CANNON_Y, 0.32],
            [0.86, 0.86, 0.2],
            pal[0],
            1.1,
            MAT_CHROME,
        );
        let loaded_col = if self.wild_armed {
            [0.98, 0.98, 1.0]
        } else if self.bomb_armed {
            [1.0, 0.50, 0.10]
        } else {
            self.gem_color(self.cur_color)
        };
        frame.mat_trs(
            MeshId::Orb,
            [0.0, CANNON_Y + 0.35, 0.42],
            [ORB_R * 0.94, ORB_R * 0.94, ORB_R * 0.94],
            loaded_col,
            1.0,
            MAT_LACQUER,
        );
        frame.mat_trs(
            MeshId::Orb,
            [1.55, CANNON_Y + 0.08, 0.38],
            [ORB_R * 0.62, ORB_R * 0.62, ORB_R * 0.62],
            self.gem_color(self.next_color),
            0.75,
            MAT_LACQUER,
        );

        frame.emit_rings(&self.rings, 0.32, 0.30, 1.8);
        frame.emit_streaks(&self.sparks, 0.08, 0.40, 1.4);
    }

    fn hud(&self) -> HudSnapshot {
        let orbs = self.orb_count() as i64;
        let f = [
            self.game_over,
            self.victory,
            self.mutator_active(),
            self.shots_since_drop + 1 >= SHOTS_PER_DROP,
        ];
        let ex = format!(
            "Rack {}/{MAX_STAGE} | Orbs {orbs} | Drop {}/{SHOTS_PER_DROP} | Lives {}",
            self.stage + 1,
            self.shots_since_drop,
            self.lives
        );
        HudSnapshot::make(
            self.world.burst_title(),
            self.utc_day,
            i64::from(self.score),
            ("Lives", i64::from(self.lives)),
            ("Orbs", orbs),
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
            self.mutator_active(),
            self.shot.is_some(),
        )
    }
}
