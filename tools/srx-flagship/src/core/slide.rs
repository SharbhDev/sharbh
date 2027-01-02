//! Pure-Rust 3D Neon Ice Slide (`gid = 34`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, SlideMutator, WorldPack};

const COLS: usize = 13;
const ROWS: usize = 11;
const CELLS: usize = COLS * ROWS;
const TILE_S: f32 = 1.05;
const BOARD_W: f32 = (COLS as f32) * TILE_S;
const BOARD_H: f32 = (ROWS as f32) * TILE_S;
const MAX_STAGE: u8 = 3;
const START_LIVES: i32 = 3;
const MOVE_CD: f32 = 0.14;
const SLIDE_CD: f32 = 0.045;
const DRONE_CD: f32 = 0.34;
const MUT_CD: f32 = 8.0;
const MAX_SPARKS: usize = 72;
const MAX_RINGS: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Empty,
    Ice,
    Diamond,
}

#[derive(Debug, Clone, Copy)]
struct SlidingBlock {
    x: usize,
    y: usize,
    dx: isize,
    dy: isize,
    kind: BlockKind,
    chain: u32,
}

#[derive(Debug, Clone, Copy)]
struct Drone {
    x: usize,
    y: usize,
    dir: u8,
    stun_t: f32,
}

#[inline]
fn cell_idx(x: usize, y: usize) -> usize {
    y * COLS + x
}

#[inline]
fn cell_xy(x: usize, y: usize) -> (f32, f32) {
    let wx = -BOARD_W * 0.5 + (x as f32 + 0.5) * TILE_S;
    let wy = BOARD_H * 0.5 - (y as f32 + 0.5) * TILE_S;
    (wx, wy)
}

#[inline]
fn in_bounds(x: isize, y: isize) -> bool {
    x >= 0 && y >= 0 && x < COLS as isize && y < ROWS as isize
}

fn check_diamond_line(grid: &[BlockKind; CELLS]) -> bool {
    let mut pts = [(0usize, 0usize); 3];
    let mut n = 0usize;
    for y in 0..ROWS {
        for x in 0..COLS {
            if grid[cell_idx(x, y)] == BlockKind::Diamond && n < 3 {
                pts[n] = (x, y);
                n += 1;
            }
        }
    }
    if n < 3 {
        return false;
    }
    let same_row = pts[0].1 == pts[1].1 && pts[1].1 == pts[2].1;
    let same_col = pts[0].0 == pts[1].0 && pts[1].0 == pts[2].0;
    if same_row {
        let mut xs = [pts[0].0, pts[1].0, pts[2].0];
        xs.sort_unstable();
        xs[0] + 1 == xs[1] && xs[1] + 1 == xs[2]
    } else if same_col {
        let mut ys = [pts[0].1, pts[1].1, pts[2].1];
        ys.sort_unstable();
        ys[0] + 1 == ys[1] && ys[1] + 1 == ys[2]
    } else {
        false
    }
}

/// Deterministic 3D Pengo-style ice-block slider arena.
pub struct SlideGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    stage: u8,
    score: u32,
    lives: i32,
    px: usize,
    py: usize,
    fdx: isize,
    fdy: isize,
    grid: [BlockKind; CELLS],
    sliding: Option<SlidingBlock>,
    drones: Vec<Drone>,
    wall_flash_edge: Option<(u8, f32)>,
    time_s: f32,
    move_cd: f32,
    slide_cd: f32,
    drone_cd: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    game_over: bool,
    victory: bool,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> SlideGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x511D_E034;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            stage: stage.min(MAX_STAGE - 1),
            score: 0,
            lives: START_LIVES,
            px: COLS / 2,
            py: ROWS / 2,
            fdx: 1,
            fdy: 0,
            grid: [BlockKind::Empty; CELLS],
            sliding: None,
            drones: Vec::new(),
            wall_flash_edge: None,
            time_s: 0.0,
            move_cd: 0.0,
            slide_cd: 0.0,
            drone_cd: DRONE_CD,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            game_over: false,
            victory: false,
            caption: world.slide_caption_start(),
            sparks: Vec::new(),
            rings: Vec::new(),
        };
        g.load_stage(g.stage);
        g
    }

    pub fn block_count(&self) -> usize {
        self.grid.iter().filter(|&&b| b != BlockKind::Empty).count()
    }

    pub fn drone_count(&self) -> usize {
        self.drones.len()
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    pub fn sliding_active(&self) -> bool {
        self.sliding.is_some()
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.grid = [BlockKind::Empty; CELLS];
        self.sliding = None;
        self.drones.clear();
        self.wall_flash_edge = None;
        self.mut_t = 0.0;
        self.px = COLS / 2;
        self.py = ROWS / 2;
        self.fdx = 1;
        self.fdy = 0;

        // Deterministic crystalline maze layout.
        for y in 0..ROWS {
            for x in 0..COLS {
                if (x == self.px && y == self.py)
                    || (x.abs_diff(self.px) + y.abs_diff(self.py) <= 1)
                {
                    continue;
                }
                let r = self.rng.next_u64() % 100;
                if r < 34 {
                    self.grid[cell_idx(x, y)] = BlockKind::Ice;
                }
            }
        }
        // Always place an immediately kickable Ice block to the right of spawn.
        self.grid[cell_idx(self.px + 1, self.py)] = BlockKind::Ice;
        self.grid[cell_idx(self.px + 2, self.py)] = BlockKind::Empty;
        self.grid[cell_idx(self.px + 3, self.py)] = BlockKind::Empty;

        // Place 3 separated Diamond Blocks.
        let d_pos = [(2usize, 2usize), (COLS - 3, 2usize), (2usize, ROWS - 3)];
        for &(dx, dy) in &d_pos {
            self.grid[cell_idx(dx, dy)] = BlockKind::Diamond;
        }

        // Spawn patrol drones in corners.
        let spawns = [
            (0usize, 0usize),
            (COLS - 1, 0usize),
            (0usize, ROWS - 1),
            (COLS - 1, ROWS - 1),
        ];
        let count = (3 + usize::from(self.stage)).min(spawns.len());
        for &(sx, sy) in &spawns[..count] {
            self.grid[cell_idx(sx, sy)] = BlockKind::Empty;
            self.drones.push(Drone {
                x: sx,
                y: sy,
                dir: 0,
                stun_t: 0.0,
            });
        }
        self.caption = self.world.slide_caption_start();
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.mut_cd > 0.0 || self.game_over || self.victory {
            return;
        }
        self.mut_cd = MUT_CD;
        let (wx, wy) = cell_xy(self.px, self.py);
        match self.world.slide_mutator() {
            SlideMutator::CedarQuake => {
                self.mut_t = 3.5;
                for d in &mut self.drones {
                    d.stun_t = d.stun_t.max(3.5);
                }
                self.caption = "Cedar Quake: arena tremor stunned all drones (3.5s).";
            }
            SlideMutator::SlagMelt => {
                self.mut_t = 2.0;
                let mut melted = 0u32;
                for y in 0..ROWS {
                    for x in 0..COLS {
                        if x.abs_diff(self.px) + y.abs_diff(self.py) <= 2
                            && self.grid[cell_idx(x, y)] == BlockKind::Ice
                        {
                            self.grid[cell_idx(x, y)] = BlockKind::Empty;
                            melted += 1;
                        }
                    }
                }
                for d in &mut self.drones {
                    d.stun_t = d.stun_t.max(2.0);
                }
                self.score += melted * 50;
                self.caption = "Slag Melt: nearby ice vaporized and drones stunned.";
            }
            SlideMutator::PrismFreeze => {
                self.mut_t = 3.5;
                for d in &mut self.drones {
                    d.stun_t = d.stun_t.max(3.5);
                }
                self.score += 250;
                self.caption = "Prism Freeze: optical stasis locked all drones (3.5s).";
            }
        }
        push_ring(
            &mut self.rings,
            [wx, wy, 0.55],
            self.world.optics(self.cvd_safe).primary,
            MAX_RINGS,
            self.reduced_motion,
        );
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            [wx, wy, 0.45],
            self.world.optics(self.cvd_safe).secondary,
            16,
        );
        self.push_audio(audio, AudioCue::SpecialBlast);
    }

    fn advance_stage(&mut self, bonus: u32, audio: &mut Vec<u8>) {
        self.score += bonus;
        self.push_audio(audio, AudioCue::StageClear);
        if self.stage + 1 < MAX_STAGE {
            self.load_stage(self.stage + 1);
        } else {
            self.victory = true;
            self.caption = "All ice arenas cleared! Cyber Slide victory.";
        }
    }

    fn lose_life(&mut self, audio: &mut Vec<u8>) {
        self.lives -= 1;
        let (wx, wy) = cell_xy(self.px, self.py);
        push_ring(
            &mut self.rings,
            [wx, wy, 0.55],
            self.world.optics(self.cvd_safe).hazard,
            MAX_RINGS,
            self.reduced_motion,
        );
        self.push_audio(audio, AudioCue::Crash);
        if self.lives <= 0 {
            self.game_over = true;
            self.caption = "Out of lives. Press Restart to slide again.";
        } else {
            self.load_stage(self.stage);
        }
    }

    fn kick(&mut self, audio: &mut Vec<u8>) {
        if self.sliding.is_some() {
            return;
        }
        let tx = self.px as isize + self.fdx;
        let ty = self.py as isize + self.fdy;
        if !in_bounds(tx, ty) {
            // Shake arena edge to stun drones hugging that wall.
            let edge = if ty < 0 {
                0u8
            } else if tx >= COLS as isize {
                1u8
            } else if ty >= ROWS as isize {
                2u8
            } else {
                3u8
            };
            self.wall_flash_edge = Some((edge, 0.35));
            for d in &mut self.drones {
                let on_edge = match edge {
                    0 => d.y == 0,
                    1 => d.x == COLS - 1,
                    2 => d.y == ROWS - 1,
                    _ => d.x == 0,
                };
                if on_edge {
                    d.stun_t = d.stun_t.max(3.0);
                }
            }
            self.push_audio(audio, AudioCue::Stumble);
            self.caption = "Wall shake stunned edge drones!";
            return;
        }
        let (ux, uy) = (tx as usize, ty as usize);
        let idx = cell_idx(ux, uy);
        let kind = self.grid[idx];
        if kind == BlockKind::Empty {
            return;
        }
        let bx = tx + self.fdx;
        let by = ty + self.fdy;
        let can_slide =
            in_bounds(bx, by) && self.grid[cell_idx(bx as usize, by as usize)] == BlockKind::Empty;
        if can_slide {
            self.grid[idx] = BlockKind::Empty;
            self.sliding = Some(SlidingBlock {
                x: ux,
                y: uy,
                dx: self.fdx,
                dy: self.fdy,
                kind,
                chain: 0,
            });
            self.slide_cd = 0.0;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if kind == BlockKind::Ice {
            self.grid[idx] = BlockKind::Empty;
            self.score += 30;
            let (wx, wy) = cell_xy(ux, uy);
            emit_sparks(
                &mut self.sparks,
                &mut self.rng,
                self.reduced_motion,
                MAX_SPARKS,
                [wx, wy, 0.4],
                self.world.optics(self.cvd_safe).primary,
                12,
            );
            self.push_audio(audio, AudioCue::GemMatch);
            self.caption = "Ice block shattered!";
        }
    }

    fn step_sliding(&mut self, audio: &mut Vec<u8>) {
        let Some(mut sb) = self.sliding else {
            return;
        };
        let nx = sb.x as isize + sb.dx;
        let ny = sb.y as isize + sb.dy;
        if !in_bounds(nx, ny) || self.grid[cell_idx(nx as usize, ny as usize)] != BlockKind::Empty {
            self.grid[cell_idx(sb.x, sb.y)] = sb.kind;
            self.sliding = None;
            if sb.kind == BlockKind::Diamond && check_diamond_line(&self.grid) {
                self.caption = "Diamond triad aligned! +5000 bonus!";
                self.advance_stage(5000, audio);
            }
            return;
        }
        sb.x = nx as usize;
        sb.y = ny as usize;
        let mut i = 0usize;
        while i < self.drones.len() {
            if self.drones[i].x == sb.x && self.drones[i].y == sb.y {
                let d = self.drones.swap_remove(i);
                sb.chain += 1;
                let pts = 400u32.saturating_mul(1u32 << (sb.chain.saturating_sub(1)).min(4));
                self.score += pts;
                let (wx, wy) = cell_xy(d.x, d.y);
                push_ring(
                    &mut self.rings,
                    [wx, wy, 0.55],
                    self.world.optics(self.cvd_safe).secondary,
                    MAX_RINGS,
                    self.reduced_motion,
                );
                self.push_audio(audio, AudioCue::SpecialBlast);
                self.caption = "Drone crushed by sliding ice block!";
            } else {
                i += 1;
            }
        }
        self.sliding = Some(sb);
        if self.drones.is_empty() {
            self.advance_stage(1000, audio);
        }
    }

    fn step_drones(&mut self, dt: f32, audio: &mut Vec<u8>) {
        let dirs: [(isize, isize); 4] = [(1, 0), (0, 1), (-1, 0), (0, -1)];
        let mut hit = false;
        for d in &mut self.drones {
            if d.stun_t > 0.0 {
                d.stun_t = (d.stun_t - dt).max(0.0);
                continue;
            }
            let (dx, dy) = dirs[usize::from(d.dir) % 4];
            let nx = d.x as isize + dx;
            let ny = d.y as isize + dy;
            if in_bounds(nx, ny)
                && self.grid[cell_idx(nx as usize, ny as usize)] == BlockKind::Empty
            {
                d.x = nx as usize;
                d.y = ny as usize;
            } else {
                d.dir = ((usize::from(d.dir) + 1 + self.rng.draw_index(3)) % 4) as u8;
            }
            if d.x == self.px && d.y == self.py {
                hit = true;
            }
        }
        if hit {
            self.lose_life(audio);
        }
    }
}

impl<W: WorldPack> FlagshipGame for SlideGame<W> {
    fn tick(&mut self, dt: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt = dt.clamp(0.0, 0.05);
        self.time_s += dt;
        step_sparks(&mut self.sparks, dt, 8.0);
        step_rings(&mut self.rings, dt, 0.45);
        self.cvd_safe = (input.options & OPT_CVD_SAFE) != 0;
        self.reduced_motion = (input.options & OPT_REDUCED_MOTION) != 0;

        let edges = input.actions & !self.prev_actions;
        self.prev_actions = input.actions;
        if (input.options & OPT_RESTART) != 0 {
            *self = Self::new(self.world, self.utc_day, 0, input.options);
            return;
        }
        if (edges & IN_STAGE_NEXT) != 0 && self.stage + 1 < MAX_STAGE {
            self.load_stage(self.stage + 1);
            return;
        }
        if self.game_over || self.victory {
            return;
        }
        self.mut_cd = (self.mut_cd - dt).max(0.0);
        self.mut_t = (self.mut_t - dt).max(0.0);
        if let Some((e, t)) = self.wall_flash_edge {
            self.wall_flash_edge = if t - dt > 0.0 {
                Some((e, t - dt))
            } else {
                None
            };
        }
        if (edges & IN_BOARD) != 0 {
            self.trigger_mutator(audio);
        }
        if (edges & IN_SWAP) != 0 {
            self.kick(audio);
        }

        self.move_cd = (self.move_cd - dt).max(0.0);
        if self.move_cd <= 0.0 {
            let (dx, dy) = if (input.actions & IN_LEFT) != 0 {
                (-1, 0)
            } else if (input.actions & IN_RIGHT) != 0 {
                (1, 0)
            } else if (input.actions & IN_JUMP) != 0 {
                (0, -1)
            } else if (input.actions & IN_ROLL) != 0 {
                (0, 1)
            } else {
                (0, 0)
            };
            if dx != 0 || dy != 0 {
                self.fdx = dx;
                self.fdy = dy;
                let nx = self.px as isize + dx;
                let ny = self.py as isize + dy;
                if in_bounds(nx, ny)
                    && self.grid[cell_idx(nx as usize, ny as usize)] == BlockKind::Empty
                {
                    self.px = nx as usize;
                    self.py = ny as usize;
                    self.push_audio(audio, AudioCue::Step);
                }
                self.move_cd = MOVE_CD;
            }
        }

        if self.sliding.is_some() {
            self.slide_cd -= dt;
            if self.slide_cd <= 0.0 {
                self.slide_cd = SLIDE_CD;
                self.step_sliding(audio);
            }
        }
        self.drone_cd -= dt;
        if self.drone_cd <= 0.0 {
            self.drone_cd = DRONE_CD;
            self.step_drones(DRONE_CD, audio);
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, -0.8, 19.6], [0.0, 0.0, 0.0], 0.54);
        frame.set_env(
            [0.018, 0.028, 0.062],
            0.011,
            [0.92, 0.96, 1.0],
            o.primary,
            0.16,
        );
        frame.mat_trs(
            MeshId::Slab,
            [0.0, 0.0, -0.58],
            [BOARD_W + 0.7, BOARD_H + 0.7, 0.24],
            [0.022, 0.036, 0.072],
            0.0,
            MAT_LACQUER,
        );
        // Perimeter rails.
        for side in [-1.0f32, 1.0f32] {
            frame.mat_trs(
                MeshId::Rail,
                [side * (BOARD_W * 0.5 + 0.2), 0.0, 0.25],
                [0.24, BOARD_H + 0.5, 0.65],
                o.iso,
                0.55,
                MAT_CHROME,
            );
            frame.mat_trs(
                MeshId::Rail,
                [0.0, side * (BOARD_H * 0.5 + 0.2), 0.25],
                [BOARD_W + 0.5, 0.24, 0.65],
                o.iso,
                0.55,
                MAT_CHROME,
            );
        }
        for y in 0..ROWS {
            for x in 0..COLS {
                let kind = self.grid[cell_idx(x, y)];
                if kind == BlockKind::Empty {
                    continue;
                }
                let (wx, wy) = cell_xy(x, y);
                let (mesh, col, em, mat) = if kind == BlockKind::Diamond {
                    (MeshId::CutDiamond, o.secondary, 1.05, MAT_ENERGY)
                } else {
                    (MeshId::BevelCube, o.primary, 0.42, MAT_CHROME)
                };
                frame.mat_trs(
                    mesh,
                    [wx, wy, 0.26],
                    [TILE_S * 0.90, TILE_S * 0.90, 0.66],
                    col,
                    em,
                    mat,
                );
            }
        }
        if let Some(sb) = self.sliding {
            let (wx, wy) = cell_xy(sb.x, sb.y);
            let col = if sb.kind == BlockKind::Diamond {
                o.secondary
            } else {
                o.primary
            };
            frame.mat_trs(
                MeshId::BevelCube,
                [wx, wy, 0.30],
                [TILE_S * 0.94, TILE_S * 0.94, 0.72],
                col,
                1.15,
                MAT_ENERGY,
            );
        }
        let (px, py) = cell_xy(self.px, self.py);
        frame.mat_trs(
            MeshId::OctaGem,
            [px, py, 0.42],
            [0.42, 0.42, 0.58],
            o.secondary,
            0.95,
            MAT_ENERGY,
        );
        for d in &self.drones {
            let (dx, dy) = cell_xy(d.x, d.y);
            let col = if d.stun_t > 0.0 { o.iso } else { o.hazard };
            frame.mat_trs(
                MeshId::StarFacet,
                [dx, dy, 0.38],
                [0.44, 0.44, 0.44],
                col,
                if d.stun_t > 0.0 { 0.55 } else { 1.15 },
                MAT_ENERGY,
            );
        }
        if self.mut_t > 0.0 {
            frame.mat_trs(
                MeshId::Ring,
                [px, py, 0.46],
                [0.95, 0.95, 0.14],
                o.primary,
                1.0,
                MAT_ENERGY,
            );
        }
        frame.emit_rings(&self.rings, 0.32, 0.30, 1.8);
        frame.emit_streaks(&self.sparks, 0.08, 0.40, 1.4);
    }

    fn hud(&self) -> HudSnapshot {
        let f = [
            self.game_over,
            self.victory,
            self.mutator_active(),
            self.sliding_active(),
        ];
        let ex = format!(
            "Arena {}/{MAX_STAGE} | Blocks {} | Drones {} | Lives {}",
            self.stage + 1,
            self.block_count(),
            self.drone_count(),
            self.lives
        );
        HudSnapshot::make(
            self.world.slide_title(),
            self.utc_day,
            i64::from(self.score),
            ("Lives", i64::from(self.lives)),
            ("Drones", self.drone_count() as i64),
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
            self.sliding_active(),
        )
    }
}
