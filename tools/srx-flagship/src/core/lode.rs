//! Pure-Rust 3D Neon Lode Run (`gid = 37`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, LodeMutator, WorldPack};

const COLS: usize = 14;
const ROWS: usize = 10;
const CELLS: usize = COLS * ROWS;
const TILE_S: f32 = 1.02;
const BOARD_W: f32 = (COLS as f32) * TILE_S;
const BOARD_H: f32 = (ROWS as f32) * TILE_S;
const MAX_STAGE: u8 = 3;
const START_LIVES: i32 = 3;
const PIT_LIFE: f32 = 4.5;
const MOVE_CD: f32 = 0.13;
const GUARD_CD: f32 = 0.34;
const MUT_CD: f32 = 9.0;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Tile {
    Empty,
    Brick,
    Solid,
    Ladder,
    Bar,
    Gold,
    Pit(f32),
}

#[derive(Debug, Clone, Copy)]
struct Guard {
    x: usize,
    y: usize,
    dir: isize,
    freeze_t: f32,
    trap_t: f32,
}

#[inline]
fn cidx(x: usize, y: usize) -> usize {
    y * COLS + x
}

#[inline]
fn cxy(x: usize, y: usize) -> (f32, f32) {
    (
        -BOARD_W * 0.5 + (x as f32 + 0.5) * TILE_S,
        BOARD_H * 0.5 - (y as f32 + 0.5) * TILE_S,
    )
}

/// Deterministic 3D Lode Runner-style dig-and-escape platformer.
pub struct LodeGame<W: WorldPack> {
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
    dir: isize,
    grid: [Tile; CELLS],
    guards: Vec<Guard>,
    exit_open: bool,
    time_s: f32,
    move_cd: f32,
    guard_cd: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    game_over: bool,
    victory: bool,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> LodeGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x10DE_0037;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            stage: stage.min(MAX_STAGE - 1),
            score: 0,
            lives: START_LIVES,
            px: 2,
            py: 8,
            dir: 1,
            grid: [Tile::Empty; CELLS],
            guards: Vec::new(),
            exit_open: false,
            time_s: 0.0,
            move_cd: 0.0,
            guard_cd: GUARD_CD,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            game_over: false,
            victory: false,
            caption: world.lode_caption_start(),
            sparks: Vec::new(),
            rings: Vec::new(),
        };
        g.load_stage(g.stage);
        g
    }

    pub fn gold_remaining(&self) -> usize {
        self.grid.iter().filter(|&&t| t == Tile::Gold).count()
    }

    pub fn pit_count(&self) -> usize {
        self.grid
            .iter()
            .filter(|&&t| matches!(t, Tile::Pit(_)))
            .count()
    }

    pub fn guard_count(&self) -> usize {
        self.guards.len()
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn is_solid(&self, x: usize, y: usize) -> bool {
        matches!(self.grid[cidx(x, y)], Tile::Brick | Tile::Solid)
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.grid = [Tile::Empty; CELLS];
        self.guards.clear();
        self.exit_open = false;
        self.mut_t = 0.0;
        self.px = 2;
        self.py = 8;
        self.dir = 1;

        for x in 0..COLS {
            self.grid[cidx(x, 9)] = if x == 0 || x == COLS - 1 {
                Tile::Solid
            } else {
                Tile::Brick
            };
        }
        // Horizontal brick decks and connecting ladders.
        for x in 1..10 {
            self.grid[cidx(x, 6)] = Tile::Brick;
        }
        for x in 4..COLS - 1 {
            self.grid[cidx(x, 3)] = Tile::Brick;
        }
        for y in 6..9 {
            self.grid[cidx(8, y)] = Tile::Ladder;
        }
        for y in 3..6 {
            self.grid[cidx(5, y)] = Tile::Ladder;
        }
        for x in 9..13 {
            self.grid[cidx(x, 5)] = Tile::Bar;
        }
        // Ensure dig target (3, 9) is Brick and (3, 8) is Empty on spawn.
        self.grid[cidx(3, 9)] = Tile::Brick;
        self.grid[cidx(3, 8)] = Tile::Empty;

        let target_gold = 6 + usize::from(self.stage) * 2;
        let spots = [
            (1, 5),
            (3, 5),
            (7, 5),
            (6, 2),
            (9, 2),
            (11, 2),
            (11, 8),
            (12, 8),
            (4, 2),
            (10, 8),
        ];
        for &(gx, gy) in spots.iter().take(target_gold.min(spots.len())) {
            self.grid[cidx(gx, gy)] = Tile::Gold;
        }
        let g_spawns = [(7, 5), (10, 2), (12, 2), (6, 2)];
        let g_cnt = (2 + usize::from(self.stage)).min(g_spawns.len());
        for (i, &(sx, sy)) in g_spawns.iter().take(g_cnt).enumerate() {
            self.guards.push(Guard {
                x: sx,
                y: sy,
                dir: if i.is_multiple_of(2) { -1 } else { 1 },
                freeze_t: 0.0,
                trap_t: 0.0,
            });
        }
        self.caption = self.world.lode_caption_start();
    }

    fn dig(&mut self, audio: &mut Vec<u8>) {
        let Some(tx) = self.px.checked_add_signed(self.dir) else {
            return;
        };
        let ty = self.py + 1;
        if tx >= COLS || ty >= ROWS {
            return;
        }
        if self.grid[cidx(tx, self.py)] == Tile::Empty && self.grid[cidx(tx, ty)] == Tile::Brick {
            self.grid[cidx(tx, ty)] = Tile::Pit(PIT_LIFE);
            let (wx, wy) = cxy(tx, ty);
            emit_sparks(
                &mut self.sparks,
                &mut self.rng,
                self.reduced_motion,
                MAX_SPARKS,
                [wx, wy, 0.4],
                self.world.optics(self.cvd_safe).primary,
                8,
            );
            self.push_audio(audio, AudioCue::GemMatch);
        }
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.mut_cd > 0.0 || self.game_over || self.victory {
            return;
        }
        self.mut_cd = MUT_CD;
        match self.world.lode_mutator() {
            LodeMutator::CedarLock => {
                self.mut_t = 3.5;
                self.score += 150;
                for g in &mut self.guards {
                    g.freeze_t = g.freeze_t.max(3.5);
                }
                self.caption = "Cedar Lock: all sentries frozen (3.5s).";
            }
            LodeMutator::SlagCavity => {
                self.mut_t = 2.0;
                self.score += 150;
                for g in &mut self.guards {
                    g.freeze_t = g.freeze_t.max(2.0);
                    let gy = g.y + 1;
                    if gy < ROWS && self.grid[cidx(g.x, gy)] == Tile::Brick {
                        self.grid[cidx(g.x, gy)] = Tile::Pit(PIT_LIFE);
                    }
                }
                self.caption = "Slag Cavity: brick collapsed under sentries.";
            }
            LodeMutator::PrismMagnet => {
                self.mut_t = 2.5;
                self.score += 200;
                for g in &mut self.guards {
                    g.freeze_t = g.freeze_t.max(2.5);
                }
                if let Some(slot) = self.grid.iter_mut().find(|t| **t == Tile::Gold) {
                    *slot = Tile::Empty;
                    self.score += 100;
                    if self.gold_remaining() == 0 {
                        self.open_exit();
                    }
                }
                self.caption = "Prism Magnet: remote gold secured and sentries slowed.";
            }
        }
        let (wx, wy) = cxy(self.px, self.py);
        push_ring(
            &mut self.rings,
            [wx, wy, 0.5],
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
            10,
        );
        self.push_audio(audio, AudioCue::SpecialBlast);
    }

    fn open_exit(&mut self) {
        if self.exit_open {
            return;
        }
        self.exit_open = true;
        for y in 0..3 {
            self.grid[cidx(12, y)] = Tile::Ladder;
        }
        self.caption = "All gold secured! Climb the escape ladder to the top.";
    }

    fn lose_life(&mut self, audio: &mut Vec<u8>) {
        self.lives -= 1;
        self.push_audio(audio, AudioCue::Crash);
        if self.lives <= 0 {
            self.game_over = true;
            self.caption = "Captured! Press Restart to run again.";
        } else {
            self.load_stage(self.stage);
        }
    }
}

impl<W: WorldPack> FlagshipGame for LodeGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        if (input.options & OPT_RESTART) != 0 {
            let keep = input.options & (OPT_CVD_SAFE | OPT_REDUCED_MOTION);
            *self = Self::new(self.world, self.utc_day, 0, keep);
            return;
        }
        self.cvd_safe = (input.options & OPT_CVD_SAFE) != 0;
        self.reduced_motion = (input.options & OPT_REDUCED_MOTION) != 0;
        let dt = dt_s.clamp(0.0, 0.05);
        self.time_s += dt;
        step_sparks(&mut self.sparks, dt, 8.0);
        step_rings(&mut self.rings, dt, 0.45);
        self.move_cd = (self.move_cd - dt).max(0.0);
        self.mut_cd = (self.mut_cd - dt).max(0.0);
        self.mut_t = (self.mut_t - dt).max(0.0);

        let edges = input.actions & !self.prev_actions;
        self.prev_actions = input.actions;
        if (edges & IN_STAGE_NEXT) != 0 && self.stage + 1 < MAX_STAGE {
            self.load_stage(self.stage + 1);
            return;
        }
        if self.game_over || self.victory {
            return;
        }
        if (edges & IN_BOARD) != 0 {
            self.trigger_mutator(audio);
        }
        if (edges & IN_SWAP) != 0 {
            self.dig(audio);
        }
        // Step transient pits.
        for i in 0..CELLS {
            if let Tile::Pit(t) = self.grid[i] {
                if t - dt <= 0.0 {
                    let (px, py) = (i % COLS, i / COLS);
                    self.grid[i] = Tile::Brick;
                    for g in &mut self.guards {
                        if g.x == px && g.y == py {
                            g.x = 1 + self.rng.draw_index(COLS - 2);
                            g.y = 1;
                            g.trap_t = 0.0;
                        }
                    }
                    if self.px == px && self.py == py {
                        self.lose_life(audio);
                        return;
                    }
                } else {
                    self.grid[i] = Tile::Pit(t - dt);
                }
            }
        }
        // Player movement and gravity.
        if self.move_cd <= 0.0 {
            let cur = self.grid[cidx(self.px, self.py)];
            let supported = cur == Tile::Ladder
                || cur == Tile::Bar
                || (self.py + 1 < ROWS && self.is_solid(self.px, self.py + 1))
                || (self.py + 1 < ROWS && self.grid[cidx(self.px, self.py + 1)] == Tile::Ladder);
            if !supported && self.py + 1 < ROWS {
                self.py += 1;
                self.move_cd = 0.09;
            } else {
                let (mut nx, mut ny) = (self.px, self.py);
                if (input.actions & IN_LEFT) != 0 && self.px > 0 {
                    self.dir = -1;
                    nx -= 1;
                } else if (input.actions & IN_RIGHT) != 0 && self.px + 1 < COLS {
                    self.dir = 1;
                    nx += 1;
                } else if (input.actions & IN_JUMP) != 0 && cur == Tile::Ladder && self.py > 0 {
                    ny -= 1;
                } else if (input.actions & IN_ROLL) != 0 && self.py + 1 < ROWS {
                    ny += 1;
                }
                if (nx != self.px || ny != self.py) && !self.is_solid(nx, ny) {
                    self.px = nx;
                    self.py = ny;
                    self.move_cd = MOVE_CD;
                    self.push_audio(audio, AudioCue::Step);
                }
            }
            if self.grid[cidx(self.px, self.py)] == Tile::Gold {
                self.grid[cidx(self.px, self.py)] = Tile::Empty;
                self.score += 200;
                self.push_audio(audio, AudioCue::GemMatch);
                if self.gold_remaining() == 0 {
                    self.open_exit();
                }
            }
            if self.exit_open && self.py == 0 {
                self.score += 1_000;
                self.push_audio(audio, AudioCue::StageClear);
                if self.stage + 1 < MAX_STAGE {
                    self.load_stage(self.stage + 1);
                } else {
                    self.victory = true;
                    self.caption = "All vaults cleared! Cyber Lode victory.";
                }
                return;
            }
        }
        // Step guards.
        self.guard_cd -= dt;
        if self.guard_cd <= 0.0 {
            self.guard_cd = GUARD_CD;
            let mut hit = false;
            for g in &mut self.guards {
                if g.freeze_t > 0.0 {
                    g.freeze_t = (g.freeze_t - GUARD_CD).max(0.0);
                    continue;
                }
                if g.trap_t > 0.0 {
                    g.trap_t = (g.trap_t - GUARD_CD).max(0.0);
                    continue;
                }
                if matches!(self.grid[cidx(g.x, g.y)], Tile::Pit(_)) {
                    g.trap_t = 2.0;
                    continue;
                }
                if let Some(nx) = g.x.checked_add_signed(g.dir)
                    && nx < COLS
                    && !matches!(self.grid[cidx(nx, g.y)], Tile::Brick | Tile::Solid)
                {
                    g.x = nx;
                } else {
                    g.dir = -g.dir;
                }
                if g.x == self.px && g.y == self.py {
                    hit = true;
                }
            }
            if hit && self.mut_t <= 0.0 {
                self.lose_life(audio);
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, -3.5, 19.2], [0.0, 0.0, 0.0], 0.56);
        frame.set_env(
            [0.015, 0.022, 0.046],
            0.011,
            [0.90, 0.96, 1.0],
            o.primary,
            0.16,
        );
        frame.mat_trs(
            MeshId::Slab,
            [0.0, 0.0, -0.56],
            [BOARD_W + 0.6, BOARD_H + 0.6, 0.22],
            [0.02, 0.032, 0.068],
            0.0,
            MAT_LACQUER,
        );
        for y in 0..ROWS {
            for x in 0..COLS {
                let (wx, wy) = cxy(x, y);
                match self.grid[cidx(x, y)] {
                    Tile::Empty | Tile::Pit(_) => {}
                    Tile::Brick => frame.mat_trs(
                        MeshId::BevelCube,
                        [wx, wy, 0.24],
                        [TILE_S * 0.94, TILE_S * 0.94, 0.64],
                        o.primary,
                        0.38,
                        MAT_CHROME,
                    ),
                    Tile::Solid => frame.mat_trs(
                        MeshId::BevelCube,
                        [wx, wy, 0.26],
                        [TILE_S * 0.96, TILE_S * 0.96, 0.72],
                        o.iso,
                        0.28,
                        MAT_CHROME,
                    ),
                    Tile::Ladder => frame.mat_trs(
                        MeshId::Rail,
                        [wx, wy, 0.10],
                        [0.44, TILE_S * 0.96, 0.18],
                        o.iso,
                        0.72,
                        MAT_ENERGY,
                    ),
                    Tile::Bar => frame.mat_trs(
                        MeshId::Rail,
                        [wx, wy + 0.28, 0.18],
                        [TILE_S * 0.96, 0.16, 0.16],
                        o.iso,
                        0.68,
                        MAT_CHROME,
                    ),
                    Tile::Gold => frame.mat_trs(
                        MeshId::CutDiamond,
                        [wx, wy, 0.36],
                        [0.42, 0.42, 0.42],
                        o.secondary,
                        1.2,
                        MAT_ENERGY,
                    ),
                }
            }
        }
        let (px, py) = cxy(self.px, self.py);
        frame.mat_trs(
            MeshId::OctaGem,
            [px, py, 0.42],
            [0.40, 0.40, 0.56],
            o.secondary,
            1.1,
            MAT_ENERGY,
        );
        for g in &self.guards {
            let (gx, gy) = cxy(g.x, g.y);
            let col = if g.freeze_t > 0.0 { o.iso } else { o.hazard };
            frame.mat_trs(
                MeshId::StarFacet,
                [gx, gy, 0.40],
                [0.42, 0.42, 0.42],
                col,
                1.05,
                MAT_ENERGY,
            );
        }
        frame.emit_rings(&self.rings, 0.28, 0.28, 1.5);
        frame.emit_streaks(&self.sparks, 0.08, 0.38, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let f = [self.game_over, self.victory, self.mutator_active(), false];
        let ex = format!(
            "Deck {}/{MAX_STAGE} | Gold {} | Lives {} | Pits {}",
            self.stage + 1,
            self.gold_remaining(),
            self.lives,
            self.pit_count()
        );
        HudSnapshot::make(
            self.world.lode_title(),
            self.utc_day,
            i64::from(self.score),
            ("Gold", self.gold_remaining() as i64),
            ("Lives", i64::from(self.lives)),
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
            false,
        )
    }
}
