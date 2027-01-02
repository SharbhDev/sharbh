//! Pure-Rust 3D Neon Sweep Hazard-Grid (`gid = 49`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, SweepMutator, WorldPack};

const MAX_STAGE: u8 = 3;
const GRID: usize = 7;
const CELLS: usize = GRID * GRID;
const MUT_CD: f32 = 8.0;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

#[derive(Debug, Clone, Copy, Default)]
struct Cell {
    mine: bool,
    revealed: bool,
    flagged: bool,
    adj: u8,
}

/// Deterministic 3D hazard-grid minesweeper defusal puzzle.
pub struct SweepGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    stage: u8,
    score: u32,
    lives: i32,
    cx: usize,
    cy: usize,
    mines: u32,
    revealed: u32,
    flagged: u32,
    cells: [Cell; CELLS],
    time_s: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    game_over: bool,
    victory: bool,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> SweepGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x919E_0049;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            stage: stage.min(MAX_STAGE - 1),
            score: 0,
            lives: 3,
            cx: 0,
            cy: 0,
            mines: 0,
            revealed: 0,
            flagged: 0,
            cells: [Cell::default(); CELLS],
            time_s: 0.0,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            game_over: false,
            victory: false,
            caption: world.sweep_caption_start(),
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
    pub fn mine_count(&self) -> u32 {
        self.mines
    }
    pub fn revealed_count(&self) -> u32 {
        self.revealed
    }
    pub fn flag_count(&self) -> u32 {
        self.flagged
    }
    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }
    fn idx(x: usize, y: usize) -> usize {
        y * GRID + x
    }

    fn world_pos(x: usize, y: usize) -> [f32; 3] {
        let s = (GRID - 1) as f32 * 0.5;
        [(x as f32 - s) * 2.1, 0.0, (y as f32 - s) * 2.1]
    }

    fn neighbors(x: usize, y: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::with_capacity(8);
        for dy in -1i32..=1 {
            for dx in -1i32..=1 {
                if dx == 0 && dy == 0 {
                    continue;
                }
                let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                if (0..GRID as i32).contains(&nx) && (0..GRID as i32).contains(&ny) {
                    out.push((nx as usize, ny as usize));
                }
            }
        }
        out
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.cells = [Cell::default(); CELLS];
        (self.cx, self.cy, self.revealed, self.flagged, self.mut_t) = (0, 0, 0, 0, 0.0);
        let (target, mut placed) = (8 + u32::from(self.stage) * 2, 0u32);
        while placed < target {
            let x = self.rng.draw_index(GRID);
            let y = self.rng.draw_index(GRID);
            if (x <= 1 && y <= 1) || self.cells[Self::idx(x, y)].mine {
                continue;
            }
            self.cells[Self::idx(x, y)].mine = true;
            placed += 1;
        }
        self.mines = placed;
        for y in 0..GRID {
            for x in 0..GRID {
                let adj = Self::neighbors(x, y)
                    .into_iter()
                    .filter(|&(u, v)| self.cells[Self::idx(u, v)].mine)
                    .count() as u8;
                self.cells[Self::idx(x, y)].adj = adj;
            }
        }
    }

    fn flood_reveal(&mut self, sx: usize, sy: usize, audio: &mut Vec<u8>) -> bool {
        let (mut stack, mut hit_mine) = (vec![(sx, sy)], false);
        while let Some((x, y)) = stack.pop() {
            let i = Self::idx(x, y);
            if self.cells[i].revealed || self.cells[i].flagged {
                continue;
            }
            self.cells[i].revealed = true;
            if self.cells[i].mine {
                hit_mine = true;
                continue;
            }
            self.revealed += 1;
            self.score += 50;
            if self.cells[i].adj == 0 {
                for (u, v) in Self::neighbors(x, y) {
                    if !self.cells[Self::idx(u, v)].revealed {
                        stack.push((u, v));
                    }
                }
            }
        }
        if hit_mine {
            self.lives -= 1;
            self.push_audio(audio, AudioCue::Crash);
            let p = Self::world_pos(sx, sy);
            emit_sparks(
                &mut self.sparks,
                &mut self.rng,
                self.reduced_motion,
                MAX_SPARKS,
                p,
                [1.0, 0.25, 0.25],
                12,
            );
            push_ring(
                &mut self.rings,
                p,
                [1.0, 0.25, 0.25],
                MAX_RINGS,
                self.reduced_motion,
            );
            self.game_over = self.lives <= 0;
            self.caption = if self.game_over {
                "Mine detonated! Press R to restart."
            } else {
                "Mine triggered! Life lost."
            };
        } else {
            self.push_audio(audio, AudioCue::Step);
        }
        !hit_mine
    }

    fn chord_or_reveal(&mut self, audio: &mut Vec<u8>) {
        let i = Self::idx(self.cx, self.cy);
        if !self.cells[i].revealed {
            self.flood_reveal(self.cx, self.cy, audio);
            return;
        }
        let neigh = Self::neighbors(self.cx, self.cy);
        let flags = neigh
            .iter()
            .filter(|&&(u, v)| self.cells[Self::idx(u, v)].flagged)
            .count() as u8;
        if flags == self.cells[i].adj {
            for (u, v) in neigh {
                if !self.cells[Self::idx(u, v)].flagged
                    && !self.cells[Self::idx(u, v)].revealed
                    && !self.flood_reveal(u, v, audio)
                {
                    break;
                }
            }
        }
    }

    fn toggle_flag(&mut self, audio: &mut Vec<u8>) {
        let i = Self::idx(self.cx, self.cy);
        if self.cells[i].revealed {
            return;
        }
        self.cells[i].flagged = !self.cells[i].flagged;
        self.flagged = if self.cells[i].flagged {
            self.flagged + 1
        } else {
            self.flagged.saturating_sub(1)
        };
        self.push_audio(audio, AudioCue::LaneShift);
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        (self.mut_cd, self.mut_t) = (MUT_CD, 3.0);
        push_ring(
            &mut self.rings,
            Self::world_pos(self.cx, self.cy),
            [0.22, 0.94, 1.0],
            MAX_RINGS,
            self.reduced_motion,
        );
        match self.world.sweep_mutator() {
            SweepMutator::CedarProbe => {
                if let Some((x, y)) =
                    (0..GRID)
                        .flat_map(|r| (0..GRID).map(move |c| (c, r)))
                        .find(|&(c, r)| {
                            let cell = self.cells[Self::idx(c, r)];
                            !cell.mine && !cell.revealed && !cell.flagged
                        })
                {
                    self.flood_reveal(x, y, audio);
                    self.score += 120;
                }
                self.caption = "Cedar Probe revealed a guaranteed safe sector!";
            }
            m => {
                let chord = m == SweepMutator::PrismChord;
                let mut found = 0u32;
                let mut zone = Self::neighbors(self.cx, self.cy);
                zone.push((self.cx, self.cy));
                for (u, v) in zone {
                    let i = Self::idx(u, v);
                    if self.cells[i].mine && !self.cells[i].flagged {
                        self.cells[i].flagged = true;
                        self.flagged += 1;
                        found += 1;
                    } else if chord && !self.cells[i].mine && !self.cells[i].revealed {
                        self.flood_reveal(u, v, audio);
                    }
                }
                self.score += found * 100 + if chord { 150 } else { 0 };
                self.caption = if chord {
                    "Prism Chord cleared safe neighbors and flagged mines!"
                } else {
                    "Slag Scan flagged hidden mines around cursor!"
                };
            }
        }
        self.push_audio(audio, AudioCue::StageClear);
    }
}

impl<W: WorldPack> FlagshipGame for SweepGame<W> {
    fn tick(&mut self, dt: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt = dt.clamp(0.0, 0.05);
        self.time_s += dt;
        step_sparks(&mut self.sparks, dt, 0.0);
        step_rings(&mut self.rings, dt, 0.6);
        let fresh = input.actions & !self.prev_actions;
        self.prev_actions = input.actions;
        if (input.options & OPT_RESTART) != 0 {
            (
                self.score,
                self.lives,
                self.mut_cd,
                self.game_over,
                self.victory,
            ) = (0, 3, 0.0, false, false);
            return self.load_stage(0);
        }
        if (fresh & IN_STAGE_NEXT) != 0 && self.stage + 1 < MAX_STAGE {
            return self.load_stage(self.stage + 1);
        }
        if self.game_over || self.victory {
            return;
        }
        (self.mut_cd, self.mut_t) = ((self.mut_cd - dt).max(0.0), (self.mut_t - dt).max(0.0));
        if (fresh & IN_LEFT) != 0 {
            self.cx = (self.cx + GRID - 1) % GRID;
        } else if (fresh & IN_RIGHT) != 0 {
            self.cx = (self.cx + 1) % GRID;
        }
        if (fresh & IN_ROLL) != 0 {
            self.cy = (self.cy + 1) % GRID;
        }
        if (fresh & IN_JUMP) != 0 {
            self.chord_or_reveal(audio);
        }
        if (fresh & IN_SWAP) != 0 {
            self.toggle_flag(audio);
        }
        if (fresh & IN_BOARD) != 0 && self.mut_cd <= 0.0 {
            self.trigger_mutator(audio);
        }
        if self.revealed >= (CELLS as u32).saturating_sub(self.mines) {
            self.score += 500;
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Sector cleared! Advancing hazard grid.";
            } else {
                self.victory = true;
                self.caption = "All 3 hazard grids cleared! Master defusal victory.";
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, 17.5, 11.5], [0.0, 0.0, 0.0], 0.56);
        frame.set_env(
            [0.012, 0.016, 0.036],
            0.01,
            [0.86, 0.94, 1.0],
            o.primary,
            0.14,
        );
        for y in 0..GRID {
            for x in 0..GRID {
                let (p, cell, cur) = (
                    Self::world_pos(x, y),
                    self.cells[Self::idx(x, y)],
                    (x, y) == (self.cx, self.cy),
                );
                let (h, col, em, mat) = match (cell.revealed, cell.mine, cell.flagged) {
                    (true, true, _) => (0.58, o.hazard, 1.3, MAT_ENERGY),
                    (true, false, _) => {
                        let t = (f32::from(cell.adj) / 4.0).min(1.0);
                        (
                            0.16,
                            [0.08 + t * 0.25, 0.22 - t * 0.08, 0.34],
                            0.22,
                            MAT_LACQUER,
                        )
                    }
                    (false, _, true) => (0.46, [0.98, 0.72, 0.22], 0.85, MAT_CHROME),
                    _ => (
                        0.38,
                        [0.10, 0.15, 0.26],
                        if cur { 0.9 } else { 0.18 },
                        MAT_LACQUER,
                    ),
                };
                frame.mat_trs(
                    MeshId::Slab,
                    [p[0], h * 0.5, p[2]],
                    [1.85, h, 1.85],
                    if cur { o.iso } else { col },
                    em,
                    mat,
                );
                if (cell.revealed && cell.adj > 0 && !cell.mine) || cell.flagged {
                    let s = if cell.flagged {
                        0.42
                    } else {
                        0.2 + f32::from(cell.adj) * 0.05
                    };
                    frame.mat_trs(
                        MeshId::Orb,
                        [p[0], h + 0.34, p[2]],
                        [s, s, s],
                        if cell.flagged {
                            [0.98, 0.72, 0.22]
                        } else {
                            o.primary
                        },
                        1.1,
                        MAT_ENERGY,
                    );
                }
            }
        }
        frame.emit_rings(&self.rings, 0.24, 0.24, 1.4);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let safe = (CELLS as u32).saturating_sub(self.mines);
        let ex = format!(
            "Grid {}/{MAX_STAGE} | Flags {}/{} | Lives {}",
            self.stage + 1,
            self.flagged,
            self.mines,
            self.lives
        );
        HudSnapshot::make(
            self.world.sweep_title(),
            self.utc_day,
            i64::from(self.score),
            ("Safe", i64::from(self.revealed)),
            ("Goal", i64::from(safe)),
            self.caption,
            [self.game_over, self.victory, self.mutator_active(), false],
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::webgl2::encoder::tests::TestWorld;

    #[test]
    fn sweep_daily_board_matches_on_native_and_wasm32() {
        let game = SweepGame::new(TestWorld, 20_818, 0, 0);
        let mines: Vec<_> = game
            .cells
            .iter()
            .enumerate()
            .filter(|(_, cell)| cell.mine)
            .map(|(i, _)| (i % GRID, i / GRID))
            .collect();
        assert_eq!(
            mines,
            [
                (5, 0),
                (2, 1),
                (4, 2),
                (5, 2),
                (0, 3),
                (0, 4),
                (1, 5),
                (2, 5)
            ]
        );
    }
}
