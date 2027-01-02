//! Pure-Rust 3D Neon Vial Purge (`gid = 35`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, VialMutator, WorldPack};

const COLS: usize = 8;
const ROWS: usize = 14;
const CELLS: usize = COLS * ROWS;
const TILE_S: f32 = 0.86;
const BOARD_W: f32 = (COLS as f32) * TILE_S;
const BOARD_H: f32 = (ROWS as f32) * TILE_S;
const MAX_STAGE: u8 = 3;
const COLORS: u8 = 3;
const MOVE_CD: f32 = 0.11;
const FALL_CD: f32 = 0.56;
const DROP_CD: f32 = 0.06;
const MUT_CD: f32 = 9.0;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cell {
    Empty,
    Virus(u8),
    Pill(u8),
}

impl Cell {
    #[inline]
    fn color(self) -> Option<u8> {
        match self {
            Self::Empty => None,
            Self::Virus(c) | Self::Pill(c) => Some(c),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ActivePill {
    x: usize,
    y: usize,
    orient: u8,
    c0: u8,
    c1: u8,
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
fn orient_delta(orient: u8) -> (isize, isize) {
    match orient & 3 {
        0 => (1, 0),
        1 => (0, 1),
        2 => (-1, 0),
        _ => (0, -1),
    }
}

#[inline]
fn second_pos(x: usize, y: usize, orient: u8) -> Option<(usize, usize)> {
    let (dx, dy) = orient_delta(orient);
    let nx = x.checked_add_signed(dx)?;
    let ny = y.checked_add_signed(dy)?;
    if nx < COLS && ny < ROWS {
        Some((nx, ny))
    } else {
        None
    }
}

/// Deterministic 3D Dr. Mario-inspired capsule-and-virus purge chamber.
pub struct VialGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    stage: u8,
    score: u32,
    chain: u32,
    grid: [Cell; CELLS],
    pill: ActivePill,
    next_c0: u8,
    next_c1: u8,
    time_s: f32,
    move_cd: f32,
    fall_cd: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    game_over: bool,
    victory: bool,
    caption: &'static str,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> VialGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x71A1_E035;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            stage: stage.min(MAX_STAGE - 1),
            score: 0,
            chain: 0,
            grid: [Cell::Empty; CELLS],
            pill: ActivePill {
                x: 3,
                y: 1,
                orient: 0,
                c0: 0,
                c1: 1,
            },
            next_c0: 1,
            next_c1: 2,
            time_s: 0.0,
            move_cd: 0.0,
            fall_cd: FALL_CD,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            game_over: false,
            victory: false,
            caption: world.vial_caption_start(),
            sparks: Vec::new(),
            rings: Vec::new(),
        };
        g.load_stage(g.stage);
        g
    }

    pub fn virus_count(&self) -> usize {
        self.grid
            .iter()
            .filter(|&&c| matches!(c, Cell::Virus(_)))
            .count()
    }

    pub fn pill_orient(&self) -> u8 {
        self.pill.orient
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    pub fn chain_count(&self) -> u32 {
        self.chain
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn rand_color(&mut self) -> u8 {
        (self.rng.next_u64() % u64::from(COLORS)) as u8
    }

    fn cell_color(&self, c: u8) -> [f32; 3] {
        let o = self.world.optics(self.cvd_safe);
        match c % COLORS {
            0 => o.primary,
            1 => o.secondary,
            _ => o.hazard,
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.grid = [Cell::Empty; CELLS];
        self.chain = 0;
        self.mut_t = 0.0;
        self.fall_cd = FALL_CD;
        self.game_over = false;

        let target = 6 + usize::from(self.stage) * 4;
        let mut placed = 0usize;
        let mut guard = 0usize;
        while placed < target && guard < 256 {
            guard += 1;
            let x = self.rng.draw_index(COLS);
            let y = 6 + self.rng.draw_index(ROWS - 6);
            let idx = cell_idx(x, y);
            if self.grid[idx] != Cell::Empty {
                continue;
            }
            let c = self.rand_color();
            // Avoid starting with a 3+ horizontal or vertical run of the same color.
            if x >= 2
                && self.grid[cell_idx(x - 1, y)].color() == Some(c)
                && self.grid[cell_idx(x - 2, y)].color() == Some(c)
            {
                continue;
            }
            if y >= 2
                && self.grid[cell_idx(x, y - 1)].color() == Some(c)
                && self.grid[cell_idx(x, y - 2)].color() == Some(c)
            {
                continue;
            }
            self.grid[idx] = Cell::Virus(c);
            placed += 1;
        }
        self.next_c0 = self.rand_color();
        self.next_c1 = self.rand_color();
        self.spawn_pill();
        self.caption = self.world.vial_caption_start();
    }

    fn can_fit(&self, x: usize, y: usize, orient: u8) -> bool {
        if x >= COLS || y >= ROWS || self.grid[cell_idx(x, y)] != Cell::Empty {
            return false;
        }
        let Some((x2, y2)) = second_pos(x, y, orient) else {
            return false;
        };
        self.grid[cell_idx(x2, y2)] == Cell::Empty
    }

    fn spawn_pill(&mut self) {
        let c0 = self.next_c0;
        let c1 = self.next_c1;
        self.next_c0 = self.rand_color();
        self.next_c1 = self.rand_color();
        self.pill = ActivePill {
            x: 3,
            y: 1,
            orient: 0,
            c0,
            c1,
        };
        if !self.can_fit(self.pill.x, self.pill.y, self.pill.orient) {
            self.game_over = true;
            self.caption = "Vial neck blocked! Press Restart to purge again.";
        }
    }

    fn try_rotate(&mut self, audio: &mut Vec<u8>) {
        let next = (self.pill.orient + 1) & 3;
        for (kx, ky) in [(0isize, 0isize), (-1, 0), (1, 0), (0, -1)] {
            if let (Some(nx), Some(ny)) = (
                self.pill.x.checked_add_signed(kx),
                self.pill.y.checked_add_signed(ky),
            ) && self.can_fit(nx, ny, next)
            {
                self.pill.x = nx;
                self.pill.y = ny;
                self.pill.orient = next;
                self.push_audio(audio, AudioCue::Jump);
                return;
            }
        }
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.mut_cd > 0.0 || self.game_over || self.victory {
            return;
        }
        self.mut_cd = MUT_CD;
        let mut cleared = 0u32;
        let (wx, wy) = cell_xy(self.pill.x, self.pill.y);
        match self.world.vial_mutator() {
            VialMutator::CedarSanitize => {
                self.mut_t = 4.0;
                for y in (0..ROWS).rev() {
                    for x in 0..COLS {
                        if cleared < 2 && matches!(self.grid[cell_idx(x, y)], Cell::Virus(_)) {
                            self.grid[cell_idx(x, y)] = Cell::Empty;
                            cleared += 1;
                        }
                    }
                }
                self.score += cleared * 200;
                self.caption = "Cedar Sanitize: purged lowest viruses and slowed fall (4s).";
            }
            VialMutator::SlagSterilize => {
                self.mut_t = 2.5;
                let row = (0..ROWS)
                    .rev()
                    .find(|&y| {
                        (0..COLS).any(|x| matches!(self.grid[cell_idx(x, y)], Cell::Virus(_)))
                    })
                    .unwrap_or(ROWS - 1);
                for x in 0..COLS {
                    if self.grid[cell_idx(x, row)] != Cell::Empty {
                        self.grid[cell_idx(x, row)] = Cell::Empty;
                        cleared += 1;
                    }
                }
                self.score += cleared * 150;
                self.caption = "Slag Sterilize: vaporized lowest infected vial row.";
            }
            VialMutator::PrismPurge => {
                self.mut_t = 3.5;
                let target_c = self.pill.c0;
                let mut mark = [false; CELLS];
                for y in 0..ROWS {
                    for x in 0..COLS {
                        if self.grid[cell_idx(x, y)] == Cell::Pill(target_c) {
                            for (dx, dy) in [(-1isize, 0), (1, 0), (0, -1), (0, 1)] {
                                if let (Some(nx), Some(ny)) =
                                    (x.checked_add_signed(dx), y.checked_add_signed(dy))
                                    && nx < COLS
                                    && ny < ROWS
                                    && matches!(self.grid[cell_idx(nx, ny)], Cell::Virus(_))
                                {
                                    mark[cell_idx(nx, ny)] = true;
                                }
                            }
                        }
                    }
                }
                for (i, &m) in mark.iter().enumerate() {
                    if m {
                        self.grid[i] = Cell::Empty;
                        cleared += 1;
                    }
                }
                self.score += 250 + cleared * 150;
                self.caption = "Prism Purge: matching capsules sanitized adjacent viruses.";
            }
        }
        self.settle_pills();
        self.check_clear(audio);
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
            [wx, wy, 0.5],
            self.world.optics(self.cvd_safe).secondary,
            10,
        );
        self.push_audio(audio, AudioCue::SpecialBlast);
    }

    fn purge_runs(&mut self) -> (usize, usize) {
        let mut mark = [false; CELLS];
        // Horizontal runs of 4+.
        for y in 0..ROWS {
            let mut x = 0usize;
            while x < COLS {
                let Some(c) = self.grid[cell_idx(x, y)].color() else {
                    x += 1;
                    continue;
                };
                let mut end = x + 1;
                while end < COLS && self.grid[cell_idx(end, y)].color() == Some(c) {
                    end += 1;
                }
                if end - x >= 4 {
                    for k in x..end {
                        mark[cell_idx(k, y)] = true;
                    }
                }
                x = end;
            }
        }
        // Vertical runs of 4+.
        for x in 0..COLS {
            let mut y = 0usize;
            while y < ROWS {
                let Some(c) = self.grid[cell_idx(x, y)].color() else {
                    y += 1;
                    continue;
                };
                let mut end = y + 1;
                while end < ROWS && self.grid[cell_idx(x, end)].color() == Some(c) {
                    end += 1;
                }
                if end - y >= 4 {
                    for k in y..end {
                        mark[cell_idx(x, k)] = true;
                    }
                }
                y = end;
            }
        }
        let mut cleared = 0usize;
        let mut viruses = 0usize;
        for (i, &m) in mark.iter().enumerate() {
            if !m {
                continue;
            }
            if matches!(self.grid[i], Cell::Virus(_)) {
                viruses += 1;
            }
            self.grid[i] = Cell::Empty;
            cleared += 1;
        }
        (cleared, viruses)
    }

    fn settle_pills(&mut self) -> usize {
        let mut drops = 0usize;
        for x in 0..COLS {
            for y in (0..ROWS - 1).rev() {
                if let Cell::Pill(c) = self.grid[cell_idx(x, y)] {
                    let mut ny = y;
                    while ny + 1 < ROWS && self.grid[cell_idx(x, ny + 1)] == Cell::Empty {
                        ny += 1;
                    }
                    if ny > y {
                        self.grid[cell_idx(x, ny)] = Cell::Pill(c);
                        self.grid[cell_idx(x, y)] = Cell::Empty;
                        drops += ny - y;
                    }
                }
            }
        }
        drops
    }

    fn lock_pill(&mut self, audio: &mut Vec<u8>) {
        self.grid[cell_idx(self.pill.x, self.pill.y)] = Cell::Pill(self.pill.c0);
        if let Some((x2, y2)) = second_pos(self.pill.x, self.pill.y, self.pill.orient) {
            self.grid[cell_idx(x2, y2)] = Cell::Pill(self.pill.c1);
        }
        let mut chain = 0u32;
        loop {
            let (cleared, viruses) = self.purge_runs();
            if cleared == 0 {
                break;
            }
            chain += 1;
            self.score += (cleared as u32 * 100 + viruses as u32 * 200) * chain;
            let (wx, wy) = cell_xy(self.pill.x, self.pill.y);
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
            self.settle_pills();
        }
        if chain > 0 {
            self.chain = chain;
            self.caption = "Line purged! Cascade chain scored.";
        }
        if !self.check_clear(audio) {
            self.spawn_pill();
        }
    }

    fn check_clear(&mut self, audio: &mut Vec<u8>) -> bool {
        if self.virus_count() > 0 {
            return false;
        }
        self.score += 1_000;
        self.push_audio(audio, AudioCue::StageClear);
        if self.stage + 1 < MAX_STAGE {
            self.load_stage(self.stage + 1);
            self.caption = "Vial purged! Advancing to next specimen chamber.";
        } else {
            self.victory = true;
            self.caption = "All vials sanitized! Cyber Vial victory.";
        }
        true
    }
}

impl<W: WorldPack> FlagshipGame for VialGame<W> {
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

        let pressed = input.actions & !self.prev_actions;
        self.prev_actions = input.actions;
        if (pressed & IN_STAGE_NEXT) != 0 && self.stage + 1 < MAX_STAGE {
            self.load_stage(self.stage + 1);
            return;
        }
        if self.game_over || self.victory {
            return;
        }
        if (pressed & IN_BOARD) != 0 {
            self.trigger_mutator(audio);
            if self.victory {
                return;
            }
        }
        if (pressed & IN_SWAP) != 0 {
            self.try_rotate(audio);
        }
        if self.move_cd <= 0.0 {
            let dx: isize = if (input.actions & IN_LEFT) != 0 {
                -1
            } else if (input.actions & IN_RIGHT) != 0 {
                1
            } else {
                0
            };
            if dx != 0
                && let Some(nx) = self.pill.x.checked_add_signed(dx)
                && self.can_fit(nx, self.pill.y, self.pill.orient)
            {
                self.pill.x = nx;
                self.move_cd = MOVE_CD;
            }
        }
        let step_cd = if (input.actions & IN_ROLL) != 0 {
            DROP_CD
        } else if (pressed & IN_JUMP) != 0 {
            while self.can_fit(self.pill.x, self.pill.y + 1, self.pill.orient) {
                self.pill.y += 1;
            }
            self.lock_pill(audio);
            return;
        } else if self.mut_t > 0.0 {
            FALL_CD * 1.65
        } else {
            (FALL_CD - f32::from(self.stage) * 0.07).max(0.28)
        };
        self.fall_cd -= dt;
        if self.fall_cd <= 0.0 {
            self.fall_cd = step_cd;
            if self.can_fit(self.pill.x, self.pill.y + 1, self.pill.orient) {
                self.pill.y += 1;
            } else {
                self.lock_pill(audio);
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        let speed = if self.reduced_motion { 0.0 } else { 1.0 };
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [0.0, -4.0, 19.6], [0.0, 0.0, 0.0], 0.54);
        frame.set_env(
            [0.014, 0.020, 0.036],
            0.011,
            [0.86, 0.94, 1.0],
            o.primary,
            0.16,
        );
        // Back glass plate.
        frame.mat_trs(
            MeshId::Slab,
            [0.0, 0.0, -0.52],
            [BOARD_W + 0.65, BOARD_H + 0.65, 0.20],
            [0.020, 0.034, 0.068],
            0.0,
            MAT_LACQUER,
        );
        // Vial glass rails.
        for side in [-1.0f32, 1.0f32] {
            frame.mat_trs(
                MeshId::Rail,
                [side * (BOARD_W * 0.5 + 0.20), 0.0, 0.16],
                [0.22, BOARD_H + 0.4, 0.60],
                o.iso,
                0.52,
                MAT_CHROME,
            );
        }
        frame.mat_trs(
            MeshId::Rail,
            [0.0, -BOARD_H * 0.5 - 0.20, 0.16],
            [BOARD_W + 0.5, 0.22, 0.60],
            o.iso,
            0.52,
            MAT_CHROME,
        );
        let pulse = 1.0 + 0.08 * (self.time_s * 5.0 * speed).sin();
        for y in 0..ROWS {
            for x in 0..COLS {
                let (wx, wy) = cell_xy(x, y);
                match self.grid[cell_idx(x, y)] {
                    Cell::Empty => {}
                    Cell::Virus(c) => frame.mat_trs(
                        MeshId::StarFacet,
                        [wx, wy, 0.26],
                        [TILE_S * 0.44 * pulse, TILE_S * 0.44 * pulse, 0.44],
                        self.cell_color(c),
                        1.15,
                        MAT_ENERGY,
                    ),
                    Cell::Pill(c) => frame.mat_trs(
                        MeshId::BevelCube,
                        [wx, wy, 0.24],
                        [TILE_S * 0.84, TILE_S * 0.84, 0.56],
                        self.cell_color(c),
                        0.68,
                        MAT_CHROME,
                    ),
                }
            }
        }
        // Active capsule halves.
        let (x0, y0) = cell_xy(self.pill.x, self.pill.y);
        frame.mat_trs(
            MeshId::OctaGem,
            [x0, y0, 0.34],
            [TILE_S * 0.42, TILE_S * 0.42, 0.50],
            self.cell_color(self.pill.c0),
            1.15,
            MAT_ENERGY,
        );
        if let Some((sx, sy)) = second_pos(self.pill.x, self.pill.y, self.pill.orient) {
            let (x1, y1) = cell_xy(sx, sy);
            frame.mat_trs(
                MeshId::OctaGem,
                [x1, y1, 0.34],
                [TILE_S * 0.42, TILE_S * 0.42, 0.50],
                self.cell_color(self.pill.c1),
                1.15,
                MAT_ENERGY,
            );
        }
        if self.mut_t > 0.0 {
            frame.mat_trs(
                MeshId::Ring,
                [0.0, 0.0, 0.48],
                [BOARD_W * 0.52, BOARD_W * 0.52, 0.12],
                o.primary,
                0.95,
                MAT_ENERGY,
            );
        }
        frame.emit_rings(&self.rings, 0.28, 0.28, 1.6);
        frame.emit_streaks(&self.sparks, 0.08, 0.38, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let f = [self.game_over, self.victory, self.mutator_active(), false];
        let ex = format!(
            "Vial {}/{MAX_STAGE} | Viruses {} | Chain {}x | Next {}/{}",
            self.stage + 1,
            self.virus_count(),
            self.chain,
            self.next_c0 + 1,
            self.next_c1 + 1
        );
        HudSnapshot::make(
            self.world.vial_title(),
            self.utc_day,
            i64::from(self.score),
            ("Viruses", self.virus_count() as i64),
            ("Chain", i64::from(self.chain)),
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
