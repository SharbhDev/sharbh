//! Pure-Rust 3D Tactical Tower Defense simulation (`gid = 4`) across the Trinity.

use crate::core::math::{Mat4, SplitMix64, Vec3, format_utc_day};
use crate::core::protocol::{
    AudioCue, HDR_FLAG_BOARD_ACTIVE, HDR_FLAG_GAME_OVER, HDR_FLAG_IS_MATCH3,
    HDR_FLAG_MAGNET_ACTIVE, HDR_FLAG_REDUCED_MOTION, HDR_FLAG_VICTORY, IN_BOARD, IN_JUMP, IN_LEFT,
    IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState, MeshId, OPT_CVD_SAFE,
    OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{HudSnapshot, InstanceDraw, ParticleDraw, RefractiveGemDraw, SceneFrame};
use crate::core::sim::{FlagshipGame, TowerMutator, WorldPack};

pub const COLS: usize = 9;
pub const ROWS: usize = 7;
pub const MAX_WAVES: u8 = 8;
pub const MAX_CORE_HP: i32 = 20;
const MAX_ENEMIES: usize = 64;
const MAX_PROJ: usize = 64;
const MAX_BEAMS: usize = 24;
const MAX_PARTICLES: usize = 64;
const START_CREDITS: i32 = 180;
const EMP_INTERVAL_S: f32 = 6.5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TowerKind {
    Pulse = 0,
    Prism = 1,
    Mortar = 2,
    Relay = 3,
}

impl TowerKind {
    pub const fn from_idx(i: u8) -> Self {
        match i % 4 {
            0 => Self::Pulse,
            1 => Self::Prism,
            2 => Self::Mortar,
            _ => Self::Relay,
        }
    }

    pub const fn cost(self) -> i32 {
        match self {
            Self::Pulse => 50,
            Self::Prism => 75,
            Self::Mortar => 100,
            Self::Relay => 90,
        }
    }

    pub const fn base_range(self) -> f32 {
        match self {
            Self::Pulse => 2.9,
            Self::Prism => 3.3,
            Self::Mortar => 4.2,
            Self::Relay => 2.4,
        }
    }

    pub const fn base_rate(self) -> f32 {
        match self {
            Self::Pulse => 0.42,
            Self::Prism => 0.65,
            Self::Mortar => 1.35,
            Self::Relay => 3.6,
        }
    }

    pub const fn base_dmg(self) -> f32 {
        match self {
            Self::Pulse => 22.0,
            Self::Prism => 26.0,
            Self::Mortar => 58.0,
            Self::Relay => 18.0,
        }
    }

    pub const fn caption(self) -> &'static str {
        match self {
            Self::Pulse => "Pulse selected (50) — click/Space builds, B cycles tower.",
            Self::Prism => "Prism selected (75) — slows enemies, click/Space builds.",
            Self::Mortar => "Mortar selected (100) — splash AoE, click/Space builds.",
            Self::Relay => "Relay selected (90) — +30% neighbor speed & EMP pulse.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnemyKind {
    Scout,
    Armored,
    Swarm,
    Boss,
}

#[derive(Debug, Clone, Copy)]
pub struct Tower {
    pub row: usize,
    pub col: usize,
    pub kind: TowerKind,
    pub level: u8,
    pub cd: f32,
    pub recoil: f32,
    pub yaw: f32,
}

impl Tower {
    pub fn upgrade_cost(self) -> i32 {
        self.kind.cost() * i32::from(self.level)
    }

    pub fn range(self) -> f32 {
        self.kind.base_range() + 0.35 * f32::from(self.level.saturating_sub(1))
    }

    pub fn dmg(self) -> f32 {
        self.kind.base_dmg() * (1.0 + 0.45 * f32::from(self.level.saturating_sub(1)))
    }

    pub fn rate(self, boosted: bool) -> f32 {
        let lv_mul = 1.0 - 0.14 * f32::from(self.level.saturating_sub(1));
        let boost_mul = if boosted { 0.70 } else { 1.0 };
        (self.kind.base_rate() * lv_mul * boost_mul).max(0.16)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Enemy {
    pub kind: EnemyKind,
    pub pos: Vec3,
    pub path_seg: usize,
    pub seg_t: f32,
    pub hp: f32,
    pub max_hp: f32,
    pub speed: f32,
    pub armor: f32,
    pub slow_t: f32,
    pub stun_t: f32,
    pub hit_flash: f32,
    pub reward: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct Projectile {
    pub pos: Vec3,
    pub start: Vec3,
    pub target: Vec3,
    pub kind: TowerKind,
    pub dmg: f32,
    pub age: f32,
    pub dur: f32,
}

#[derive(Debug, Clone, Copy)]
pub struct BeamFx {
    pub a: Vec3,
    pub b: Vec3,
    pub rgb: [f32; 3],
    pub ttl: f32,
}

/// Pure-Rust 3D Tactical Tower Defense implementing [`FlagshipGame`].
pub struct TowerGame<W: WorldPack> {
    pub world: W,
    pub utc_day: u32,
    pub stage: u8,
    pub rng: SplitMix64,
    pub path: Vec<(usize, usize)>,
    pub is_path: [bool; ROWS * COLS],
    pub towers: Vec<Tower>,
    pub enemies: Vec<Enemy>,
    pub projs: Vec<Projectile>,
    pub beams: Vec<BeamFx>,
    pub particles: Vec<(Vec3, Vec3, f32, [f32; 3])>,
    pub cursor_r: usize,
    pub cursor_c: usize,
    pub selected: TowerKind,
    pub credits: i32,
    pub core_hp: i32,
    pub score: i64,
    pub wave: u8,
    pub wave_to_spawn: u8,
    pub spawn_cd: f32,
    pub wave_pause: f32,
    pub emp_timer: f32,
    pub emp_flash: f32,
    pub cvd_safe: bool,
    pub reduced_motion: bool,
    pub time_s: f32,
    pub flash_t: f32,
    pub game_over: bool,
    pub victory: bool,
    pub last_actions: u32,
    pub caption: &'static str,
}

#[inline]
pub fn tile_world(row: usize, col: usize) -> Vec3 {
    Vec3::new(col as f32 - 4.0, 0.0, row as f32 - 3.0)
}

#[inline]
fn cell_idx(row: usize, col: usize) -> usize {
    row * COLS + col
}

fn build_stage_path(variant: usize) -> Vec<(usize, usize)> {
    // Four non-overlapping serpentine paths across the 9x7 plateau.
    let waypoints: &[(usize, usize)] = match variant % 4 {
        0 => &[
            (1, 0),
            (1, 2),
            (5, 2),
            (5, 5),
            (1, 5),
            (1, 7),
            (3, 7),
            (3, 8),
        ],
        1 => &[
            (5, 0),
            (5, 2),
            (1, 2),
            (1, 5),
            (5, 5),
            (5, 7),
            (3, 7),
            (3, 8),
        ],
        2 => &[
            (3, 0),
            (3, 1),
            (1, 1),
            (1, 4),
            (5, 4),
            (5, 7),
            (2, 7),
            (2, 8),
        ],
        _ => &[
            (2, 0),
            (2, 2),
            (5, 2),
            (5, 4),
            (1, 4),
            (1, 6),
            (4, 6),
            (4, 8),
        ],
    };
    let mut out = Vec::with_capacity(24);
    for pair in waypoints.windows(2) {
        let (r0, c0) = pair[0];
        let (r1, c1) = pair[1];
        if out.is_empty() {
            out.push((r0, c0));
        }
        let (mut r, mut c) = (r0, c0);
        while (r, c) != (r1, c1) {
            if r < r1 {
                r += 1;
            } else if r > r1 {
                r -= 1;
            } else if c < c1 {
                c += 1;
            } else {
                c -= 1;
            }
            out.push((r, c));
        }
    }
    out
}

impl<W: WorldPack> TowerGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, options: u32) -> Self {
        let safe_stage = stage % 12;
        let seed = (u64::from(utc_day) << 16) ^ (u64::from(safe_stage) * 0x9E37) ^ 0x544F_5752;
        let path = build_stage_path((safe_stage as usize) + (utc_day as usize));
        let mut is_path = [false; ROWS * COLS];
        for &(r, c) in &path {
            if r < ROWS && c < COLS {
                is_path[cell_idx(r, c)] = true;
            }
        }
        let (cursor_r, cursor_c) = pick_best_build_pad(&is_path);
        let mut g = Self {
            world,
            utc_day,
            stage: safe_stage,
            rng: SplitMix64::new(seed),
            path,
            is_path,
            towers: Vec::with_capacity(24),
            enemies: Vec::with_capacity(MAX_ENEMIES),
            projs: Vec::with_capacity(MAX_PROJ),
            beams: Vec::with_capacity(MAX_BEAMS),
            particles: Vec::with_capacity(MAX_PARTICLES),
            cursor_r,
            cursor_c,
            selected: TowerKind::Pulse,
            credits: START_CREDITS,
            core_hp: MAX_CORE_HP,
            score: 0,
            wave: 1,
            wave_to_spawn: 6,
            spawn_cd: 0.45,
            wave_pause: 0.0,
            emp_timer: EMP_INTERVAL_S * 0.75,
            emp_flash: 0.0,
            cvd_safe: (options & OPT_CVD_SAFE) != 0,
            reduced_motion: (options & OPT_REDUCED_MOTION) != 0,
            time_s: 0.0,
            flash_t: 0.0,
            game_over: false,
            victory: false,
            last_actions: 0,
            caption: world.tower_caption_start(),
        };
        g.wave_to_spawn = g.wave_enemy_count(1);
        g
    }

    fn wave_enemy_count(&self, wave: u8) -> u8 {
        match wave {
            1 => 6,
            2 => 8,
            3 => 10,
            4 => 7,
            5 => 12,
            6 => 14,
            7 => 16,
            _ => 9,
        }
    }

    pub fn build_or_upgrade(&mut self, row: usize, col: usize, audio: &mut Vec<u8>) -> bool {
        if self.game_over || self.victory || row >= ROWS || col >= COLS {
            return false;
        }
        if self.is_path[cell_idx(row, col)] {
            self.caption = "Cannot build on the enemy path — pick an adjacent pad.";
            audio.push(AudioCue::GemReject as u8);
            return false;
        }
        if let Some(t) = self
            .towers
            .iter_mut()
            .find(|t| t.row == row && t.col == col)
        {
            if t.level >= 3 {
                self.caption = "Tower already at max Level 3.";
                audio.push(AudioCue::GemReject as u8);
                return false;
            }
            let cost = t.upgrade_cost();
            if self.credits < cost {
                self.caption = "Need more credits to upgrade this tower.";
                audio.push(AudioCue::GemReject as u8);
                return false;
            }
            self.credits -= cost;
            t.level += 1;
            t.recoil = 1.0;
            self.score += 35;
            self.caption = match t.level {
                2 => "Tower upgraded to Level 2!",
                _ => "Tower upgraded to MAX Level 3!",
            };
            let p = tile_world(row, col);
            self.spawn_burst(Vec3::new(p.x, 0.7, p.z), 8, [0.98, 0.86, 0.30]);
            audio.push(AudioCue::SpecialBlast as u8);
            return true;
        }
        let cost = self.selected.cost();
        if self.credits < cost {
            self.caption = "Need more credits for this blueprint.";
            audio.push(AudioCue::GemReject as u8);
            return false;
        }
        self.credits -= cost;
        self.towers.push(Tower {
            row,
            col,
            kind: self.selected,
            level: 1,
            cd: 0.15,
            recoil: 1.0,
            yaw: 0.0,
        });
        self.score += 20;
        self.caption = match self.selected {
            TowerKind::Pulse => "Pulse turret online.",
            TowerKind::Prism => "Prism Spire online — slows enemies.",
            TowerKind::Mortar => "Mortar battery online — AoE splash.",
            TowerKind::Relay => "Relay Beacon online — +30% neighbor rate.",
        };
        let p = tile_world(row, col);
        self.spawn_burst(
            Vec3::new(p.x, 0.55, p.z),
            6,
            self.tower_color(self.selected),
        );
        audio.push(AudioCue::Pickup as u8);
        true
    }

    fn spawn_enemy(&mut self) {
        if self.enemies.len() >= MAX_ENEMIES || self.path.is_empty() {
            return;
        }
        let w = f32::from(self.wave);
        let stage_mul = 1.0 + 0.12 * f32::from(self.stage);
        let idx = usize::from(self.wave_to_spawn);
        let kind = if (self.wave == 4 || self.wave == 8) && self.wave_to_spawn == 1 {
            EnemyKind::Boss
        } else if self.wave >= 3 && idx % 4 == 0 {
            EnemyKind::Armored
        } else if self.wave >= 2 && idx % 3 == 0 {
            EnemyKind::Swarm
        } else {
            EnemyKind::Scout
        };
        let (base_hp, speed, armor, reward) = match kind {
            EnemyKind::Scout => (40.0 + w * 14.0, 1.45 + w * 0.06, 0.0, 14),
            EnemyKind::Armored => (86.0 + w * 26.0, 0.95 + w * 0.03, 0.35, 24),
            EnemyKind::Swarm => (24.0 + w * 7.0, 2.05 + w * 0.07, 0.0, 10),
            EnemyKind::Boss => (340.0 + w * 72.0, 0.72, 0.40, 110),
        };
        let hp = base_hp * stage_mul;
        let start = tile_world(self.path[0].0, self.path[0].1);
        self.enemies.push(Enemy {
            kind,
            pos: Vec3::new(start.x, 0.42, start.z),
            path_seg: 0,
            seg_t: 0.0,
            hp,
            max_hp: hp,
            speed,
            armor,
            slow_t: 0.0,
            stun_t: 0.0,
            hit_flash: 0.0,
            reward,
        });
    }

    fn spawn_burst(&mut self, pos: Vec3, count: usize, rgb: [f32; 3]) {
        for _ in 0..count {
            if self.particles.len() >= MAX_PARTICLES {
                break;
            }
            let vx = (self.rng.next_f32() - 0.5) * 3.8;
            let vy = 1.2 + self.rng.next_f32() * 2.8;
            let vz = (self.rng.next_f32() - 0.5) * 3.8;
            self.particles.push((pos, Vec3::new(vx, vy, vz), 0.38, rgb));
        }
    }

    fn push_beam(&mut self, a: Vec3, b: Vec3, rgb: [f32; 3]) {
        if self.beams.len() < MAX_BEAMS {
            self.beams.push(BeamFx {
                a,
                b,
                rgb,
                ttl: 0.16,
            });
        }
    }

    fn is_boosted(&self, row: usize, col: usize) -> bool {
        let p = tile_world(row, col);
        self.towers.iter().any(|t| {
            t.kind == TowerKind::Relay && {
                let q = tile_world(t.row, t.col);
                let dx = p.x - q.x;
                let dz = p.z - q.z;
                (dx * dx + dz * dz) <= 2.35 * 2.35 && (t.row != row || t.col != col)
            }
        })
    }

    fn apply_damage(&mut self, idx: usize, raw_dmg: f32, slow_s: f32, strip_armor: bool) -> bool {
        if idx >= self.enemies.len() {
            return false;
        }
        let e = &mut self.enemies[idx];
        if strip_armor {
            e.armor = 0.0;
        }
        let dmg = (raw_dmg * (1.0 - e.armor)).max(1.0);
        e.hp -= dmg;
        e.hit_flash = 0.14;
        if slow_s > 0.0 {
            e.slow_t = e.slow_t.max(slow_s);
        }
        e.hp <= 0.0
    }

    fn tower_color(&self, kind: TowerKind) -> [f32; 3] {
        let pal = self.world.match3_gem_palette(self.cvd_safe);
        match kind {
            TowerKind::Pulse => pal[1],
            TowerKind::Prism => pal[0],
            TowerKind::Mortar => pal[2],
            TowerKind::Relay => pal[3],
        }
    }

    fn trigger_cedar_firewall(&mut self, audio: &mut Vec<u8>) {
        self.emp_flash = 0.65;
        let mut stunned = 0usize;
        for e in &mut self.enemies {
            let col_approx = e.pos.x + 4.0;
            if (2.0..=6.0).contains(&col_approx) {
                e.stun_t = e.stun_t.max(1.1);
                e.armor = 0.0;
                e.hit_flash = 0.25;
                stunned += 1;
            }
        }
        let mid = tile_world(3, 4);
        self.spawn_burst(Vec3::new(mid.x, 0.7, mid.z), 10, [0.16, 0.88, 1.0]);
        if stunned > 0 {
            self.score += (stunned as i64) * 10;
            self.caption = "Cedar Firewall EMP locked choke point & stripped armor!";
            audio.push(AudioCue::BoardOn as u8);
        }
    }

    fn step_towers(&mut self, dt_s: f32, audio: &mut Vec<u8>) {
        let mut pending_beams: Vec<(Vec3, Vec3, [f32; 3])> = Vec::new();
        let mut pending_bursts: Vec<(Vec3, [f32; 3])> = Vec::new();
        let mut kills_score = 0i64;
        let mut kills_credits = 0i32;

        let tower_count = self.towers.len();
        for ti in 0..tower_count {
            let t_row = self.towers[ti].row;
            let t_col = self.towers[ti].col;
            let t_kind = self.towers[ti].kind;
            let t_range = self.towers[ti].range();
            let t_dmg = self.towers[ti].dmg();
            let boosted = self.is_boosted(t_row, t_col);
            let t_rate = self.towers[ti].rate(boosted);

            self.towers[ti].cd = (self.towers[ti].cd - dt_s).max(0.0);
            self.towers[ti].recoil = (self.towers[ti].recoil - dt_s * 5.0).max(0.0);
            if self.towers[ti].cd > 0.0 || self.enemies.is_empty() {
                continue;
            }
            let tp = tile_world(t_row, t_col);
            let muzzle = Vec3::new(tp.x, 0.92, tp.z);

            // Pick the furthest enemy along the path inside range.
            let mut best: Option<(usize, usize, f32)> = None;
            for (ei, e) in self.enemies.iter().enumerate() {
                if e.hp <= 0.0 {
                    continue;
                }
                let dx = e.pos.x - tp.x;
                let dz = e.pos.z - tp.z;
                if dx * dx + dz * dz <= t_range * t_range {
                    let progress = (e.path_seg, e.seg_t);
                    if best.is_none_or(|(_, bs, bt)| progress > (bs, bt)) {
                        best = Some((ei, e.path_seg, e.seg_t));
                    }
                }
            }
            let Some((target_idx, _, _)) = best else {
                continue;
            };
            let tpos = self.enemies[target_idx].pos;
            self.towers[ti].yaw = (tpos.x - tp.x).atan2(tpos.z - tp.z);
            self.towers[ti].cd = t_rate;
            self.towers[ti].recoil = 1.0;

            match t_kind {
                TowerKind::Pulse => {
                    if self.projs.len() < MAX_PROJ {
                        self.projs.push(Projectile {
                            pos: muzzle,
                            start: muzzle,
                            target: tpos,
                            kind: TowerKind::Pulse,
                            dmg: t_dmg,
                            age: 0.0,
                            dur: 0.14,
                        });
                    }
                    audio.push(AudioCue::GemSwap as u8);
                }
                TowerKind::Mortar => {
                    if self.projs.len() < MAX_PROJ {
                        self.projs.push(Projectile {
                            pos: muzzle,
                            start: muzzle,
                            target: tpos,
                            kind: TowerKind::Mortar,
                            dmg: t_dmg,
                            age: 0.0,
                            dur: 0.36,
                        });
                    }
                    audio.push(AudioCue::Jump as u8);
                }
                TowerKind::Prism => {
                    let beam_rgb = self.tower_color(TowerKind::Prism);
                    pending_beams.push((muzzle, tpos, beam_rgb));
                    if self.apply_damage(target_idx, t_dmg, 1.8, false) {
                        let e = &self.enemies[target_idx];
                        kills_score += i64::from(e.reward) * 2;
                        kills_credits += e.reward;
                        pending_bursts.push((e.pos, beam_rgb));
                    }
                    if self.world.tower_mutator() == TowerMutator::RefractChain {
                        let mut chained = 0usize;
                        for ci in 0..self.enemies.len() {
                            if ci == target_idx || chained >= 2 {
                                continue;
                            }
                            if self.enemies[ci].hp <= 0.0 {
                                continue;
                            }
                            let cpos = self.enemies[ci].pos;
                            let d = cpos.sub(tpos);
                            if d.x * d.x + d.z * d.z <= 2.2 * 2.2 {
                                pending_beams.push((tpos, cpos, [0.36, 0.94, 1.0]));
                                if self.apply_damage(ci, t_dmg * 0.65, 1.2, false) {
                                    let ce = &self.enemies[ci];
                                    kills_score += i64::from(ce.reward) * 2;
                                    kills_credits += ce.reward;
                                    pending_bursts.push((ce.pos, [0.36, 0.94, 1.0]));
                                }
                                chained += 1;
                            }
                        }
                        if chained > 0 {
                            self.caption = "Prism Beacon refracted beam across enemies!";
                        }
                    }
                    audio.push(AudioCue::Cascade as u8);
                }
                TowerKind::Relay => {
                    let r_rgb = [0.22, 0.96, 0.72];
                    let mut hit_any = false;
                    for ei in 0..self.enemies.len() {
                        if self.enemies[ei].hp <= 0.0 {
                            continue;
                        }
                        let ep = self.enemies[ei].pos;
                        let dx = ep.x - tp.x;
                        let dz = ep.z - tp.z;
                        if dx * dx + dz * dz <= t_range * t_range {
                            hit_any = true;
                            pending_beams.push((muzzle, ep, r_rgb));
                            self.enemies[ei].stun_t = self.enemies[ei].stun_t.max(0.65);
                            if self.apply_damage(ei, t_dmg, 1.0, true) {
                                let e = &self.enemies[ei];
                                kills_score += i64::from(e.reward) * 2;
                                kills_credits += e.reward;
                                pending_bursts.push((e.pos, r_rgb));
                            }
                        }
                    }
                    if hit_any {
                        audio.push(AudioCue::BoardOn as u8);
                    }
                }
            }
        }

        for (a, b, rgb) in pending_beams {
            self.push_beam(a, b, rgb);
        }
        for (p, rgb) in pending_bursts {
            self.spawn_burst(p, 7, rgb);
        }
        self.score += kills_score;
        self.credits += kills_credits;
    }

    fn step_projectiles(&mut self, dt_s: f32, audio: &mut Vec<u8>) {
        let mut impacts: Vec<(Vec3, TowerKind, f32)> = Vec::new();
        let mut kept = Vec::with_capacity(self.projs.len());
        for mut p in self.projs.drain(..) {
            p.age += dt_s;
            let u = (p.age / p.dur.max(0.05)).clamp(0.0, 1.0);
            let arc = if p.kind == TowerKind::Mortar {
                (u * core::f32::consts::PI).sin() * 2.1
            } else {
                0.0
            };
            p.pos = Vec3::new(
                p.start.x + (p.target.x - p.start.x) * u,
                p.start.y + (p.target.y - p.start.y) * u + arc,
                p.start.z + (p.target.z - p.start.z) * u,
            );
            if u >= 1.0 {
                impacts.push((p.target, p.kind, p.dmg));
            } else {
                kept.push(p);
            }
        }
        self.projs = kept;

        for (pos, kind, dmg) in impacts {
            let radius = if kind == TowerKind::Mortar {
                1.55
            } else {
                0.85
            };
            let mut hit_one = false;
            for ei in 0..self.enemies.len() {
                if self.enemies[ei].hp <= 0.0 {
                    continue;
                }
                let ep = self.enemies[ei].pos;
                let dx = ep.x - pos.x;
                let dz = ep.z - pos.z;
                if dx * dx + dz * dz <= radius * radius {
                    if kind == TowerKind::Pulse && hit_one {
                        continue;
                    }
                    hit_one = true;
                    if self.apply_damage(ei, dmg, 0.0, false) {
                        let e = &self.enemies[ei];
                        self.score += i64::from(e.reward) * 2;
                        self.credits += e.reward;
                        self.spawn_burst(e.pos, 7, [1.0, 0.62, 0.22]);
                        audio.push(AudioCue::GemMatch as u8);
                    }
                }
            }
            if kind == TowerKind::Mortar {
                self.spawn_burst(pos, 8, [1.0, 0.56, 0.14]);
                self.flash_t = 0.08;
                audio.push(AudioCue::SpecialBlast as u8);
            }
        }
    }

    fn step_enemies(&mut self, dt_s: f32, audio: &mut Vec<u8>) {
        let mut alive = Vec::with_capacity(self.enemies.len());
        let mut leaks = 0i32;
        let is_slag = self.world.tower_mutator() == TowerMutator::SlagMoat;
        let mut slag_bursts = Vec::new();
        let mut leak_bursts = Vec::new();
        let enemies = core::mem::take(&mut self.enemies);
        for mut e in enemies {
            if e.hp <= 0.0 {
                if is_slag {
                    slag_bursts.push(e.pos);
                }
                continue;
            }
            e.hit_flash = (e.hit_flash - dt_s).max(0.0);
            e.slow_t = (e.slow_t - dt_s).max(0.0);
            e.stun_t = (e.stun_t - dt_s).max(0.0);
            if is_slag {
                e.hp -= 10.0 * dt_s;
                if e.hp <= 0.0 {
                    self.score += i64::from(e.reward) * 2;
                    self.credits += e.reward;
                    slag_bursts.push(e.pos);
                    continue;
                }
            }
            if e.stun_t <= 0.0 && e.path_seg + 1 < self.path.len() {
                let spd = e.speed * if e.slow_t > 0.0 { 0.60 } else { 1.0 };
                e.seg_t += spd * dt_s;
                while e.seg_t >= 1.0 && e.path_seg + 1 < self.path.len() {
                    e.seg_t -= 1.0;
                    e.path_seg += 1;
                }
                if e.path_seg + 1 < self.path.len() {
                    let a = tile_world(self.path[e.path_seg].0, self.path[e.path_seg].1);
                    let b = tile_world(self.path[e.path_seg + 1].0, self.path[e.path_seg + 1].1);
                    let y = if e.kind == EnemyKind::Boss {
                        0.62
                    } else {
                        0.42
                    };
                    e.pos = Vec3::new(a.x + (b.x - a.x) * e.seg_t, y, a.z + (b.z - a.z) * e.seg_t);
                }
            }
            if e.path_seg + 1 >= self.path.len() {
                leaks += if e.kind == EnemyKind::Boss { 5 } else { 1 };
                leak_bursts.push(e.pos);
                continue;
            }
            alive.push(e);
        }
        self.enemies = alive;
        for sb in slag_bursts {
            self.spawn_burst(sb, 6, [1.0, 0.46, 0.12]);
        }
        for lb in leak_bursts {
            self.spawn_burst(lb, 8, [0.98, 0.24, 0.28]);
        }
        if leaks > 0 {
            self.core_hp = (self.core_hp - leaks).max(0);
            self.flash_t = 0.22;
            self.caption = "Core breached! Fortify the choke points.";
            audio.push(AudioCue::Stumble as u8);
            if self.core_hp == 0 {
                self.game_over = true;
                self.caption = "Core lost! Press R or Restart to defend again.";
                audio.push(AudioCue::Crash as u8);
            }
        }
    }
}

fn pick_best_build_pad(is_path: &[bool; ROWS * COLS]) -> (usize, usize) {
    let mut best = (3usize, 3usize);
    let mut best_score = -1i32;
    for r in 0..ROWS {
        for c in 0..COLS {
            if is_path[cell_idx(r, c)] {
                continue;
            }
            let mut adj = 0i32;
            for (dr, dc) in [(-1isize, 0), (1, 0), (0, -1), (0, 1)] {
                let nr = r as isize + dr;
                let nc = c as isize + dc;
                if nr >= 0
                    && nr < ROWS as isize
                    && nc >= 0
                    && nc < COLS as isize
                    && is_path[cell_idx(nr as usize, nc as usize)]
                {
                    adj += 10;
                }
            }
            let dist_center = (r as i32 - 3).abs() + (c as i32 - 3).abs();
            let s = adj - dist_center;
            if s > best_score {
                best_score = s;
                best = (r, c);
            }
        }
    }
    best
}

impl<W: WorldPack> FlagshipGame for TowerGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        if (input.options & OPT_RESTART) != 0 {
            let opt = (input.options & (OPT_CVD_SAFE | OPT_REDUCED_MOTION))
                | if self.cvd_safe { OPT_CVD_SAFE } else { 0 };
            *self = Self::new(self.world, self.utc_day, self.stage, opt);
            return;
        }
        if (input.actions & IN_STAGE_NEXT) != 0 {
            let next = (self.stage + 1) % 12;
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

        if (1..=4).contains(&input.from_col) {
            self.selected = TowerKind::from_idx(input.from_col - 1);
            self.caption = self.selected.caption();
        }
        if (rising & IN_BOARD) != 0 {
            self.selected = TowerKind::from_idx(self.selected as u8 + 1);
            self.caption = self.selected.caption();
            audio.push(AudioCue::LaneShift as u8);
        }
        if (input.sel_row as usize) < ROWS && (input.sel_col as usize) < COLS {
            self.cursor_r = input.sel_row as usize;
            self.cursor_c = input.sel_col as usize;
        }
        if (rising & IN_LEFT) != 0 && self.cursor_c > 0 {
            self.cursor_c -= 1;
        }
        if (rising & IN_RIGHT) != 0 && self.cursor_c + 1 < COLS {
            self.cursor_c += 1;
        }
        if (rising & IN_JUMP) != 0 && self.cursor_r > 0 {
            self.cursor_r -= 1;
        }
        if (rising & IN_ROLL) != 0 && self.cursor_r + 1 < ROWS {
            self.cursor_r += 1;
        }
        if (rising & IN_SWAP) != 0 {
            self.build_or_upgrade(self.cursor_r, self.cursor_c, audio);
        }

        if self.game_over || self.victory || dt_s <= 0.0 || !dt_s.is_finite() {
            return;
        }
        let dt = dt_s.min(0.05);
        self.time_s += dt;
        self.flash_t = (self.flash_t - dt).max(0.0);
        self.emp_flash = (self.emp_flash - dt).max(0.0);

        if self.world.tower_mutator() == TowerMutator::CedarFirewall {
            self.emp_timer -= dt;
            if self.emp_timer <= 0.0 {
                self.emp_timer = EMP_INTERVAL_S;
                self.trigger_cedar_firewall(audio);
            }
        }

        if self.wave_to_spawn > 0 {
            self.spawn_cd -= dt;
            if self.spawn_cd <= 0.0 {
                self.spawn_enemy();
                self.wave_to_spawn -= 1;
                self.spawn_cd = (0.95 - f32::from(self.wave) * 0.06).max(0.45);
            }
        } else if self.enemies.is_empty() {
            if self.wave >= MAX_WAVES {
                self.victory = true;
                self.score += i64::from(self.core_hp) * 50;
                self.caption = "Sector secured! Next Stage or Copy Share Card.";
                audio.push(AudioCue::StageClear as u8);
            } else {
                if self.wave_pause <= 0.0 {
                    self.wave_pause = 2.0;
                    self.credits += 45 + i32::from(self.wave) * 10;
                    self.caption = "Wave cleared! Bonus credits awarded.";
                    audio.push(AudioCue::StageClear as u8);
                } else {
                    self.wave_pause -= dt;
                    if self.wave_pause <= 0.0 {
                        self.wave += 1;
                        self.wave_to_spawn = self.wave_enemy_count(self.wave);
                        self.spawn_cd = 0.35;
                    }
                }
            }
        }

        self.step_towers(dt, audio);
        self.step_projectiles(dt, audio);
        self.step_enemies(dt, audio);

        self.beams.retain_mut(|b| {
            b.ttl -= dt;
            b.ttl > 0.0
        });
        self.particles.retain_mut(|p| {
            p.0 = p.0.add(p.1.scale(dt));
            p.1.y -= 7.5 * dt;
            p.2 -= dt;
            p.2 > 0.0
        });
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let diag = core::f32::consts::FRAC_PI_4;
        frame.clear();
        frame.time_s = self.time_s;
        frame.camera.eye = Vec3::new(0.0, 10.4, 7.6);
        frame.camera.target = Vec3::new(0.0, 0.0, 0.10);
        frame.camera.fov_y_rad = 0.74;
        frame.fog_color = self.world.runner_bg_fog();
        frame.fog_density = 0.012;
        frame.light_dir = Vec3::new(-0.38, 0.85, 0.35).normalize();
        frame.light_color = self.world.runner_light();
        frame.puddle_strength = 0.12;
        frame.light_vp = Mat4::ortho(-7.5, 7.5, -6.5, 6.5, 0.5, 28.0).mul(Mat4::look_at(
            Vec3::new(-4.5, 11.0, 5.0),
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

        // Base plateau and 4 flat perimeter rails framing the 9x7 grid.
        frame.instances.push(InstanceDraw::new(
            MeshId::Slab,
            Mat4::trs([0.0, -0.14, 0.0], [1.05, 1.4, 0.92]),
            self.world.match3_board_color(),
            0.0,
        ));
        let rail_rgb = self.world.runner_rail_color();
        for z in [-3.74_f32, 3.74_f32] {
            frame.instances.push(InstanceDraw::new(
                MeshId::Rail,
                Mat4::trrs(
                    [0.0, -0.10, z],
                    core::f32::consts::FRAC_PI_2,
                    0.0,
                    0.0,
                    [1.1, 1.0, 1.15],
                ),
                rail_rgb,
                0.10,
            ));
        }
        for x in [-4.74_f32, 4.74_f32] {
            frame.instances.push(InstanceDraw::new(
                MeshId::Rail,
                Mat4::trrs([x, -0.10, 0.0], 0.0, 0.0, 0.0, [1.1, 1.0, 0.90]),
                rail_rgb,
                0.10,
            ));
        }

        let is_slag = self.world.tower_mutator() == TowerMutator::SlagMoat;
        let is_emp = self.world.tower_mutator() == TowerMutator::CedarFirewall;
        let is_refract = self.world.tower_mutator() == TowerMutator::RefractChain;
        let mutator_pulse = (self.time_s * 3.0).sin() * 0.5 + 0.5;
        for r in 0..ROWS {
            for c in 0..COLS {
                let p = tile_world(r, c);
                let on_path = self.is_path[cell_idx(r, c)];
                let (y, scale, rgb, em) = if on_path {
                    let (p_rgb, p_em) = if is_slag {
                        ([0.72, 0.26, 0.08], 0.30 + 0.14 * mutator_pulse)
                    } else if is_emp && (2..=6).contains(&c) {
                        ([0.12, 0.50, 0.68], 0.22 + self.emp_flash * 0.55)
                    } else if is_emp {
                        ([0.16, 0.38, 0.54], 0.14)
                    } else if is_refract {
                        ([0.22, 0.50, 0.76], 0.20 + 0.08 * mutator_pulse)
                    } else {
                        ([0.16, 0.38, 0.54], 0.14)
                    };
                    (-0.07, [1.32, 0.14, 1.32], p_rgb, p_em)
                } else {
                    (0.00, [1.24, 0.30, 1.24], [0.13, 0.17, 0.25], 0.02)
                };
                frame.instances.push(InstanceDraw::new(
                    MeshId::BevelCube,
                    Mat4::trrs([p.x, y, p.z], diag, 0.0, 0.0, scale),
                    rgb,
                    em,
                ));
            }
        }

        // Subtle glowing flow beacons along the serpentine path.
        let beacon_rgb = if is_slag {
            [1.0, 0.62, 0.18]
        } else {
            [0.35, 0.92, 1.0]
        };
        for (i, &(r, c)) in self.path.iter().enumerate() {
            if i > 0 && i + 1 < self.path.len() && i % 2 == 1 {
                let p = tile_world(r, c);
                frame.instances.push(InstanceDraw::new(
                    MeshId::Orb,
                    Mat4::trs([p.x, -0.01, p.z], [0.09; 3]),
                    beacon_rgb,
                    0.75,
                ));
            }
        }

        // Spawn portal and Energy Core plinth.
        if let Some(&(sr, sc)) = self.path.first() {
            let sp = tile_world(sr, sc);
            frame.instances.push(InstanceDraw::new(
                MeshId::Orb,
                Mat4::trs([sp.x, 0.44, sp.z], [0.36; 3]),
                [0.98, 0.24, 0.34],
                0.90,
            ));
        }
        if let Some(&(er, ec)) = self.path.last() {
            let ep = tile_world(er, ec);
            frame.instances.push(InstanceDraw::new(
                MeshId::BevelCube,
                Mat4::trrs([ep.x, 0.14, ep.z], diag, 0.0, 0.0, [0.95, 0.55, 0.95]),
                self.world.runner_rail_color(),
                0.20,
            ));
            frame.refractive.push(RefractiveGemDraw::new(
                MeshId::CutDiamond,
                Mat4::trrs(
                    [ep.x, 0.78 + (self.time_s * 2.2).sin() * 0.08, ep.z],
                    self.time_s * 1.1,
                    0.0,
                    0.0,
                    [0.42; 3],
                ),
                self.world.runner_courier_visor(),
                0.92,
            ));
        }

        // Cursor highlight pad.
        let cp = tile_world(self.cursor_r, self.cursor_c);
        let cur_rgb = if self.is_path[cell_idx(self.cursor_r, self.cursor_c)] {
            [0.98, 0.28, 0.28]
        } else {
            self.tower_color(self.selected)
        };
        frame.instances.push(InstanceDraw::new(
            MeshId::BevelCube,
            Mat4::trrs([cp.x, 0.09, cp.z], diag, 0.0, 0.0, [1.30, 0.06, 1.30]),
            cur_rgb,
            0.65,
        ));

        // Towers (distinct silhouette per kind + refractive spires for Prism/Relay).
        for t in &self.towers {
            let p = tile_world(t.row, t.col);
            let rgb = self.tower_color(t.kind);
            let lv_h = 0.24 + f32::from(t.level) * 0.10;
            let boost_em = if self.is_boosted(t.row, t.col) {
                0.28
            } else {
                0.08
            };
            frame.instances.push(InstanceDraw::new(
                MeshId::BevelCube,
                Mat4::trrs(
                    [p.x, 0.08 + lv_h * 0.5, p.z],
                    diag,
                    0.0,
                    0.0,
                    [0.82, lv_h * 1.4, 0.82],
                ),
                [0.26, 0.31, 0.40],
                boost_em,
            ));
            match t.kind {
                TowerKind::Pulse => {
                    let recoil = t.recoil * 0.08;
                    frame.instances.push(InstanceDraw::new(
                        MeshId::CapsuleLimb,
                        Mat4::trrs(
                            [p.x, lv_h + 0.34 - recoil, p.z],
                            t.yaw,
                            0.35,
                            0.0,
                            [0.26, 0.46, 0.26],
                        ),
                        rgb,
                        0.50,
                    ));
                }
                TowerKind::Prism => {
                    frame.refractive.push(RefractiveGemDraw::new(
                        MeshId::CutDiamond,
                        Mat4::trrs(
                            [p.x, lv_h + 0.52, p.z],
                            self.time_s * 1.4,
                            0.0,
                            0.0,
                            [0.34 + f32::from(t.level) * 0.04; 3],
                        ),
                        rgb,
                        0.95,
                    ));
                }
                TowerKind::Mortar => {
                    frame.instances.push(InstanceDraw::new(
                        MeshId::BevelCube,
                        Mat4::trrs([p.x, lv_h + 0.30, p.z], t.yaw, 0.0, 0.0, [0.55, 0.45, 0.65]),
                        rgb,
                        0.35,
                    ));
                }
                TowerKind::Relay => {
                    frame.refractive.push(RefractiveGemDraw::new(
                        MeshId::OctaGem,
                        Mat4::trrs(
                            [p.x, lv_h + 0.48, p.z],
                            -self.time_s * 1.8,
                            0.0,
                            0.0,
                            [0.32 + f32::from(t.level) * 0.04; 3],
                        ),
                        rgb,
                        0.92,
                    ));
                }
            }
        }

        // Enemies.
        for e in &self.enemies {
            let (mesh, sc, rgb) = match e.kind {
                EnemyKind::Scout => (MeshId::Orb, 0.34, [0.98, 0.38, 0.28]),
                EnemyKind::Armored => (MeshId::BevelCube, 0.44, [0.68, 0.44, 0.96]),
                EnemyKind::Swarm => (MeshId::OctaGem, 0.28, [0.98, 0.80, 0.22]),
                EnemyKind::Boss => (MeshId::HexPrismGem, 0.58, [0.98, 0.16, 0.42]),
            };
            let em = if e.hit_flash > 0.0 {
                1.0
            } else if e.stun_t > 0.0 {
                0.65
            } else {
                0.28
            };
            let draw_rgb = if e.stun_t > 0.0 {
                [0.24, 0.86, 1.0]
            } else {
                rgb
            };
            let mat = if mesh == MeshId::BevelCube {
                Mat4::trrs(e.pos.to_array(), diag, 0.0, 0.0, [sc; 3])
            } else {
                Mat4::trs(e.pos.to_array(), [sc; 3])
            };
            frame
                .instances
                .push(InstanceDraw::new(mesh, mat, draw_rgb, em));
        }

        // Projectiles.
        for p in &self.projs {
            let sc = if p.kind == TowerKind::Mortar {
                0.15
            } else {
                0.09
            };
            frame.instances.push(InstanceDraw::new(
                MeshId::Orb,
                Mat4::trs(p.pos.to_array(), [sc; 3]),
                [1.0, 0.90, 0.42],
                1.0,
            ));
        }

        // Optical beams rendered via Rail segments (local length 8.4).
        for b in &self.beams {
            let mid = b.a.add(b.b).scale(0.5);
            let d = b.b.sub(b.a);
            let len = d.len().max(0.05);
            let yaw = d.x.atan2(d.z);
            frame.instances.push(InstanceDraw::new(
                MeshId::Rail,
                Mat4::trrs(mid.to_array(), yaw, 0.0, 0.0, [0.55, 0.55, len / 8.4]),
                b.rgb,
                1.2,
            ));
        }

        for p in &self.particles {
            frame.particles.push(ParticleDraw {
                pos: p.0,
                scale: 0.07 * (p.2 / 0.38).clamp(0.25, 1.0),
                rgb: p.3,
                emissive: 0.9,
            });
        }
    }

    fn hud(&self) -> HudSnapshot {
        let bp_name = match self.selected {
            TowerKind::Pulse => "Pulse",
            TowerKind::Prism => "Prism",
            TowerKind::Mortar => "Mortar",
            TowerKind::Relay => "Relay",
        };
        HudSnapshot {
            title: self.world.tower_title(),
            date_utc: format_utc_day(self.utc_day),
            score: self.score,
            metric_a_label: "Wave",
            metric_a: i64::from(self.wave),
            metric_b_label: "Credits",
            metric_b: i64::from(self.credits),
            status: self.caption,
            game_over: self.game_over,
            victory: self.victory,
            board_active: self.emp_flash > 0.05,
            magnet_active: self.towers.iter().any(|t| t.kind == TowerKind::Relay),
            share_line: format!(
                "{} {} | Score {} | Wave {}/{} | Core {}/{} | {}",
                self.world.tower_title(),
                format_utc_day(self.utc_day),
                self.score,
                self.wave,
                MAX_WAVES,
                self.core_hp,
                MAX_CORE_HP,
                bp_name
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
        if self.emp_flash > 0.05 {
            f |= HDR_FLAG_BOARD_ACTIVE;
        }
        if self.towers.iter().any(|t| t.kind == TowerKind::Relay) {
            f |= HDR_FLAG_MAGNET_ACTIVE;
        }
        f
    }
}
