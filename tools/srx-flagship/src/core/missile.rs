//! Pure-Rust 3D Neon Sky Shield / Missile Defense (`gid = 22`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, MissileMutator, WorldPack};

const HALF_W: f32 = 8.4;
const MAX_Y: f32 = 9.2;
const MAX_STAGE: u8 = 3;
const MAX_WARHEADS: usize = 24;
const MAX_BLOOMS: usize = 16;
const MAX_SPARKS: usize = 72;
const MAX_RINGS: usize = 14;
const CITY_XS: [f32; 6] = [-6.0, -4.0, -2.0, 2.0, 4.0, 6.0];
const SILO_XS: [f32; 3] = [-7.4, 0.0, 7.4];

#[derive(Clone, Copy)]
struct Warhead {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    mirv: bool,
    split_y: f32,
}

#[derive(Clone, Copy)]
struct Interceptor {
    sx: f32,
    sy: f32,
    x: f32,
    y: f32,
    tx: f32,
    ty: f32,
    speed: f32,
}

#[derive(Clone, Copy)]
struct Bloom {
    x: f32,
    y: f32,
    t: f32,
    max_t: f32,
    max_r: f32,
    flak: bool,
}

impl Bloom {
    fn radius(self) -> f32 {
        let p = (self.t / self.max_t).clamp(0.0, 1.0);
        if p < 0.45 {
            self.max_r * (p / 0.45)
        } else {
            self.max_r * (1.0 - (p - 0.45) / 0.55)
        }
    }
}

/// Deterministic pure-Rust 3D Neon Sky Shield / Missile Defense simulation.
pub struct MissileGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    stage: u8,
    score: i64,
    cities: [bool; 6],
    ammo: [u16; 3],
    rx: f32,
    ry: f32,
    last_ptr_x: f32,
    last_ptr_y: f32,
    fire_cd: f32,
    wave_left: usize,
    spawn_cd: f32,
    warheads: Vec<Warhead>,
    bolts: Vec<Interceptor>,
    blooms: Vec<Bloom>,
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

impl<W: WorldPack> MissileGame<W> {
    pub fn new(world: W, utc_day: u32, start_stage: u8, flags: u32) -> Self {
        let stage = start_stage.min(MAX_STAGE - 1);
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(u64::from(utc_day).wrapping_mul(0x9E37_79B9) ^ 0x4D49_5353),
            stage,
            score: 0,
            cities: [true; 6],
            ammo: [10; 3],
            rx: 0.0,
            ry: 4.8,
            last_ptr_x: 0.0,
            last_ptr_y: 0.0,
            fire_cd: 0.0,
            wave_left: 0,
            spawn_cd: 0.6,
            warheads: Vec::with_capacity(MAX_WARHEADS),
            bolts: Vec::with_capacity(12),
            blooms: Vec::with_capacity(MAX_BLOOMS),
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
            caption: world.missile_caption_start(),
        };
        g.load_wave(stage);
        g
    }

    pub fn active_bolts(&self) -> usize {
        self.bolts.len()
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    pub fn live_cities(&self) -> usize {
        self.cities.iter().filter(|&&c| c).count()
    }

    fn load_wave(&mut self, stage: u8) {
        self.stage = stage;
        self.ammo = [10; 3];
        self.warheads.clear();
        self.bolts.clear();
        self.blooms.clear();
        self.wave_left = 7 + usize::from(stage) * 4;
        self.spawn_cd = 0.55;
        self.spawn_warhead(false);
    }

    fn pick_target_x(&mut self) -> f32 {
        let live: Vec<usize> = (0..6).filter(|&i| self.cities[i]).collect();
        if !live.is_empty() && !self.rng.next_u64().is_multiple_of(4) {
            let pick = live[self.rng.draw_index(live.len())];
            CITY_XS[pick]
        } else {
            SILO_XS[self.rng.draw_index(SILO_XS.len())]
        }
    }

    fn spawn_warhead(&mut self, force_mirv: bool) {
        if self.warheads.len() >= MAX_WARHEADS {
            return;
        }
        let sx = (self.rng.next_f32() * 2.0 - 1.0) * (HALF_W - 0.8);
        let tx = self.pick_target_x();
        let spd = 1.45 + f32::from(self.stage) * 0.38 + self.rng.next_f32() * 0.45;
        let dx = tx - sx;
        let dy = 0.25 - MAX_Y;
        let d = dx.hypot(dy).max(0.01);
        let mirv = force_mirv || (self.stage >= 1 && self.rng.next_u64().is_multiple_of(4));
        let split_y = 4.6 + self.rng.next_f32() * 2.0;
        self.warheads.push(Warhead {
            x: sx,
            y: MAX_Y,
            vx: (dx / d) * spd,
            vy: (dy / d) * spd,
            mirv,
            split_y,
        });
    }

    fn pick_silo(&self, tx: f32) -> Option<usize> {
        let mut best: Option<(usize, f32)> = None;
        for (i, &sx) in SILO_XS.iter().enumerate() {
            if self.ammo[i] == 0 {
                continue;
            }
            let dist = (sx - tx).abs();
            if best.is_none_or(|(_, bd)| dist < bd) {
                best = Some((i, dist));
            }
        }
        best.map(|(i, _)| i)
    }

    fn fire(&mut self, audio: &mut Vec<u8>) {
        if self.fire_cd > 0.0 || self.bolts.len() >= 10 {
            return;
        }
        let Some(idx) = self.pick_silo(self.rx) else {
            return;
        };
        self.ammo[idx] = self.ammo[idx].saturating_sub(1);
        let sx = SILO_XS[idx];
        self.bolts.push(Interceptor {
            sx,
            sy: 0.55,
            x: sx,
            y: 0.55,
            tx: self.rx,
            ty: self.ry.max(1.2),
            speed: 13.5,
        });
        self.fire_cd = 0.14;
        audio.push(AudioCue::Jump as u8);
    }

    fn palette(&self) -> [[f32; 3]; 4] {
        let o = self.world.optics(self.cvd_safe);
        [o.primary, o.secondary, o.hazard, o.iso]
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.mut_cd > 0.0 {
            return;
        }
        match self.world.missile_mutator() {
            MissileMutator::CedarDome => {
                self.mut_t = 3.2;
                self.caption = "Cedar Dome active: surviving cities shielded!";
            }
            MissileMutator::SlagFlak => {
                self.mut_t = 4.5;
                self.caption = "Slag Flak armed: twin flanking sub-blooms!";
            }
            MissileMutator::PrismLens => {
                self.mut_t = 3.8;
                self.caption = "Prism Lens active: blast radius boosted!";
            }
        }
        self.mut_cd = 9.0;
        self.flash_t = 0.28;
        audio.push(AudioCue::BoardOn as u8);
    }

    fn spawn_bloom(&mut self, x: f32, y: f32, flak: bool) {
        if self.blooms.len() >= MAX_BLOOMS {
            return;
        }
        let lens = self.mut_t > 0.0 && self.world.missile_mutator() == MissileMutator::PrismLens;
        let max_r = if flak {
            1.15
        } else if lens {
            1.65 * 1.35
        } else {
            1.65
        };
        self.blooms.push(Bloom {
            x,
            y,
            t: 0.0,
            max_t: if flak { 0.72 } else { 1.05 },
            max_r,
            flak,
        });
    }

    fn step_warheads(&mut self, dt_s: f32, audio: &mut Vec<u8>) {
        let pal = self.palette();
        let shielded =
            self.mut_t > 0.0 && self.world.missile_mutator() == MissileMutator::CedarDome;
        let mut spawned = Vec::new();
        let incoming = core::mem::take(&mut self.warheads);
        for mut w in incoming {
            w.x += w.vx * dt_s;
            w.y += w.vy * dt_s;
            if w.mirv && w.y <= w.split_y && self.warheads.len() + spawned.len() + 2 <= MAX_WARHEADS
            {
                w.mirv = false;
                for _ in 0..2 {
                    let tx = self.pick_target_x();
                    let dx = tx - w.x;
                    let dy = 0.25 - w.y;
                    let d = dx.hypot(dy).max(0.01);
                    let spd = w.vx.hypot(w.vy) * 1.08;
                    spawned.push(Warhead {
                        x: w.x,
                        y: w.y,
                        vx: (dx / d) * spd,
                        vy: (dy / d) * spd,
                        mirv: false,
                        split_y: 0.0,
                    });
                }
            }
            if w.y <= 0.35 {
                let mut hit_city = false;
                if !shielded {
                    for (i, &cx) in CITY_XS.iter().enumerate() {
                        if self.cities[i] && (w.x - cx).abs() < 0.85 {
                            self.cities[i] = false;
                            hit_city = true;
                            break;
                        }
                    }
                    for (i, &sx) in SILO_XS.iter().enumerate() {
                        if (w.x - sx).abs() < 0.72 {
                            self.ammo[i] = self.ammo[i].saturating_sub(4);
                        }
                    }
                }
                push_ring(
                    &mut self.rings,
                    [w.x, 0.35, 0.0],
                    if shielded { pal[0] } else { pal[2] },
                    MAX_RINGS,
                    self.reduced_motion,
                );
                emit_sparks(
                    &mut self.sparks,
                    &mut self.rng,
                    self.reduced_motion,
                    MAX_SPARKS,
                    [w.x, 0.4, 0.0],
                    pal[2],
                    if hit_city { 12 } else { 6 },
                );
                self.flash_t = 0.32;
                audio.push(if shielded {
                    AudioCue::Pickup as u8
                } else {
                    AudioCue::Crash as u8
                });
                continue;
            }
            self.warheads.push(w);
        }
        self.warheads.extend(spawned);
    }

    fn step_intercepts(&mut self, dt_s: f32, audio: &mut Vec<u8>) {
        let pal = self.palette();
        let bolts = core::mem::take(&mut self.bolts);
        let flak_on = self.mut_t > 0.0 && self.world.missile_mutator() == MissileMutator::SlagFlak;
        for mut b in bolts {
            let dx = b.tx - b.x;
            let dy = b.ty - b.y;
            let d = dx.hypot(dy);
            let step = b.speed * dt_s;
            if d <= step + 0.12 {
                self.spawn_bloom(b.tx, b.ty, false);
                if flak_on {
                    self.spawn_bloom((b.tx - 1.55).clamp(-HALF_W + 0.4, HALF_W - 0.4), b.ty, true);
                    self.spawn_bloom((b.tx + 1.55).clamp(-HALF_W + 0.4, HALF_W - 0.4), b.ty, true);
                }
                push_ring(
                    &mut self.rings,
                    [b.tx, b.ty, 0.0],
                    pal[1],
                    MAX_RINGS,
                    self.reduced_motion,
                );
                audio.push(AudioCue::SpecialBlast as u8);
            } else {
                b.x += (dx / d) * step;
                b.y += (dy / d) * step;
                self.bolts.push(b);
            }
        }
        let mut active_blooms = Vec::with_capacity(self.blooms.len());
        for mut bl in core::mem::take(&mut self.blooms) {
            bl.t += dt_s;
            if bl.t >= bl.max_t {
                continue;
            }
            let r = bl.radius();
            let mut idx = 0;
            while idx < self.warheads.len() {
                let w = self.warheads[idx];
                if (w.x - bl.x).hypot(w.y - bl.y) <= r + 0.22 {
                    let dead = self.warheads.swap_remove(idx);
                    self.score += 125;
                    emit_sparks(
                        &mut self.sparks,
                        &mut self.rng,
                        self.reduced_motion,
                        MAX_SPARKS,
                        [dead.x, dead.y, 0.0],
                        pal[1],
                        7,
                    );
                    self.spawn_bloom(dead.x, dead.y, true);
                    audio.push(AudioCue::GemMatch as u8);
                } else {
                    idx += 1;
                }
            }
            active_blooms.push(bl);
        }
        self.blooms = active_blooms;
    }
}

impl<W: WorldPack> FlagshipGame for MissileGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        if (input.options & OPT_RESTART) != 0 {
            *self = Self::new(self.world, self.utc_day, 0, input.options);
            return;
        }
        self.cvd_safe = (input.options & OPT_CVD_SAFE) != 0;
        self.reduced_motion = (input.options & OPT_REDUCED_MOTION) != 0;
        let rising = input.actions & !self.prev_actions;
        self.prev_actions = input.actions;
        if (rising & IN_STAGE_NEXT) != 0 && self.victory {
            *self = Self::new(self.world, self.utc_day, 0, input.options);
            return;
        }
        if self.game_over || self.victory {
            return;
        }
        let dt = dt_s.clamp(0.0, 0.05);
        self.time_s += dt;
        self.fire_cd = (self.fire_cd - dt).max(0.0);
        self.mut_t = (self.mut_t - dt).max(0.0);
        self.mut_cd = (self.mut_cd - dt).max(0.0);
        self.flash_t = (self.flash_t - dt).max(0.0);
        step_rings(&mut self.rings, dt, 0.35);
        step_sparks(&mut self.sparks, dt, 0.0);

        if (input.ptr_x - self.last_ptr_x).abs() > 0.002
            || (input.ptr_y - self.last_ptr_y).abs() > 0.002
        {
            self.last_ptr_x = input.ptr_x;
            self.last_ptr_y = input.ptr_y;
            self.rx = (input.ptr_x * HALF_W).clamp(-HALF_W + 0.5, HALF_W - 0.5);
            self.ry = ((1.0 - input.ptr_y) * 0.5 * MAX_Y).clamp(1.2, MAX_Y - 0.6);
        }
        if (input.actions & IN_LEFT) != 0 {
            self.rx = (self.rx - 9.2 * dt).max(-HALF_W + 0.5);
        }
        if (input.actions & IN_RIGHT) != 0 {
            self.rx = (self.rx + 9.2 * dt).min(HALF_W - 0.5);
        }
        if (input.actions & IN_JUMP) != 0 {
            self.ry = (self.ry + 8.4 * dt).min(MAX_Y - 0.6);
        }
        if (input.actions & IN_ROLL) != 0 {
            self.ry = (self.ry - 8.4 * dt).max(1.2);
        }
        if (rising & IN_SWAP) != 0 {
            self.fire(audio);
        }
        if (rising & IN_BOARD) != 0 {
            self.trigger_mutator(audio);
        }

        if self.wave_left > 0 {
            self.spawn_cd -= dt;
            if self.spawn_cd <= 0.0 {
                self.spawn_warhead(false);
                self.wave_left -= 1;
                self.spawn_cd = (1.55 - f32::from(self.stage) * 0.24).max(0.72);
            }
        }
        self.step_warheads(dt, audio);
        self.step_intercepts(dt, audio);

        if self.live_cities() == 0 {
            self.game_over = true;
            self.caption = "All cities lost. Press R to restart.";
            return;
        }
        if self.wave_left == 0 && self.warheads.is_empty() && self.bolts.is_empty() {
            let bonus =
                (self.live_cities() as i64) * 200 + i64::from(self.ammo.iter().sum::<u16>()) * 10;
            self.score += bonus;
            if self.stage + 1 >= MAX_STAGE {
                self.victory = true;
                self.caption = "Victory! All three sky shield waves cleared.";
                audio.push(AudioCue::StageClear as u8);
            } else {
                self.load_wave(self.stage + 1);
                self.caption = "Wave clear! Battery silos reloaded.";
                audio.push(AudioCue::StageClear as u8);
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let pal = self.palette();
        frame.setup_top(self.time_s, 1.0, [0.0, 4.9, 17.6], [0.0, 4.1, 0.0], 0.62);
        frame.set_env(
            [0.015, 0.020, 0.048],
            0.012,
            self.world.runner_light(),
            [-0.25, 0.85, 0.45],
            0.16,
        );
        frame.ortho_light(
            [-11.0, 11.0, -3.0, 11.0, 0.5, 34.0],
            [-3.0, 12.0, 11.0],
            [0.0, 2.0, 0.0],
        );
        frame.set_fx(self.reduced_motion, self.flash_t * 0.4, false);
        frame.push_light([self.rx, self.ry, 1.2], 8.5, pal[0], 1.3);
        if let Some(bl) = self.blooms.first() {
            frame.push_light([bl.x, bl.y, 1.5], 10.5, pal[1], 1.9);
        }
        // Terraced obsidian skyline ground base.
        frame.mat_trs(
            MeshId::BevelCube,
            [0.0, -0.35, 0.0],
            [HALF_W * 2.2, 0.7, 2.0],
            [0.018, 0.024, 0.040],
            0.0,
            MAT_LACQUER,
        );
        let dome_on = self.mut_t > 0.0 && self.world.missile_mutator() == MissileMutator::CedarDome;
        for (i, &cx) in CITY_XS.iter().enumerate() {
            if self.cities[i] {
                frame.mat_trs(
                    MeshId::BevelCube,
                    [cx, 0.42, 0.0],
                    [0.92, 0.84, 0.84],
                    [0.016, 0.022, 0.036],
                    0.0,
                    MAT_LACQUER,
                );
                frame.mat_trs(
                    MeshId::BevelCube,
                    [cx, 0.56, 0.0],
                    [0.96, 0.06, 0.88],
                    pal[0],
                    0.92,
                    MAT_ENERGY,
                );
                if dome_on {
                    frame.mat_trs(
                        MeshId::Ring,
                        [cx, 0.82, 0.0],
                        [0.88, 0.18, 0.88],
                        pal[0],
                        1.45,
                        MAT_ENERGY,
                    );
                }
            } else {
                frame.mat_trs(
                    MeshId::BevelCube,
                    [cx, 0.12, 0.0],
                    [0.85, 0.24, 0.75],
                    [0.16, 0.10, 0.14],
                    0.04,
                    MAT_LACQUER,
                );
            }
        }
        for (i, &sx) in SILO_XS.iter().enumerate() {
            frame.mat_trs(
                MeshId::Turret,
                [sx, 0.45, 0.0],
                [0.72, 0.72, 0.72],
                if self.ammo[i] > 0 {
                    pal[1]
                } else {
                    [0.24, 0.26, 0.30]
                },
                if self.ammo[i] > 0 { 0.95 } else { 0.05 },
                MAT_CHROME,
            );
        }
        // Reticle crosshair ring.
        frame.mat_trs(
            MeshId::Ring,
            [self.rx, self.ry, 0.25],
            [0.54, 0.54, 0.14],
            pal[0],
            1.55,
            MAT_ENERGY,
        );
        for w in &self.warheads {
            frame.mat_trs(
                MeshId::Orb,
                [w.x, w.y, 0.0],
                if w.mirv { [0.30; 3] } else { [0.22; 3] },
                pal[2],
                1.65,
                MAT_ENERGY,
            );
            if !self.reduced_motion {
                frame.streak_v3(
                    [w.x, w.y, 0.0],
                    [-w.vx * 0.42, -w.vy * 0.42, 0.0],
                    0.09,
                    pal[2],
                    1.25,
                );
            }
        }
        for b in &self.bolts {
            frame.mat_trs(
                MeshId::Orb,
                [b.x, b.y, 0.0],
                [0.16; 3],
                pal[0],
                1.70,
                MAT_ENERGY,
            );
            if !self.reduced_motion {
                frame.streak_v3(
                    [b.x, b.y, 0.0],
                    [(b.sx - b.x) * 0.25, (b.sy - b.y) * 0.25, 0.0],
                    0.07,
                    pal[0],
                    1.15,
                );
            }
        }
        for bl in &self.blooms {
            let r = bl.radius();
            if r > 0.05 {
                frame.gem_trrs(
                    MeshId::Orb,
                    [bl.x, bl.y, 0.0],
                    [0.0, 0.0, 0.0],
                    [r, r, r * 0.65],
                    if bl.flak { pal[2] } else { pal[1] },
                    1.35,
                );
            }
        }
        frame.emit_rings(&self.rings, 0.45, 0.35, 2.0);
        frame.emit_streaks(&self.sparks, 0.08, 0.42, 1.4);
    }

    fn hud(&self) -> HudSnapshot {
        let ammo_sum = self.ammo.iter().sum::<u16>();
        let f = [
            self.game_over,
            self.victory,
            self.mut_t > 0.0,
            self.wave_left == 0,
        ];
        let ex = format!(
            "Wave {}/{MAX_STAGE} | Cities {}/6 | Ammo {ammo_sum}",
            self.stage + 1,
            self.live_cities()
        );
        HudSnapshot::make(
            self.world.missile_title(),
            self.utc_day,
            self.score,
            ("Wave", i64::from(self.stage + 1)),
            ("Cities", self.live_cities() as i64),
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
            self.wave_left == 0,
        )
    }
}
