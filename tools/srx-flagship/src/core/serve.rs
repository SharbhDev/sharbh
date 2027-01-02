//! Pure-Rust 3D Neon Serve Synth-Bar Arcade (`gid = 46`) across the Sharbh Trinity.

use crate::core::math::SplitMix64;
use crate::core::protocol::{
    AudioCue, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, InputState,
    MeshId, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use crate::core::scene::{
    HudSnapshot, MAT_CHROME, MAT_ENERGY, MAT_LACQUER, SceneFrame, ShockRing, Spark, emit_sparks,
    pack_header_flags, push_ring, step_rings, step_sparks,
};
use crate::core::sim::{FlagshipGame, ServeMutator, WorldPack};

const MAX_STAGE: u8 = 3;
const LANES: usize = 4;
const LANE_Z: [f32; LANES] = [-4.2, -1.4, 1.4, 4.2];
const EXIT_X: f32 = -8.4;
const TAP_X: f32 = 8.0;
const MUT_CD: f32 = 8.0;
const MAX_SPARKS: usize = 64;
const MAX_RINGS: usize = 12;

#[derive(Debug, Clone, Copy)]
struct Mug {
    lane: usize,
    x: f32,
    vx: f32,
    full: bool,
    power: bool,
}

#[derive(Debug, Clone, Copy)]
struct Patron {
    lane: usize,
    x: f32,
    speed: f32,
    push_t: f32,
}

#[derive(Debug, Clone, Copy)]
struct Tip {
    lane: usize,
    x: f32,
    ttl: f32,
}

/// Deterministic 3D parallel-counter synth-bar arcade (`Tapper` homage).
pub struct ServeGame<W: WorldPack> {
    world: W,
    utc_day: u32,
    rng: SplitMix64,
    cvd_safe: bool,
    reduced_motion: bool,
    stage: u8,
    score: u32,
    lives: i32,
    p_lane: usize,
    px: f32,
    served: u32,
    goal: u32,
    caught: u32,
    tips_taken: u32,
    spawn_t: f32,
    pour_cd: f32,
    decoy_lane: usize,
    decoy_x: f32,
    decoy_t: f32,
    time_s: f32,
    mut_cd: f32,
    mut_t: f32,
    prev_actions: u32,
    game_over: bool,
    victory: bool,
    caption: &'static str,
    mugs: Vec<Mug>,
    patrons: Vec<Patron>,
    tips: Vec<Tip>,
    sparks: Vec<Spark>,
    rings: Vec<ShockRing>,
}

impl<W: WorldPack> ServeGame<W> {
    pub fn new(world: W, utc_day: u32, stage: u8, opt_flags: u32) -> Self {
        let seed = u64::from(utc_day).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(stage) << 32)
            ^ 0x5E47_0046;
        let mut g = Self {
            world,
            utc_day,
            rng: SplitMix64::new(seed.max(1)),
            cvd_safe: (opt_flags & OPT_CVD_SAFE) != 0,
            reduced_motion: (opt_flags & OPT_REDUCED_MOTION) != 0,
            stage: stage.min(MAX_STAGE - 1),
            score: 0,
            lives: 3,
            p_lane: 1,
            px: TAP_X - 0.6,
            served: 0,
            goal: 8,
            caught: 0,
            tips_taken: 0,
            spawn_t: 0.9,
            pour_cd: 0.0,
            decoy_lane: 0,
            decoy_x: EXIT_X,
            decoy_t: 0.0,
            time_s: 0.0,
            mut_cd: 0.0,
            mut_t: 0.0,
            prev_actions: 0,
            game_over: false,
            victory: false,
            caption: world.serve_caption_start(),
            mugs: Vec::new(),
            patrons: Vec::new(),
            tips: Vec::new(),
            sparks: Vec::new(),
            rings: Vec::new(),
        };
        g.load_stage(g.stage);
        g
    }

    pub fn lane_count(&self) -> usize {
        LANES
    }

    pub fn patron_count(&self) -> usize {
        self.patrons.len()
    }

    pub fn mug_count(&self) -> usize {
        self.mugs.len()
    }

    pub fn served_count(&self) -> u32 {
        self.served
    }

    pub fn mutator_active(&self) -> bool {
        self.mut_t > 0.0
    }

    fn push_audio(&self, audio: &mut Vec<u8>, cue: AudioCue) {
        if audio.len() < 32 {
            audio.push(cue as u8);
        }
    }

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage.min(MAX_STAGE - 1);
        self.p_lane = 1;
        self.px = TAP_X - 0.6;
        self.served = 0;
        self.goal = 8 + u32::from(self.stage) * 4;
        self.spawn_t = 0.8;
        self.pour_cd = 0.0;
        self.decoy_t = 0.0;
        self.mut_t = 0.0;
        self.mugs.clear();
        self.patrons.clear();
        self.tips.clear();
        self.sparks.clear();
        self.rings.clear();
        let initial = 3 + usize::from(self.stage);
        for i in 0..initial {
            let lane = i % LANES;
            let offset = (i as f32) * 1.4;
            self.patrons.push(Patron {
                lane,
                x: EXIT_X + 0.6 + offset,
                speed: 1.45 + f32::from(self.stage) * 0.35 + (i as f32) * 0.12,
                push_t: 0.0,
            });
        }
        self.caption = self.world.serve_caption_start();
    }

    fn spawn_patron(&mut self) {
        let lane = self.rng.draw_index(LANES);
        let speed = 1.55 + f32::from(self.stage) * 0.4 + ((self.rng.next_u64() % 4) as f32) * 0.18;
        self.patrons.push(Patron {
            lane,
            x: EXIT_X + 0.2,
            speed,
            push_t: 0.0,
        });
    }

    fn pour_mug(&mut self, lane: usize, power: bool, audio: &mut Vec<u8>) {
        if self.mugs.len() >= 28 {
            self.push_audio(audio, AudioCue::GemReject);
            return;
        }
        self.mugs.push(Mug {
            lane,
            x: self.px.min(TAP_X - 0.5) - 0.6,
            vx: if power { -17.0 } else { -13.0 },
            full: true,
            power,
        });
        let o = self.world.optics(self.cvd_safe);
        push_ring(
            &mut self.rings,
            [self.px - 0.6, 0.8, LANE_Z[lane]],
            o.primary,
            MAX_RINGS,
            self.reduced_motion,
        );
        self.push_audio(audio, AudioCue::GemSwap);
    }

    fn trigger_mutator(&mut self, audio: &mut Vec<u8>) {
        if self.mut_cd > 0.0 || self.game_over || self.victory {
            return;
        }
        self.mut_cd = MUT_CD;
        self.mut_t = 4.0;
        let o = self.world.optics(self.cvd_safe);
        emit_sparks(
            &mut self.sparks,
            &mut self.rng,
            self.reduced_motion,
            MAX_SPARKS,
            [self.px, 0.9, LANE_Z[self.p_lane]],
            o.secondary,
            12,
        );
        match self.world.serve_mutator() {
            ServeMutator::CedarTap => {
                self.pour_mug(self.p_lane, true, audio);
                for p in &mut self.patrons {
                    if p.lane == self.p_lane {
                        p.x = (p.x - 3.6).max(EXIT_X - 0.4);
                        p.push_t = 0.6;
                    }
                }
                self.score += 120;
                self.caption = "Cedar Tap active: lane cleared and auto-catch shield engaged.";
            }
            ServeMutator::SlagPour => {
                let adj = (self.p_lane + 1) % LANES;
                self.pour_mug(self.p_lane, true, audio);
                self.pour_mug(adj, true, audio);
                self.score += 130;
                self.caption = "Slag Pour active: twin superheated mugs launched on two bars.";
            }
            ServeMutator::PrismDecoy => {
                self.decoy_lane = self.p_lane;
                self.decoy_x = (self.px - 3.2).max(EXIT_X + 1.0);
                self.decoy_t = 4.0;
                for p in &mut self.patrons {
                    p.x = (p.x - 1.8).max(EXIT_X - 0.2);
                }
                self.score += 110;
                self.caption = "Prism Decoy active: holographic lure slows every advancing line.";
            }
        }
        self.push_audio(audio, AudioCue::SpecialBlast);
    }

    fn lose_life(&mut self, msg: &'static str, audio: &mut Vec<u8>) {
        self.lives -= 1;
        self.push_audio(audio, AudioCue::Crash);
        if self.lives <= 0 {
            self.game_over = true;
            self.caption = "Bar overwhelmed! Press R to reopen service.";
        } else {
            self.mugs.clear();
            for p in &mut self.patrons {
                p.x = (p.x - 4.0).max(EXIT_X + 0.3);
            }
            self.caption = msg;
        }
    }
}

impl<W: WorldPack> FlagshipGame for ServeGame<W> {
    fn tick(&mut self, dt: f32, input: InputState, audio: &mut Vec<u8>) {
        let dt = dt.clamp(0.0, 0.05);
        self.time_s += dt;
        step_sparks(&mut self.sparks, dt, 0.0);
        step_rings(&mut self.rings, dt, 0.6);
        let actions = input.actions;
        let fresh = actions & !self.prev_actions;
        self.prev_actions = actions;

        if (input.options & OPT_RESTART) != 0 {
            self.score = 0;
            self.lives = 3;
            self.caught = 0;
            self.tips_taken = 0;
            self.mut_cd = 0.0;
            self.game_over = false;
            self.victory = false;
            self.load_stage(0);
            return;
        }
        if (fresh & IN_STAGE_NEXT) != 0 && self.stage + 1 < MAX_STAGE {
            self.load_stage(self.stage + 1);
            return;
        }
        if self.game_over || self.victory {
            return;
        }

        self.mut_cd = (self.mut_cd - dt).max(0.0);
        self.mut_t = (self.mut_t - dt).max(0.0);
        self.pour_cd = (self.pour_cd - dt).max(0.0);
        self.decoy_t = (self.decoy_t - dt).max(0.0);

        if (fresh & IN_JUMP) != 0 {
            self.p_lane = (self.p_lane + LANES - 1) % LANES;
            self.push_audio(audio, AudioCue::LaneShift);
        } else if (fresh & IN_ROLL) != 0 {
            self.p_lane = (self.p_lane + 1) % LANES;
            self.push_audio(audio, AudioCue::LaneShift);
        }
        let dx = if (actions & IN_LEFT) != 0 {
            -1.0
        } else if (actions & IN_RIGHT) != 0 {
            1.0
        } else {
            0.0
        };
        self.px = (self.px + dx * 9.5 * dt).clamp(EXIT_X + 2.2, TAP_X - 0.3);

        if (fresh & IN_SWAP) != 0 && self.pour_cd <= 0.0 {
            self.pour_cd = 0.14;
            let cedar = self.mut_t > 0.0 && self.world.serve_mutator() == ServeMutator::CedarTap;
            self.pour_mug(self.p_lane, cedar, audio);
        }
        if (fresh & IN_BOARD) != 0 && self.mut_cd <= 0.0 {
            self.trigger_mutator(audio);
        }

        self.spawn_t -= dt;
        if self.spawn_t <= 0.0 && self.patrons.len() < 10 {
            self.spawn_patron();
            self.spawn_t = (1.9 - f32::from(self.stage) * 0.25).max(0.85);
        }

        let auto_catch = self.mut_t > 0.0 && self.world.serve_mutator() == ServeMutator::CedarTap;
        let slow_mul = if self.decoy_t > 0.0 { 0.45 } else { 1.0 };
        let o = self.world.optics(self.cvd_safe);

        let mut i = 0;
        let mut shattered = false;
        while i < self.mugs.len() {
            self.mugs[i].x += self.mugs[i].vx * dt;
            let m = self.mugs[i];
            if m.full {
                let mut hit = false;
                for p in &mut self.patrons {
                    if p.lane == m.lane && (p.x - m.x).abs() < 0.85 {
                        p.x -= if m.power { 4.2 } else { 2.8 };
                        p.push_t = 0.4;
                        self.score += 100;
                        hit = true;
                        if !m.power {
                            break;
                        }
                    }
                }
                if hit {
                    if !m.power {
                        self.mugs[i].full = false;
                        self.mugs[i].vx = 4.9 + f32::from(self.stage) * 0.4;
                        self.push_audio(audio, AudioCue::GemMatch);
                        emit_sparks(
                            &mut self.sparks,
                            &mut self.rng,
                            self.reduced_motion,
                            MAX_SPARKS,
                            [m.x, 0.9, LANE_Z[m.lane]],
                            o.iso,
                            6,
                        );
                        i += 1;
                        continue;
                    }
                    self.push_audio(audio, AudioCue::Cascade);
                }
                if m.x < EXIT_X - 0.6 {
                    self.mugs.swap_remove(i);
                    continue;
                }
            } else {
                let caught_by_player = m.lane == self.p_lane && (m.x - self.px).abs() < 1.15;
                if caught_by_player || (auto_catch && m.x >= TAP_X - 1.5) {
                    self.caught += 1;
                    self.score += 75;
                    self.push_audio(audio, AudioCue::Pickup);
                    self.mugs.swap_remove(i);
                    continue;
                }
                if m.x > TAP_X + 0.3 {
                    shattered = true;
                    self.mugs.swap_remove(i);
                    continue;
                }
            }
            i += 1;
        }

        let mut breach = false;
        let mut p_idx = 0;
        while p_idx < self.patrons.len() {
            if self.patrons[p_idx].push_t > 0.0 {
                self.patrons[p_idx].push_t = (self.patrons[p_idx].push_t - dt).max(0.0);
            } else {
                self.patrons[p_idx].x += self.patrons[p_idx].speed * slow_mul * dt;
            }
            if self.patrons[p_idx].x <= EXIT_X {
                let lane = self.patrons[p_idx].lane;
                self.served += 1;
                self.score += 150;
                if self.served.is_multiple_of(3) && self.tips.len() < 4 {
                    self.tips.push(Tip {
                        lane,
                        x: -2.0 + ((self.rng.next_u64() % 5) as f32) * 1.4,
                        ttl: 8.0,
                    });
                }
                self.push_audio(audio, AudioCue::Pickup);
                self.patrons.swap_remove(p_idx);
                continue;
            }
            if self.patrons[p_idx].x >= TAP_X - 0.4 {
                breach = true;
            }
            p_idx += 1;
        }

        let mut t_idx = 0;
        while t_idx < self.tips.len() {
            self.tips[t_idx].ttl -= dt;
            let hit_tip =
                self.tips[t_idx].lane == self.p_lane && (self.tips[t_idx].x - self.px).abs() < 1.25;
            if hit_tip {
                self.tips_taken += 1;
                self.score += 250;
                self.push_audio(audio, AudioCue::BoardOn);
                self.tips.swap_remove(t_idx);
                continue;
            }
            if self.tips[t_idx].ttl <= 0.0 {
                self.tips.swap_remove(t_idx);
                continue;
            }
            t_idx += 1;
        }

        if breach {
            self.lose_life("Patron reached the tap! Counter reset.", audio);
            return;
        }
        if shattered {
            self.lose_life("Returning empty mug shattered!", audio);
            return;
        }

        if self.served >= self.goal {
            self.score += 500 + self.caught * 25 + self.tips_taken * 100;
            self.push_audio(audio, AudioCue::StageClear);
            if self.stage + 1 < MAX_STAGE {
                self.load_stage(self.stage + 1);
                self.caption = "Rush cleared! Next synth-bar shift starts.";
            } else {
                self.victory = true;
                self.caption = "All 3 synth-bar shifts cleared! Master tender victory.";
            }
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        let o = self.world.optics(self.cvd_safe);
        frame.clear();
        frame.setup_top(self.time_s, 1.0, [13.5, 9.8, 12.0], [-0.5, 0.4, 0.0], 0.56);
        frame.set_env(
            [0.012, 0.016, 0.036],
            0.012,
            [0.86, 0.94, 1.0],
            o.primary,
            0.14,
        );
        // 4 glowing bar counters & tap dispensers
        for &lz in &LANE_Z {
            frame.mat_trs(
                MeshId::Slab,
                [-0.2, 0.0, lz],
                [17.6, 0.55, 1.25],
                [0.09, 0.14, 0.24],
                0.25,
                MAT_LACQUER,
            );
            frame.mat_trs(
                MeshId::Slab,
                [TAP_X + 0.5, 1.0, lz],
                [0.75, 1.6, 0.9],
                o.secondary,
                0.75,
                MAT_CHROME,
            );
            frame.mat_trs(
                MeshId::Slab,
                [EXIT_X - 0.5, 1.1, lz],
                [0.35, 2.2, 1.4],
                o.iso,
                0.7,
                MAT_ENERGY,
            );
        }
        // Bonus tips
        for tip in &self.tips {
            frame.mat_trs(
                MeshId::Orb,
                [tip.x, 0.72, LANE_Z[tip.lane]],
                [0.45, 0.45, 0.45],
                [0.98, 0.80, 0.24],
                1.4,
                MAT_ENERGY,
            );
        }
        // Prism decoy lure
        if self.decoy_t > 0.0 {
            frame.mat_trs(
                MeshId::Starfighter,
                [self.decoy_x, 0.95, LANE_Z[self.decoy_lane]],
                [0.85, 0.95, 0.85],
                o.iso,
                1.5,
                MAT_ENERGY,
            );
        }
        // Sliding full and returning empty mugs
        for m in &self.mugs {
            let col = if m.power {
                o.primary
            } else if m.full {
                [0.96, 0.76, 0.28]
            } else {
                o.secondary
            };
            let h = if m.full { 0.58 } else { 0.36 };
            frame.mat_trs(
                MeshId::Orb,
                [m.x, 0.58, LANE_Z[m.lane]],
                [0.42, h, 0.42],
                col,
                if m.power { 1.4 } else { 1.0 },
                MAT_CHROME,
            );
        }
        // Advancing patrons
        for p in &self.patrons {
            frame.mat_trs(
                MeshId::Orb,
                [p.x, 0.92, LANE_Z[p.lane]],
                [0.72, 1.1, 0.72],
                if p.push_t > 0.0 { o.iso } else { o.hazard },
                1.2,
                MAT_ENERGY,
            );
        }
        // Player bartender
        frame.mat_trs(
            MeshId::Starfighter,
            [self.px, 0.96, LANE_Z[self.p_lane]],
            [0.95, 1.1, 0.95],
            if self.mut_t > 0.0 { o.iso } else { o.primary },
            1.2,
            MAT_CHROME,
        );
        frame.emit_rings(&self.rings, 0.24, 0.24, 1.4);
        frame.emit_streaks(&self.sparks, 0.08, 0.34, 1.3);
    }

    fn hud(&self) -> HudSnapshot {
        let f = [self.game_over, self.victory, self.mutator_active(), false];
        let served = i64::from(self.served);
        let caught = i64::from(self.caught);
        let ex = format!(
            "Shift {}/{MAX_STAGE} | Served {served}/{} | Caught {caught} | Lives {}",
            self.stage + 1,
            self.goal,
            self.lives
        );
        HudSnapshot::make(
            self.world.serve_title(),
            self.utc_day,
            i64::from(self.score),
            ("Served", served),
            ("Caught", caught),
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
