//! Multi-pass WebGL2 command buffer encoder batching draws by `MeshId`.

use crate::core::breaker::BreakerGame;
use crate::core::match3::Match3Game;
use crate::core::math::{Mat4, TICK_US};
use crate::core::mesh::{MeshData, build_all_meshes};
use crate::core::protocol::{
    CMD_FRAME_CAP, CMD_INIT_CAP, CmdOp, FLAGSHIP_ABI_VERSION, FLAGSHIP_MAGIC, FlagshipHeader,
    GAME_ID_BREAKER, GAME_ID_METRO, GAME_ID_PINBALL, GAME_ID_TOWER, GAME_ID_VAULT, HEADER_SIZE,
    InputState, MAX_AUDIO_EVENTS, MESH_COUNT, MeshId, OPT_CVD_SAFE, OPT_HIGH_CONTRAST,
    OPT_REDUCED_MOTION, OPT_RESTART, RC_INVALID_GAME, RC_OK, RC_OVERFLOW, push_f32, push_mat4,
    push_u32,
};

const ALL_INIT_OPT_FLAGS: u32 = OPT_CVD_SAFE | OPT_HIGH_CONTRAST | OPT_REDUCED_MOTION;
use crate::core::pinball::PinballGame;
use crate::core::runner::RunnerGame;
use crate::core::scene::{InstanceDraw, SceneFrame};
use crate::core::sim::{FlagshipGame, WorldPack};
use crate::core::tower::TowerGame;
use crate::core::webgl2::shaders::{
    FS_BAKE, FS_BLOOM, FS_COMPOSITE, FS_GEM, FS_PBR, FS_SHADOW, VS_FULL, VS_GEM, VS_PBR, VS_SHADOW,
};

enum ActiveGame<W: WorldPack> {
    Runner(RunnerGame<W>),
    Match3(Match3Game<W>),
    Breaker(BreakerGame<W>),
    Tower(TowerGame<W>),
    Pinball(PinballGame<W>),
}

impl<W: WorldPack> FlagshipGame for ActiveGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        match self {
            Self::Runner(g) => g.tick(dt_s, input, audio),
            Self::Match3(g) => g.tick(dt_s, input, audio),
            Self::Breaker(g) => g.tick(dt_s, input, audio),
            Self::Tower(g) => g.tick(dt_s, input, audio),
            Self::Pinball(g) => g.tick(dt_s, input, audio),
        }
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        match self {
            Self::Runner(g) => g.build_scene(frame),
            Self::Match3(g) => g.build_scene(frame),
            Self::Breaker(g) => g.build_scene(frame),
            Self::Tower(g) => g.build_scene(frame),
            Self::Pinball(g) => g.build_scene(frame),
        }
    }

    fn hud(&self) -> crate::core::scene::HudSnapshot {
        match self {
            Self::Runner(g) => g.hud(),
            Self::Match3(g) => g.hud(),
            Self::Breaker(g) => g.hud(),
            Self::Tower(g) => g.hud(),
            Self::Pinball(g) => g.hud(),
        }
    }

    fn header_flags(&self) -> u32 {
        match self {
            Self::Runner(g) => g.header_flags(),
            Self::Match3(g) => g.header_flags(),
            Self::Breaker(g) => g.header_flags(),
            Self::Tower(g) => g.header_flags(),
            Self::Pinball(g) => g.header_flags(),
        }
    }
}

/// Top-level WASM engine owning fixed-timestep state, meshes, and command buffer.
pub struct FlagshipEngine<W: WorldPack> {
    game: ActiveGame<W>,
    width: u32,
    height: u32,
    accum_us: u32,
    dirty_gpu: bool,
    meshes: Vec<MeshData>,
    frame: SceneFrame,
    audio_events: Vec<u8>,
    cmd_buf: Vec<u8>,
    pub input_buf: [u8; 64],
}

impl<W: WorldPack> FlagshipEngine<W> {
    pub fn new(
        world: W,
        game_id: u32,
        utc_day: u32,
        width: u32,
        height: u32,
        flags: u32,
    ) -> Result<Self, u32> {
        let safe_flags = flags & ALL_INIT_OPT_FLAGS;
        let game = match game_id {
            GAME_ID_METRO => ActiveGame::Runner(RunnerGame::new(world, utc_day, safe_flags)),
            GAME_ID_VAULT => ActiveGame::Match3(Match3Game::new(world, utc_day, 0, safe_flags)),
            GAME_ID_BREAKER => ActiveGame::Breaker(BreakerGame::new(world, utc_day, 0, safe_flags)),
            GAME_ID_TOWER => ActiveGame::Tower(TowerGame::new(world, utc_day, 0, safe_flags)),
            GAME_ID_PINBALL => ActiveGame::Pinball(PinballGame::new(world, utc_day, 0, safe_flags)),
            _ => return Err(RC_INVALID_GAME),
        };
        Ok(Self {
            game,
            width: width.clamp(160, 4096),
            height: height.clamp(120, 4096),
            accum_us: 0,
            dirty_gpu: true,
            meshes: build_all_meshes(),
            frame: SceneFrame::default(),
            audio_events: Vec::with_capacity(MAX_AUDIO_EVENTS),
            cmd_buf: Vec::with_capacity(CMD_INIT_CAP),
            input_buf: [0u8; 64],
        })
    }

    pub fn resize(&mut self, width: u32, height: u32) -> u32 {
        self.width = width.clamp(160, 4096);
        self.height = height.clamp(120, 4096);
        RC_OK
    }

    pub fn tick(&mut self, dt_us: u32) -> u32 {
        let clamped = dt_us.min(100_000);
        self.accum_us = self.accum_us.saturating_add(clamped);
        let mut step_input = InputState::decode(&self.input_buf);
        let dt_s = (TICK_US as f32) / 1_000_000.0;
        let mut stepped = false;
        while self.accum_us >= TICK_US {
            self.accum_us -= TICK_US;
            self.game.tick(dt_s, step_input, &mut self.audio_events);
            // Edge-triggered actions and restart must fire at most once per host frame.
            step_input.actions = 0;
            step_input.options &= !OPT_RESTART;
            stepped = true;
        }
        if !stepped && (step_input.actions != 0 || step_input.options != 0) {
            self.game.tick(0.0, step_input, &mut self.audio_events);
        }
        if self.audio_events.len() > MAX_AUDIO_EVENTS {
            self.audio_events.truncate(MAX_AUDIO_EVENTS);
        }
        RC_OK
    }

    pub fn render(&mut self) -> Result<u32, u32> {
        self.cmd_buf.clear();
        self.cmd_buf.resize(HEADER_SIZE, 0);

        let audio_count = self.audio_events.len().min(MAX_AUDIO_EVENTS);
        self.cmd_buf
            .extend_from_slice(&self.audio_events[..audio_count]);
        self.audio_events.clear();

        let cmd_start = self.cmd_buf.len();
        let was_dirty = self.dirty_gpu;
        if was_dirty {
            self.encode_startup_assets();
        }

        self.game.build_scene(&mut self.frame);
        let draw_calls = self.encode_frame_passes();
        let cmd_bytes = self.cmd_buf.len() - cmd_start;

        let hud_offset = self.cmd_buf.len();
        let hud_json = self.game.hud().to_json();
        self.cmd_buf.extend_from_slice(hud_json.as_bytes());
        let hud_bytes = hud_json.len();

        let cap = if was_dirty {
            CMD_INIT_CAP
        } else {
            CMD_FRAME_CAP
        };
        if self.cmd_buf.len() > cap {
            self.dirty_gpu = was_dirty;
            self.cmd_buf.clear();
            return Err(RC_OVERFLOW);
        }
        self.dirty_gpu = false;

        let hdr = FlagshipHeader {
            magic: FLAGSHIP_MAGIC,
            abi_version: FLAGSHIP_ABI_VERSION,
            cmd_bytes: cmd_bytes as u32,
            audio_event_count: audio_count as u32,
            hud_offset: hud_offset as u32,
            hud_bytes: hud_bytes as u32,
            flags: self.game.header_flags(),
            draw_calls,
        };
        let words = [
            hdr.magic,
            hdr.abi_version,
            hdr.cmd_bytes,
            hdr.audio_event_count,
            hdr.hud_offset,
            hdr.hud_bytes,
            hdr.flags,
            hdr.draw_calls,
        ];
        for (i, w) in words.iter().enumerate() {
            self.cmd_buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        Ok(self.cmd_buf.len() as u32)
    }

    fn encode_startup_assets(&mut self) {
        let shaders = [
            VS_FULL,
            FS_BAKE,
            VS_SHADOW,
            FS_SHADOW,
            VS_PBR,
            FS_PBR,
            VS_GEM,
            FS_GEM,
            FS_BLOOM,
            FS_COMPOSITE,
        ];
        self.cmd_buf.push(CmdOp::UploadShaders as u8);
        for s in shaders {
            push_u32(&mut self.cmd_buf, s.len() as u32);
            self.cmd_buf.extend_from_slice(s.as_bytes());
        }
        self.cmd_buf.push(CmdOp::BakeTextures as u8);
        for m in &self.meshes {
            m.encode_upload(&mut self.cmd_buf);
        }
    }

    fn encode_frame_passes(&mut self) -> u32 {
        let mut draws = 0u32;
        let aspect = (self.width as f32) / (self.height.max(1) as f32);
        let proj = Mat4::perspective(
            self.frame.camera.fov_y_rad,
            aspect,
            self.frame.camera.near,
            self.frame.camera.far,
        );
        let view = Mat4::look_at(
            self.frame.camera.eye,
            self.frame.camera.target,
            self.frame.camera.up,
        );
        let vp = proj.mul(view);

        // Bucket opaque instances + particles by MeshId for hardware instancing.
        let mut buckets: [Vec<[f32; 20]>; MESH_COUNT] = core::array::from_fn(|_| Vec::new());
        for inst in &self.frame.instances {
            buckets[inst.mesh as usize].push(inst.pack_80());
        }
        for pt in &self.frame.particles {
            let draw = InstanceDraw::new(
                MeshId::BevelCube,
                Mat4::trs(pt.pos.to_array(), [pt.scale; 3]),
                pt.rgb,
                pt.emissive,
            );
            buckets[MeshId::BevelCube as usize].push(draw.pack_80());
        }

        // Pass 1: Shadow Depth Map.
        self.cmd_buf.push(CmdOp::BeginShadow as u8);
        push_mat4(&mut self.cmd_buf, &self.frame.light_vp.0);
        for (mid, batch) in buckets.iter().enumerate() {
            if batch.is_empty() || mid == MeshId::Slab as usize {
                continue;
            }
            self.push_instanced(CmdOp::DrawInstanced, mid as u8, batch);
            draws += 1;
        }

        // Pass 2: Instanced Forward PBR.
        self.cmd_buf.push(CmdOp::BeginPbr as u8);
        push_mat4(&mut self.cmd_buf, &vp.0);
        push_mat4(&mut self.cmd_buf, &self.frame.light_vp.0);
        for c in self.frame.camera.eye.to_array() {
            push_f32(&mut self.cmd_buf, c);
        }
        for c in self.frame.light_dir.to_array() {
            push_f32(&mut self.cmd_buf, c);
        }
        for c in self.frame.light_color {
            push_f32(&mut self.cmd_buf, c);
        }
        for c in self.frame.fog_color {
            push_f32(&mut self.cmd_buf, c);
        }
        push_f32(&mut self.cmd_buf, self.frame.fog_density);
        push_f32(&mut self.cmd_buf, self.frame.puddle_strength);
        for (mid, batch) in buckets.iter().enumerate() {
            if batch.is_empty() {
                continue;
            }
            self.push_instanced(CmdOp::DrawInstanced, mid as u8, batch);
            draws += 1;
        }

        // Pass 3: Refractive Gems (Match-3 only).
        if self.frame.post_fx.is_match3 && !self.frame.refractive.is_empty() {
            let mut gem_buckets: [Vec<[f32; 20]>; MESH_COUNT] =
                core::array::from_fn(|_| Vec::new());
            for g in &self.frame.refractive {
                gem_buckets[g.mesh as usize].push(g.pack_80());
            }
            self.cmd_buf.push(CmdOp::BeginRefract as u8);
            push_mat4(&mut self.cmd_buf, &vp.0);
            for c in self.frame.camera.eye.to_array() {
                push_f32(&mut self.cmd_buf, c);
            }
            for c in self.frame.light_dir.to_array() {
                push_f32(&mut self.cmd_buf, c);
            }
            for (mid, batch) in gem_buckets.iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                self.push_instanced(CmdOp::DrawRefract, mid as u8, batch);
                draws += 1;
            }
        }

        // Pass 4: Bloom + ACES + Vignette + IGN Dither composite.
        self.cmd_buf.push(CmdOp::EndComposite as u8);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.bloom_threshold);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.bloom_strength);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.exposure);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.vignette);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.flash_intensity);
        draws
    }

    fn push_instanced(&mut self, op: CmdOp, mesh_id: u8, batch: &[[f32; 20]]) {
        self.cmd_buf.push(op as u8);
        self.cmd_buf.push(mesh_id);
        push_u32(&mut self.cmd_buf, batch.len() as u32);
        for row in batch {
            for &v in row {
                push_f32(&mut self.cmd_buf, v);
            }
        }
    }

    pub fn cmd_ptr(&self) -> *const u8 {
        self.cmd_buf.as_ptr()
    }

    pub fn cmd_bytes(&self) -> &[u8] {
        &self.cmd_buf
    }

    pub fn input_ptr(&mut self) -> *mut u8 {
        self.input_buf.as_mut_ptr()
    }

    pub fn last_draw_calls(&self) -> u32 {
        if self.cmd_buf.len() < HEADER_SIZE {
            return 0;
        }
        u32::from_le_bytes([
            self.cmd_buf[28],
            self.cmd_buf[29],
            self.cmd_buf[30],
            self.cmd_buf[31],
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::protocol::{AudioCue, IN_LEFT};
    use crate::core::sim::{
        BreakerMutator, Match3Mutator, PinballMutator, RunnerMutator, TowerMutator, WorldPack,
    };

    #[derive(Clone, Copy)]
    struct TestWorld;

    impl WorldPack for TestWorld {
        fn runner_title(self) -> &'static str {
            "TEST"
        }
        fn match3_title(self) -> &'static str {
            "TEST"
        }
        fn breaker_title(self) -> &'static str {
            "TEST"
        }
        fn tower_title(self) -> &'static str {
            "TEST"
        }
        fn pinball_title(self) -> &'static str {
            "TEST"
        }
        fn runner_mutator(self) -> RunnerMutator {
            RunnerMutator::SwitchTracks
        }
        fn match3_mutator(self) -> Match3Mutator {
            Match3Mutator::ContainmentTaint
        }
        fn breaker_mutator(self) -> BreakerMutator {
            BreakerMutator::SecurityGates
        }
        fn tower_mutator(self) -> TowerMutator {
            TowerMutator::CedarFirewall
        }
        fn pinball_mutator(self) -> PinballMutator {
            PinballMutator::CedarLock
        }
        fn runner_bg_fog(self) -> [f32; 3] {
            [0.1; 3]
        }
        fn runner_light(self) -> [f32; 3] {
            [1.0; 3]
        }
        fn runner_rail_color(self) -> [f32; 3] {
            [0.5; 3]
        }
        fn runner_train_color(self) -> [f32; 3] {
            [0.4; 3]
        }
        fn runner_courier_armor(self) -> [f32; 3] {
            [0.8; 3]
        }
        fn runner_courier_visor(self) -> [f32; 3] {
            [0.2, 0.9, 1.0]
        }
        fn runner_scarf_color(self) -> [f32; 3] {
            [1.0, 0.4, 0.2]
        }
        fn runner_puddle_strength(self) -> f32 {
            0.5
        }
        fn match3_grid_size(self) -> usize {
            8
        }
        fn match3_gem_palette(self, _: bool) -> [[f32; 3]; 6] {
            [[0.5; 3]; 6]
        }
        fn match3_board_color(self) -> [f32; 3] {
            [0.1; 3]
        }
        fn match3_seal_color(self) -> [f32; 3] {
            [0.8; 3]
        }
        fn match3_taint_color(self) -> [f32; 3] {
            [0.6; 3]
        }
        fn runner_caption_start(self) -> &'static str {
            "start"
        }
        fn match3_caption_start(self) -> &'static str {
            "start"
        }
        fn breaker_caption_start(self) -> &'static str {
            "start"
        }
        fn tower_caption_start(self) -> &'static str {
            "start"
        }
        fn pinball_caption_start(self) -> &'static str {
            "start"
        }
        fn runner_easter_egg_label(self) -> &'static str {
            "egg"
        }
    }

    #[test]
    fn multi_substep_tick_fires_edge_triggered_actions_only_once() {
        let mut eng = match FlagshipEngine::new(TestWorld, GAME_ID_METRO, 20_812, 960, 540, 0) {
            Ok(e) => e,
            Err(rc) => panic!("init failed: {rc}"),
        };
        eng.input_buf[0..4].copy_from_slice(&IN_LEFT.to_le_bytes());
        // 50 ms frame triggers 3 fixed-timestep sub-steps; IN_LEFT must only shift once.
        assert_eq!(eng.tick(50_000), RC_OK);
        let lane_shifts = eng
            .audio_events
            .iter()
            .filter(|&&c| c == AudioCue::LaneShift as u8)
            .count();
        assert_eq!(lane_shifts, 1);
    }
}
