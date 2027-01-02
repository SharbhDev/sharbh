//! Multi-pass WebGL2 command buffer encoder batching draws by `MeshId`.

use crate::core::bomber::BomberGame;
use crate::core::bowl::BowlGame;
use crate::core::breaker::BreakerGame;
use crate::core::burst::BurstGame;
use crate::core::cross::CrossGame;
use crate::core::cycle::CycleGame;
use crate::core::dash::DashGame;
use crate::core::match3::Match3Game;
use crate::core::math::{Mat4, TICK_US};
use crate::core::mesh::{MeshData, build_all_meshes};
use crate::core::protocol::{
    CMD_FRAME_CAP, CMD_INIT_CAP, CmdOp, FLAGSHIP_ABI_VERSION, FLAGSHIP_MAGIC, FlagshipHeader,
    GAME_ID_BEAM, GAME_ID_BLITZ, GAME_ID_BOMBER, GAME_ID_BOWL, GAME_ID_BREAKER, GAME_ID_BURST,
    GAME_ID_CHEF, GAME_ID_CLIMB, GAME_ID_CROSS, GAME_ID_CYCLE, GAME_ID_DASH, GAME_ID_DEFEND,
    GAME_ID_DIG, GAME_ID_DISC, GAME_ID_DIVE, GAME_ID_DOME, GAME_ID_DRIFT, GAME_ID_FLIP,
    GAME_ID_FORT, GAME_ID_GOLF, GAME_ID_HELI, GAME_ID_HOCKEY, GAME_ID_HOP, GAME_ID_INVADE,
    GAME_ID_JOUST, GAME_ID_LANDER, GAME_ID_LIFT, GAME_ID_LOCK, GAME_ID_LODE, GAME_ID_MAZE,
    GAME_ID_METEOR, GAME_ID_METRO, GAME_ID_MISSILE, GAME_ID_PAIR, GAME_ID_PEG, GAME_ID_PINBALL,
    GAME_ID_PIPE, GAME_ID_POOL, GAME_ID_PUSH, GAME_ID_RAID, GAME_ID_RALLY, GAME_ID_ROLL,
    GAME_ID_ROVER, GAME_ID_SERVE, GAME_ID_SLICE, GAME_ID_SLIDE, GAME_ID_SORT, GAME_ID_STACK,
    GAME_ID_STAR, GAME_ID_SWEEP, GAME_ID_TANK, GAME_ID_TOWER, GAME_ID_VAULT, GAME_ID_VIAL,
    GAME_ID_VIPER, GAME_ID_VORTEX, HEADER_SIZE, InputState, MAX_AUDIO_EVENTS, MESH_COUNT, MeshId,
    OPT_CVD_SAFE, OPT_HIGH_CONTRAST, OPT_REDUCED_MOTION, OPT_RESTART, RC_INVALID_GAME, RC_OK,
    RC_OVERFLOW, push_f32, push_mat4, push_u32,
};

const ALL_INIT_OPT_FLAGS: u32 = OPT_CVD_SAFE | OPT_HIGH_CONTRAST | OPT_REDUCED_MOTION;
use crate::core::beam::BeamGame;
use crate::core::blitz::BlitzGame;
use crate::core::chef::ChefGame;
use crate::core::climb::ClimbGame;
use crate::core::defend::DefendGame;
use crate::core::dig::DigGame;
use crate::core::disc::DiscGame;
use crate::core::dive::DiveGame;
use crate::core::dome::DomeGame;
use crate::core::drift::DriftGame;
use crate::core::flip::FlipGame;
use crate::core::fort::FortGame;
use crate::core::golf::GolfGame;
use crate::core::heli::HeliGame;
use crate::core::hockey::HockeyGame;
use crate::core::hop::HopGame;
use crate::core::invade::InvadeGame;
use crate::core::joust::JoustGame;
use crate::core::lander::LanderGame;
use crate::core::lift::LiftGame;
use crate::core::lock::LockGame;
use crate::core::lode::LodeGame;
use crate::core::maze::MazeGame;
use crate::core::meteor::MeteorGame;
use crate::core::missile::MissileGame;
use crate::core::pair::PairGame;
use crate::core::peg::PegGame;
use crate::core::pinball::PinballGame;
use crate::core::pipe::PipeGame;
use crate::core::pool::PoolGame;
use crate::core::push::PushGame;
use crate::core::raid::RaidGame;
use crate::core::rally::RallyGame;
use crate::core::roll::RollGame;
use crate::core::rover::RoverGame;
use crate::core::runner::RunnerGame;
use crate::core::scene::{InstanceDraw, SceneFrame};
use crate::core::serve::ServeGame;
use crate::core::sim::{FlagshipGame, WorldPack};
use crate::core::slice::SliceGame;
use crate::core::slide::SlideGame;
use crate::core::sort::SortGame;
use crate::core::stack::StackGame;
use crate::core::star::StarGame;
use crate::core::sweep::SweepGame;
use crate::core::tank::TankGame;
use crate::core::tower::TowerGame;
use crate::core::vial::VialGame;
use crate::core::viper::ViperGame;
use crate::core::vortex::VortexGame;
use crate::core::webgl2::shaders::{
    FS_BAKE, FS_BLOOM, FS_COMPOSITE, FS_GEM, FS_PBR, FS_SHADOW, FS_SKY, FS_VFX, VS_FULL, VS_GEM,
    VS_PBR, VS_SHADOW, VS_VFX,
};

enum ActiveGame<W: WorldPack> {
    Runner(RunnerGame<W>),
    Match3(Match3Game<W>),
    Breaker(BreakerGame<W>),
    Tower(TowerGame<W>),
    Pinball(PinballGame<W>),
    Drift(Box<DriftGame<W>>),
    Star(Box<StarGame<W>>),
    Golf(Box<GolfGame<W>>),
    Pool(Box<PoolGame<W>>),
    Bowl(Box<BowlGame<W>>),
    Hockey(Box<HockeyGame<W>>),
    Stack(Box<StackGame<W>>),
    Maze(Box<MazeGame<W>>),
    Cycle(Box<CycleGame<W>>),
    Roll(Box<RollGame<W>>),
    Cross(Box<CrossGame<W>>),
    Tank(Box<TankGame<W>>),
    Hop(Box<HopGame<W>>),
    Invade(Box<InvadeGame<W>>),
    Bomber(Box<BomberGame<W>>),
    Meteor(Box<MeteorGame<W>>),
    Missile(Box<MissileGame<W>>),
    Lander(Box<LanderGame<W>>),
    Viper(Box<ViperGame<W>>),
    Vortex(Box<VortexGame<W>>),
    Dig(Box<DigGame<W>>),
    Defend(Box<DefendGame<W>>),
    Joust(Box<JoustGame<W>>),
    Climb(Box<ClimbGame<W>>),
    Blitz(Box<BlitzGame<W>>),
    Slice(Box<SliceGame<W>>),
    Burst(Box<BurstGame<W>>),
    Dash(Box<DashGame<W>>),
    Slide(Box<SlideGame<W>>),
    Vial(Box<VialGame<W>>),
    Raid(Box<RaidGame<W>>),
    Lode(Box<LodeGame<W>>),
    Rover(Box<RoverGame<W>>),
    Heli(Box<HeliGame<W>>),
    Lift(Box<LiftGame<W>>),
    Dive(Box<DiveGame<W>>),
    Dome(Box<DomeGame<W>>),
    Fort(Box<FortGame<W>>),
    Disc(Box<DiscGame<W>>),
    Chef(Box<ChefGame<W>>),
    Serve(Box<ServeGame<W>>),
    Rally(Box<RallyGame<W>>),
    Pipe(Box<PipeGame<W>>),
    Sweep(Box<SweepGame<W>>),
    Push(Box<PushGame<W>>),
    Flip(Box<FlipGame<W>>),
    Lock(Box<LockGame<W>>),
    Beam(Box<BeamGame<W>>),
    Sort(Box<SortGame<W>>),
    Peg(Box<PegGame<W>>),
    Pair(Box<PairGame<W>>),
}

macro_rules! dispatch_game {
    ($self:expr, |$g:ident| $body:expr) => {
        match $self {
            Self::Runner($g) => $body,
            Self::Match3($g) => $body,
            Self::Breaker($g) => $body,
            Self::Tower($g) => $body,
            Self::Pinball($g) => $body,
            Self::Drift($g) => $body,
            Self::Star($g) => $body,
            Self::Golf($g) => $body,
            Self::Pool($g) => $body,
            Self::Bowl($g) => $body,
            Self::Hockey($g) => $body,
            Self::Stack($g) => $body,
            Self::Maze($g) => $body,
            Self::Cycle($g) => $body,
            Self::Roll($g) => $body,
            Self::Cross($g) => $body,
            Self::Tank($g) => $body,
            Self::Hop($g) => $body,
            Self::Invade($g) => $body,
            Self::Bomber($g) => $body,
            Self::Meteor($g) => $body,
            Self::Missile($g) => $body,
            Self::Lander($g) => $body,
            Self::Viper($g) => $body,
            Self::Vortex($g) => $body,
            Self::Dig($g) => $body,
            Self::Defend($g) => $body,
            Self::Joust($g) => $body,
            Self::Climb($g) => $body,
            Self::Blitz($g) => $body,
            Self::Slice($g) => $body,
            Self::Burst($g) => $body,
            Self::Dash($g) => $body,
            Self::Slide($g) => $body,
            Self::Vial($g) => $body,
            Self::Raid($g) => $body,
            Self::Lode($g) => $body,
            Self::Rover($g) => $body,
            Self::Heli($g) => $body,
            Self::Lift($g) => $body,
            Self::Dive($g) => $body,
            Self::Dome($g) => $body,
            Self::Fort($g) => $body,
            Self::Disc($g) => $body,
            Self::Chef($g) => $body,
            Self::Serve($g) => $body,
            Self::Rally($g) => $body,
            Self::Pipe($g) => $body,
            Self::Sweep($g) => $body,
            Self::Push($g) => $body,
            Self::Flip($g) => $body,
            Self::Lock($g) => $body,
            Self::Beam($g) => $body,
            Self::Sort($g) => $body,
            Self::Peg($g) => $body,
            Self::Pair($g) => $body,
        }
    };
}

impl<W: WorldPack> FlagshipGame for ActiveGame<W> {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>) {
        dispatch_game!(self, |g| g.tick(dt_s, input, audio));
    }

    fn build_scene(&self, frame: &mut SceneFrame) {
        dispatch_game!(self, |g| g.build_scene(frame));
    }

    fn hud(&self) -> crate::core::scene::HudSnapshot {
        dispatch_game!(self, |g| g.hud())
    }

    fn header_flags(&self) -> u32 {
        dispatch_game!(self, |g| g.header_flags())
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
            GAME_ID_DRIFT => {
                ActiveGame::Drift(Box::new(DriftGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_STAR => {
                ActiveGame::Star(Box::new(StarGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_GOLF => {
                ActiveGame::Golf(Box::new(GolfGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_POOL => {
                ActiveGame::Pool(Box::new(PoolGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_BOWL => {
                ActiveGame::Bowl(Box::new(BowlGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_HOCKEY => {
                ActiveGame::Hockey(Box::new(HockeyGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_STACK => {
                ActiveGame::Stack(Box::new(StackGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_MAZE => {
                ActiveGame::Maze(Box::new(MazeGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_CYCLE => {
                ActiveGame::Cycle(Box::new(CycleGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_ROLL => {
                ActiveGame::Roll(Box::new(RollGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_CROSS => {
                ActiveGame::Cross(Box::new(CrossGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_TANK => {
                ActiveGame::Tank(Box::new(TankGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_HOP => ActiveGame::Hop(Box::new(HopGame::new(world, utc_day, 0, safe_flags))),
            GAME_ID_INVADE => {
                ActiveGame::Invade(Box::new(InvadeGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_BOMBER => {
                ActiveGame::Bomber(Box::new(BomberGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_METEOR => {
                ActiveGame::Meteor(Box::new(MeteorGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_MISSILE => {
                ActiveGame::Missile(Box::new(MissileGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_LANDER => {
                ActiveGame::Lander(Box::new(LanderGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_VIPER => {
                ActiveGame::Viper(Box::new(ViperGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_VORTEX => {
                ActiveGame::Vortex(Box::new(VortexGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_DIG => ActiveGame::Dig(Box::new(DigGame::new(world, utc_day, 0, safe_flags))),
            GAME_ID_DEFEND => {
                ActiveGame::Defend(Box::new(DefendGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_JOUST => {
                ActiveGame::Joust(Box::new(JoustGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_CLIMB => {
                ActiveGame::Climb(Box::new(ClimbGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_BLITZ => {
                ActiveGame::Blitz(Box::new(BlitzGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_SLICE => {
                ActiveGame::Slice(Box::new(SliceGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_BURST => {
                ActiveGame::Burst(Box::new(BurstGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_DASH => {
                ActiveGame::Dash(Box::new(DashGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_SLIDE => {
                ActiveGame::Slide(Box::new(SlideGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_VIAL => {
                ActiveGame::Vial(Box::new(VialGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_RAID => {
                ActiveGame::Raid(Box::new(RaidGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_LODE => {
                ActiveGame::Lode(Box::new(LodeGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_ROVER => {
                ActiveGame::Rover(Box::new(RoverGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_HELI => {
                ActiveGame::Heli(Box::new(HeliGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_LIFT => {
                ActiveGame::Lift(Box::new(LiftGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_DIVE => {
                ActiveGame::Dive(Box::new(DiveGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_DOME => {
                ActiveGame::Dome(Box::new(DomeGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_FORT => {
                ActiveGame::Fort(Box::new(FortGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_DISC => {
                ActiveGame::Disc(Box::new(DiscGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_CHEF => {
                ActiveGame::Chef(Box::new(ChefGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_SERVE => {
                ActiveGame::Serve(Box::new(ServeGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_RALLY => {
                ActiveGame::Rally(Box::new(RallyGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_PIPE => {
                ActiveGame::Pipe(Box::new(PipeGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_SWEEP => {
                ActiveGame::Sweep(Box::new(SweepGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_PUSH => {
                ActiveGame::Push(Box::new(PushGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_FLIP => {
                ActiveGame::Flip(Box::new(FlipGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_LOCK => {
                ActiveGame::Lock(Box::new(LockGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_BEAM => {
                ActiveGame::Beam(Box::new(BeamGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_SORT => {
                ActiveGame::Sort(Box::new(SortGame::new(world, utc_day, 0, safe_flags)))
            }
            GAME_ID_PEG => ActiveGame::Peg(Box::new(PegGame::new(world, utc_day, 0, safe_flags))),
            GAME_ID_PAIR => {
                ActiveGame::Pair(Box::new(PairGame::new(world, utc_day, 0, safe_flags)))
            }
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
        // Clear one-shot actions and restart bit in the mailbox so consecutive
        // tick() calls without a fresh host write cannot replay stale inputs.
        self.input_buf[0..4].fill(0);
        let remaining_opts = u32::from_le_bytes([
            self.input_buf[4],
            self.input_buf[5],
            self.input_buf[6],
            self.input_buf[7],
        ]) & !OPT_RESTART;
        self.input_buf[4..8].copy_from_slice(&remaining_opts.to_le_bytes());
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
            FS_SKY,
            VS_VFX,
            FS_VFX,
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
        let inv_vp = vp.inverse();

        let mut buckets: [Vec<[f32; 24]>; MESH_COUNT] = core::array::from_fn(|_| Vec::new());
        for inst in &self.frame.instances {
            buckets[inst.mesh as usize].push(inst.pack_96());
        }

        // Pass 1: Shadow Depth Map.
        self.cmd_buf.push(CmdOp::BeginShadow as u8);
        push_mat4(&mut self.cmd_buf, &self.frame.light_vp.0);
        for (mid, batch) in buckets.iter().enumerate() {
            if batch.is_empty() || mid == MeshId::Slab as usize {
                continue;
            }
            self.push_instanced_96(CmdOp::DrawInstanced, mid as u8, batch);
            draws += 1;
        }

        // Pass 2a + 2b: Sky Dome + Instanced Forward Cook-Torrance GGX PBR.
        self.cmd_buf.push(CmdOp::BeginPbr as u8);
        push_mat4(&mut self.cmd_buf, &vp.0);
        push_mat4(&mut self.cmd_buf, &inv_vp.0);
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
        push_f32(&mut self.cmd_buf, self.frame.time_s);
        push_f32(&mut self.cmd_buf, self.frame.sky_mode);
        for p in &self.frame.point_lights {
            for &v in p {
                push_f32(&mut self.cmd_buf, v);
            }
        }
        for p in &self.frame.point_colors {
            for &v in p {
                push_f32(&mut self.cmd_buf, v);
            }
        }
        let slab_id = MeshId::Slab as usize;
        if let Some(fy) = self.frame.mirror_floor_y
            && !buckets[slab_id].is_empty()
        {
            let refl = Mat4::translation(0.0, 2.0 * fy, 0.0).mul(Mat4::scale(1.0, -1.0, 1.0));
            let mut mirror_buckets: [Vec<[f32; 24]>; MESH_COUNT] =
                core::array::from_fn(|_| Vec::new());
            for inst in &self.frame.instances {
                if inst.mesh == MeshId::Slab || inst.mat[3] > 9.5 {
                    continue;
                }
                let mut packed = inst.pack_96();
                let m = refl.mul(Mat4(inst.model)).0;
                packed[0..16].copy_from_slice(&m);
                packed[16] *= 0.85;
                packed[17] *= 0.85;
                packed[18] *= 0.85;
                packed[19] *= 0.80;
                mirror_buckets[inst.mesh as usize].push(packed);
            }
            self.cmd_buf.push(CmdOp::SetBlend as u8);
            self.cmd_buf.push(2u8);
            self.push_instanced_96(CmdOp::DrawInstanced, slab_id as u8, &buckets[slab_id]);
            draws += 1;
            self.cmd_buf.push(CmdOp::SetBlend as u8);
            self.cmd_buf.push(3u8);
            for (mid, batch) in mirror_buckets.iter().enumerate() {
                if batch.is_empty() || draws >= 34 {
                    continue;
                }
                self.push_instanced_96(CmdOp::DrawInstanced, mid as u8, batch);
                draws += 1;
            }
            self.cmd_buf.push(CmdOp::SetBlend as u8);
            self.cmd_buf.push(1u8);
            self.push_instanced_96(CmdOp::DrawInstanced, slab_id as u8, &buckets[slab_id]);
            draws += 1;
            self.cmd_buf.push(CmdOp::SetBlend as u8);
            self.cmd_buf.push(0u8);
            for (mid, batch) in buckets.iter().enumerate() {
                if batch.is_empty() || mid == slab_id {
                    continue;
                }
                self.push_instanced_96(CmdOp::DrawInstanced, mid as u8, batch);
                draws += 1;
            }
        } else {
            for (mid, batch) in buckets.iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                self.push_instanced_96(CmdOp::DrawInstanced, mid as u8, batch);
                draws += 1;
            }
        }

        // Pass 3: Refractive Gems & Optical Canopies.
        if !self.frame.refractive.is_empty() {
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
            for c in self.frame.light_color {
                push_f32(&mut self.cmd_buf, c);
            }
            push_f32(&mut self.cmd_buf, self.frame.time_s);
            for (mid, batch) in gem_buckets.iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                self.push_instanced_80(CmdOp::DrawRefract, mid as u8, batch);
                draws += 1;
            }
        }

        // Pass 2c: Additive Volumetric VFX (sparks, streaks, shockwaves, plumes).
        if !self.frame.particles.is_empty() {
            let mut vfx_buckets: [Vec<[f32; 20]>; MESH_COUNT] =
                core::array::from_fn(|_| Vec::new());
            for pt in &self.frame.particles {
                let vlen = pt.vel.len();
                let model = if pt.mesh == MeshId::Ring {
                    Mat4::trs(pt.pos.to_array(), [pt.scale, pt.scale * 0.28, pt.scale])
                } else if vlen.is_finite() && vlen > 0.05 {
                    let stretch = (pt.scale * (1.5 + vlen * 0.22)).min(pt.scale * 6.5);
                    Mat4::look_dir(pt.pos, pt.vel, [pt.scale * 0.55, stretch, pt.scale * 0.55])
                } else {
                    Mat4::trs(pt.pos.to_array(), [pt.scale; 3])
                };
                let draw = InstanceDraw::new(pt.mesh, model, pt.rgb, pt.emissive);
                let m = draw.model;
                let c = draw.color;
                vfx_buckets[pt.mesh as usize].push([
                    m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[10], m[11],
                    m[12], m[13], m[14], m[15], c[0], c[1], c[2], c[3],
                ]);
            }
            self.cmd_buf.push(CmdOp::BeginVfx as u8);
            push_mat4(&mut self.cmd_buf, &vp.0);
            for c in self.frame.camera.eye.to_array() {
                push_f32(&mut self.cmd_buf, c);
            }
            for (mid, batch) in vfx_buckets.iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                self.push_instanced_80(CmdOp::DrawVfx, mid as u8, batch);
                draws += 1;
            }
        }

        // Pass 4: Dual-Kawase Bloom + ACES + Chromatic Aberration + Vignette + IGN Dither.
        let chroma = if self.frame.post_fx.reduced_motion {
            0.0
        } else {
            self.frame.post_fx.chroma_aberration.clamp(0.0, 1.0)
        };
        self.cmd_buf.push(CmdOp::EndComposite as u8);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.bloom_threshold);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.bloom_strength);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.exposure);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.vignette);
        push_f32(&mut self.cmd_buf, self.frame.post_fx.flash_intensity);
        push_f32(&mut self.cmd_buf, chroma);
        draws
    }

    fn push_instanced_80(&mut self, op: CmdOp, mesh_id: u8, batch: &[[f32; 20]]) {
        self.cmd_buf.push(op as u8);
        self.cmd_buf.push(mesh_id);
        push_u32(&mut self.cmd_buf, batch.len() as u32);
        for row in batch {
            for &v in row {
                push_f32(&mut self.cmd_buf, v);
            }
        }
    }

    fn push_instanced_96(&mut self, op: CmdOp, mesh_id: u8, batch: &[[f32; 24]]) {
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
pub(crate) mod tests {
    use super::*;
    use crate::core::protocol::{AudioCue, IN_LEFT};
    use crate::core::sim::{
        BeamMutator, BlitzMutator, BomberMutator, BowlMutator, BreakerMutator, BurstMutator,
        ChefMutator, ClimbMutator, CrossMutator, CycleMutator, DashMutator, DefendMutator,
        DigMutator, DiscMutator, DiveMutator, DomeMutator, DriftMutator, FlipMutator, FortMutator,
        GolfMutator, HeliMutator, HockeyMutator, HopMutator, InvadeMutator, JoustMutator,
        LanderMutator, LiftMutator, LockMutator, LodeMutator, Match3Mutator, MazeMutator,
        MeteorMutator, MissileMutator, PairMutator, PegMutator, PinballMutator, PipeMutator,
        PoolMutator, PushMutator, RaidMutator, RallyMutator, RollMutator, RoverMutator,
        RunnerMutator, ServeMutator, SliceMutator, SlideMutator, SortMutator, StackMutator,
        StarMutator, SweepMutator, TankMutator, TowerMutator, VialMutator, ViperMutator,
        VortexMutator, WorldPack,
    };

    #[derive(Clone, Copy)]
    pub(crate) struct TestWorld;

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
        fn drift_title(self) -> &'static str {
            "TEST"
        }
        fn star_title(self) -> &'static str {
            "TEST"
        }
        fn golf_title(self) -> &'static str {
            "TEST"
        }
        fn pool_title(self) -> &'static str {
            "TEST"
        }
        fn bowl_title(self) -> &'static str {
            "TEST"
        }
        fn hockey_title(self) -> &'static str {
            "TEST"
        }
        fn stack_title(self) -> &'static str {
            "TEST"
        }
        fn maze_title(self) -> &'static str {
            "TEST"
        }
        fn cycle_title(self) -> &'static str {
            "TEST"
        }
        fn roll_title(self) -> &'static str {
            "TEST"
        }
        fn cross_title(self) -> &'static str {
            "TEST"
        }
        fn tank_title(self) -> &'static str {
            "TEST"
        }
        fn hop_title(self) -> &'static str {
            "TEST"
        }
        fn invade_title(self) -> &'static str {
            "TEST"
        }
        fn bomber_title(self) -> &'static str {
            "TEST"
        }
        fn meteor_title(self) -> &'static str {
            "TEST"
        }
        fn missile_title(self) -> &'static str {
            "TEST"
        }
        fn lander_title(self) -> &'static str {
            "TEST"
        }
        fn viper_title(self) -> &'static str {
            "TEST"
        }
        fn vortex_title(self) -> &'static str {
            "TEST"
        }
        fn dig_title(self) -> &'static str {
            "TEST"
        }
        fn defend_title(self) -> &'static str {
            "TEST"
        }
        fn joust_title(self) -> &'static str {
            "TEST"
        }
        fn climb_title(self) -> &'static str {
            "TEST"
        }
        fn blitz_title(self) -> &'static str {
            "TEST"
        }
        fn slice_title(self) -> &'static str {
            "TEST"
        }
        fn burst_title(self) -> &'static str {
            "TEST"
        }
        fn dash_title(self) -> &'static str {
            "TEST"
        }
        fn slide_title(self) -> &'static str {
            "TEST"
        }
        fn vial_title(self) -> &'static str {
            "TEST"
        }
        fn raid_title(self) -> &'static str {
            "TEST"
        }
        fn lode_title(self) -> &'static str {
            "TEST"
        }
        fn rover_title(self) -> &'static str {
            "TEST"
        }
        fn heli_title(self) -> &'static str {
            "TEST"
        }
        fn lift_title(self) -> &'static str {
            "TEST"
        }
        fn dive_title(self) -> &'static str {
            "TEST"
        }
        fn dome_title(self) -> &'static str {
            "TEST"
        }
        fn fort_title(self) -> &'static str {
            "TEST"
        }
        fn disc_title(self) -> &'static str {
            "TEST"
        }
        fn chef_title(self) -> &'static str {
            "TEST"
        }
        fn serve_title(self) -> &'static str {
            "TEST"
        }
        fn rally_title(self) -> &'static str {
            "TEST"
        }
        fn pipe_title(self) -> &'static str {
            "TEST"
        }
        fn sweep_title(self) -> &'static str {
            "TEST"
        }
        fn push_title(self) -> &'static str {
            "TEST"
        }
        fn flip_title(self) -> &'static str {
            "TEST"
        }
        fn lock_title(self) -> &'static str {
            "TEST"
        }
        fn beam_title(self) -> &'static str {
            "TEST"
        }
        fn sort_title(self) -> &'static str {
            "TEST"
        }
        fn peg_title(self) -> &'static str {
            "TEST"
        }
        fn pair_title(self) -> &'static str {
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
        fn drift_mutator(self) -> DriftMutator {
            DriftMutator::SlipstreamGate
        }
        fn star_mutator(self) -> StarMutator {
            StarMutator::AegisOverload
        }
        fn golf_mutator(self) -> GolfMutator {
            GolfMutator::GravWell
        }
        fn pool_mutator(self) -> PoolMutator {
            PoolMutator::LaserSight
        }
        fn bowl_mutator(self) -> BowlMutator {
            BowlMutator::LaserPin
        }
        fn hockey_mutator(self) -> HockeyMutator {
            HockeyMutator::LaserDash
        }
        fn stack_mutator(self) -> StackMutator {
            StackMutator::LockClear
        }
        fn maze_mutator(self) -> MazeMutator {
            MazeMutator::CedarPulse
        }
        fn cycle_mutator(self) -> CycleMutator {
            CycleMutator::CedarJump
        }
        fn roll_mutator(self) -> RollMutator {
            RollMutator::CedarMagnet
        }
        fn cross_mutator(self) -> CrossMutator {
            CrossMutator::CedarFreeze
        }
        fn tank_mutator(self) -> TankMutator {
            TankMutator::CedarShield
        }
        fn hop_mutator(self) -> HopMutator {
            HopMutator::CedarFreeze
        }
        fn invade_mutator(self) -> InvadeMutator {
            InvadeMutator::CedarAegis
        }
        fn bomber_mutator(self) -> BomberMutator {
            BomberMutator::CedarBlast
        }
        fn meteor_mutator(self) -> MeteorMutator {
            MeteorMutator::CedarPulse
        }
        fn missile_mutator(self) -> MissileMutator {
            MissileMutator::CedarDome
        }
        fn lander_mutator(self) -> LanderMutator {
            LanderMutator::CedarHover
        }
        fn viper_mutator(self) -> ViperMutator {
            ViperMutator::CedarSweep
        }
        fn vortex_mutator(self) -> VortexMutator {
            VortexMutator::CedarZapper
        }
        fn dig_mutator(self) -> DigMutator {
            DigMutator::CedarSeismic
        }
        fn defend_mutator(self) -> DefendMutator {
            DefendMutator::CedarSmart
        }
        fn joust_mutator(self) -> JoustMutator {
            JoustMutator::CedarLance
        }
        fn climb_mutator(self) -> ClimbMutator {
            ClimbMutator::CedarHammer
        }
        fn blitz_mutator(self) -> BlitzMutator {
            BlitzMutator::CedarNova
        }
        fn slice_mutator(self) -> SliceMutator {
            SliceMutator::CedarFreeze
        }
        fn burst_mutator(self) -> BurstMutator {
            BurstMutator::CedarPrism
        }
        fn dash_mutator(self) -> DashMutator {
            DashMutator::CedarAnchor
        }
        fn slide_mutator(self) -> SlideMutator {
            SlideMutator::CedarQuake
        }
        fn vial_mutator(self) -> VialMutator {
            VialMutator::CedarSanitize
        }
        fn raid_mutator(self) -> RaidMutator {
            RaidMutator::CedarRefuel
        }
        fn lode_mutator(self) -> LodeMutator {
            LodeMutator::CedarLock
        }
        fn rover_mutator(self) -> RoverMutator {
            RoverMutator::CedarShield
        }
        fn heli_mutator(self) -> HeliMutator {
            HeliMutator::CedarFlare
        }
        fn lift_mutator(self) -> LiftMutator {
            LiftMutator::CedarBlackout
        }
        fn dive_mutator(self) -> DiveMutator {
            DiveMutator::CedarSonar
        }
        fn dome_mutator(self) -> DomeMutator {
            DomeMutator::CedarLance
        }
        fn fort_mutator(self) -> FortMutator {
            FortMutator::CedarPhase
        }
        fn disc_mutator(self) -> DiscMutator {
            DiscMutator::CedarRicochet
        }
        fn chef_mutator(self) -> ChefMutator {
            ChefMutator::CedarPepper
        }
        fn serve_mutator(self) -> ServeMutator {
            ServeMutator::CedarTap
        }
        fn rally_mutator(self) -> RallyMutator {
            RallyMutator::CedarSmoke
        }
        fn pipe_mutator(self) -> PipeMutator {
            PipeMutator::CedarFreeze
        }
        fn sweep_mutator(self) -> SweepMutator {
            SweepMutator::CedarProbe
        }
        fn push_mutator(self) -> PushMutator {
            PushMutator::CedarMagnet
        }
        fn flip_mutator(self) -> FlipMutator {
            FlipMutator::CedarLock
        }
        fn lock_mutator(self) -> LockMutator {
            LockMutator::CedarPin
        }
        fn beam_mutator(self) -> BeamMutator {
            BeamMutator::CedarAlign
        }
        fn sort_mutator(self) -> SortMutator {
            SortMutator::CedarLift
        }
        fn peg_mutator(self) -> PegMutator {
            PegMutator::CedarJump
        }
        fn pair_mutator(self) -> PairMutator {
            PairMutator::CedarScan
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
        fn drift_caption_start(self) -> &'static str {
            "start"
        }
        fn star_caption_start(self) -> &'static str {
            "start"
        }
        fn golf_caption_start(self) -> &'static str {
            "start"
        }
        fn pool_caption_start(self) -> &'static str {
            "start"
        }
        fn bowl_caption_start(self) -> &'static str {
            "start"
        }
        fn hockey_caption_start(self) -> &'static str {
            "start"
        }
        fn stack_caption_start(self) -> &'static str {
            "start"
        }
        fn maze_caption_start(self) -> &'static str {
            "start"
        }
        fn cycle_caption_start(self) -> &'static str {
            "start"
        }
        fn roll_caption_start(self) -> &'static str {
            "start"
        }
        fn cross_caption_start(self) -> &'static str {
            "start"
        }
        fn tank_caption_start(self) -> &'static str {
            "start"
        }
        fn hop_caption_start(self) -> &'static str {
            "start"
        }
        fn invade_caption_start(self) -> &'static str {
            "start"
        }
        fn bomber_caption_start(self) -> &'static str {
            "start"
        }
        fn meteor_caption_start(self) -> &'static str {
            "start"
        }
        fn missile_caption_start(self) -> &'static str {
            "start"
        }
        fn lander_caption_start(self) -> &'static str {
            "start"
        }
        fn viper_caption_start(self) -> &'static str {
            "start"
        }
        fn vortex_caption_start(self) -> &'static str {
            "start"
        }
        fn dig_caption_start(self) -> &'static str {
            "start"
        }
        fn defend_caption_start(self) -> &'static str {
            "start"
        }
        fn joust_caption_start(self) -> &'static str {
            "start"
        }
        fn climb_caption_start(self) -> &'static str {
            "start"
        }
        fn blitz_caption_start(self) -> &'static str {
            "start"
        }
        fn slice_caption_start(self) -> &'static str {
            "start"
        }
        fn burst_caption_start(self) -> &'static str {
            "start"
        }
        fn dash_caption_start(self) -> &'static str {
            "start"
        }
        fn slide_caption_start(self) -> &'static str {
            "start"
        }
        fn vial_caption_start(self) -> &'static str {
            "start"
        }
        fn raid_caption_start(self) -> &'static str {
            "start"
        }
        fn lode_caption_start(self) -> &'static str {
            "start"
        }
        fn rover_caption_start(self) -> &'static str {
            "start"
        }
        fn heli_caption_start(self) -> &'static str {
            "start"
        }
        fn lift_caption_start(self) -> &'static str {
            "start"
        }
        fn dive_caption_start(self) -> &'static str {
            "start"
        }
        fn dome_caption_start(self) -> &'static str {
            "start"
        }
        fn fort_caption_start(self) -> &'static str {
            "start"
        }
        fn disc_caption_start(self) -> &'static str {
            "start"
        }
        fn chef_caption_start(self) -> &'static str {
            "start"
        }
        fn serve_caption_start(self) -> &'static str {
            "start"
        }
        fn rally_caption_start(self) -> &'static str {
            "start"
        }
        fn pipe_caption_start(self) -> &'static str {
            "start"
        }
        fn sweep_caption_start(self) -> &'static str {
            "start"
        }
        fn push_caption_start(self) -> &'static str {
            "start"
        }
        fn flip_caption_start(self) -> &'static str {
            "start"
        }
        fn lock_caption_start(self) -> &'static str {
            "start"
        }
        fn beam_caption_start(self) -> &'static str {
            "start"
        }
        fn sort_caption_start(self) -> &'static str {
            "start"
        }
        fn peg_caption_start(self) -> &'static str {
            "start"
        }
        fn pair_caption_start(self) -> &'static str {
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

    #[test]
    fn tick_clears_one_shot_actions_and_restart_from_input_buf() {
        let mut eng = match FlagshipEngine::new(TestWorld, GAME_ID_METRO, 20_812, 960, 540, 0) {
            Ok(e) => e,
            Err(rc) => panic!("init failed: {rc}"),
        };
        eng.input_buf[0..4].copy_from_slice(&IN_LEFT.to_le_bytes());
        eng.input_buf[4..8].copy_from_slice(&(OPT_CVD_SAFE | OPT_RESTART).to_le_bytes());
        assert_eq!(eng.tick(16_667), RC_OK);
        assert_eq!(&eng.input_buf[0..4], &[0u8; 4]);
        assert_eq!(&eng.input_buf[4..8], &OPT_CVD_SAFE.to_le_bytes());

        eng.audio_events.clear();
        assert_eq!(eng.tick(16_667), RC_OK);
        let replayed_shifts = eng
            .audio_events
            .iter()
            .filter(|&&c| c == AudioCue::LaneShift as u8)
            .count();
        assert_eq!(replayed_shifts, 0);
    }

    #[test]
    fn render_emits_begin_refract_when_refractive_present_even_if_not_match3() {
        let mut eng = match FlagshipEngine::new(
            TestWorld,
            crate::core::protocol::GAME_ID_ROLL,
            20_812,
            960,
            540,
            0,
        ) {
            Ok(e) => e,
            Err(rc) => panic!("init failed: {rc}"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(!eng.frame.post_fx.is_match3);
        assert!(!eng.frame.refractive.is_empty());
        assert!(eng.cmd_buf.contains(&(CmdOp::BeginRefract as u8)));
    }
}
