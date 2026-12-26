//! Pure-Rust game and repo-specific `WorldPack` trait boundaries.

use crate::core::protocol::InputState;
use crate::core::scene::{HudSnapshot, SceneFrame};

/// Repo-owned mechanical mutator for the 3-lane Endless Runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerMutator {
    /// Sharbh `metro`: energized switch-track junctions with rail boost strips.
    SwitchTracks,
    /// Shulni `forge`: molten thermal updraft jump-chains and swinging crane ladles.
    FoundryThermal,
    /// Prangri `skyrail`: elevated shattering glass deck panels.
    ShatterSkyway,
}

/// Repo-owned mechanical mutator for the Match-3 board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match3Mutator {
    /// Sharbh `vault`: locked containment seals and spreading taint blockers.
    ContainmentTaint,
    /// Shulni `crucible`: shifting brass conveyor row and falling alloy ingots.
    ConveyorIngot,
    /// Prangri `prism`: chromatic mirror beam splitters across the 9x9 grid.
    MirrorBeams,
}

/// Repo-owned mechanical mutator for the 3D Brick-Breaker arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerMutator {
    /// Sharbh `breaker`: armored steel gates and capacitor bricks that split balls.
    SecurityGates,
    /// Shulni `anvil`: molten slag bricks that ignite piercing balls (4.5s).
    MoltenSlag,
    /// Prangri `shatter`: optical crystal prisms that split balls into twin rays.
    RefractSplit,
}

/// Repo-owned mechanical mutator for the 3D Tactical Tower Defense arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TowerMutator {
    /// Sharbh `bastion`: periodic EMP lockdown pulse along inner choke points.
    CedarFirewall,
    /// Shulni `citadel`: heated foundry path tiles deal burn DPS and slag bursts on kill.
    SlagMoat,
    /// Prangri `beacon`: Prism Spires chain refracted beams to adjacent enemies.
    RefractChain,
}

/// Repo-owned mechanical mutator for the 3D Tactical Pinball cabinet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinballMutator {
    /// Sharbh `pinball`: lighting 3 Vault Seals triggers 3-ball Cedar Lock Multiball.
    CedarLock,
    /// Shulni `piston`: center forge spinner triggers 6s Molten Overdrive (+45% bumper score).
    MagmaBoost,
    /// Prangri `ricochet`: center prism splits live ball into Chromatic Twin Balls (up to 3).
    ChromaticSplit,
}

/// Biome palette, geometry accents, mutators, and copy supplied per Trinity repository.
pub trait WorldPack: Copy {
    fn runner_title(self) -> &'static str;
    fn match3_title(self) -> &'static str;
    fn breaker_title(self) -> &'static str;
    fn tower_title(self) -> &'static str;
    fn pinball_title(self) -> &'static str;
    fn runner_mutator(self) -> RunnerMutator;
    fn match3_mutator(self) -> Match3Mutator;
    fn breaker_mutator(self) -> BreakerMutator;
    fn tower_mutator(self) -> TowerMutator;
    fn pinball_mutator(self) -> PinballMutator;
    fn runner_bg_fog(self) -> [f32; 3];
    fn runner_light(self) -> [f32; 3];
    fn runner_rail_color(self) -> [f32; 3];
    fn runner_train_color(self) -> [f32; 3];
    fn runner_courier_armor(self) -> [f32; 3];
    fn runner_courier_visor(self) -> [f32; 3];
    fn runner_scarf_color(self) -> [f32; 3];
    fn runner_puddle_strength(self) -> f32;
    fn match3_grid_size(self) -> usize;
    fn match3_gem_palette(self, cvd_safe: bool) -> [[f32; 3]; 6];
    fn match3_board_color(self) -> [f32; 3];
    fn match3_seal_color(self) -> [f32; 3];
    fn match3_taint_color(self) -> [f32; 3];
    fn runner_caption_start(self) -> &'static str;
    fn match3_caption_start(self) -> &'static str;
    fn breaker_caption_start(self) -> &'static str;
    fn tower_caption_start(self) -> &'static str;
    fn pinball_caption_start(self) -> &'static str;
    fn runner_easter_egg_label(self) -> &'static str;
}

/// Engine-neutral simulation contract implemented by Endless Runner and Match-3.
pub trait FlagshipGame {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>);
    fn build_scene(&self, frame: &mut SceneFrame);
    fn hud(&self) -> HudSnapshot;
    fn header_flags(&self) -> u32;
}
