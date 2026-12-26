//! Sharbh-specific `WorldPack` implementation (`metro` runner + `vault` Match-3).

use crate::core::sim::{
    BreakerMutator, Match3Mutator, PinballMutator, RunnerMutator, TowerMutator, WorldPack,
};

/// Clean-room Sharbh biome definitions for `metro` and `vault`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SharbhWorld;

impl WorldPack for SharbhWorld {
    fn runner_title(self) -> &'static str {
        "METRO RAIL"
    }

    fn match3_title(self) -> &'static str {
        "OBSIDIAN VAULT"
    }

    fn breaker_title(self) -> &'static str {
        "VAULT BREAKER"
    }

    fn tower_title(self) -> &'static str {
        "CYBER BASTION"
    }

    fn pinball_title(self) -> &'static str {
        "CYBER PINBALL"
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
        [0.04, 0.07, 0.13]
    }

    fn runner_light(self) -> [f32; 3] {
        [1.0, 0.94, 0.84]
    }

    fn runner_rail_color(self) -> [f32; 3] {
        [0.72, 0.78, 0.86]
    }

    fn runner_train_color(self) -> [f32; 3] {
        [0.24, 0.34, 0.48]
    }

    fn runner_courier_armor(self) -> [f32; 3] {
        [0.84, 0.88, 0.94]
    }

    fn runner_courier_visor(self) -> [f32; 3] {
        [0.18, 0.86, 1.0]
    }

    fn runner_scarf_color(self) -> [f32; 3] {
        [0.98, 0.42, 0.18]
    }

    fn runner_puddle_strength(self) -> f32 {
        0.78
    }

    fn match3_grid_size(self) -> usize {
        8
    }

    fn match3_gem_palette(self, cvd_safe: bool) -> [[f32; 3]; 6] {
        if cvd_safe {
            // High-luminance Okabe-Ito-inspired distinct palette (Machado delta_e_ok >= 0.12).
            [
                [0.98, 0.94, 0.96], // Pearl diamond
                [0.00, 0.45, 0.70], // Deep azure
                [0.95, 0.62, 0.00], // Amber gold
                [0.00, 0.64, 0.44], // Emerald teal
                [0.86, 0.54, 0.80], // Orchid rose
                [0.18, 0.22, 0.30], // Obsidian slate
            ]
        } else {
            [
                [0.96, 0.24, 0.30], // Ruby octa
                [0.16, 0.62, 0.98], // Sapphire hex
                [0.98, 0.78, 0.16], // Citrine diamond
                [0.16, 0.82, 0.50], // Emerald drop
                [0.74, 0.36, 0.96], // Amethyst cube
                [0.92, 0.95, 1.00], // Quartz star
            ]
        }
    }

    fn match3_board_color(self) -> [f32; 3] {
        [0.07, 0.09, 0.14]
    }

    fn match3_seal_color(self) -> [f32; 3] {
        [0.96, 0.80, 0.24]
    }

    fn match3_taint_color(self) -> [f32; 3] {
        [0.58, 0.14, 0.36]
    }

    fn runner_caption_start(self) -> &'static str {
        "Swipe or use Arrows/WASD. Space jumps, Down rolls, B deploys Hoverboard."
    }

    fn match3_caption_start(self) -> &'static str {
        "Drag or tap two adjacent gems. Clear seals and reach the vault target."
    }

    fn breaker_caption_start(self) -> &'static str {
        "Move mouse/touch or Arrows/AD. Space/click launches ball or fires lasers."
    }

    fn tower_caption_start(self) -> &'static str {
        "Move pointer or Arrows/WASD. Space/click builds or upgrades; B/1-4 picks tower."
    }

    fn pinball_caption_start(self) -> &'static str {
        "Space/Down launches plunger. Left/Right (A/D or Z//) flip; B nudges."
    }

    fn runner_easter_egg_label(self) -> &'static str {
        "SRX-09"
    }
}
