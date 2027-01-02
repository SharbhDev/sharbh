//! Sharbh-specific `WorldPack` implementation (`metro` runner + `vault` Match-3).

use crate::core::sim::{
    BeamMutator, BlitzMutator, BomberMutator, BowlMutator, BreakerMutator, BurstMutator,
    ChefMutator, ClimbMutator, CrossMutator, CycleMutator, DashMutator, DefendMutator, DigMutator,
    DiscMutator, DiveMutator, DomeMutator, DriftMutator, FlipMutator, FortMutator, GolfMutator,
    HeliMutator, HockeyMutator, HopMutator, InvadeMutator, JoustMutator, LanderMutator,
    LiftMutator, LockMutator, LodeMutator, Match3Mutator, MazeMutator, MeteorMutator,
    MissileMutator, PairMutator, PegMutator, PinballMutator, PipeMutator, PoolMutator, PushMutator,
    RaidMutator, RallyMutator, RollMutator, RoverMutator, RunnerMutator, ServeMutator,
    SliceMutator, SlideMutator, SortMutator, StackMutator, StarMutator, SweepMutator, TankMutator,
    TowerMutator, VialMutator, ViperMutator, VortexMutator, WorldPack,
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

    fn drift_title(self) -> &'static str {
        "CYBER DRIFT"
    }

    fn star_title(self) -> &'static str {
        "CYBER VANGUARD"
    }

    fn golf_title(self) -> &'static str {
        "CYBER GREEN"
    }

    fn pool_title(self) -> &'static str {
        "CYBER CUE"
    }

    fn bowl_title(self) -> &'static str {
        "CYBER BOWL"
    }

    fn hockey_title(self) -> &'static str {
        "CYBER RINK"
    }

    fn stack_title(self) -> &'static str {
        "CYBER STACK"
    }

    fn maze_title(self) -> &'static str {
        "CYBER MAZE"
    }

    fn cycle_title(self) -> &'static str {
        "CYBER CYCLE"
    }

    fn roll_title(self) -> &'static str {
        "CYBER ROLL"
    }

    fn cross_title(self) -> &'static str {
        "CYBER CROSS"
    }

    fn tank_title(self) -> &'static str {
        "CYBER TANK"
    }

    fn hop_title(self) -> &'static str {
        "CYBER HOP"
    }

    fn invade_title(self) -> &'static str {
        "CYBER INVADE"
    }

    fn bomber_title(self) -> &'static str {
        "CYBER BOMBER"
    }

    fn meteor_title(self) -> &'static str {
        "CYBER METEOR"
    }

    fn missile_title(self) -> &'static str {
        "CYBER MISSILE"
    }

    fn lander_title(self) -> &'static str {
        "CYBER LANDER"
    }

    fn viper_title(self) -> &'static str {
        "CYBER VIPER"
    }

    fn vortex_title(self) -> &'static str {
        "CYBER VORTEX"
    }

    fn dig_title(self) -> &'static str {
        "CYBER DIG"
    }

    fn defend_title(self) -> &'static str {
        "CYBER DEFEND"
    }

    fn joust_title(self) -> &'static str {
        "CYBER JOUST"
    }

    fn climb_title(self) -> &'static str {
        "CYBER CLIMB"
    }

    fn blitz_title(self) -> &'static str {
        "CYBER BLITZ"
    }

    fn slice_title(self) -> &'static str {
        "CYBER SLICE"
    }

    fn burst_title(self) -> &'static str {
        "CYBER BURST"
    }

    fn dash_title(self) -> &'static str {
        "CYBER DASH"
    }

    fn slide_title(self) -> &'static str {
        "CYBER SLIDE"
    }

    fn vial_title(self) -> &'static str {
        "CYBER VIAL"
    }

    fn raid_title(self) -> &'static str {
        "CYBER RAID"
    }

    fn lode_title(self) -> &'static str {
        "CYBER LODE"
    }

    fn rover_title(self) -> &'static str {
        "CYBER ROVER"
    }

    fn heli_title(self) -> &'static str {
        "CYBER HELI"
    }

    fn lift_title(self) -> &'static str {
        "CYBER LIFT"
    }

    fn dive_title(self) -> &'static str {
        "CYBER DIVE"
    }

    fn dome_title(self) -> &'static str {
        "CYBER DOME"
    }

    fn fort_title(self) -> &'static str {
        "CYBER FORT"
    }

    fn disc_title(self) -> &'static str {
        "CYBER DISC"
    }

    fn chef_title(self) -> &'static str {
        "CYBER CHEF"
    }

    fn serve_title(self) -> &'static str {
        "CYBER SERVE"
    }

    fn rally_title(self) -> &'static str {
        "CYBER RALLY"
    }

    fn pipe_title(self) -> &'static str {
        "CYBER PIPE"
    }

    fn sweep_title(self) -> &'static str {
        "CYBER SWEEP"
    }

    fn push_title(self) -> &'static str {
        "CYBER PUSH"
    }

    fn flip_title(self) -> &'static str {
        "CYBER FLIP"
    }

    fn lock_title(self) -> &'static str {
        "CYBER LOCK"
    }

    fn beam_title(self) -> &'static str {
        "CYBER BEAM"
    }

    fn sort_title(self) -> &'static str {
        "CYBER SORT"
    }

    fn peg_title(self) -> &'static str {
        "CYBER PEG"
    }

    fn pair_title(self) -> &'static str {
        "CYBER PAIR"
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
        [0.015, 0.024, 0.046]
    }

    fn runner_light(self) -> [f32; 3] {
        [0.78, 0.90, 1.0]
    }

    fn runner_rail_color(self) -> [f32; 3] {
        [0.16, 0.22, 0.32]
    }

    fn runner_train_color(self) -> [f32; 3] {
        [0.035, 0.048, 0.075]
    }

    fn runner_courier_armor(self) -> [f32; 3] {
        [0.045, 0.055, 0.080]
    }

    fn runner_courier_visor(self) -> [f32; 3] {
        [0.18, 0.86, 1.0]
    }

    fn runner_scarf_color(self) -> [f32; 3] {
        [0.86, 0.51, 0.04]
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
        [0.13, 0.06, 0.09]
    }

    fn match3_seal_color(self) -> [f32; 3] {
        [0.92, 0.70, 0.03]
    }

    fn match3_taint_color(self) -> [f32; 3] {
        [0.88, 0.11, 0.28]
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

    fn drift_caption_start(self) -> &'static str {
        "Up/W accelerates, Left/Right steer, Space drifts, B fires Nitro."
    }

    fn star_caption_start(self) -> &'static str {
        "Arrows/WASD fly, Space fires twin lasers, B triggers Nova Roll."
    }

    fn golf_caption_start(self) -> &'static str {
        "Arrows/pointer aim, Up/Down adjust power, Space/click putts, B toggles Precision Grip."
    }

    fn pool_caption_start(self) -> &'static str {
        "Arrows/pointer aim, Up/Down power, Space/click shoots, B toggles Laser Sight."
    }

    fn bowl_caption_start(self) -> &'static str {
        "Arrows/pointer aim and spin, Up/Down power, Space/click bowls, B toggles Laser Pin."
    }

    fn hockey_caption_start(self) -> &'static str {
        "Mouse or WASD/Arrows steer mallet, Space/click Laser Dash, B toggles guide. First to 7."
    }

    fn stack_caption_start(self) -> &'static str {
        "A/D shift, W/Up rotate, S/Down soft drop, Space hard drop, B Cedar Lock purge. 40 lines."
    }

    fn maze_caption_start(self) -> &'static str {
        "WASD/Arrows move, collect Power Cores to stun Sentinels, B Cedar Pulse. Clear the maze."
    }

    fn cycle_caption_start(self) -> &'static str {
        "A/D or Left/Right steer 90 deg, W/Up turbo, Space/B Cedar Jump over light-ribbons."
    }

    fn roll_caption_start(self) -> &'static str {
        "WASD/Arrows tilt marble, Space/B activates Cedar Magnet rail-guard. Reach the vortex."
    }

    fn cross_caption_start(self) -> &'static str {
        "WASD/Arrows hop lanes, Space/B triggers Cedar Freeze to halt traffic. Reach sanctuary."
    }

    fn tank_caption_start(self) -> &'static str {
        "Arrows/WASD drive and steer, Space/click fires ricochet shell, B raises Cedar Shield."
    }

    fn hop_caption_start(self) -> &'static str {
        "WASD/Arrows hop diagonals across the pyramid, Space/B triggers Cedar Freeze."
    }

    fn invade_caption_start(self) -> &'static str {
        "Arrows/AD strafe, Space/click fires plasma, B activates Cedar Aegis."
    }

    fn bomber_caption_start(self) -> &'static str {
        "WASD/Arrows move, Space/click drops bomb, B activates Cedar Blast."
    }

    fn meteor_caption_start(self) -> &'static str {
        "A/D rotate, W/Up thrust, Space/click fires plasma, B triggers Cedar Pulse."
    }

    fn missile_caption_start(self) -> &'static str {
        "Mouse or WASD/Arrows aim reticle, Space/click launches interceptor, B activates Cedar Dome."
    }

    fn lander_caption_start(self) -> &'static str {
        "A/D tilt, Space/W thrusts, S levels, B activates Cedar Hover."
    }

    fn viper_caption_start(self) -> &'static str {
        "Mouse or WASD/Arrows move turret, Space/click fires, B activates Cedar Sweep."
    }

    fn vortex_caption_start(self) -> &'static str {
        "A/D or mouse orbits rim, Space/click fires, B triggers Cedar Zapper."
    }

    fn dig_caption_start(self) -> &'static str {
        "WASD/Arrows tunnel, Space/click pumps harpoon, B triggers Cedar Seismic."
    }

    fn defend_caption_start(self) -> &'static str {
        "A/D thrust, W/S altitude, Space/click fires plasma, B triggers Cedar Smart Bomb."
    }

    fn joust_caption_start(self) -> &'static str {
        "A/D steer, Space/W flaps wings, S dives, B activates Cedar Lance."
    }

    fn climb_caption_start(self) -> &'static str {
        "A/D run girders, W/S climb ladders, Space jumps barrels, B triggers Cedar Hammer."
    }

    fn blitz_caption_start(self) -> &'static str {
        "WASD/Arrows move and aim, Space/click fires plasma, B triggers Cedar Nova."
    }

    fn slice_caption_start(self) -> &'static str {
        "WASD/Arrows carve territory, Space toggles 2x slow-draw, B triggers Cedar Freeze."
    }

    fn burst_caption_start(self) -> &'static str {
        "A/D or Arrows aim cannon, Space fires orb, B arms Cedar Prism wild orb."
    }

    fn dash_caption_start(self) -> &'static str {
        "WASD/Arrows dig caverns, push boulders, gather gems; B triggers Cedar Anchor."
    }

    fn slide_caption_start(self) -> &'static str {
        "WASD/Arrows move, Space kicks or shatters ice blocks, B triggers Cedar Quake."
    }

    fn vial_caption_start(self) -> &'static str {
        "A/D move capsule, Space rotates, S soft-drops, W hard-drops, B triggers Cedar Sanitize."
    }

    fn raid_caption_start(self) -> &'static str {
        "A/D bank jet, W/S throttle, Space fires plasma, B triggers Cedar Refuel."
    }

    fn lode_caption_start(self) -> &'static str {
        "A/D run, W/S climb ladders, Space digs brick pits, B triggers Cedar Lock."
    }

    fn rover_caption_start(self) -> &'static str {
        "A/D speed, W/Up jumps craters, Space fires dual plasma, B triggers Cedar Shield."
    }

    fn heli_caption_start(self) -> &'static str {
        "A/D fly, W/S climb or descend, Space fires cannon, B launches Cedar Flare."
    }

    fn lift_caption_start(self) -> &'static str {
        "A/D move, W/S ride lifts or duck, Space fires pulse, B triggers Cedar Blackout."
    }

    fn dive_caption_start(self) -> &'static str {
        "A/D swim, W/S surface or dive, Space fires torpedo, B triggers Cedar Sonar."
    }

    fn dome_caption_start(self) -> &'static str {
        "A/D rotate, W/Up thrust, Space fires plasma, B triggers Cedar Lance."
    }

    fn fort_caption_start(self) -> &'static str {
        "A/D bank, W/Up climb altitude, Space fires plasma, B triggers Cedar Phase."
    }

    fn disc_caption_start(self) -> &'static str {
        "A/D move deck, Space throws disc, S parries, B triggers Cedar Ricochet."
    }

    fn chef_caption_start(self) -> &'static str {
        "A/D walk, W/S ladders, E pepper cloud, B triggers Cedar Pepper."
    }

    fn serve_caption_start(self) -> &'static str {
        "W/S switch bars, A/D slide, E pours mug, B triggers Cedar Tap."
    }

    fn rally_caption_start(self) -> &'static str {
        "WASD drive, E smoke screen, B triggers Cedar Smoke."
    }

    fn pipe_caption_start(self) -> &'static str {
        "WASD move cursor, E places pipe, B triggers Cedar Freeze."
    }

    fn sweep_caption_start(self) -> &'static str {
        "A/D X, Down Y, Space reveal, E flag, B triggers Cedar Probe."
    }

    fn push_caption_start(self) -> &'static str {
        "WASD/Arrows push crates, E undo, B triggers Cedar Magnet."
    }

    fn flip_caption_start(self) -> &'static str {
        "WASD/Arrows move cursor, Space/E flip cross, B triggers Cedar Lock."
    }

    fn lock_caption_start(self) -> &'static str {
        "W/S ring, A/D rotate, Space/E 180 flip, B triggers Cedar Pin."
    }

    fn beam_caption_start(self) -> &'static str {
        "WASD/Arrows cursor, Space/E flip mirror, B triggers Cedar Align."
    }

    fn sort_caption_start(self) -> &'static str {
        "A/D select pillar, Space/E pick or drop disk, B triggers Cedar Lift."
    }

    fn peg_caption_start(self) -> &'static str {
        "WASD/Arrows cursor, Space/E select or jump peg, B triggers Cedar Jump."
    }

    fn pair_caption_start(self) -> &'static str {
        "WASD/Arrows cursor, Space/E flip tile, B triggers Cedar Scan."
    }

    fn runner_easter_egg_label(self) -> &'static str {
        "SRX-09"
    }

    fn optics(self, cvd_safe: bool) -> crate::core::sim::WorldOptics {
        if cvd_safe {
            crate::core::sim::WorldOptics {
                primary: [0.0, 0.62, 0.88],
                secondary: [0.95, 0.62, 0.05],
                hazard: [0.85, 0.35, 0.65],
                iso: [0.10, 0.72, 0.55],
                rain: [0.55, 0.76, 0.90],
            }
        } else {
            crate::core::sim::WorldOptics {
                primary: [0.18, 0.92, 1.0],
                secondary: [1.0, 0.48, 0.06],
                hazard: [1.0, 0.12, 0.16],
                iso: [0.80, 0.95, 1.0],
                rain: [0.42, 0.76, 0.96],
            }
        }
    }
}
