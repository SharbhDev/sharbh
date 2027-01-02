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

/// Repo-owned mechanical mutator for the 3D Cyber Drift racer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftMutator {
    /// Sharbh `drift`: glowing apex slipstream gates refill Nitro (+35%) and chain 1x-3x score.
    SlipstreamGate,
    /// Shulni `turbo`: sustained corner drifts ignite Foundry Afterburner (+28% top speed).
    ThermalNitro,
    /// Prangri `apex`: refractive Chromatic Ghost paces the racing line; leading earns split bonus.
    GhostSplit,
}

/// Repo-owned mechanical mutator for the 3D Space Rail-Shooter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarMutator {
    /// Sharbh `vanguard`: collecting 3 cores ignites 5.0s Aegis Overdrive (4x score).
    AegisOverload,
    /// Shulni `starforge`: sustained fire heats twin cannons into piercing Plasma Slag Bolts.
    PlasmaBeam,
    /// Prangri `pulsar`: high energy splits lasers into a triple-fan chromatic spread.
    RefractSpread,
}

/// Repo-owned mechanical mutator for the 3D Isometric Mini-Golf course.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GolfMutator {
    /// Sharbh `green`: glowing holo-boost strips accelerate putts along dogleg lanes.
    GravWell,
    /// Shulni `slagputt`: superheated bumpers ricochet putts at 1.28x speed.
    MagmaBumper,
    /// Prangri `prismputt`: paired refractive portals teleport putts conserving velocity.
    PortalPair,
}

/// Repo-owned mechanical mutator for the 3D Isometric Billiards / Pool table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolMutator {
    /// Sharbh `billiards`: laser sight trajectory preview and +35% precision pot bonus.
    LaserSight,
    /// Shulni `slagcue`: high-power breaks hit 18% harder with +150 double-pot bonus.
    PowerBreak,
    /// Prangri `prismcue`: gentle pocket pull and +250 bonus on cushion-banked pots.
    RefractBank,
}

/// Repo-owned mechanical mutator for the 3D Ten-Pin Bowling alley.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BowlMutator {
    /// Sharbh `bowling`: lane target-pocket laser guide + +25 Strike bonus.
    LaserPin,
    /// Shulni `slagbowl`: heavy molten ball +22% pin momentum + +50 Strike bonus.
    HeavyStrike,
    /// Prangri `prismbowl`: high oil hook curve + pin domino magnet assist.
    RefractSplit,
}

/// Repo-owned mechanical mutator for the 3D Air Hockey rink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HockeyMutator {
    /// Sharbh `hockey`: center laser dash burst (1.35x strike) + bank aim guide.
    LaserDash,
    /// Shulni `slaghockey`: heated molten slapshot (1.40x strike) + +50 Forge Goal bonus.
    MoltenSlapshot,
    /// Prangri `prismrink`: refractive corner prism bumpers (1.25x rebound) + +75 Bank Goal bonus.
    RefractSplit,
}

/// Repo-owned mechanical mutator for the 3D Tetromino Stacker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackMutator {
    /// Sharbh `stack`: `B` triggers Cedar Lock bottom-row purge once per level (+150).
    LockClear,
    /// Shulni `slagstack`: multi-row clears ignite Molten Row (+45% bonus) and `B` melts bottom row.
    MoltenRow,
    /// Prangri `prismstack`: consecutive clears chain Chromatic Cascade (+100 per chain).
    ChromaticCascade,
}

/// Repo-owned mechanical mutator for the 3D Neon Maze.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MazeMutator {
    /// Sharbh `maze`: `B` triggers Cedar Pulse stunning Sentinels and pulling nearby pellets.
    CedarPulse,
    /// Shulni `slagmaze`: `B` ignites Molten Trail slowing Sentinels with 2x pellet score.
    MoltenTrail,
    /// Prangri `prismmaze`: `B` executes Prism Warp phase-blink with temporary shield.
    PrismWarp,
}

/// Repo-owned mechanical mutator for the 3D Neon Light-Cycles arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleMutator {
    /// Sharbh `cycle`: `B`/`Space` triggers Cedar Jump over 2 light-ribbon cells.
    CedarJump,
    /// Shulni `slagcycle`: `B`/`Space` melts 3 cells of rival ribbon straight ahead.
    SlagBurn,
    /// Prangri `prismcycle`: `B`/`Space` phases through light-ribbons for `0.6s`.
    PrismPhase,
}

/// Repo-owned mechanical mutator for the 3D Neon Marble Sky-Run course.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollMutator {
    /// Sharbh `roll`: `Space`/`B` activates rail-guard and gem magnet field.
    CedarMagnet,
    /// Shulni `slagroll`: `Space`/`B` activates molten traction anchor stabilization.
    SlagAnchor,
    /// Prangri `prismroll`: `Space`/`B` performs a vertical micro-hop when grounded.
    PrismHop,
}

/// Repo-owned mechanical mutator for the 3D Neon Lane-Hopper crossing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossMutator {
    /// Sharbh `cross`: `Space`/`B` freezes highway and rail traffic for `1.8s`.
    CedarFreeze,
    /// Shulni `slagcross`: `Space`/`B` deploys a molten bridge across the plasma river.
    SlagBridge,
    /// Prangri `prismcross`: `Space`/`B` phase-blinks forward 2 lanes with brief shield.
    PrismBlink,
}

/// Repo-owned mechanical mutator for the 3D Neon Tank Arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TankMutator {
    /// Sharbh `tank`: `B` raises a `2.4s` Cedar Shield dome that reflects incoming shells.
    CedarShield,
    /// Shulni `slagtank`: `B` fires a 3-shell molten Slag Mortar fan volley.
    SlagMortar,
    /// Prangri `prismtank`: `B` activates `3.5s` Prism Ricochet giving shells 3 bounces.
    PrismRicochet,
}

/// Repo-owned mechanical mutator for the 3D Neon Iso-Pyramid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopMutator {
    /// Sharbh `hop`: `Space`/`B` freezes all pyramid hazards for `2.6s`.
    CedarFreeze,
    /// Shulni `slaghop`: `Space`/`B` flips the current tile and neighbors toward target.
    SlagStamp,
    /// Prangri `prismhop`: `Space`/`B` phase-warps to the apex with brief shield.
    PrismApex,
}

/// Repo-owned mechanical mutator for the 3D Neon Formation Invaders deck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvadeMutator {
    /// Sharbh `invade`: `B` raises Cedar Aegis, intercepts bolts, and repairs bunkers.
    CedarAegis,
    /// Shulni `slaginvade`: `B` fires piercing molten 3-beam volleys.
    SlagBarrage,
    /// Prangri `prisminvade`: `B` refracts each shot into a triple-angle prism fan.
    PrismSplit,
}

/// Repo-owned mechanical mutator for the 3D Neon Grid Bomber arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BomberMutator {
    /// Sharbh `bomber`: `B` grants `3.5s` self-blast shield and `+1` blast reach.
    CedarBlast,
    /// Shulni `slagbomber`: `B` detonates all live bombs in a `+50%` chain cascade.
    SlagChain,
    /// Prangri `prismbomber`: `B` enables `4.0s` diagonal prism blasts and speed boost.
    PrismCross,
}

/// Repo-owned mechanical mutator for the 3D Neon Vector Meteor Field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeteorMutator {
    /// Sharbh `meteor`: `B` fires a Cedar EMP pulse that shatters shards and raises a shield.
    CedarPulse,
    /// Shulni `slagmeteor`: `B` activates `4.2s` piercing molten Slag Lance bolts.
    SlagNova,
    /// Prangri `prismmeteor`: `B` activates `4.5s` triple-fan prism shots and inertia brake.
    PrismSpread,
}

/// Repo-owned mechanical mutator for the 3D Neon Sky Shield / Missile Defense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissileMutator {
    /// Sharbh `missile`: `B` activates `3.2s` Cedar Dome shielding surviving cities.
    CedarDome,
    /// Shulni `slagmissile`: `B` arms `4.5s` twin flanking flak sub-blooms.
    SlagFlak,
    /// Prangri `prismmissile`: `B` boosts shockwave blast radius `1.35x` for `3.8s`.
    PrismLens,
}

/// Repo-owned mechanical mutator for the 3D Neon Lunar Lander.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanderMutator {
    /// Sharbh `lander`: `B` engages `2.2s` auto-leveling zero-fuel hover damper.
    CedarHover,
    /// Shulni `slaglander`: `B` fires `2.0s` high-impulse retro-burn.
    SlagBurn,
    /// Prangri `prismlander`: `B` activates `3.0s` crosswind nullifier and low-gravity glide.
    PrismGlide,
}

/// Repo-owned mechanical mutator for the 3D Neon Fungal Viper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViperMutator {
    /// Sharbh `viper`: `B` sweeps damaged crystals and slows the spider for `3.2s`.
    CedarSweep,
    /// Shulni `slagviper`: `B` fires `3.8s` molten piercing bolts through crystals.
    SlagPierce,
    /// Prangri `prismviper`: `B` activates `4.0s` twin-beam prism blaster.
    PrismTwin,
}

/// Repo-owned mechanical mutator for the 3D Neon Web Vortex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VortexMutator {
    /// Sharbh `vortex`: `B` triggers Superzapper clear + `2.8s` rim shield.
    CedarZapper,
    /// Shulni `slagvortex`: `B` activates `3.6s` lane-piercing molten beam.
    SlagBeam,
    /// Prangri `prismvortex`: `B` activates `4.0s` tri-lane fanned prism volley.
    PrismEcho,
}

/// Repo-owned mechanical mutator for the 3D Neon Subterranean Dig.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigMutator {
    /// Sharbh `dig`: `B` triggers `3.0s` seismic stun and loosens boulders.
    CedarSeismic,
    /// Shulni `slagdig`: `B` activates `3.6s` turbo drill and instant pop.
    SlagDrill,
    /// Prangri `prismdig`: `B` activates `3.8s` 4-way cardinal harpoon.
    PrismPulse,
}

/// Repo-owned mechanical mutator for the 3D Neon Horizon Defender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefendMutator {
    /// Sharbh `defend`: `B` triggers Smart Bomb clearing visible foes + `2.6s` shield.
    CedarSmart,
    /// Shulni `slagdefend`: `B` activates `3.8s` twin-rail piercing plasma beam.
    SlagBeam,
    /// Prangri `prismdefend`: `B` activates `3.6s` dual bi-beam and overboost thruster.
    PrismWarp,
}

/// Repo-owned mechanical mutator for the 3D Neon Sky Joust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoustMutator {
    /// Sharbh `joust`: `B` activates `3.2s` extended lance winning ties + egg magnet.
    CedarLance,
    /// Shulni `slagjoust`: `B` triggers `3.6s` updraft and `2x` egg vaporization.
    SlagThermal,
    /// Prangri `prismjoust`: `B` activates `3.4s` phase cloak and turbo thrust.
    PrismDive,
}

/// Repo-owned mechanical mutator for the 3D Neon Girder Climb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClimbMutator {
    /// Sharbh `climb`: `B` activates `3.5s` neon hammer smash aura + invulnerability.
    CedarHammer,
    /// Shulni `slagclimb`: `B` triggers `3.8s` heat shield vaporizing nearby barrels + 2x jump bonus.
    SlagShield,
    /// Prangri `prismclimb`: `B` activates `3.4s` lift boost and faster ladder climb.
    PrismLift,
}

/// Repo-owned mechanical mutator for the 3D Neon Arena Blitz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlitzMutator {
    /// Sharbh `blitz`: `B` fires `3.6s` nova clear + 3-way plasma spread.
    CedarNova,
    /// Shulni `slagblitz`: `B` activates `3.8s` piercing bolts + 2x rescue bonus.
    SlagSweep,
    /// Prangri `prismblitz`: `B` summons `3.5s` orbiting blades + speed boost.
    PrismOrbit,
}

/// Repo-owned mechanical mutator for the 3D Neon Territory Slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliceMutator {
    /// Sharbh `slice`: `B` freezes Qix and Sparx for `3.5s` + shield.
    CedarFreeze,
    /// Shulni `slagslice`: `B` armors trail for `3.8s` + `2x` capture score.
    SlagShield,
    /// Prangri `prismslice`: `B` boosts carve speed and repels Qix for `3.4s`.
    PrismCut,
}

/// Repo-owned mechanical mutator for the 3D Neon Orb Burst cannon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurstMutator {
    /// Sharbh `burst`: `B` arms a rainbow wild orb matching all adjacent clusters.
    CedarPrism,
    /// Shulni `slagburst`: `B` arms a bomb orb clearing a 1-ring hex blast.
    SlagBomb,
    /// Prangri `prismburst`: `B` fires a vertical laser clearing the aimed column.
    PrismLaser,
}

/// Repo-owned mechanical mutator for the 3D Neon Gem Dash cavern game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashMutator {
    /// Sharbh `dash`: `B` freezes boulder gravity for 3.5s and clears adjacent dirt.
    CedarAnchor,
    /// Shulni `slagdash`: `B` shatters boulders within Manhattan distance 2 into gems.
    SlagBlast,
    /// Prangri `prismdash`: `B` crystallizes dirt tiles along the miner's row into gems.
    PrismShift,
}

/// Repo-owned mechanical mutator for the 3D Neon Ice Slide arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlideMutator {
    /// Sharbh `slide`: `B` triggers a quake that stuns all drones for 3.5s.
    CedarQuake,
    /// Shulni `slagslide`: `B` melts ice within Manhattan distance 2 and stuns drones 2.0s.
    SlagMelt,
    /// Prangri `prismslide`: `B` freezes all drones for 3.5s and awards 250 points.
    PrismFreeze,
}

/// Repo-owned mechanical mutator for the 3D Neon Vial Purge chamber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VialMutator {
    /// Sharbh `vial`: `B` purges up to 2 lowest viruses and slows fall for 4.0s.
    CedarSanitize,
    /// Shulni `slagvial`: `B` clears the lowest infected vial row and awards 150 per cell.
    SlagSterilize,
    /// Prangri `prismvial`: `B` purges viruses adjacent to pills matching the active color.
    PrismPurge,
}

/// Repo-owned mechanical mutator for the 3D Neon Canyon Raid jet game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaidMutator {
    /// Sharbh `raid`: `B` refills fuel to 100% and shields hull for 3.5s.
    CedarRefuel,
    /// Shulni `slagraid`: `B` incinerates all active choppers and tankers.
    SlagNapalm,
    /// Prangri `prismraid`: `B` activates optical phase cloak for 4.0s.
    PrismStealth,
}

/// Repo-owned mechanical mutator for the 3D Neon Lode Run platformer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LodeMutator {
    /// Sharbh `lode`: `B` freezes all sentries for 3.5s.
    CedarLock,
    /// Shulni `slaglode`: `B` digs pits under sentries standing on brick.
    SlagCavity,
    /// Prangri `prismlode`: `B` collects one remote gold cell and slows sentries.
    PrismMagnet,
}

/// Repo-owned mechanical mutator for the 3D Neon Lunar Patrol buggy game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoverMutator {
    /// Sharbh `rover`: `B` activates shield dome and clears ahead boulders (3.5s).
    CedarShield,
    /// Shulni `slagrover`: `B` activates turbo surge and shockwave (3.0s).
    SlagTurbo,
    /// Prangri `prismrover`: `B` fires sweeping dual laser clearing boulders and saucers.
    PrismBeam,
}

/// Repo-owned mechanical mutator for the 3D Neon Choplifter rescue helicopter game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeliMutator {
    /// Sharbh `heli`: `B` launches EMP chaff flares clearing shells and stunning tanks (3.5s).
    CedarFlare,
    /// Shulni `slagheli`: `B` triggers rotor overdrive blast cracking bunkers and tanks (3.0s).
    SlagRotor,
    /// Prangri `prismheli`: `B` fires tractor beam boarding freed hostages and sweeping drones.
    PrismLift,
}

/// Repo-owned mechanical mutator for the 3D Neon Elevator Action spy heist game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiftMutator {
    /// Sharbh `lift`: `B` cuts tower power, clearing enemy fire and stunning guards (3.5s).
    CedarBlackout,
    /// Shulni `slaglift`: `B` drops elevator counterweight clearing guards on current floor (3.0s).
    SlagDrop,
    /// Prangri `prismlift`: `B` enables stealth cloak and auto-collects nearby intel doors (3.0s).
    PrismCloak,
}

/// Repo-owned mechanical mutator for the 3D Neon Abyss Rescue submarine game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiveMutator {
    /// Sharbh `dive`: `B` pulses sonar clearing enemy torpedoes, stunning hazards, and +35% O2 (3.5s).
    CedarSonar,
    /// Shulni `slagdive`: `B` fires depth barrage clearing nearby sharks and subs (3.0s).
    SlagTorpedo,
    /// Prangri `prismdive`: `B` raises dive bell shielding hull and boarding nearby divers (3.0s).
    PrismBubble,
}

/// Repo-owned mechanical mutator for the 3D Neon Star Castle orbital ring siege.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomeMutator {
    /// Sharbh `dome`: `B` fires piercing Cedar Lance and clears mines (3.0s).
    CedarLance,
    /// Shulni `slagdome`: `B` triggers Slag Nova purging mines and stripping outer ring (3.0s).
    SlagNova,
    /// Prangri `prismdome`: `B` activates Prism Orbit hull shield and twin bolts (3.0s).
    PrismOrbit,
}

/// Repo-owned mechanical mutator for the 3D Neon Fortress trench assault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FortMutator {
    /// Sharbh `fort`: `B` phases gates, clears enemy bolts, and adds +30% fuel (3.0s).
    CedarPhase,
    /// Shulni `slagfort`: `B` fires Slag Salvo leveling near trench turrets (3.0s).
    SlagSalvo,
    /// Prangri `prismfort`: `B` launches triple plasma salvo and adds +22% fuel (3.0s).
    PrismShadow,
}

/// Repo-owned mechanical mutator for the 3D Neon Disc arena duel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscMutator {
    /// Sharbh `disc`: `B` adds +2 homing wall bounces and wide parry window (4.0s).
    CedarRicochet,
    /// Shulni `slagdisc`: `B` launches twin piercing counter discs (4.0s).
    SlagSplit,
    /// Prangri `prismdisc`: `B` raises refractive barrier reflecting enemy discs at 1.4x (4.0s).
    PrismDeflect,
}

/// Repo-owned mechanical mutator for the 3D Neon Chef slab-cascade platformer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChefMutator {
    /// Sharbh `chef`: `B` stuns all drones and drops touched slab (4.0s).
    CedarPepper,
    /// Shulni `slagchef`: `B` triggers thermal cascade on highest unseated slab (4.0s).
    SlagDrop,
    /// Prangri `prismchef`: `B` adds +1 pepper charge and stuns all drones (4.0s).
    PrismSpice,
}

/// Repo-owned mechanical mutator for the 3D Neon Serve synth-bar arcade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeMutator {
    /// Sharbh `serve`: `B` fires a cedar power pour and auto-catches returning mugs (4.0s).
    CedarTap,
    /// Shulni `slagserve`: `B` launches twin superheated slag mugs on two bars (4.0s).
    SlagPour,
    /// Prangri `prismserve`: `B` deploys a prism decoy that slows advancing lines (4.0s).
    PrismDecoy,
}

/// Repo-owned mechanical mutator for the 3D Neon Rally maze-chase arcade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RallyMutator {
    /// Sharbh `rally`: `B` spins out all chasers and pauses fuel burn (4.0s).
    CedarSmoke,
    /// Shulni `slagrally`: `B` triggers turbo boost and +25 fuel refill (4.0s).
    SlagTurbo,
    /// Prangri `prismrally`: `B` widens flag magnet and slows pursuit (4.0s).
    PrismRadar,
}

/// Repo-owned mechanical mutator for the 3D Neon Pipe conduit puzzle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeMutator {
    /// Sharbh `pipe`: `B` freezes plasma flow for 4.0s.
    CedarFreeze,
    /// Shulni `slagpipe`: `B` upgrades front 2 tiles to Cross and halves flow speed (4.0s).
    SlagCross,
    /// Prangri `prismpipe`: `B` places Cross ahead of flow and doubles segment score (4.0s).
    PrismFlush,
}

/// Repo-owned mechanical mutator for the 3D Neon Sweep hazard grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepMutator {
    /// Sharbh `sweep`: `B` probes and reveals a guaranteed safe cell.
    CedarProbe,
    /// Shulni `slagsweep`: `B` scans the 3x3 zone and flags hidden mines.
    SlagScan,
    /// Prangri `prismsweep`: `B` flags mines and reveals safe neighbors in the 3x3 zone.
    PrismChord,
}

/// Repo-owned mechanical mutator for the 3D Neon Push Sokoban grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushMutator {
    /// Sharbh `push`: `B` magnetizes one loose crate onto an open dock pad.
    CedarMagnet,
    /// Shulni `slagpush`: `B` hoists one loose crate onto an open dock pad.
    SlagHoist,
    /// Prangri `prismpush`: `B` slides the facing crate until blocked or docked.
    PrismSlide,
}

/// Repo-owned mechanical mutator for the 3D Neon Flip relay matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlipMutator {
    /// Sharbh `flip`: `B` toggles the single focused relay cell.
    CedarLock,
    /// Shulni `slagflip`: `B` toggles the diagonal X-cross at the cursor.
    SlagDiag,
    /// Prangri `prismflip`: `B` inverts the full horizontal relay row.
    PrismRow,
}

/// Repo-owned mechanical mutator for the 3D Neon Lock tumbler dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMutator {
    /// Sharbh `lock`: `B` snaps the active tumbler ring to slot `0`.
    CedarPin,
    /// Shulni `slaglock`: `B` snaps the first unaligned ring to slot `0`.
    SlagShim,
    /// Prangri `prismlock`: `B` snaps active ring to `0` and nudges others toward `0`.
    PrismPhase,
}

/// Repo-owned mechanical mutator for the 3D Neon Beam optical table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeamMutator {
    /// Sharbh `beam`: `B` aligns the first misaligned mirror to target angle.
    CedarAlign,
    /// Shulni `slagbeam`: `B` aligns the focused mirror (or first misaligned).
    SlagFocus,
    /// Prangri `prismbeam`: `B` aligns up to two misaligned mirrors at once.
    PrismSplit,
}

/// Repo-owned mechanical mutator for the 3D Neon Sort disk tower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMutator {
    /// Sharbh `sort`: `B` moves the smallest disk along its optimal cycle.
    CedarLift,
    /// Shulni `slagsort`: `B` runs the legal non-smallest disk move.
    SlagStack,
    /// Prangri `prismsort`: `B` runs two optimal Hanoi steps.
    PrismPivot,
}

/// Repo-owned mechanical mutator for the 3D Neon Peg solitaire board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PegMutator {
    /// Sharbh `peg`: `B` runs the first legal orthogonal capture.
    CedarJump,
    /// Shulni `slagpeg`: `B` jumps from focus if legal, else first legal capture.
    SlagClear,
    /// Prangri `prismpeg`: `B` runs up to two consecutive legal captures.
    PrismPair,
}

/// Repo-owned mechanical mutator for the 3D Neon Pair memory matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairMutator {
    /// Sharbh `pair`: `B` matches the pair under cursor, else first unmatched.
    CedarScan,
    /// Shulni `slagpair`: `B` matches the first unmatched pair on the board.
    SlagMatch,
    /// Prangri `prismpair`: `B` matches one pair and briefly reveals all tiles.
    PrismReveal,
}

/// Biome palette, geometry accents, mutators, and copy supplied per Trinity repository.
pub trait WorldPack: Copy {
    fn runner_title(self) -> &'static str;
    fn match3_title(self) -> &'static str;
    fn breaker_title(self) -> &'static str;
    fn tower_title(self) -> &'static str;
    fn pinball_title(self) -> &'static str;
    fn drift_title(self) -> &'static str;
    fn star_title(self) -> &'static str;
    fn golf_title(self) -> &'static str;
    fn pool_title(self) -> &'static str;
    fn bowl_title(self) -> &'static str;
    fn hockey_title(self) -> &'static str;
    fn stack_title(self) -> &'static str;
    fn maze_title(self) -> &'static str;
    fn cycle_title(self) -> &'static str;
    fn roll_title(self) -> &'static str;
    fn cross_title(self) -> &'static str;
    fn tank_title(self) -> &'static str;
    fn hop_title(self) -> &'static str;
    fn invade_title(self) -> &'static str;
    fn bomber_title(self) -> &'static str;
    fn meteor_title(self) -> &'static str;
    fn missile_title(self) -> &'static str;
    fn lander_title(self) -> &'static str;
    fn viper_title(self) -> &'static str;
    fn vortex_title(self) -> &'static str;
    fn dig_title(self) -> &'static str;
    fn defend_title(self) -> &'static str;
    fn joust_title(self) -> &'static str;
    fn climb_title(self) -> &'static str;
    fn blitz_title(self) -> &'static str;
    fn slice_title(self) -> &'static str;
    fn burst_title(self) -> &'static str;
    fn dash_title(self) -> &'static str;
    fn slide_title(self) -> &'static str;
    fn vial_title(self) -> &'static str;
    fn raid_title(self) -> &'static str;
    fn lode_title(self) -> &'static str;
    fn rover_title(self) -> &'static str;
    fn heli_title(self) -> &'static str;
    fn lift_title(self) -> &'static str;
    fn dive_title(self) -> &'static str;
    fn dome_title(self) -> &'static str;
    fn fort_title(self) -> &'static str;
    fn disc_title(self) -> &'static str;
    fn chef_title(self) -> &'static str;
    fn serve_title(self) -> &'static str;
    fn rally_title(self) -> &'static str;
    fn pipe_title(self) -> &'static str;
    fn sweep_title(self) -> &'static str;
    fn push_title(self) -> &'static str;
    fn flip_title(self) -> &'static str;
    fn lock_title(self) -> &'static str;
    fn beam_title(self) -> &'static str;
    fn sort_title(self) -> &'static str;
    fn peg_title(self) -> &'static str;
    fn pair_title(self) -> &'static str;
    fn runner_mutator(self) -> RunnerMutator;
    fn match3_mutator(self) -> Match3Mutator;
    fn breaker_mutator(self) -> BreakerMutator;
    fn tower_mutator(self) -> TowerMutator;
    fn pinball_mutator(self) -> PinballMutator;
    fn drift_mutator(self) -> DriftMutator;
    fn star_mutator(self) -> StarMutator;
    fn golf_mutator(self) -> GolfMutator;
    fn pool_mutator(self) -> PoolMutator;
    fn bowl_mutator(self) -> BowlMutator;
    fn hockey_mutator(self) -> HockeyMutator;
    fn stack_mutator(self) -> StackMutator;
    fn maze_mutator(self) -> MazeMutator;
    fn cycle_mutator(self) -> CycleMutator;
    fn roll_mutator(self) -> RollMutator;
    fn cross_mutator(self) -> CrossMutator;
    fn tank_mutator(self) -> TankMutator;
    fn hop_mutator(self) -> HopMutator;
    fn invade_mutator(self) -> InvadeMutator;
    fn bomber_mutator(self) -> BomberMutator;
    fn meteor_mutator(self) -> MeteorMutator;
    fn missile_mutator(self) -> MissileMutator;
    fn lander_mutator(self) -> LanderMutator;
    fn viper_mutator(self) -> ViperMutator;
    fn vortex_mutator(self) -> VortexMutator;
    fn dig_mutator(self) -> DigMutator;
    fn defend_mutator(self) -> DefendMutator;
    fn joust_mutator(self) -> JoustMutator;
    fn climb_mutator(self) -> ClimbMutator;
    fn blitz_mutator(self) -> BlitzMutator;
    fn slice_mutator(self) -> SliceMutator;
    fn burst_mutator(self) -> BurstMutator;
    fn dash_mutator(self) -> DashMutator;
    fn slide_mutator(self) -> SlideMutator;
    fn vial_mutator(self) -> VialMutator;
    fn raid_mutator(self) -> RaidMutator;
    fn lode_mutator(self) -> LodeMutator;
    fn rover_mutator(self) -> RoverMutator;
    fn heli_mutator(self) -> HeliMutator;
    fn lift_mutator(self) -> LiftMutator;
    fn dive_mutator(self) -> DiveMutator;
    fn dome_mutator(self) -> DomeMutator;
    fn fort_mutator(self) -> FortMutator;
    fn disc_mutator(self) -> DiscMutator;
    fn chef_mutator(self) -> ChefMutator;
    fn serve_mutator(self) -> ServeMutator;
    fn rally_mutator(self) -> RallyMutator;
    fn pipe_mutator(self) -> PipeMutator;
    fn sweep_mutator(self) -> SweepMutator;
    fn push_mutator(self) -> PushMutator;
    fn flip_mutator(self) -> FlipMutator;
    fn lock_mutator(self) -> LockMutator;
    fn beam_mutator(self) -> BeamMutator;
    fn sort_mutator(self) -> SortMutator;
    fn peg_mutator(self) -> PegMutator;
    fn pair_mutator(self) -> PairMutator;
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
    fn drift_caption_start(self) -> &'static str;
    fn star_caption_start(self) -> &'static str;
    fn golf_caption_start(self) -> &'static str;
    fn pool_caption_start(self) -> &'static str;
    fn bowl_caption_start(self) -> &'static str;
    fn hockey_caption_start(self) -> &'static str;
    fn stack_caption_start(self) -> &'static str;
    fn maze_caption_start(self) -> &'static str;
    fn cycle_caption_start(self) -> &'static str;
    fn roll_caption_start(self) -> &'static str;
    fn cross_caption_start(self) -> &'static str;
    fn tank_caption_start(self) -> &'static str;
    fn hop_caption_start(self) -> &'static str;
    fn invade_caption_start(self) -> &'static str;
    fn bomber_caption_start(self) -> &'static str;
    fn meteor_caption_start(self) -> &'static str;
    fn missile_caption_start(self) -> &'static str;
    fn lander_caption_start(self) -> &'static str;
    fn viper_caption_start(self) -> &'static str;
    fn vortex_caption_start(self) -> &'static str;
    fn dig_caption_start(self) -> &'static str;
    fn defend_caption_start(self) -> &'static str;
    fn joust_caption_start(self) -> &'static str;
    fn climb_caption_start(self) -> &'static str;
    fn blitz_caption_start(self) -> &'static str;
    fn slice_caption_start(self) -> &'static str;
    fn burst_caption_start(self) -> &'static str;
    fn dash_caption_start(self) -> &'static str;
    fn slide_caption_start(self) -> &'static str;
    fn vial_caption_start(self) -> &'static str;
    fn raid_caption_start(self) -> &'static str;
    fn lode_caption_start(self) -> &'static str;
    fn rover_caption_start(self) -> &'static str;
    fn heli_caption_start(self) -> &'static str;
    fn lift_caption_start(self) -> &'static str;
    fn dive_caption_start(self) -> &'static str;
    fn dome_caption_start(self) -> &'static str;
    fn fort_caption_start(self) -> &'static str;
    fn disc_caption_start(self) -> &'static str;
    fn chef_caption_start(self) -> &'static str;
    fn serve_caption_start(self) -> &'static str;
    fn rally_caption_start(self) -> &'static str;
    fn pipe_caption_start(self) -> &'static str;
    fn sweep_caption_start(self) -> &'static str;
    fn push_caption_start(self) -> &'static str;
    fn flip_caption_start(self) -> &'static str;
    fn lock_caption_start(self) -> &'static str;
    fn beam_caption_start(self) -> &'static str;
    fn sort_caption_start(self) -> &'static str;
    fn peg_caption_start(self) -> &'static str;
    fn pair_caption_start(self) -> &'static str;
    fn runner_easter_egg_label(self) -> &'static str;

    /// Per-world cinema optics palette (`Sharbh` Legacy cyan, `Shulni` Ares crimson, `Prangri` ISO silver).
    fn optics(self, cvd_safe: bool) -> WorldOptics {
        if cvd_safe {
            WorldOptics {
                primary: [0.0, 0.62, 0.88],
                secondary: [0.95, 0.62, 0.05],
                hazard: [0.85, 0.35, 0.65],
                iso: [0.10, 0.72, 0.55],
                rain: [0.55, 0.76, 0.90],
            }
        } else {
            WorldOptics {
                primary: [0.18, 0.92, 1.0],
                secondary: [1.0, 0.48, 0.06],
                hazard: [1.0, 0.12, 0.16],
                iso: [0.80, 0.95, 1.0],
                rain: [0.42, 0.76, 0.96],
            }
        }
    }
}

/// Declarative per-world TRON cinema palette injected via `WorldPack::optics`.
#[derive(Debug, Clone, Copy)]
pub struct WorldOptics {
    pub primary: [f32; 3],
    pub secondary: [f32; 3],
    pub hazard: [f32; 3],
    pub iso: [f32; 3],
    pub rain: [f32; 3],
}

/// Engine-neutral simulation contract implemented by Endless Runner and Match-3.
pub trait FlagshipGame {
    fn tick(&mut self, dt_s: f32, input: InputState, audio: &mut Vec<u8>);
    fn build_scene(&self, frame: &mut SceneFrame);
    fn hud(&self) -> HudSnapshot;
    fn header_flags(&self) -> u32;
}
