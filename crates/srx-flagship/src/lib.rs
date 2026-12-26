//! Pure-Rust zero-dependency Tier-2 WebGL2 PBR engine (`srx-flagship`).

pub mod core;
pub mod world;

pub use crate::core::webgl2::boot::emit_boot_js;
pub use crate::core::webgl2::encoder::FlagshipEngine;
pub use crate::core::webgl2::shaders::total_glsl_bytes;
pub use crate::world::SharbhWorld;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::match3::{Match3Game, SpecialKind};
    use crate::core::math::{delta_e_ok, format_utc_day, simulate_machado_deutan};
    use crate::core::protocol::{
        GAME_ID_METRO, GAME_ID_VAULT, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, InputState,
        OPT_REDUCED_MOTION, RC_INVALID_GAME, RC_OK,
    };
    use crate::core::runner::RunnerGame;
    use crate::core::scene::SceneFrame;
    use crate::core::sim::{FlagshipGame, WorldPack};
    use crate::core::webgl2::shaders::{FS_BAKE, FS_COMPOSITE, FS_GEM, FS_PBR};

    #[test]
    fn runner_physics_input_buffer_coyote_board_and_chunk_solvability() {
        let mut r = RunnerGame::new(SharbhWorld, 20_812, 0);
        assert!(!r.obstacles.is_empty());
        // Buffered jump triggers immediately once grounded.
        r.tick(
            0.016,
            InputState {
                actions: IN_JUMP,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert!(!r.grounded && r.player_y > 0.0);
        // Advance to apex so fast-fall roll stays airborne on the test tick.
        for _ in 0..8 {
            r.tick(0.016, InputState::default(), &mut Vec::new());
        }
        assert!(!r.grounded && r.player_y > 1.0);
        // Fast-fall roll brings player down quickly.
        r.tick(
            0.016,
            InputState {
                actions: IN_ROLL,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert!(r.player_vy <= -18.0 && r.roll_t > 0.0);
        // Deploy hoverboard and verify lane switch.
        r.tick(
            0.016,
            InputState {
                actions: IN_BOARD | IN_LEFT,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert!(r.board_t > 0.0 && r.lane == 0);
        r.tick(
            0.016,
            InputState {
                actions: IN_RIGHT,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert_eq!(r.lane, 1);
    }

    #[test]
    fn match3_swap_reject_special_combos_and_deadlock_reshuffle() {
        let mut m = Match3Game::new(SharbhWorld, 20_812, 0, 0);
        let before = m.moves_left;
        // Out-of-bounds or non-adjacent swap rejected without consuming a move.
        assert!(!m.try_swap(0, 0, 2, 2, &mut Vec::new()));
        assert_eq!(m.moves_left, before);
        // Force two adjacent Prism Bombs and verify full board supernova clear.
        let i0 = m.idx(0, 0);
        let i1 = m.idx(0, 1);
        m.grid[i0] = Some(crate::core::match3::Cell {
            color: 0,
            special: SpecialKind::PrismBomb,
            sealed: false,
            tainted: false,
            ingot: false,
            mirror: false,
        });
        m.grid[i1] = Some(crate::core::match3::Cell {
            color: 1,
            special: SpecialKind::PrismBomb,
            sealed: false,
            tainted: false,
            ingot: false,
            mirror: false,
        });
        assert!(m.try_swap(0, 0, 0, 1, &mut Vec::new()));
        assert!(m.score > 1_000);
        assert!(m.moves_left == before - 1);
        // Verify reshuffle keeps board valid.
        m.reshuffle();
        assert!(m.grid.iter().all(Option::is_some));
    }

    #[test]
    fn scene_builds_instanced_frames_for_both_genres() {
        let mut frame = SceneFrame::default();
        let r = RunnerGame::new(SharbhWorld, 20_812, OPT_REDUCED_MOTION);
        r.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.post_fx.is_match3);
        let m = Match3Game::new(SharbhWorld, 20_812, 0, 0);
        m.build_scene(&mut frame);
        assert!(!frame.refractive.is_empty());
        assert!(frame.post_fx.is_match3);
    }

    #[test]
    fn glsl_and_boot_js_stay_within_tier2_budget_and_csp() {
        let glsl_bytes = total_glsl_bytes();
        assert!(
            glsl_bytes <= 24_576,
            "GLSL {glsl_bytes} B exceeds 24,576 B cap"
        );
        assert!(FS_BAKE.contains("RGBM"));
        assert!(FS_PBR.contains("uUseRgbm"));
        assert!(FS_GEM.contains("uSceneCopy"));
        assert!(FS_COMPOSITE.contains("aces("));
        let boot = emit_boot_js();
        assert!(
            !boot.contains(".style."),
            "boot.js must not mutate inline styles under style-src 'self'"
        );
        assert!(!boot.contains("innerHTML"));
        assert!(!boot.contains("outerHTML"));
        assert!(!boot.contains("insertAdjacentHTML"));
        assert!(!boot.contains("document.write"));
        assert!(!boot.contains("eval("));
        assert!(!boot.contains("new Function"));
        assert!(boot.contains("querySelector('script[data-game-id][data-wasm]')"));
        assert!(boot.contains("EXT_color_buffer_float"));
        assert!(boot.contains("dataset.grid"));
        assert!(boot.contains("webglcontextlost"));
        assert!(boot.contains("RGBM RGBA8"));
        assert!(boot.len() < 24_576);
    }

    #[test]
    fn cvd_safe_palette_separates_all_gem_pairs_under_machado_deutan() {
        let pal = SharbhWorld.match3_gem_palette(true);
        for i in 0..pal.len() {
            for j in (i + 1)..pal.len() {
                let d = delta_e_ok(
                    simulate_machado_deutan(pal[i]),
                    simulate_machado_deutan(pal[j]),
                );
                assert!(d >= 0.12, "CVD gem pair ({i},{j}) delta_e_ok={d:.3} < 0.12");
            }
        }
    }

    #[test]
    fn engine_init_render_and_invalid_game_rejection() {
        assert!(matches!(
            FlagshipEngine::new(SharbhWorld, 99, 20_812, 960, 540, 0),
            Err(RC_INVALID_GAME)
        ));
        for gid in [GAME_ID_METRO, GAME_ID_VAULT] {
            let mut e = match FlagshipEngine::new(SharbhWorld, gid, 20_812, 960, 540, 0) {
                Ok(x) => x,
                Err(_) => panic!("init failed"),
            };
            assert_eq!(e.tick(16_667), RC_OK);
            let len = match e.render() {
                Ok(n) => n,
                Err(_) => panic!("render failed"),
            };
            assert!(len > 1_000);
            assert!(e.last_draw_calls() <= 40);
        }
        assert_eq!(format_utc_day(20_812), "2026-12-25");
    }

    #[test]
    fn biome_mutator_switch_boost_awards_score_once() {
        let mut r = RunnerGame::new(SharbhWorld, 20_812, 0);
        r.obstacles.clear();
        r.obstacles.push(crate::core::runner::Obstacle {
            kind: crate::core::runner::ObstacleKind::SwitchBoost,
            lane: 1,
            z: 0.0,
            len: 4.0,
            phase: 0.0,
            triggered: false,
        });
        let s0 = r.score;
        r.tick(0.016, InputState::default(), &mut Vec::new());
        assert!(r.score >= s0 + 50);
        assert!(r.obstacles.iter().all(|o| o.triggered));
        let s1 = r.score;
        if let Some(o) = r.obstacles.first_mut() {
            o.z = 0.0;
        }
        r.tick(0.016, InputState::default(), &mut Vec::new());
        assert!(r.score < s1 + 50, "triggered boost must not re-fire");
    }

    #[test]
    fn phase4_rgbm_decode_resize_no_reupload_selection_drop_and_gamepad() {
        // 1. Both FS_PBR and FS_GEM must always decode RGBM texE unconditionally.
        assert!(FS_PBR.contains("return s.rgb*(s.a*6.0)"));
        assert!(FS_GEM.contains("return s.rgb*(s.a*6.0)"));

        // 2. InputState defaults sel_row/sel_col to 255 and decodes bytes 21/22.
        let def = InputState::default();
        assert_eq!(def.sel_row, 255);
        assert_eq!(def.sel_col, 255);
        let mut raw = [0u8; 64];
        raw[21] = 3;
        raw[22] = 5;
        let dec = InputState::decode(&raw);
        assert_eq!((dec.sel_row, dec.sel_col), (3, 5));

        // 3. FlagshipEngine::resize must not re-emit UploadShaders opcode 1.
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_METRO, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("init failed"),
        };
        assert!(eng.render().is_ok());
        assert_eq!(eng.cmd_bytes()[32], 1);
        assert_eq!(eng.resize(640, 360), RC_OK);
        assert!(eng.render().is_ok());
        assert_ne!(
            eng.cmd_bytes()[32],
            1,
            "resize must not re-upload shaders/meshes"
        );

        // 4. Match3Game selection bezel + drop_y refill decay.
        let mut m = Match3Game::new(SharbhWorld, 20_812, 0, 0);
        let mut frame = SceneFrame::default();
        m.build_scene(&mut frame);
        let base_inst = frame.instances.len();
        m.tick(
            0.016,
            InputState {
                sel_row: 2,
                sel_col: 3,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert_eq!(m.sel_cell, Some((2, 3)));
        m.build_scene(&mut frame);
        assert_eq!(frame.instances.len(), base_inst + 1);
        m.grid[0] = None;
        m.apply_gravity_and_refill();
        assert!(m.drop_y[0] > 0.5);
        let d0 = m.drop_y[0];
        m.tick(0.05, InputState::default(), &mut Vec::new());
        assert!(m.drop_y[0] < d0);
        m.tick(
            0.016,
            InputState {
                options: OPT_REDUCED_MOTION,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert_eq!(m.drop_y[0], 0.0);

        // 5. RunnerGame emits overhead gantry arches on alternating slabs.
        let r = RunnerGame::new(SharbhWorld, 20_812, 0);
        r.build_scene(&mut frame);
        assert!(
            frame
                .instances
                .iter()
                .filter(|d| d.mesh == crate::core::protocol::MeshId::BevelCube)
                .count()
                >= 21,
            "expected alternating gantry pylons and crossbars"
        );

        // 6. boot.js wires gamepad polling, haptics, and context restore re-init.
        let boot = emit_boot_js();
        assert!(boot.contains("getGamepads"));
        assert!(boot.contains("dual-rumble"));
        assert!(boot.contains("dv.setUint8(21,"));
        assert!(boot.contains("dv.setUint8(22,"));

        // 7. Phase 5 HDR IBL / bloom balance stays calibrated after RGBM decode fix.
        assert!(crate::core::scene::PostFxParams::default().bloom_threshold >= 1.1);
        assert!(FS_GEM.contains("fres*0.52"));
        assert!(FS_PBR.contains("ibl*F*0.55"));
    }

    #[test]
    fn breaker_launch_collision_powerups_biome_split_and_render() {
        use crate::core::breaker::{BreakerGame, BrickKind};
        use crate::core::protocol::GAME_ID_BREAKER;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_BREAKER, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("breaker init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);

        let mut b = BreakerGame::new(SharbhWorld, 20_812, 0, 0);
        let init_bricks = b.remaining_destructible();
        assert!(init_bricks >= 40);
        assert!(b.balls[0].stuck);
        b.tick(
            0.016,
            InputState {
                actions: IN_JUMP,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert!(!b.balls[0].stuck);

        // Place ball directly below a Crystal brick to verify SecurityGates capacitor split.
        let crystal = b
            .bricks
            .iter()
            .find(|br| br.kind == BrickKind::Crystal)
            .copied()
            .unwrap_or_else(|| panic!("expected crystal brick"));
        b.balls[0].x = crystal.x;
        b.balls[0].y = crystal.y - crystal.h * 0.5 - 0.1;
        b.balls[0].vx = 0.0;
        b.balls[0].vy = 10.0;
        b.tick(0.032, InputState::default(), &mut Vec::new());
        assert!(b.balls.len() >= 2, "crystal split should spawn extra ball");
        assert!(b.score >= 250);

        // Trigger laser bolt firing.
        b.laser_t = 5.0;
        b.laser_cd = 0.0;
        b.tick(
            0.016,
            InputState {
                actions: IN_JUMP,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert_eq!(b.bolts.len(), 2);

        let mut frame = SceneFrame::default();
        b.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("pointermove"));
    }

    #[test]
    fn tower_build_upgrade_combat_mutator_and_render() {
        use crate::core::protocol::{GAME_ID_TOWER, IN_SWAP};
        use crate::core::tower::{TowerGame, TowerKind};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_TOWER, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("tower init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);

        let mut g = TowerGame::new(SharbhWorld, 20_812, 0, 0);
        let (cr, cc) = (g.cursor_r, g.cursor_c);
        // Build Pulse turret (50) and upgrade to Level 2 (50).
        let mut aud = Vec::new();
        g.tick(
            0.016,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.towers.len(), 1);
        assert_eq!(g.towers[0].kind, TowerKind::Pulse);
        assert_eq!(g.towers[0].level, 1);
        assert_eq!(g.credits, 130);

        // Rising edge upgrade.
        g.tick(0.016, InputState::default(), &mut aud);
        g.tick(
            0.016,
            InputState {
                actions: IN_SWAP,
                sel_row: cr as u8,
                sel_col: cc as u8,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.towers[0].level, 2);
        assert_eq!(g.credits, 80);

        // Simulate 6s so Wave 1 spawns, Pulse fires, and CedarFirewall EMP triggers.
        for _ in 0..360 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert!(
            g.score > 55,
            "combat/EMP should raise score above build+upgrade"
        );
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("towerCell"));
    }

    #[test]
    fn pinball_plunger_flipper_bumper_mutator_and_render() {
        use crate::core::pinball::PinballGame;
        use crate::core::protocol::{GAME_ID_PINBALL, IN_JUMP, IN_LEFT, IN_RIGHT};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_PINBALL, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("pinball init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);

        let mut g = PinballGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        // Charge and release plunger via IN_JUMP.
        for _ in 0..8 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_JUMP,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        g.tick(1.0 / 60.0, InputState::default(), &mut aud);

        // Actuate both flippers upward.
        let rest_l = g.left_flipper_angle();
        let rest_r = g.right_flipper_angle();
        for _ in 0..6 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_LEFT | IN_RIGHT,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.left_flipper_angle() < rest_l);
        assert!(g.right_flipper_angle() > rest_r);

        // Simulate 4s of play; ball arcs into upper playfield and hits scoring elements.
        for _ in 0..240 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert!(g.live_balls() >= 1);
        assert!(
            g.score() > 0,
            "plunged ball should score off arch/rollovers/bumpers"
        );

        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid===5"));
    }
}
