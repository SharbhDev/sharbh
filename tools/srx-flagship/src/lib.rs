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
        MESH_COUNT, OPT_REDUCED_MOTION, RC_INVALID_GAME, RC_OK,
    };
    use crate::core::runner::RunnerGame;
    use crate::core::scene::SceneFrame;
    use crate::core::sim::{FlagshipGame, WorldPack};
    use crate::core::webgl2::shaders::{FS_BAKE, FS_COMPOSITE, FS_GEM, FS_PBR, FS_SKY, FS_VFX};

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
            glsl_bytes <= 49_152,
            "GLSL {glsl_bytes} B exceeds 49,152 B cap"
        );
        assert_eq!(MESH_COUNT, 20);
        assert!(FS_BAKE.contains("key="));
        assert!(FS_SKY.contains("uSkyMode"));
        assert!(FS_PBR.contains("uPtPos"));
        assert!(FS_PBR.contains("evalLight"));
        assert!(FS_VFX.contains("vCol.rgb*vCol.a"));
        assert!(FS_GEM.contains("uSceneCopy"));
        assert!(FS_COMPOSITE.contains("uChroma"));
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

        // 7. PBR v2 HDR IBL / bloom balance stays calibrated across RGBM and RGBA16F.
        assert!(crate::core::scene::PostFxParams::default().bloom_threshold >= 1.1);
        assert!(FS_GEM.contains("fres*0.68"));
        assert!(FS_PBR.contains("ibl*(Fr+vec3(cc*0.18))*0.65"));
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
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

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
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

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
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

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

    #[test]
    fn drift_throttle_steer_drift_lap_mutator_and_render() {
        use crate::core::drift::DriftGame;
        use crate::core::protocol::{GAME_ID_DRIFT, IN_BOARD, IN_JUMP, IN_LEFT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_DRIFT, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("drift init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

        let mut g = DriftGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        // Accelerate and drift left to build speed, nitro, and score.
        let n0 = g.nitro();
        for _ in 0..40 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_JUMP,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.speed() > 8.0);
        for _ in 0..45 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_JUMP | IN_LEFT | IN_SWAP,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.nitro() > n0);
        assert!(g.score() > 0);
        assert!(g.lateral_offset().abs() <= 2.30);

        // Fire Nitro boost.
        let pre_boost = g.nitro();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.nitro() < pre_boost);

        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid===6"));
    }

    #[test]
    fn star_flight_fire_asteroid_mutator_nova_and_render() {
        use crate::core::protocol::{GAME_ID_STAR, IN_BOARD, IN_JUMP, IN_RIGHT, IN_SWAP};
        use crate::core::star::StarGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_STAR, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("star init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

        let mut g = StarGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        assert!(g.rock_count() >= 5);
        for _ in 0..25 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_RIGHT | IN_JUMP | IN_SWAP,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.ship_x() > 0.5);
        assert!(g.ship_y() > 0.0);
        assert!(g.bolt_count() > 0);
        assert_eq!(g.hull(), 100);

        let pre_e = g.energy();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.energy() < pre_e);

        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid===7"));
    }

    #[test]
    fn golf_aim_putt_bounce_mutator_and_render() {
        use crate::core::golf::GolfGame;
        use crate::core::protocol::{GAME_ID_GOLF, IN_BOARD, IN_LEFT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_GOLF, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("golf init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

        let mut g = GolfGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        let y0 = g.aim_yaw();
        for _ in 0..10 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_LEFT,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.aim_yaw() > y0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        let bx0 = g.ball_x();
        let bz0 = g.ball_z();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.strokes(), 1);
        for _ in 0..20 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert!((g.ball_x() - bx0).hypot(g.ball_z() - bz0) > 0.5);

        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid>=5&&gid<=11"));
    }

    #[test]
    fn pool_aim_break_collision_pocket_and_render() {
        use crate::core::pool::PoolGame;
        use crate::core::protocol::{GAME_ID_POOL, IN_BOARD, IN_LEFT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_POOL, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("pool init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

        let mut g = PoolGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        let y0 = g.aim_yaw();
        let s0 = g.shots_left();
        let cx0 = g.cue_x();
        let cz0 = g.cue_z();
        for _ in 0..4 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_LEFT,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.aim_yaw() > y0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.shots_left(), s0 - 1);
        for _ in 0..24 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert!((g.cue_x() - cx0).hypot(g.cue_z() - cz0) > 1.0);

        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid>=5&&gid<=11"));
    }

    #[test]
    fn bowl_aim_roll_pin_knock_and_render() {
        use crate::core::bowl::BowlGame;
        use crate::core::protocol::{GAME_ID_BOWL, IN_BOARD, IN_LEFT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_BOWL, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("bowl init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);
        for _ in 0..120 {
            assert_eq!(eng.tick(16_667), RC_OK);
            assert!(eng.render().is_ok());
        }

        let mut g = BowlGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_LEFT | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.aim_x() < 0.0);
        g.tick(
            1.0 / 60.0,
            InputState {
                options: OPT_REDUCED_MOTION,
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        let z0 = g.ball_z();
        for _ in 0..70 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert!(g.ball_z() < z0 - 10.0);
        assert!(g.standing_pins() < 10);

        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid>=5&&gid<=11"));
    }

    #[test]
    fn hockey_physics_mallet_hit_wall_bounce_ai_and_goal_scoring() {
        use crate::core::hockey::HockeyGame;
        use crate::core::protocol::{GAME_ID_HOCKEY, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_HOCKEY, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("hockey init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);

        let mut g = HockeyGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        // Side-wall bounce inverts horizontal motion and keeps puck inside rink.
        g.set_puck_for_test(3.0, 0.0, 8.0, 0.0);
        for _ in 0..8 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert!(g.puck_pos().0 < 3.0);

        // Mallet strike triggers Laser Dash boost and sends puck upward.
        let (mx, mz) = g.mallet_pos();
        g.set_puck_for_test(mx, mz - 0.65, 0.0, 4.0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        for _ in 0..6 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert!(g.score() > 0);

        // Scoring into upper goal increments player_goals and resets face-off.
        for expected in 1..=7u8 {
            g.set_puck_for_test(0.0, -5.2, 0.0, -14.0);
            for _ in 0..6 {
                g.tick(1.0 / 60.0, InputState::default(), &mut aud);
            }
            assert_eq!(g.player_goals(), expected);
        }
        assert!(g.hud().victory);

        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid>=5&&gid<=11"));
    }

    #[test]
    fn stack_shift_rotate_hard_drop_line_clear_and_render() {
        use crate::core::protocol::{GAME_ID_STACK, IN_BOARD, IN_JUMP, IN_RIGHT, IN_SWAP};
        use crate::core::stack::StackGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_STACK, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("stack init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());
        assert!(eng.last_draw_calls() <= 40);

        let mut g = StackGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        let (x0, _) = g.piece_xy();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_RIGHT | IN_JUMP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.piece_xy().0 >= x0);
        g.fill_row_for_test(17);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.lines() >= 1 && g.score() >= 100);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid===12"));
    }

    #[test]
    fn maze_move_collect_power_core_mutator_and_render() {
        use crate::core::maze::MazeGame;
        use crate::core::protocol::{GAME_ID_MAZE, IN_BOARD, IN_LEFT, IN_RIGHT};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_MAZE, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("maze init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());

        let mut g = MazeGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        let left0 = g.pellets_left();
        for _ in 0..20 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_RIGHT,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.pellets_left() <= left0);
        g.set_player_for_test(1.0, 1.0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_LEFT,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.fright_active());
        let s0 = g.score();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.score() >= s0);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(!frame.refractive.is_empty());
        assert!(emit_boot_js().contains("gid===13"));
    }

    #[test]
    fn cycle_steer_boost_mutator_and_render() {
        use crate::core::cycle::CycleGame;
        use crate::core::protocol::{GAME_ID_CYCLE, IN_BOARD, IN_JUMP, IN_RIGHT};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_CYCLE, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("cycle init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok());

        let mut g = CycleGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_RIGHT | IN_JUMP,
                ..InputState::default()
            },
            &mut aud,
        );
        for _ in 0..10 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_JUMP,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert_eq!(g.player_dir(), 1);
        assert!(g.score() > 0);
        let s0 = g.score();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.score() >= s0 + 35);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid===14"));
    }

    #[test]
    fn cyber_roll_initializes_rolls_and_renders() {
        use crate::core::protocol::{GAME_ID_ROLL, IN_JUMP, IN_RIGHT, IN_SWAP};
        use crate::core::roll::RollGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_ROLL, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("roll init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = RollGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_RIGHT | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        for _ in 0..30 {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: IN_JUMP,
                    ..InputState::default()
                },
                &mut aud,
            );
        }
        assert!(g.marble_pos()[2] < -0.5);
        assert!(g.gems_collected() >= 1);
        assert!(g.score() >= 100);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid===15"));
    }

    #[test]
    fn cyber_cross_initializes_hops_and_renders() {
        use crate::core::cross::CrossGame;
        use crate::core::protocol::{GAME_ID_CROSS, IN_JUMP, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_CROSS, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("cross init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = CrossGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.row(), 1);
        assert!(g.score() >= 40);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid===16"));
    }

    #[test]
    fn cyber_tank_initializes_fires_and_renders() {
        use crate::core::protocol::{GAME_ID_TANK, IN_BOARD, IN_SWAP};
        use crate::core::tank::TankGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_TANK, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("tank init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = TankGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.shells_active() >= 1);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid===17"));
    }

    #[test]
    fn cyber_hop_initializes_hops_and_renders() {
        use crate::core::hop::HopGame;
        use crate::core::protocol::{GAME_ID_HOP, IN_LEFT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_HOP, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("hop init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = HopGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_LEFT | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.pos(), (1, 0));
        assert!(g.score() >= 55);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid===18"));
    }

    #[test]
    fn cyber_invade_initializes_fires_and_renders() {
        use crate::core::invade::InvadeGame;
        use crate::core::protocol::{GAME_ID_INVADE, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_INVADE, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("invade init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = InvadeGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.active_bolts() >= 1);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_bomber_initializes_drops_detonates_and_renders() {
        use crate::core::bomber::BomberGame;
        use crate::core::protocol::{GAME_ID_BOMBER, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_BOMBER, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("bomber init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = BomberGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.active_bombs(), 1);
        assert!(g.mutator_active());
        for _ in 0..150 {
            g.tick(1.0 / 60.0, InputState::default(), &mut aud);
        }
        assert_eq!(g.active_bombs(), 0);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_meteor_initializes_fires_mutates_and_renders() {
        use crate::core::meteor::MeteorGame;
        use crate::core::protocol::{GAME_ID_METEOR, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_METEOR, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("meteor init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = MeteorGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.active_bolts() >= 1);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_missile_initializes_fires_mutates_and_renders() {
        use crate::core::missile::MissileGame;
        use crate::core::protocol::{GAME_ID_MISSILE, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_MISSILE, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("missile init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = MissileGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.active_bolts() >= 1);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_lander_initializes_thrusts_mutates_and_renders() {
        use crate::core::lander::LanderGame;
        use crate::core::protocol::{GAME_ID_LANDER, IN_BOARD, IN_JUMP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_LANDER, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("lander init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = LanderGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.thrusting());
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_viper_initializes_fires_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_VIPER, IN_BOARD, IN_SWAP};
        use crate::core::viper::ViperGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_VIPER, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("viper init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = ViperGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        assert!(g.segment_count() >= 10);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_vortex_initializes_fires_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_VORTEX, IN_BOARD, IN_SWAP};
        use crate::core::vortex::VortexGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_VORTEX, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("vortex init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = VortexGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_dig_initializes_pumps_mutates_and_renders() {
        use crate::core::dig::DigGame;
        use crate::core::protocol::{GAME_ID_DIG, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_DIG, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("dig init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = DigGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.pumping());
        assert!(g.foe_count() >= 3);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_defend_initializes_fires_mutates_and_renders() {
        use crate::core::defend::DefendGame;
        use crate::core::protocol::{GAME_ID_DEFEND, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_DEFEND, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("defend init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = DefendGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        assert!(g.foe_count() >= 1);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_joust_initializes_flaps_mutates_and_renders() {
        use crate::core::joust::JoustGame;
        use crate::core::protocol::{GAME_ID_JOUST, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_JOUST, 20_812, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("joust init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = JoustGame::new(SharbhWorld, 20_812, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.vy() > 0.0);
        assert!(g.knight_count() >= 4);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_climb_initializes_jumps_mutates_and_renders() {
        use crate::core::climb::ClimbGame;
        use crate::core::protocol::{GAME_ID_CLIMB, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_CLIMB, 20_813, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("climb init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = ClimbGame::new(SharbhWorld, 20_813, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.vy() > 0.0);
        assert!(g.barrel_count() >= 2);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_blitz_initializes_fires_mutates_and_renders() {
        use crate::core::blitz::BlitzGame;
        use crate::core::protocol::{GAME_ID_BLITZ, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_BLITZ, 20_814, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("blitz init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = BlitzGame::new(SharbhWorld, 20_814, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        assert!(g.foe_count() >= 4);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_slice_initializes_carves_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_SLICE, IN_BOARD, IN_JUMP};
        use crate::core::slice::SliceGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_SLICE, 20_815, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("slice init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = SliceGame::new(SharbhWorld, 20_815, 0, 0);
        let mut aud = Vec::new();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.claimed_pct() > 0);
        assert!(g.sparx_count() >= 1);
        assert!(g.is_drawing());
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_burst_initializes_fires_mutates_and_renders() {
        use crate::core::burst::BurstGame;
        use crate::core::protocol::{GAME_ID_BURST, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_BURST, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("burst init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = BurstGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.orb_count() >= 15);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.shot_active());
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_dash_initializes_digs_mutates_and_renders() {
        use crate::core::dash::DashGame;
        use crate::core::protocol::{GAME_ID_DASH, IN_BOARD, IN_LEFT};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_DASH, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("dash init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = DashGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.boulder_count() >= 6);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD | IN_LEFT,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.gem_count() >= 1);
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_slide_initializes_kicks_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_SLIDE, IN_BOARD, IN_SWAP};
        use crate::core::slide::SlideGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_SLIDE, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("slide init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = SlideGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.block_count() >= 5);
        assert!(g.drone_count() >= 3);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.sliding_active());
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_vial_initializes_rotates_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_VIAL, IN_BOARD, IN_SWAP};
        use crate::core::vial::VialGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_VIAL, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("vial init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = VialGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        let start_viruses = g.virus_count();
        assert!(start_viruses >= 6);
        assert_eq!(g.pill_orient(), 0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.pill_orient(), 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(g.virus_count() < start_viruses);
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_raid_initializes_fires_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_RAID, IN_BOARD, IN_SWAP};
        use crate::core::raid::RaidGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_RAID, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("raid init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = RaidGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.target_count() >= 5);
        assert_eq!(g.fuel_pct(), 100);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_lode_initializes_digs_mutates_and_renders() {
        use crate::core::lode::LodeGame;
        use crate::core::protocol::{GAME_ID_LODE, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_LODE, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("lode init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = LodeGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.gold_remaining() >= 6);
        assert!(g.guard_count() >= 2);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.pit_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_rover_initializes_jumps_fires_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_ROVER, IN_BOARD, IN_JUMP, IN_SWAP};
        use crate::core::rover::RoverGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_ROVER, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("rover init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = RoverGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.hazard_count() >= 5);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.jumping());
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 2);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_heli_initializes_flies_fires_mutates_and_renders() {
        use crate::core::heli::HeliGame;
        use crate::core::protocol::{GAME_ID_HELI, IN_BOARD, IN_JUMP, IN_RIGHT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_HELI, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("heli init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = HeliGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.bunker_count() >= 3);
        assert_eq!(g.cabin_count(), 0);
        assert_eq!(g.rescued_count(), 0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_RIGHT | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_lift_initializes_rides_fires_mutates_and_renders() {
        use crate::core::lift::LiftGame;
        use crate::core::protocol::{GAME_ID_LIFT, IN_BOARD, IN_ROLL, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_LIFT, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("lift init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = LiftGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.intel_remaining() >= 4);
        assert!(g.guard_count() >= 4);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_ROLL | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_dive_initializes_swims_fires_mutates_and_renders() {
        use crate::core::dive::DiveGame;
        use crate::core::protocol::{GAME_ID_DIVE, IN_BOARD, IN_ROLL, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_DIVE, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("dive init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = DiveGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.hazard_count() >= 5);
        assert_eq!(g.crew_count(), 0);
        assert_eq!(g.rescued_count(), 0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_ROLL | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        assert!(g.oxygen_pct() <= 100);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        let mut frame = SceneFrame::default();
        g.build_scene(&mut frame);
        assert!(!frame.instances.is_empty());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_dome_initializes_orbits_fires_mutates_and_renders() {
        use crate::core::dome::DomeGame;
        use crate::core::protocol::{GAME_ID_DOME, IN_BOARD, IN_ROLL, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_DOME, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("dome init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = DomeGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(g.ring_segments_alive(), 36);
        assert_eq!(g.mine_count(), 0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_ROLL | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_fort_initializes_flies_fires_mutates_and_renders() {
        use crate::core::fort::FortGame;
        use crate::core::protocol::{GAME_ID_FORT, IN_BOARD, IN_ROLL, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_FORT, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("fort init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = FortGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert!(g.target_count() >= 4);
        assert!(g.gate_count() >= 2);
        assert_eq!(g.fuel_pct(), 100);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_ROLL | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.bolt_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_disc_initializes_throws_parries_mutates_and_renders() {
        use crate::core::disc::DiscGame;
        use crate::core::protocol::{GAME_ID_DISC, IN_BOARD, IN_JUMP, IN_RIGHT, IN_ROLL, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_DISC, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("disc init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = DiscGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(g.ai_shields_left(), 3);
        assert_eq!(g.player_shields_left(), 3);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_SWAP | IN_RIGHT,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.disc_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_ROLL,
                ..InputState::default()
            },
            &mut aud,
        );
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_chef_initializes_moves_peppers_mutates_and_renders() {
        use crate::core::chef::ChefGame;
        use crate::core::protocol::{GAME_ID_CHEF, IN_BOARD, IN_RIGHT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_CHEF, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("chef init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = ChefGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(g.slab_count(), 12);
        assert_eq!(g.seated_count(), 0);
        assert_eq!(g.pepper_charges(), 4);
        assert!(g.drone_count() >= 2);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_RIGHT | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert_eq!(g.pepper_charges(), 3);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_serve_initializes_pours_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_SERVE, IN_BOARD, IN_JUMP, IN_SWAP};
        use crate::core::serve::ServeGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_SERVE, 20_816, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("serve init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = ServeGame::new(SharbhWorld, 20_816, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(g.lane_count(), 4);
        assert!(g.patron_count() >= 3);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mug_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_rally_initializes_smokes_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_RALLY, IN_BOARD, IN_RIGHT, IN_SWAP};
        use crate::core::rally::RallyGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_RALLY, 20_817, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("rally init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = RallyGame::new(SharbhWorld, 20_817, 0, 0);
        let mut aud = Vec::new();
        assert!(g.flag_count() >= 8);
        assert!(g.chaser_count() >= 2);
        let f0 = g.fuel_level();
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_RIGHT | IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.smoke_count() >= 1);
        assert!(g.fuel_level() < f0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_pipe_initializes_places_mutates_and_renders() {
        use crate::core::pipe::PipeGame;
        use crate::core::protocol::{GAME_ID_PIPE, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_PIPE, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("pipe init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = PipeGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(g.grid_size(), 7);
        assert_eq!(g.flow_len(), 1);
        assert!(g.goal_len() >= 10);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.placed_count() >= 2);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_sweep_initializes_reveals_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_SWEEP, IN_BOARD, IN_JUMP, IN_SWAP};
        use crate::core::sweep::SweepGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_SWEEP, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("sweep init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));

        let mut g = SweepGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(g.grid_size(), 7);
        assert_eq!(g.mine_count(), 8);
        assert_eq!(g.revealed_count(), 0);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_JUMP,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.revealed_count() >= 1);
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_SWAP,
                ..InputState::default()
            },
            &mut aud,
        );
        g.tick(
            1.0 / 60.0,
            InputState {
                actions: IN_BOARD,
                ..InputState::default()
            },
            &mut aud,
        );
        assert!(g.mutator_active());
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_push_initializes_pushes_mutates_and_renders() {
        use crate::core::protocol::{GAME_ID_PUSH, IN_BOARD, IN_RIGHT, IN_SWAP};
        use crate::core::push::PushGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_PUSH, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("push init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));
        let mut g = PushGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(
            (g.grid_size(), g.crate_count(), g.docked_count()),
            (7, 2, 0)
        );
        let act = |a| InputState {
            actions: a,
            ..InputState::default()
        };
        g.tick(1.0 / 60.0, act(IN_RIGHT), &mut aud);
        assert_eq!(g.moves(), 1);
        g.tick(1.0 / 60.0, act(IN_SWAP), &mut aud);
        assert_eq!(g.moves(), 0);
        g.tick(1.0 / 60.0, act(IN_BOARD), &mut aud);
        assert!(g.mutator_active() && g.docked_count() >= 1);
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_flip_initializes_toggles_mutates_and_renders() {
        use crate::core::flip::FlipGame;
        use crate::core::protocol::{
            GAME_ID_FLIP, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_SWAP,
        };
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_FLIP, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("flip init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));
        let mut g = FlipGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        assert_eq!((g.grid_size(), g.cursor(), g.par_moves()), (5, (2, 2), 3));
        let start_lit = g.lit_count();
        assert!(start_lit > 0);
        let act = |a| InputState {
            actions: a,
            ..InputState::default()
        };
        // Toggle center cross twice to prove GF(2) involution.
        g.tick(1.0 / 60.0, act(IN_SWAP), &mut aud);
        assert_eq!(g.moves(), 1);
        g.tick(1.0 / 60.0, act(0), &mut aud);
        g.tick(1.0 / 60.0, act(IN_SWAP), &mut aud);
        assert_eq!(g.lit_count(), start_lit);
        // Move cursor left and toggle single cell via Cedar Lock mutator.
        g.tick(1.0 / 60.0, act(IN_LEFT), &mut aud);
        assert_eq!(g.cursor(), (1, 2));
        let before_mut = g.is_lit(1, 2);
        g.tick(1.0 / 60.0, act(IN_BOARD), &mut aud);
        assert!(g.mutator_active());
        assert_ne!(g.is_lit(1, 2), before_mut);
        // Verify stage 0 is solvable by replaying its generator pattern.
        let mut s = FlipGame::new(SharbhWorld, 20_818, 0, 0);
        let step = |g: &mut FlipGame<SharbhWorld>, a, aud: &mut Vec<u8>| {
            g.tick(1.0 / 60.0, act(a), aud);
            g.tick(1.0 / 60.0, act(0), aud);
        };
        step(&mut s, IN_SWAP, &mut aud);
        for _ in 0..2 {
            step(&mut s, IN_LEFT, &mut aud);
            step(&mut s, IN_JUMP, &mut aud);
        }
        step(&mut s, IN_SWAP, &mut aud);
        for _ in 0..4 {
            step(&mut s, IN_RIGHT, &mut aud);
            step(&mut s, IN_ROLL, &mut aud);
        }
        step(&mut s, IN_SWAP, &mut aud);
        assert_eq!(s.stage(), 1);
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_lock_initializes_rotates_mutates_and_renders() {
        use crate::core::lock::LockGame;
        use crate::core::protocol::{GAME_ID_LOCK, IN_BOARD, IN_LEFT, IN_RIGHT, IN_ROLL, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_LOCK, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("lock init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));
        let mut g = LockGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        assert_eq!((g.ring_count(), g.slot_count(), g.par_moves()), (4, 8, 4));
        assert_eq!(g.aligned_count(), 0);
        let act = |a| InputState {
            actions: a,
            ..InputState::default()
        };
        let step = |g: &mut LockGame<SharbhWorld>, a, aud: &mut Vec<u8>| {
            g.tick(1.0 / 60.0, act(a), aud);
            g.tick(1.0 / 60.0, act(0), aud);
        };
        step(&mut g, IN_RIGHT, &mut aud);
        assert_eq!((g.ring_pos(0), g.moves()), (2, 1));
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!(g.ring_pos(0), 6);
        step(&mut g, IN_BOARD, &mut aud);
        assert!(g.mutator_active() && g.ring_pos(0) == 0);
        // Solve stage 0 with 4 IN_LEFT turns across rings 0..4.
        let mut s = LockGame::new(SharbhWorld, 20_818, 0, 0);
        for r in 0..4 {
            step(&mut s, IN_LEFT, &mut aud);
            if r < 3 {
                step(&mut s, IN_ROLL, &mut aud);
            }
        }
        assert_eq!(s.stage(), 1);
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_beam_initializes_reflects_mutates_and_renders() {
        use crate::core::beam::BeamGame;
        use crate::core::protocol::{GAME_ID_BEAM, IN_BOARD, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_BEAM, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("beam init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));
        let mut g = BeamGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        assert_eq!(
            (g.grid_size(), g.mirror_count(), g.aligned_mirrors()),
            (6, 2, 0)
        );
        assert_eq!(g.cursor(), (3, 1));
        assert!(g.beam_len() >= 4);
        let act = |a| InputState {
            actions: a,
            ..InputState::default()
        };
        g.tick(1.0 / 60.0, act(IN_SWAP), &mut aud);
        assert_eq!((g.aligned_mirrors(), g.moves()), (1, 1));
        g.tick(1.0 / 60.0, act(0), &mut aud);
        g.tick(1.0 / 60.0, act(IN_BOARD), &mut aud);
        // Aligning the second mirror completes stage 0 and advances to stage 1.
        assert_eq!(g.stage(), 1);
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_sort_picks_drops_rejects_illegal_mutates_and_clears() {
        use crate::core::protocol::{GAME_ID_SORT, IN_BOARD, IN_LEFT, IN_RIGHT, IN_SWAP};
        use crate::core::sort::SortGame;
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_SORT, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("sort init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));
        let mut g = SortGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        let step = |g: &mut SortGame<SharbhWorld>, a: u32, aud: &mut Vec<u8>| {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: a,
                    ..InputState::default()
                },
                aud,
            );
            g.tick(1.0 / 60.0, InputState::default(), aud);
        };
        assert_eq!((g.disks(), g.peg_len(0), g.peg_top(0)), (3, 3, Some(1)));
        // Move disk 1 from peg 0 to peg 2.
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!(g.held(), Some((1, 0)));
        step(&mut g, IN_RIGHT, &mut aud);
        step(&mut g, IN_RIGHT, &mut aud);
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!((g.moves(), g.peg_top(2)), (1, Some(1)));
        // Reject placing disk 2 on top of disk 1.
        step(&mut g, IN_LEFT, &mut aud);
        step(&mut g, IN_LEFT, &mut aud);
        step(&mut g, IN_SWAP, &mut aud);
        step(&mut g, IN_RIGHT, &mut aud);
        step(&mut g, IN_RIGHT, &mut aud);
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!(g.held(), Some((2, 0)));
        // Mutator returns held disk and shifts disk 1 along optimal cycle (2 -> 1).
        step(&mut g, IN_BOARD, &mut aud);
        assert!(g.mutator_used() && g.held().is_none() && g.peg_top(1) == Some(1));
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_peg_selects_jumps_rejects_illegal_mutates_and_clears() {
        use crate::core::peg::PegGame;
        use crate::core::protocol::{GAME_ID_PEG, IN_BOARD, IN_JUMP, IN_LEFT, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_PEG, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("peg init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));
        let mut g = PegGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        let step = |g: &mut PegGame<SharbhWorld>, a: u32, aud: &mut Vec<u8>| {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: a,
                    ..InputState::default()
                },
                aud,
            );
            g.tick(1.0 / 60.0, InputState::default(), aud);
        };
        assert_eq!((g.peg_count(), g.cursor(), g.moves()), (4, (3, 1), 0));
        // Select (3,1), move left twice to (1,1), jump over (2,1).
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!(g.selected(), Some((3, 1)));
        step(&mut g, IN_LEFT, &mut aud);
        step(&mut g, IN_LEFT, &mut aud);
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!((g.peg_count(), g.moves()), (3, 1));
        // Reject illegal 1-cell jump from (1,0) to (1,1) (occupied) or (1,2) with no src.
        step(&mut g, IN_JUMP, &mut aud);
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!(g.selected(), Some((1, 0)));
        // Cedar Jump executes one legal capture: (1,0)->(1,2), leaving 2 pegs.
        step(&mut g, IN_BOARD, &mut aud);
        assert!(g.mutator_used() && g.selected().is_none() && g.peg_count() == 2);
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }

    #[test]
    fn cyber_pair_flips_matches_mutates_and_renders() {
        use crate::core::pair::PairGame;
        use crate::core::protocol::{GAME_ID_PAIR, IN_BOARD, IN_JUMP, IN_RIGHT, IN_ROLL, IN_SWAP};
        let mut eng = match FlagshipEngine::new(SharbhWorld, GAME_ID_PAIR, 20_818, 960, 540, 0) {
            Ok(x) => x,
            Err(_) => panic!("pair init failed"),
        };
        assert_eq!(eng.tick(16_667), RC_OK);
        assert!(eng.render().is_ok_and(|n| n > 1_000));
        let mut g = PairGame::new(SharbhWorld, 20_818, 0, 0);
        let mut aud = Vec::new();
        let step = |g: &mut PairGame<SharbhWorld>, a: u32, aud: &mut Vec<u8>| {
            g.tick(
                1.0 / 60.0,
                InputState {
                    actions: a,
                    ..InputState::default()
                },
                aud,
            );
            g.tick(1.0 / 60.0, InputState::default(), aud);
        };
        assert_eq!(
            (g.total_tiles(), g.total_pairs(), g.matched_pairs()),
            (12, 6, 0)
        );
        let Some(s0) = g.symbol_at(0) else {
            panic!("missing symbol 0");
        };
        let Some(m) = (1..12).find(|&i| g.symbol_at(i) == Some(s0)) else {
            panic!("missing matching pair");
        };
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!(g.first_flip(), Some(0));
        for _ in 0..(m % 4) {
            step(&mut g, IN_RIGHT, &mut aud);
        }
        for _ in 0..(m / 4) {
            step(&mut g, IN_ROLL, &mut aud);
        }
        step(&mut g, IN_SWAP, &mut aud);
        assert_eq!((g.matched_pairs(), g.moves()), (1, 1));
        for _ in 0..(m / 4) {
            step(&mut g, IN_JUMP, &mut aud);
        }
        step(&mut g, IN_BOARD, &mut aud);
        assert!(g.mutator_used() && g.matched_pairs() == 2);
        assert!(emit_boot_js().contains("gid>=19&&gid<=56"));
    }
}
