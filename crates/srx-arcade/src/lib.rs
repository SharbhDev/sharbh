//! Pure-Rust zero-dependency procedural 3D WebGL2 arcade engine for Sharbh.

pub mod boot;
pub mod cedar;
pub mod math;
pub mod mesh;
pub mod protocol;
pub mod shaders;

use crate::cedar::{CedarGame, GameKind};
use crate::math::TICK_US;
use crate::mesh::{MeshData, build_all_meshes};
use crate::protocol::{
    ARCADE_ABI_VERSION, ARCADE_MAGIC, CMD_BUF_CAP, CmdOp, HEADER_SIZE, INPUT_BUF_LEN, InputState,
    MAX_AUDIO_EVENTS, MAX_VIEWPORT_DIM, OPT_RESTART, RC_INVALID_GAME, RC_OK, RC_OVERFLOW, push_u32,
};
use crate::shaders::{FS_SRC, VS_SRC};

/// Top-level standalone engine owned by `srx-arcade-sys`.
pub struct ArcadeEngine {
    width: u32,
    height: u32,
    accum_us: u32,
    dirty_gpu: bool,
    game: CedarGame,
    meshes: Vec<MeshData>,
    input_buf: [u8; INPUT_BUF_LEN],
    cmd_buf: Vec<u8>,
    audio_events: Vec<u8>,
}

impl ArcadeEngine {
    /// Initialize the engine for a supported `game_id`.
    pub fn new(
        game_id: u32,
        utc_day: u32,
        width: u32,
        height: u32,
        flags: u32,
    ) -> Result<Self, u32> {
        let Some(kind) = GameKind::from_id(game_id) else {
            return Err(RC_INVALID_GAME);
        };
        let mut input_buf = [0u8; INPUT_BUF_LEN];
        input_buf[1] = 255;
        input_buf[2] = 255;
        Ok(Self {
            width: width.clamp(1, MAX_VIEWPORT_DIM),
            height: height.clamp(1, MAX_VIEWPORT_DIM),
            accum_us: 0,
            dirty_gpu: true,
            game: CedarGame::new_for(kind, utc_day, flags as u8),
            meshes: build_all_meshes(),
            input_buf,
            cmd_buf: Vec::with_capacity(32 * 1024),
            audio_events: Vec::with_capacity(MAX_AUDIO_EVENTS),
        })
    }

    /// Update viewport dimensions and request GPU resource re-upload.
    pub fn resize(&mut self, width: u32, height: u32) -> u32 {
        self.width = width.clamp(1, MAX_VIEWPORT_DIM);
        self.height = height.clamp(1, MAX_VIEWPORT_DIM);
        self.dirty_gpu = true;
        RC_OK
    }

    /// Return mutable pointer to the fixed input buffer.
    pub fn input_ptr(&mut self) -> *mut u8 {
        self.input_buf.as_mut_ptr()
    }

    /// Return const pointer to the command buffer, or null when empty.
    pub fn cmd_ptr(&self) -> *const u8 {
        if self.cmd_buf.is_empty() {
            core::ptr::null()
        } else {
            self.cmd_buf.as_ptr()
        }
    }

    /// Advance fixed 60 Hz simulation accumulator by `dt_us` microseconds.
    pub fn tick(&mut self, dt_us: u32) -> u32 {
        let clamped = dt_us.min(50_000);
        self.accum_us = self.accum_us.saturating_add(clamped);
        let mut step_input = InputState::decode(&self.input_buf);
        let dt_s = (TICK_US as f32) / 1_000_000.0;
        let mut stepped = false;
        while self.accum_us >= TICK_US {
            self.accum_us -= TICK_US;
            self.game.tick(dt_s, step_input, &mut self.audio_events);
            step_input.options &= !OPT_RESTART;
            step_input.lane_click = 255;
            step_input.preset_choice = 255;
            stepped = true;
        }
        if !stepped
            && (step_input.actions != 0
                || step_input.lane_click <= 2
                || step_input.preset_choice <= 2
                || (step_input.options & OPT_RESTART != 0))
        {
            self.game.tick(0.0, step_input, &mut self.audio_events);
        }
        if self.audio_events.len() > MAX_AUDIO_EVENTS {
            self.audio_events.truncate(MAX_AUDIO_EVENTS);
        }
        RC_OK
    }

    /// Serialize [`ArcadeHeader`], audio cues, draw commands, and HUD JSON.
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
            self.cmd_buf.push(CmdOp::UploadShaders as u8);
            push_u32(
                &mut self.cmd_buf,
                u32::try_from(VS_SRC.len()).map_err(|_| RC_OVERFLOW)?,
            );
            push_u32(
                &mut self.cmd_buf,
                u32::try_from(FS_SRC.len()).map_err(|_| RC_OVERFLOW)?,
            );
            self.cmd_buf.extend_from_slice(VS_SRC.as_bytes());
            self.cmd_buf.extend_from_slice(FS_SRC.as_bytes());
            for m in &self.meshes {
                m.encode_upload(&mut self.cmd_buf);
            }
        }
        let draw_calls = self.game.emit_draw_commands(
            &mut self.cmd_buf,
            self.width as f32 / self.height.max(1) as f32,
        );
        let cmd_bytes = self.cmd_buf.len() - cmd_start;
        let hud_offset = self.cmd_buf.len();
        let hud_json = self.game.hud_json();
        self.cmd_buf.extend_from_slice(hud_json.as_bytes());
        let lens = [
            cmd_bytes,
            audio_count,
            hud_offset,
            hud_json.len(),
            self.cmd_buf.len(),
        ];
        if self.cmd_buf.len() > CMD_BUF_CAP || lens.iter().any(|&n| u32::try_from(n).is_err()) {
            self.dirty_gpu = was_dirty;
            self.cmd_buf.clear();
            return Err(RC_OVERFLOW);
        }
        let [
            cmd_bytes_u32,
            audio_count_u32,
            hud_offset_u32,
            hud_bytes_u32,
            total_len_u32,
        ] = lens.map(|n| n as u32);
        self.dirty_gpu = false;
        let words = [
            ARCADE_MAGIC,
            ARCADE_ABI_VERSION,
            cmd_bytes_u32,
            audio_count_u32,
            hud_offset_u32,
            hud_bytes_u32,
            self.game.header_flags(),
            draw_calls,
        ];
        for (i, w) in words.iter().enumerate() {
            self.cmd_buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        Ok(total_len_u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::{BOOT_JS_GZIP_HARD_CAP, render_boot_js};
    use crate::cedar::{Action, PayloadKind, SnPreset, score_grade, score_grade_for};
    use crate::math::{SplitMix64, delta_e_ok, format_utc_day, simulate_deutan};
    use crate::protocol::{
        AudioCue, GAME_ID_CEDAR, GAME_ID_LATTICE, GAME_ID_SWARM, GAME_ID_TOKENS, GAME_ID_UNDO,
        GAME_ID_VOICE, HDR_FLAG_GAME_OVER, HDR_FLAG_VICTORY, IN_FORBID, IN_XRAY,
        OPT_REDUCED_MOTION,
    };
    use crate::shaders::GLSL_MAX_BYTES;

    #[test]
    fn header_size_and_reject_unknown_game() {
        assert_eq!(HEADER_SIZE, 32);
        assert_eq!(
            ArcadeEngine::new(99, 20_000, 800, 600, 0).err(),
            Some(RC_INVALID_GAME)
        );
    }

    #[test]
    fn glsl_and_boot_js_stay_within_budget() {
        assert!(VS_SRC.len() + FS_SRC.len() <= GLSL_MAX_BYTES);
        assert!(FS_SRC.contains("uEye.x * 3.33"));
        assert!(FS_SRC.contains("abs(vPos.z + 2.2)"));
        assert!(FS_SRC.contains("smoothstep(0.0, 0.45, vPos.y)"));
        assert!(FS_SRC.contains("gp.xz"));
        assert!(FS_SRC.contains("irid"));
        assert!(FS_SRC.contains("vPos.y - 1.6"));
        assert!(FS_SRC.contains("reflect(-V,N)"));
        assert!(FS_SRC.contains("vPos.z*.08"));
        assert!(FS_SRC.contains("gl_FragCoord.xy"));
        assert!(FS_SRC.contains("rough=mix(.24,.62,gl)"));
        assert!(FS_SRC.contains("exp(-abs(vPos.x)"));
        let js = render_boot_js();
        assert!(js.contains("arcade_init"));
        assert!(js.contains("webgl2"));
        for needle in [
            "devicePixelRatio",
            "arcade_resize",
            "dual-rumble",
            "[data-act]",
            "arcade-cvd",
            "arcade-streak",
            "arcade-grade",
            "arcade-rule",
            "arcade-overdrive",
            "boss_hp",
            "\"danger\"",
            "\"perfect\"",
            "touchstart",
            "\"win\"",
            "\"over\"",
            "[14,1]",
            "mult",
            "IntersectionObserver",
            "R.contains",
            "dataset.seed",
            "\"r\"",
            "er(f.frequency",
            "k<=\"3\"",
            "o3",
            "\"mute\"",
        ] {
            assert!(js.contains(needle), "missing {needle} in boot.js");
        }
        assert!(js.len() < BOOT_JS_GZIP_HARD_CAP * 2);
    }

    #[test]
    fn daily_seed_and_calendar_are_deterministic() {
        let mut a = SplitMix64::from_daily_seed(1, 20_000);
        let mut b = SplitMix64::from_daily_seed(1, 20_000);
        assert_eq!(a.next_u64(), b.next_u64());
        assert_eq!(format_utc_day(0), "1970-01-01");
        assert_eq!(format_utc_day(20_809), "2026-12-22");
    }

    #[test]
    fn meshes_are_non_empty_and_indices_in_bounds() {
        let meshes = build_all_meshes();
        assert_eq!(meshes.len(), 8);
        assert!(meshes[0].vertex_count() >= 240);
        assert!(meshes[3].vertex_count() >= 88);
        assert!(meshes[4].vertex_count() >= 256);
        assert!(meshes[5].vertex_count() >= 120);
        for m in meshes {
            let vc = m.vertex_count() as u16;
            assert!(vc > 0);
            assert!(m.tris.iter().all(|&i| i < vc));
            assert!(m.lines.iter().all(|&i| i < vc));
        }
    }

    #[test]
    fn cedar_verdicts_grades_and_presets_work() {
        let mut g = CedarGame::new(20_809, 0);
        let mut aud = Vec::new();
        g.apply_action(Action::Forbid, &mut aud);
        assert!(g.score > 0);
        assert_eq!(g.streak, 1);
        g.apply_preset(SnPreset::BlockPrivateIp, &mut aud);
        assert_eq!(g.active_preset, Some(SnPreset::BlockPrivateIp));
        assert!(SnPreset::BlockPrivateIp.matches(PayloadKind::ForbidSsrf));
        assert_eq!(score_grade(9_500), "S+ KERNEL SENTINEL");
        assert_eq!(score_grade(7_500), "S VAULT WARDEN");
        assert_eq!(score_grade(5_500), "A GATEKEEPER");
        assert_eq!(score_grade(3_500), "B CONTAINED");
        assert_eq!(score_grade(1_500), "C WATCHLIST");
        assert_eq!(score_grade(100), "D BREACHED");
    }

    #[test]
    fn reduced_motion_and_cvd_separation_hold() {
        let mut g = CedarGame::new(20_809, OPT_REDUCED_MOTION);
        let mut aud = Vec::new();
        g.apply_action(Action::Forbid, &mut aud);
        assert_eq!(g.flash_timer, 0.0);
        let pass_d = simulate_deutan([0x38, 0xBD, 0xF8]);
        let warn_d = simulate_deutan([0xFD, 0xE6, 0x8A]);
        let fail_d = simulate_deutan([0xF8, 0x71, 0x71]);
        assert!(delta_e_ok(pass_d, fail_d) >= 0.12);
        assert!(delta_e_ok(pass_d, warn_d) >= 0.12);
    }

    #[test]
    fn render_emits_uploads_on_frame_zero_and_resize() {
        let mut e = ArcadeEngine::new(GAME_ID_CEDAR, 20_809, 960, 540, 0)
            .unwrap_or_else(|err| panic!("init failed: {err}"));
        let len0 = e.render().unwrap_or_else(|err| panic!("render 0: {err}"));
        assert!(len0 as usize > 2000);
        let buf = &e.cmd_buf;
        assert_eq!(
            u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            ARCADE_MAGIC
        );
        assert_eq!(
            u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            ARCADE_ABI_VERSION
        );
        let len1 = e.render().unwrap_or_else(|err| panic!("render 1: {err}"));
        assert!(len1 < len0);
        let _ = e.resize(1280, 720);
        let len2 = e.render().unwrap_or_else(|err| panic!("render 2: {err}"));
        assert!(len2 > len1);
        // Verify input toggles xray & forbid cleanly.
        e.input_buf[0] = IN_XRAY | IN_FORBID;
        assert_eq!(e.tick(TICK_US), RC_OK);
    }

    #[test]
    fn restart_works_on_sub_tick_frame_after_breach() {
        let mut e = ArcadeEngine::new(GAME_ID_CEDAR, 20_809, 960, 540, 0)
            .unwrap_or_else(|err| panic!("init failed: {err}"));
        e.game.hp = 0;
        e.game.score = 450;
        e.game.game_over = true;
        e.input_buf[3] = OPT_RESTART;
        assert_eq!(e.tick(8_333), RC_OK);
        assert_eq!(e.game.hp, 100);
        assert_eq!(e.game.score, 0);
        assert!(!e.game.game_over);
    }

    #[test]
    fn all_four_sharbh_games_initialize_render_and_restart() {
        let cases = [
            (
                GAME_ID_CEDAR,
                GameKind::Cedar,
                "CEDAR:BREACH",
                "https://sharbh.dev/learn/play/cedar/",
                "S+ KERNEL SENTINEL",
            ),
            (
                GAME_ID_UNDO,
                GameKind::Undo,
                "UNDO:REWIND",
                "https://sharbh.dev/learn/play/undo/",
                "S+ CHRONO SENTINEL",
            ),
            (
                GAME_ID_TOKENS,
                GameKind::Tokens,
                "TOKENS:CRUSH",
                "https://sharbh.dev/learn/play/tokens/",
                "S+ TOKEN ALCHEMIST",
            ),
            (
                GAME_ID_LATTICE,
                GameKind::Lattice,
                "LATTICE:TRISHULA",
                "https://sharbh.dev/learn/play/lattice/",
                "S+ TRISHULA SOVEREIGN",
            ),
            (
                GAME_ID_SWARM,
                GameKind::Swarm,
                "SWARM:REFINERY",
                "https://sharbh.dev/learn/play/swarm/",
                "S+ REFINERY SOVEREIGN",
            ),
            (
                GAME_ID_VOICE,
                GameKind::Voice,
                "VOICE:GUARD",
                "https://sharbh.dev/learn/play/voice/",
                "S+ ACOUSTIC WARDEN",
            ),
        ];
        for (id, kind, tag, url, top_grade) in cases {
            assert_eq!(GameKind::from_id(id), Some(kind));
            assert_eq!(score_grade_for(kind, 9_500), top_grade);
            let mut e = ArcadeEngine::new(id, 20_809, 960, 540, 0)
                .unwrap_or_else(|err| panic!("init {tag} failed: {err}"));
            let len = e
                .render()
                .unwrap_or_else(|err| panic!("render {tag}: {err}"));
            assert!(len as usize > 2000);
            let json = e.game.hud_json();
            assert!(json.contains(tag), "missing tag {tag} in {json}");
            assert!(json.contains(url), "missing url {url} in {json}");
            e.game
                .apply_preset(SnPreset::BlockPrivateIp, &mut Vec::new());
            assert_eq!(e.game.active_preset, Some(SnPreset::BlockPrivateIp));
            e.game.game_over = true;
            e.game.hp = 0;
            e.input_buf[3] = OPT_RESTART;
            assert_eq!(e.tick(8_333), RC_OK);
            assert_eq!(e.game.kind, kind);
            assert_eq!(e.game.hp, 100);
            assert!(!e.game.game_over);
        }
    }

    #[test]
    fn rewind_mechanic_and_reduced_motion_shake_suppression_hold() {
        use crate::cedar::Payload;
        let mut undo = CedarGame::new_for(GameKind::Undo, 20_809, 0);
        undo.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 0,
            z: -12.0,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        undo.apply_action(Action::Forbid, &mut Vec::new());
        assert!((undo.payloads[1].z - (-14.4)).abs() < 1e-4);

        let mut cedar = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        cedar.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 0,
            z: -12.0,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        cedar.apply_action(Action::Forbid, &mut Vec::new());
        assert!((cedar.payloads[1].z - (-12.0)).abs() < 1e-4);

        let mut rm = CedarGame::new_for(GameKind::Cedar, 20_809, OPT_REDUCED_MOTION);
        rm.apply_action(Action::Permit, &mut Vec::new());
        assert_eq!(rm.shake_timer, 0.0);
        assert!(VS_SRC.len() + FS_SRC.len() <= GLSL_MAX_BYTES);
    }

    #[test]
    fn boss_multihit_perfect_timing_and_overdrive_hold() {
        use crate::cedar::Payload;
        let mut g = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        g.payloads.clear();
        g.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: -10.0,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        g.focus = 0;
        g.apply_action(Action::Forbid, &mut Vec::new());
        let far_score = g.score;
        let far_focus = g.focus;

        let mut gp = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        gp.payloads.clear();
        gp.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: -2.2,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        gp.focus = 0;
        let mut perf_audio = Vec::new();
        gp.apply_action(Action::Forbid, &mut perf_audio);
        assert!(perf_audio.contains(&(AudioCue::PresetApply as u8)));
        assert_eq!(gp.score - far_score, 150);
        assert_eq!(gp.focus - far_focus, 10);
        assert!(gp.perfect_timer > 0.0);
        assert_eq!(gp.perfect_hits, 1);
        assert!(gp.hud_json().contains("\"perfect\":true"));
        assert!(gp.hud_json().contains("\"perf_hits\":1"));
        assert!(gp.hud_json().contains("\"mult\":"));
        assert!(gp.hud_json().contains("Perfect 1"));
        let mut gp_out = Vec::new();
        gp.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: -2.2,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        gp.focus_timer = 1.0;
        gp.streak = 6;
        let draws_fx = gp.emit_draw_commands(&mut gp_out, 16.0 / 9.0);
        gp.focus_timer = 0.0;
        gp.streak = 0;
        gp.hp = 100;
        gp.reduced_motion = true;
        gp.recoil = 0.0;
        gp.payloads.clear();
        gp_out.clear();
        assert!(draws_fx > gp.emit_draw_commands(&mut gp_out, 16.0 / 9.0));
        let mut wv = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        wv.wave = 1;
        wv.wave_cleared_count = 2;
        wv.ripple = 0.0;
        wv.apply_preset(SnPreset::BlockPrivateIp, &mut Vec::new());
        assert_eq!(wv.wave, 2);
        assert!(wv.ripple > 0.0);

        let mut b = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        b.payloads.clear();
        b.payloads.push(Payload {
            kind: PayloadKind::ForbidSsrf,
            lane: 1,
            z: -5.0,
            speed: 3.4,
            mutated: true,
            active: true,
            boss_hp: 3,
        });
        b.player_lane = 1;
        assert!(b.hud_json().contains("\"boss_hp\":3"));
        let base_boss_spd = b.payloads[0].speed;
        let boss_draws = b.emit_draw_commands(&mut Vec::new(), 16.0 / 9.0);
        b.payloads[0].boss_hp = 0;
        let reg_draws = b.emit_draw_commands(&mut Vec::new(), 16.0 / 9.0);
        assert!(boss_draws > reg_draws);
        b.payloads[0].boss_hp = 3;
        b.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!(b.payloads[0].boss_hp, 2);
        assert_eq!(b.payloads[0].lane, 2);
        assert!(b.shield_flash[2] >= 0.85);
        assert!(b.payloads[0].z < -10.0);
        b.player_lane = 2;
        b.payloads[0].z = -5.0;
        b.reduced_motion = false;
        b.ripple = 0.0;
        b.shake_timer = 0.0;
        b.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!(b.payloads[0].boss_hp, 1);
        assert!(b.ripple > 0.0 && b.shake_timer > 0.0);
        assert!(b.payloads[0].speed > base_boss_spd);
        b.reduced_motion = false;
        let draws_p2 = b.emit_draw_commands(&mut Vec::new(), 16.0 / 9.0);
        b.payloads[0].boss_hp = 2;
        let draws_p1 = b.emit_draw_commands(&mut Vec::new(), 16.0 / 9.0);
        assert!(draws_p2 >= draws_p1 + 2);
        b.payloads[0].boss_hp = 1;
        assert!(b.emit_draw_commands(&mut Vec::new(), 16.0 / 9.0) > 0);
        assert_eq!(b.payloads[0].lane, 0);
        let before_kill = b.score;
        b.player_lane = 0;
        b.payloads[0].z = -5.0;
        b.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!(b.payloads[0].boss_hp, 0);
        assert!(!b.payloads[0].active);
        assert!(b.score - before_kill >= 1_000);

        b.streak = 6;
        assert!(b.hud_json().contains("\"overdrive\":true"));
        b.hp = 20;
        let mut out = Vec::new();
        assert!(b.emit_draw_commands(&mut out, 16.0 / 9.0) > 0);
        b.reduced_motion = true;
        out.clear();
        assert!(b.emit_draw_commands(&mut out, 16.0 / 9.0) > 0);
        assert!(b.hud_json().contains("\"over\":false,\"won\":false"));
        b.wave = 4;
        b.wave_cleared_count = 20;
        b.hp = 100;
        let pre_win_100 = b.score;
        b.apply_preset(SnPreset::BlockPrivateIp, &mut Vec::new());
        assert!(b.victory && b.game_over);
        assert_eq!(b.score - pre_win_100, 350 + 1_500);
        let mut b90 = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        b90.wave = 4;
        b90.wave_cleared_count = 20;
        b90.hp = 90;
        let pre_win_90 = b90.score;
        b90.apply_preset(SnPreset::BlockPrivateIp, &mut Vec::new());
        assert_eq!(b90.score - pre_win_90, 350 + 900);
        assert_eq!(
            b.header_flags() & (HDR_FLAG_VICTORY | HDR_FLAG_GAME_OVER),
            HDR_FLAG_VICTORY | HDR_FLAG_GAME_OVER
        );
        assert!(b.hud_json().contains("\"won\":true"));
        assert!(b.hud_json().contains("\"over\":true"));
        b.payloads.clear();
        for (lane, z) in [(0u8, -4.0f32), (1, -2.2), (2, -4.0)] {
            b.payloads.push(Payload {
                kind: PayloadKind::ForbidSecret,
                lane,
                z,
                speed: 3.4,
                mutated: false,
                active: true,
                boss_hp: 0,
            });
        }
        b.player_lane = 1;
        out.clear();
        assert!(b.emit_draw_commands(&mut out, 16.0 / 9.0) > 0);
        b.reduced_motion = false;
        b.shield_flash[1] = 0.8;
        b.payloads[1].mutated = true;
        out.clear();
        let fx_draws = b.emit_draw_commands(&mut out, 16.0 / 9.0);
        b.reduced_motion = true;
        b.shield_flash[1] = 0.0;
        b.payloads[1].mutated = false;
        out.clear();
        assert!(fx_draws > b.emit_draw_commands(&mut out, 16.0 / 9.0));
        let mut ov = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        assert_eq!(
            crate::math::Mat4::trs([1.0, 2.0, 3.0], [2.0, 3.0, 4.0]),
            crate::math::Mat4::translation(1.0, 2.0, 3.0)
                .combine(crate::math::Mat4::scale(2.0, 3.0, 4.0))
        );
        ov.streak = 5;
        ov.hp = 80;
        ov.payloads.clear();
        ov.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: -2.2,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        ov.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 0,
            z: -10.0,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        ov.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!((ov.streak, ov.hp), (6, 85));
        assert!(ov.shield_flash[0] >= 0.45);
        assert!(ov.payloads[1].z < -11.0);
        ov.wave = 1;
        ov.wave_cleared_count = 2;
        ov.focus = 40;
        ov.player_lane = 0;
        ov.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!(ov.wave, 2);
        assert!(ov.focus >= 65);
        assert_eq!(ov.hp, 95);
        assert!(ov.wave_flash > 0.5);
        ov.victory = false;
        ov.perfect_hits = 2;
        out.clear();
        let chain_draws = ov.emit_draw_commands(&mut out, 16.0 / 9.0);
        ov.perfect_hits = 0;
        out.clear();
        assert!(chain_draws > ov.emit_draw_commands(&mut out, 16.0 / 9.0));
        ov.reduced_motion = false;
        ov.wave_flash = 0.8;
        out.clear();
        let wf_draws = ov.emit_draw_commands(&mut out, 16.0 / 9.0);
        ov.wave_flash = 0.0;
        out.clear();
        assert!(wf_draws > ov.emit_draw_commands(&mut out, 16.0 / 9.0));
        ov.wave_flash = 0.8;
        ov.hitstop_timer = 0.0;
        ov.tick(
            0.1,
            InputState {
                lane_click: 255,
                preset_choice: 255,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert!(ov.wave_flash < 0.8);
        ov.perfect_hits = 2;
        ov.streak = 0;
        ov.focus_timer = 0.0;
        ov.player_lane = 1;
        ov.payloads.clear();
        ov.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: -2.2,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        let before = ov.score;
        ov.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!(ov.score - before, 450);
        ov.focus = 0;
        ov.streak = 0;
        ov.focus_timer = 0.0;
        ov.veil_active = false;
        ov.perfect_timer = 0.0;
        ov.payloads.clear();
        ov.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: 0.0,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        let pre_clutch = ov.score;
        ov.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!((ov.score - pre_clutch, ov.focus), (300, 40));
        assert_eq!(ov.perfect_timer, 0.0);
        ov.payloads.clear();
        ov.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: -30.0,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        ov.reduced_motion = false;
        ov.focus_timer = 1.0;
        out.clear();
        let portal_draws = ov.emit_draw_commands(&mut out, 16.0 / 9.0);
        ov.payloads[0].z = -20.0;
        out.clear();
        assert!(portal_draws > ov.emit_draw_commands(&mut out, 16.0 / 9.0));
        ov.reduced_motion = true;
        out.clear();
        let rm_draws = ov.emit_draw_commands(&mut out, 16.0 / 9.0);
        ov.reduced_motion = false;
        out.clear();
        assert!(ov.emit_draw_commands(&mut out, 16.0 / 9.0) > rm_draws);
        ov.focus_timer = 0.0;
        ov.payloads.clear();
        ov.payloads.push(Payload {
            kind: PayloadKind::ForbidSsrf,
            lane: 1,
            z: -8.0,
            speed: 3.4,
            mutated: true,
            active: true,
            boss_hp: 2,
        });
        ov.reduced_motion = false;
        out.clear();
        assert!(ov.emit_draw_commands(&mut out, 16.0 / 9.0) > 0);
        ov.reduced_motion = true;
        out.clear();
        assert!(ov.emit_draw_commands(&mut out, 16.0 / 9.0) > 0);
        let mut pr = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        pr.active_preset = Some(SnPreset::BlockPrivateIp);
        pr.payloads.clear();
        pr.payloads.push(Payload {
            kind: PayloadKind::ForbidSsrf,
            lane: 0,
            z: -5.5,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        pr.recoil = 0.0;
        pr.ripple = 0.0;
        pr.shield_flash = [0.0; 3];
        pr.tick(
            0.05,
            InputState {
                lane_click: 255,
                preset_choice: 255,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert!(pr.recoil > 0.0 && pr.ripple > 0.0 && pr.shield_flash[0] > 0.0);
        let seal_draws = pr.emit_draw_commands(&mut out, 16.0 / 9.0);
        pr.active_preset = None;
        out.clear();
        assert!(seal_draws > pr.emit_draw_commands(&mut out, 16.0 / 9.0));
        pr.payloads.clear();
        pr.victory = false;
        pr.game_over = false;
        let base_end = pr.emit_draw_commands(&mut out, 16.0 / 9.0);
        pr.victory = true;
        pr.game_over = true;
        out.clear();
        assert!(pr.emit_draw_commands(&mut out, 16.0 / 9.0) >= base_end + 3);
        pr.victory = false;
        out.clear();
        assert!(pr.emit_draw_commands(&mut out, 16.0 / 9.0) > 0);
        let mut fc = CedarGame::new_for(GameKind::Cedar, 20_809, 0);
        fc.focus = 60;
        fc.focus_timer = 0.0;
        fc.ripple = 0.0;
        fc.shield_flash = [0.0; 3];
        fc.payloads.clear();
        fc.payloads.push(Payload {
            kind: PayloadKind::ForbidSecret,
            lane: 1,
            z: -10.0,
            speed: 3.4,
            mutated: false,
            active: true,
            boss_hp: 0,
        });
        fc.tick(
            0.016,
            InputState {
                actions: crate::protocol::IN_FOCUS,
                lane_click: 255,
                preset_choice: 255,
                ..InputState::default()
            },
            &mut Vec::new(),
        );
        assert_eq!(fc.focus, 10);
        assert!(fc.focus_timer > 0.0 && fc.ripple > 0.0 && fc.shield_flash[1] >= 0.9);
        assert!(fc.payloads[0].z < -11.0);
        fc.streak = 9;
        fc.focus = 20;
        fc.focus_timer = 0.0;
        fc.veil_active = false;
        fc.payloads[0].z = -10.0;
        let pre_m = fc.score;
        fc.apply_action(Action::Forbid, &mut Vec::new());
        assert_eq!((fc.streak, fc.focus), (10, 100));
        assert_eq!(fc.score - pre_m, 200 * 4 + 300);
    }

    #[test]
    fn fresh_engine_tick_does_not_fire_spurious_lane_click_or_preset() {
        let mut e = ArcadeEngine::new(GAME_ID_CEDAR, 20_809, 960, 540, 0)
            .unwrap_or_else(|err| panic!("init failed: {err}"));
        assert_eq!(e.game.player_lane, 1);
        assert_eq!(e.game.active_preset, None);
        assert_eq!(e.tick(8_333), RC_OK);
        assert_eq!(e.game.player_lane, 1);
        assert_eq!(e.game.active_preset, None);
        assert_eq!(e.tick(TICK_US), RC_OK);
        assert_eq!(e.game.player_lane, 1);
        assert_eq!(e.game.active_preset, None);
    }
}
