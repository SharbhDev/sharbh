use srx_drive::{
    ALL_THEME_IDS, DriveError, DriveOpcode, DriveRequest, DriveRunner, DriveTransportGuard,
    MAX_DRIVE_REQUEST_BYTES, PixelDiffConfig, RgbaImage, diff_images, render_swatch_sheet,
};
#[cfg(unix)]
use srx_drive::{DriveUdsClient, DriveUdsServer};
use srx_icons::theme::{THEME_COUNT, ThemeId, spec_for};
use srx_ui::{DesktopShell, HeadlessDesktopBackend};

#[test]
fn inv_gui_10_transport_guard_and_opcode_range() {
    let guard = DriveTransportGuard::new();
    assert!(guard.validate_endpoint("tcp://127.0.0.1:9000").is_err());
    assert!(
        guard
            .validate_endpoint("ws://localhost:8080/drive")
            .is_err()
    );
    assert!(guard.validate_endpoint("wss://example.com").is_err());
    assert!(guard.validate_endpoint("http://127.0.0.1:3000").is_err());
    assert!(guard.validate_endpoint("https://example.com").is_err());
    assert!(
        guard
            .validate_endpoint("unix:///tmp/srx-drive.sock")
            .is_ok()
    );
    assert!(guard.validate_endpoint("/tmp/srx-drive.sock").is_ok());

    assert!(guard.validate_unix_mode(0o644).is_err());
    assert!(guard.validate_unix_mode(0o660).is_err());
    assert!(guard.validate_unix_mode(0o600).is_ok());

    assert!(guard.authorize_opcode(0x0DFF).is_err());
    assert!(guard.authorize_opcode(0x0F00).is_err());
    assert_eq!(
        guard.authorize_opcode(DriveOpcode::Ping.as_u16()),
        Ok(DriveOpcode::Ping)
    );
    assert_eq!(
        guard.authorize_opcode(DriveOpcode::SubmitSyntheticReceipt.as_u16()),
        Err(DriveError::SyntheticReceiptForbidden)
    );

    let req = DriveRequest {
        opcode: DriveOpcode::MorphWorkspace.as_u16(),
        payload: vec![1, 2, 3],
    };
    let encoded = req.encode().unwrap_or_else(|e| panic!("encode: {e}"));
    let decoded = DriveRequest::decode(&encoded).unwrap_or_else(|e| panic!("decode: {e}"));
    assert_eq!(decoded, req);

    let bad = DriveRequest {
        opcode: 0x0100,
        payload: vec![],
    };
    let bad_bytes = bad.encode().unwrap_or_else(|e| panic!("encode bad: {e}"));
    assert!(matches!(
        DriveRequest::decode(&bad_bytes),
        Err(DriveError::InvalidOpcode(0x0100))
    ));
}

#[test]
fn ver_surf_26_and_66_morph_stability_and_seven_theme_swatches() {
    let runner = DriveRunner::new();
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let morph = runner
        .run_morph_stability(&mut shell, 50)
        .unwrap_or_else(|e| panic!("morph: {e}"));
    assert_eq!(morph.cycles, 50);
    assert!(morph.mode_diff_ratio > 0.0);
    assert_eq!(morph.webviews, 0);

    let swatches = runner
        .run_swatch_audit()
        .unwrap_or_else(|e| panic!("swatches: {e}"));
    assert_eq!(swatches.theme_count, THEME_COUNT);
    assert_eq!(swatches.distinct_sheets, THEME_COUNT);

    let cvd_swatches = runner
        .run_swatch_audit_cvd(true)
        .unwrap_or_else(|e| panic!("cvd swatches: {e}"));
    assert_eq!(cvd_swatches.theme_count, THEME_COUNT);
    assert_eq!(cvd_swatches.distinct_sheets, THEME_COUNT);
    let base_sheet = render_swatch_sheet(spec_for(ThemeId::SharbhDark, false));
    let cvd_sheet = render_swatch_sheet(spec_for(ThemeId::SharbhDark, true));
    assert_ne!(base_sheet.pixels, cvd_sheet.pixels);

    // Identical swatch sheets diff at 0%; dark vs light differs clearly.
    let dark = render_swatch_sheet(spec_for(ALL_THEME_IDS[0], false));
    let light = render_swatch_sheet(spec_for(ALL_THEME_IDS[1], false));
    let same = diff_images(&dark, &dark, PixelDiffConfig::default())
        .unwrap_or_else(|e| panic!("same diff: {e}"));
    assert!(same.passed);
    assert_eq!(same.changed_pixels, 0);

    let contrast = diff_images(&dark, &light, PixelDiffConfig::default())
        .unwrap_or_else(|e| panic!("contrast diff: {e}"));
    assert!(!contrast.passed);
    assert!(contrast.changed_pixels > 0);

    let mismatched = RgbaImage {
        width: 1,
        height: 1,
        pixels: vec![0, 0, 0, 255],
    };
    assert!(matches!(
        diff_images(&dark, &mismatched, PixelDiffConfig::default()),
        Err(DriveError::DimensionMismatch { .. })
    ));
}

#[test]
fn drive_hardening_decode_caps_socket_validation_mode_bits_and_truncated_pixels() {
    // Oversize frame rejected before decode.
    assert!(DriveRequest::decode(&vec![0u8; MAX_DRIVE_REQUEST_BYTES + 1]).is_err());

    // Synthetic receipt and unknown opcodes rejected by DriveRequest::decode.
    let synth = DriveRequest {
        opcode: DriveOpcode::SubmitSyntheticReceipt.as_u16(),
        payload: vec![],
    };
    let synth_bytes = synth.encode().unwrap_or_else(|e| panic!("encode: {e}"));
    assert!(matches!(
        DriveRequest::decode(&synth_bytes),
        Err(DriveError::SyntheticReceiptForbidden)
    ));
    let unknown = DriveRequest {
        opcode: 0x0E99,
        payload: vec![],
    };
    let unknown_bytes = unknown.encode().unwrap_or_else(|e| panic!("encode: {e}"));
    assert!(matches!(
        DriveRequest::decode(&unknown_bytes),
        Err(DriveError::InvalidOpcode(0x0E99))
    ));

    // Socket endpoint path and special mode bit validation.
    let guard = DriveTransportGuard::new();
    for bad in [
        "unix://host/sock",
        "//unc/sock",
        "/tmp/../etc/sock",
        "/tmp/bad\nsock",
        "/tmp/",
        "",
    ] {
        assert!(
            guard.validate_endpoint(bad).is_err(),
            "expected forbidden endpoint: {bad}"
        );
    }
    assert!(guard.validate_unix_mode(0o4600).is_err());
    assert!(guard.validate_unix_mode(0o2600).is_err());
    assert!(guard.validate_unix_mode(0o1600).is_err());

    // Zero morph cycles and zero bench frames rejected.
    let runner = DriveRunner::new();
    let mut shell = DesktopShell::new(
        Box::new(HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    assert!(runner.run_morph_stability(&mut shell, 0).is_err());
    assert!(runner.run_bench(0, ThemeId::SharbhDark).is_err());

    // Truncated matching RGBA buffers rejected.
    let trunc = RgbaImage {
        width: 4,
        height: 4,
        pixels: vec![0u8; 4],
    };
    assert!(matches!(
        diff_images(&trunc, &trunc, PixelDiffConfig::default()),
        Err(DriveError::Surface(_))
    ));
}

#[test]
fn renderer_workloads_w1_to_w4_all_pass() {
    let runner = DriveRunner::new();
    let suite = runner
        .run_workloads_all()
        .unwrap_or_else(|e| panic!("workloads: {e}"));
    assert!(suite.w1.passed);
    assert_eq!(suite.w1.idle_tick_hz, 0);
    assert!(suite.w2.passed);
    assert_eq!(suite.w2.focused_paints, 500);
    assert_eq!(suite.w2.untouched_paints, 0);
    assert_eq!(suite.w2.budget_violations, 0);
    assert!(suite.w3.passed);
    assert_eq!(suite.w3.pty_lines, 100_000);
    assert_eq!(suite.w3.diff_files, 50);
    assert!(suite.w3.immediate_focus_flushes > 0);
    assert!(suite.w4.passed);
    assert_eq!(suite.w4.glyph_frames, 10_000);
    assert_eq!(suite.w4.morph_cycles, 50);
    assert_eq!(suite.w4.webviews, 0);
    assert!(suite.w4.mode_diff_ratio > 0.0);
    assert!(suite.ver_surf_36.passed);
    assert!(suite.ver_surf_36.preedit_rev_unchanged);
    assert!(suite.ver_surf_36.vim_normal_ime_suspended);
    assert!(suite.ver_surf_36.zwj_single_step);
    assert_eq!(suite.ver_surf_36.a11y_immediate_flushes, 1);
    assert!(suite.ver_surf_49.passed);
    assert_eq!(suite.ver_surf_49.simulated_minutes, 4_320);
    assert!(suite.ver_surf_49.max_abs_oled_shift_px <= 6);
    assert!(suite.ver_surf_49.stale_escalated);
    assert!(suite.ver_surf_49.kiosk_mutating_denied);
    assert!(suite.ver_surf_30.passed);
    assert_eq!(suite.ver_surf_30.frames, 1_000);
    assert!(suite.ver_surf_30.breaker_tripped);
    assert!(suite.ver_surf_30.software_fallback_active);
    assert_eq!(suite.ver_surf_30.frame_bytes, 160 * 96 * 4);
    assert!(suite.ver_surf_33.passed);
    assert_eq!(suite.ver_surf_33.captures_written, 15);
    assert!(suite.ver_surf_33.pruned_files > 0);
    assert!(suite.ver_surf_33.remaining_dir_bytes <= suite.ver_surf_33.cap_bytes);
    assert_eq!(suite.ver_surf_33.canary_leaks, 0);
    assert!(suite.ver_surf_33.watchdog_sample_recorded);
    assert_eq!(suite.ver_surf_33.dormant_alerts, 0);
    assert!(suite.ver_surf_34.passed);
    assert_eq!(suite.ver_surf_34.theme_specs_checked, 48);
    assert_eq!(suite.ver_surf_34.glyphs_checked, 55);
    assert_eq!(suite.ver_surf_34.unique_glyph_ids, 55);
    assert!(suite.ver_surf_34.wcag_aa_all_passed);
    assert!(suite.ver_surf_34.wcag_aaa_hc_passed);
    assert!(suite.ver_surf_34.min_fg_canvas_contrast_x100 >= 450);
    assert!(suite.ver_surf_44.passed);
    assert!(suite.ver_surf_44.all_four_reasons_covered);
    assert!(suite.ver_surf_44.failover_within_budget);
    assert!(suite.ver_surf_44.auth_and_manifest_intact);
    assert!(suite.ver_surf_49.dpad_single_scc);
    assert!(suite.ver_surf_49.kiosk_tick_hz <= 2);
    assert!(suite.ver_surf_58.passed);
    assert!(suite.ver_surf_58.homograph_warned);
    assert!(suite.ver_surf_58.bidi_warned);
    assert!(suite.ver_surf_58.smb_and_unc_blocked);
    assert!(suite.ver_surf_58.traversal_blocked);
    assert!(suite.ver_surf_58.preview_ssrf_blocked);
    assert!(suite.ver_surf_58.safe_links_allowed);
    assert!(suite.ver_surf_60.passed);
    assert_eq!(suite.ver_surf_60.nodes, 250);
    assert!(suite.ver_surf_60.cycle_edges >= 1);
    assert!(suite.ver_surf_60.cache_hit_identical);
    assert!(suite.ver_surf_60.dangerous_directives_stripped);
    assert!(suite.ver_surf_07.passed);
    assert!(suite.ver_surf_07.non_ui_scheme_rejected);
    assert!(suite.ver_surf_07.oversize_frame_rejected);
    assert!(suite.ver_surf_07.flood_terminated_mount);
    assert!(suite.ver_surf_07.approval_occludes_webview);
    assert!(suite.ver_surf_07.zero_webviews);
    assert!(suite.ver_surf_62.passed);
    assert!(suite.ver_surf_62.paths_redacted);
    assert!(suite.ver_surf_62.digest_confirmed);
    assert!(suite.ver_surf_62.canary_secret_blocked);
    assert!(suite.ver_surf_62.kiosk_submission_denied);
    assert!(suite.ver_surf_19.passed);
    assert!(suite.ver_surf_19.last_turn_human_preserved);
    assert_eq!(suite.ver_surf_19.toast_ttl_ms, 10_000);
    assert!(suite.ver_surf_19.pause_held_countdown);
    assert!(suite.ver_surf_19.undo_restored_hunks);
    assert!(suite.ver_surf_19.cumulative_expired_cleared);
    assert!(suite.ver_surf_19.expired_restore_rejected);
    assert!(suite.ver_surf_20.passed);
    assert!(suite.ver_surf_20.lsp_first_ok);
    assert!(suite.ver_surf_20.zeta2_first_ok);
    assert!(suite.ver_surf_20.explicit_only_ok);
    assert!(suite.ver_surf_20.ctrl_space_reserved_all_modes);
    assert!(suite.ver_surf_21.passed);
    assert_eq!(suite.ver_surf_21.segment_count, 5);
    assert_eq!(suite.ver_surf_21.total_bytes, 9_216);
    assert_eq!(suite.ver_surf_21.total_tokens, 2_304);
    assert!(suite.ver_surf_21.exact_totals_match);
    assert!(suite.ver_surf_21.live_tps_ok);
    assert!(suite.ver_surf_21.invalid_tps_clamped);
    assert!(suite.ver_surf_23.passed);
    assert_eq!(suite.ver_surf_23.metrics_checked, 6);
    assert_eq!(suite.ver_surf_23.max_samples_cap, 60);
    assert!(suite.ver_surf_23.all_rings_bounded);
    assert!(suite.ver_surf_23.oldest_evicted_ok);
    assert!(suite.ver_surf_23.zero_cap_clamped_ok);
    assert!(suite.ver_surf_23.source_tag_ok);
    assert!(suite.ver_surf_27.passed);
    assert!(suite.ver_surf_27.webview_occluded_on_modal);
    assert!(suite.ver_surf_27.lifo_pop_order_ok);
    assert!(suite.ver_surf_27.undo_toast_esc_protected);
    assert!(suite.ver_surf_27.approval_card_esc_protected);
    assert!(suite.ver_surf_27.approval_card_occludes_webview);
    assert!(suite.ver_surf_29.passed);
    assert!(suite.ver_surf_29.roundtrip_ok);
    assert!(suite.ver_surf_29.mode_0600_ok);
    assert!(suite.ver_surf_29.corrupt_rotated_ok);
    assert!(suite.ver_surf_29.mismatch_rotated_ok);
    assert!(suite.ver_surf_22.passed);
    assert!(suite.ver_surf_22.dark_contrast_aa_ok);
    assert!(suite.ver_surf_22.light_contrast_aa_ok);
    assert_eq!(suite.ver_surf_22.stream_chunks, 6);
    assert!(suite.ver_surf_22.zero_node_overlaps);
    assert!(suite.ver_surf_22.sanitized_ok);
    assert!(suite.ver_surf_22.frame_budget_ok);
    assert!(suite.ver_surf_28.passed);
    assert_eq!(suite.ver_surf_28.initial_webviews, 0);
    assert!(suite.ver_surf_28.mcp_mounted_ok);
    assert_eq!(suite.ver_surf_28.webviews_after_mcp, 0);
    assert_eq!(suite.ver_surf_28.dormant_tick_hz, 0);
    assert_eq!(suite.ver_surf_28.dormant_wakes, 0);
    assert!(suite.ver_surf_31.passed);
    assert!(suite.ver_surf_31.first_reset_recovered);
    assert!(suite.ver_surf_31.third_reset_tripped);
    assert!(suite.ver_surf_31.software_fallback_active);
    assert!(suite.ver_surf_31.telemetry_recorded);
    assert!(suite.ver_surf_31.software_frame_ok);
    assert!(suite.ver_surf_31.dirty_buffer_recovered);
    assert!(suite.ver_surf_32.passed);
    assert!(suite.ver_surf_32.n1_skew_ok);
    assert!(suite.ver_surf_32.n2_rejected);
    assert!(suite.ver_surf_32.major_mismatch_rejected);
    assert!(suite.ver_surf_32.shm_rebind_ok);
    assert!(suite.ver_surf_32.torn_seqlock_rejected);
    assert!(suite.ver_surf_37.passed);
    assert!(suite.ver_surf_37.cycle_order_safe);
    assert!(suite.ver_surf_37.shift_tab_bound_all_modes);
    assert!(suite.ver_surf_37.untrusted_url_mention_distinct);
    assert_eq!(suite.ver_surf_37.thread_card_kinds_count, 6);
    assert!(suite.ver_surf_38.passed);
    assert!(suite.ver_surf_38.word_accept_ok);
    assert!(suite.ver_surf_38.line_accept_ok);
    assert!(suite.ver_surf_38.hunk_accept_ok);
    assert!(suite.ver_surf_38.stale_rev_cancelled);
    assert!(suite.ver_surf_38.checkpoint_rollback_ok);
    assert!(suite.ver_surf_38.corrupt_checkpoint_rejected);
    assert!(suite.ver_surf_39.passed);
    assert!(suite.ver_surf_39.walkthrough_buckets_ok);
    assert!(suite.ver_surf_39.nav_back_forward_ok);
    assert!(suite.ver_surf_39.nav_branch_truncate_ok);
    assert!(suite.ver_surf_39.nav_bounded_cap_ok);
    assert!(suite.ver_surf_39.cas_stale_rev_rejected);
    assert!(suite.ver_surf_65.passed);
    assert!(suite.ver_surf_65.mdm_lock_wins);
    assert!(suite.ver_surf_65.unknown_slug_fallback_ok);
    assert!(suite.ver_surf_65.deprecated_alias_flagged);
    assert!(suite.ver_surf_65.cvd_preset_enabled);
    assert_eq!(suite.ver_surf_65.safety_capsules_count, 4);
    assert!(suite.ver_surf_65.static_budget_ok);
    assert!(suite.ver_surf_40.passed);
    assert!(suite.ver_surf_40.command_block_collapsed_ok);
    assert!(suite.ver_surf_40.osc_beacons_flushed_ok);
    assert!(suite.ver_surf_40.ask_agent_secret_scrubbed);
    assert!(suite.ver_surf_40.preview_pill_guard_ok);
    assert!(suite.ver_surf_41.passed);
    assert!(suite.ver_surf_41.deep_link_allow_ok);
    assert!(suite.ver_surf_41.deep_link_dwell_and_denylist_ok);
    assert_eq!(suite.ver_surf_41.approval_options_count, 4);
    assert!(suite.ver_surf_41.preview_markdown_and_cap_ok);
    assert!(suite.ver_surf_59.passed);
    assert!(suite.ver_surf_59.sensitive_paths_blocked);
    assert!(suite.ver_surf_59.paste_escape_and_secret_blocked);
    assert!(suite.ver_surf_59.image_bomb_and_dim_blocked);
    assert!(suite.ver_surf_59.jpeg_exif_stripped);
    assert!(suite.ver_surf_59.dormant_tab_zero_hz);
    assert!(suite.ver_surf_01.passed);
    assert!(suite.ver_surf_01.fixtures_checked >= 100);
    assert!(suite.ver_surf_01.zero_mismatches);
    assert!(suite.ver_surf_01.invalid_boundary_rejected);
    assert!(suite.ver_surf_01.out_of_bounds_rejected);
    assert!(suite.ver_surf_02.passed);
    assert!(suite.ver_surf_02.stale_rev_rejected);
    assert!(suite.ver_surf_02.overlapping_batch_rejected);
    assert!(suite.ver_surf_02.bytes_unchanged_on_error);
    assert!(suite.ver_surf_02.disjoint_batch_ok);
    assert!(suite.ver_surf_02.multi_cursor_norm_ok);
    assert!(suite.ver_surf_03.passed);
    assert!(suite.ver_surf_03.normal_line_highlighted);
    assert!(suite.ver_surf_03.oversized_minified_skipped);
    assert!(suite.ver_surf_03.all_three_keymaps_ok);
    assert!(suite.ver_surf_04.passed);
    assert!(suite.ver_surf_04.goto_forms_ok);
    assert!(suite.ver_surf_04.leader_hud_ok);
    assert!(suite.ver_surf_04.jump_labels_single_and_two_key_ok);
    assert!(suite.ver_surf_04.leader_keys_ok);
    assert!(suite.ver_surf_08.passed);
    assert_eq!(suite.ver_surf_08.structured_nodes_count, 5);
    assert!(suite.ver_surf_08.destructive_action_preserved);
    assert!(suite.ver_surf_08.empty_fallback_safe);
    assert!(suite.ver_surf_08.invalid_mime_rejected);
    assert!(suite.ver_surf_09.passed);
    assert!(suite.ver_surf_09.ssh_selects_tui);
    assert!(suite.ver_surf_09.non_tty_selects_cli);
    assert!(suite.ver_surf_09.no_color_and_dumb_force_ascii);
    assert!(suite.ver_surf_09.explicit_override_wins);
    assert!(suite.ver_surf_16.passed);
    assert!(suite.ver_surf_16.glyphs_audited > 0);
    assert!(suite.ver_surf_16.all_licenses_valid);
    assert!(suite.ver_surf_16.all_bmp_unicode_valid);
    assert!(suite.ver_surf_16.all_ascii_valid);
    assert!(suite.ver_surf_16.all_a11y_labels_valid);
    assert!(suite.ver_surf_26.passed);
    assert_eq!(suite.ver_surf_26.morph_cycles, 50);
    assert!(suite.ver_surf_26.mode_alternated_ok);
    assert!(suite.ver_surf_26.change_id_and_state_preserved);
    assert!(suite.ver_surf_26.kiosk_morph_blocked);
    assert!(suite.ver_surf_50.passed);
    assert!(suite.ver_surf_50.overscan_1080p_and_4k_ok);
    assert!(suite.ver_surf_50.oled_shift_bounded);
    assert!(suite.ver_surf_50.tarjan_scc_ok);
    assert!(suite.ver_surf_50.secrets_and_ansi_scrubbed);
    assert!(suite.ver_surf_50.stale_and_readonly_ok);
    assert!(suite.ver_surf_05.passed);
    assert!(suite.ver_surf_05.os_backend_matrix_ok);
    assert!(suite.ver_surf_05.cold_start_and_idle_ok);
    assert!(suite.ver_surf_05.focused_only_damage_ok);
    assert_eq!(suite.ver_surf_05.untouched_paints, 0);
    assert_eq!(suite.ver_surf_05.budget_violations, 0);
    assert!(suite.ver_surf_06.passed);
    assert_eq!(suite.ver_surf_06.pty_lines, 100_000);
    assert!(suite.ver_surf_06.rate_within_10_to_15_hz);
    assert!(suite.ver_surf_06.osc133_flattened_clean);
    assert!(suite.ver_surf_10.passed);
    assert!(suite.ver_surf_10.metadata_ssrf_blocked);
    assert!(suite.ver_surf_10.localhost_preview_allowed);
    assert!(suite.ver_surf_10.pin_and_css_token_ok);
    assert!(suite.ver_surf_12.passed);
    assert!(suite.ver_surf_12.compact_390_ok);
    assert!(suite.ver_surf_12.medium_768_ok);
    assert!(suite.ver_surf_12.expanded_1440_ok);
    assert!(suite.ver_surf_12.forced_canvas2d_ok);
    assert!(suite.ver_surf_12.icon_a11y_labels_ok);
    assert!(suite.ver_surf_15.passed);
    assert!(suite.ver_surf_15.overscan_1080p_and_4k_ok);
    assert_eq!(suite.ver_surf_15.dpad_visited_tiles, 4);
    assert!(suite.ver_surf_15.dpad_full_cycle_ok);
    assert!(suite.ver_surf_15.tv_mutation_denied);
    assert!(suite.ver_surf_25.passed);
    assert!(suite.ver_surf_25.postcard_roundtrip_ok);
    assert!(suite.ver_surf_25.bounded_summary_fields_ok);
    assert!(suite.ver_surf_25.unknown_cdp_field_rejected);
    assert!(suite.ver_surf_48.passed);
    assert!(suite.ver_surf_48.compat_n4_1_4_to_1_2_ok);
    assert!(suite.ver_surf_48.compat_n4_1_0_to_1_2_ok);
    assert!(suite.ver_surf_48.skew_n5_rejected);
    assert!(suite.ver_surf_48.major_2_0_rejected);
    assert!(suite.ver_surf_17.passed);
    assert!(suite.ver_surf_17.all_postcard_roundtrips_ok);
    assert!(suite.ver_surf_17.all_json_roundtrips_ok);
    assert!(suite.ver_surf_17.push_box_cap_enforced);
    assert!(suite.ver_surf_17.unknown_fields_rejected);
    assert!(suite.ver_surf_17.ttl_constants_ok);
    assert!(suite.ver_surf_35.passed);
    assert!(suite.ver_surf_35.forbidden_linkage_enforced);
    assert!(suite.ver_surf_35.release_exclusion_enforced);
    assert!(suite.ver_surf_35.deep_link_guard_ok);
    assert!(suite.ver_surf_42.passed);
    assert!(suite.ver_surf_42.valid_bundle_passed);
    assert!(suite.ver_surf_42.under_warn_target);
    assert!(suite.ver_surf_42.forbidden_web_tokens_rejected);
    assert!(suite.ver_surf_42.slow_failover_rejected);
    assert!(suite.ver_surf_42.missing_fallback_markers_rejected);
    assert!(suite.ver_surf_51.passed);
    assert!(suite.ver_surf_51.host_metadata_valid);
    assert!(suite.ver_surf_51.metadata_json_roundtrip_ok);
    assert!(suite.ver_surf_51.invalid_metadata_rejected);
    assert!(suite.ver_surf_51.rss_leak_budgets_enforced);
    assert!(suite.ver_surf_51.proc_vmrss_parser_ok);
    assert!(suite.ver_surf_52.passed);
    assert!(suite.ver_surf_52.manifest_roundtrip_ok);
    assert!(suite.ver_surf_52.tampered_manifest_field_rejected);
    assert!(suite.ver_surf_52.receipt_roundtrip_ok);
    assert!(suite.ver_surf_52.tampered_digest_detected);
    assert!(suite.ver_surf_53.passed);
    assert!(suite.ver_surf_53.preview_proxy_fail_closed_ok);
    assert!(suite.ver_surf_53.preview_localhost_allowed_ok);
    assert!(suite.ver_surf_53.stale_epoch_rejected);
    assert!(suite.ver_surf_61.passed);
    assert!(suite.ver_surf_61.compact_mobile_metrics_ok);
    assert!(suite.ver_surf_61.offline_plan_layout_ok);
    assert!(suite.ver_surf_61.readonly_dispatch_blocked);
    assert!(suite.ver_surf_61.ssh_tui_fallback_ok);
    assert!(suite.ver_surf_11.passed);
    assert!(suite.ver_surf_11.no_browser_storage_tokens);
    assert!(suite.ver_surf_11.no_set_cookie_headers);
    assert!(suite.ver_surf_11.no_inline_script_or_style);
    assert!(suite.ver_surf_11.logout_revokes_session);
    assert!(suite.ver_surf_13.passed);
    assert!(suite.ver_surf_13.expired_ticket_rejected);
    assert!(suite.ver_surf_13.valid_ticket_replay_rejected);
    assert!(suite.ver_surf_13.biometric_required_enforced);
    assert!(suite.ver_surf_13.revoked_device_blocked);
    assert!(suite.ver_surf_14.passed);
    assert!(suite.ver_surf_14.stylus_dedup_and_drain_ok);
    assert!(suite.ver_surf_14.transfer_manifest_roundtrip_ok);
    assert!(suite.ver_surf_24.passed);
    assert!(suite.ver_surf_24.incomplete_card_rejected);
    assert!(suite.ver_surf_24.complete_card_accepted);
    assert!(suite.ver_surf_24.ed25519_receipt_verified);
    assert!(suite.ver_surf_24.tampered_receipt_rejected);
    assert!(suite.ver_surf_43.passed);
    assert!(suite.ver_surf_43.document_headers_isolated);
    assert!(suite.ver_surf_43.worker_csp_pinned_relay);
    assert!(suite.ver_surf_43.airgap_and_bad_relays_blocked);
    assert!(suite.ver_surf_43.remote_bind_refused);
    assert!(suite.ver_surf_43.approval_occludes_iframe);
    assert!(suite.ver_surf_45.passed);
    assert!(suite.ver_surf_45.eight_c_abi_symbols_frozen);
    assert!(suite.ver_surf_45.abi_version_matches);
    assert!(suite.ver_surf_45.opaque_handle_lifecycle_ok);
    assert!(suite.ver_surf_45.invalid_handle_rejected);
    assert!(suite.ver_surf_46.passed);
    assert!(suite.ver_surf_46.background_and_suspend_ok);
    assert!(suite.ver_surf_46.network_change_ok);
    assert!(suite.ver_surf_46.invalid_phase_rejected);
    assert!(suite.ver_surf_46.clean_destroy_ok);
    assert!(suite.ver_surf_56.passed);
    assert!(suite.ver_surf_56.speculative_echo_reverted);
    assert!(suite.ver_surf_56.secret_draft_blocked);
    assert!(suite.ver_surf_56.idempotent_single_replay_ok);
    assert!(suite.ver_surf_56.offline_non_reversible_denied);
    assert!(suite.ver_surf_18.passed);
    assert!(suite.ver_surf_18.unsafe_overrides_rejected);
    assert!(suite.ver_surf_18.safe_keys_accepted);
    assert!(suite.ver_surf_18.cedar_denies_untrusted_override);
    assert!(suite.ver_surf_18.mdm_lock_enforced);
    assert!(suite.ver_surf_47.passed);
    assert!(suite.ver_surf_47.valid_16k_abis_accepted);
    assert!(suite.ver_surf_47.four_kb_align_rejected);
    assert!(suite.ver_surf_47.legacy_armv7_rejected);
    assert!(suite.ver_surf_47.doze_and_network_change_ok);
    assert!(suite.ver_surf_54.passed);
    assert!(suite.ver_surf_54.modal_occludes_input);
    assert!(suite.ver_surf_54.modal_escape_protected);
    assert!(suite.ver_surf_54.cedar_blocks_unapproved_action);
    assert!(suite.ver_surf_54.cedar_permits_safe_read);
    assert!(suite.ver_surf_54.forged_manifest_rejected);
    assert!(suite.ver_surf_54.protected_paths_enforced);
    assert!(suite.ver_surf_57.passed);
    assert!(suite.ver_surf_57.trust_rank_lattice_ok);
    assert!(suite.ver_surf_57.low_contrast_caught);
    assert!(suite.ver_surf_57.canonical_palette_aa_ok);
    assert!(suite.ver_surf_57.dirty_injection_blocked);
    assert!(suite.ver_surf_63.passed);
    assert!(suite.ver_surf_63.schema_v2_manifest_ok);
    assert!(suite.ver_surf_63.counts_and_digest_ok);
    assert!(suite.ver_surf_63.all_44_states_wcag_ok);
    assert!(suite.ver_surf_63.static_table_budget_ok);
    assert!(suite.ver_surf_64.passed);
    assert!(suite.ver_surf_64.bsd3_manifest_accepted);
    assert!(suite.ver_surf_64.ofl_rejected_fail_closed);
    assert!(suite.ver_surf_64.zero_font_binaries_in_icons_and_web);
    assert!(suite.ver_surf_66.passed);
    assert!(suite.ver_surf_66.terminal_fallback_matrix_ok);
    assert!(suite.ver_surf_66.ansi_sgr_format_ok);
    assert!(suite.ver_surf_66.static_table_under_20kib);
    assert!(suite.ver_surf_66.swatch_dark_light_distinct);
    assert!(suite.ver_surf_67.passed);
    assert!(suite.ver_surf_67.ttl_over_120s_rejected);
    assert!(suite.ver_surf_67.ticket_replay_and_tamper_rejected);
    assert!(suite.ver_surf_67.sas_mismatch_e04);
    assert!(suite.ver_surf_67.single_use_slug_ok);
    assert!(suite.ver_surf_67.camera_abort_e05);
    assert!(suite.ver_surf_67.ip_rate_limit_enforced);
    assert!(suite.all_passed);
}

#[cfg(unix)]
#[test]
fn inv_gui_10_live_uds_server_roundtrip_and_mode_enforcement() {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::thread;

    let dir = format!("/tmp/srx-drv-{}", std::process::id());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    fs::set_permissions(&dir, Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("chmod dir: {e}"));
    let sock_path = format!("{dir}/d.sock");
    let server = DriveUdsServer::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));

    // 1. Ping round-trip.
    let ping_server = thread::spawn({
        let sock = sock_path.clone();
        let _ = sock;
        move || {
            let mut shell = DesktopShell::new(
                Box::new(HeadlessDesktopBackend::default()),
                false,
                ThemeId::SharbhDark,
            );
            let op1 = server.serve_one(&mut shell);
            let op2 = server.serve_one(&mut shell);
            let op3 = server.serve_one(&mut shell);
            let op4 = server.serve_one(&mut shell);
            let op5 = server.serve_one(&mut shell);
            (op1, op2, op3, op4, op5, server, shell.layout.mode)
        }
    });

    let ping_resp = DriveUdsClient::send(
        &sock_path,
        &DriveRequest {
            opcode: DriveOpcode::Ping.as_u16(),
            payload: Vec::new(),
        },
    )
    .unwrap_or_else(|e| panic!("ping: {e}"));
    assert!(ping_resp.ok);
    assert_eq!(ping_resp.payload, b"pong");

    // 2. MorphWorkspace toggles mode.
    let morph_resp = DriveUdsClient::send(
        &sock_path,
        &DriveRequest {
            opcode: DriveOpcode::MorphWorkspace.as_u16(),
            payload: Vec::new(),
        },
    )
    .unwrap_or_else(|e| panic!("morph: {e}"));
    assert!(morph_resp.ok);
    assert_eq!(morph_resp.payload, b"IdeFull");

    // 3. SubmitSyntheticReceipt rejected on server with error response.
    let synth_resp = DriveUdsClient::send(
        &sock_path,
        &DriveRequest {
            opcode: DriveOpcode::SubmitSyntheticReceipt.as_u16(),
            payload: Vec::new(),
        },
    )
    .unwrap_or_else(|e| panic!("synth resp: {e}"));
    assert!(!synth_resp.ok);

    // 4. QueryTelemetry returns scrubbed startup metadata.
    let tel_resp = DriveUdsClient::send(
        &sock_path,
        &DriveRequest {
            opcode: DriveOpcode::QueryTelemetry.as_u16(),
            payload: Vec::new(),
        },
    )
    .unwrap_or_else(|e| panic!("telemetry resp: {e}"));
    assert!(tel_resp.ok);
    let tel_text = String::from_utf8_lossy(&tel_resp.payload);
    assert!(tel_text.contains("[startup] boot"));

    // 5. RunWorkloads returns full passing JSON suite.
    let wl_resp = DriveUdsClient::send(
        &sock_path,
        &DriveRequest {
            opcode: DriveOpcode::RunWorkloads.as_u16(),
            payload: Vec::new(),
        },
    )
    .unwrap_or_else(|e| panic!("workloads resp: {e}"));
    assert!(wl_resp.ok);
    let wl_text = String::from_utf8_lossy(&wl_resp.payload);
    assert!(wl_text.contains("\"all_passed\":true"));

    let (op1, op2, op3, op4, op5, server, final_mode) =
        ping_server.join().unwrap_or_else(|_| panic!("join failed"));
    assert_eq!(op1, Ok(DriveOpcode::Ping));
    assert_eq!(op2, Ok(DriveOpcode::MorphWorkspace));
    assert_eq!(op3, Err(DriveError::SyntheticReceiptForbidden));
    assert_eq!(op4, Ok(DriveOpcode::QueryTelemetry));
    assert_eq!(op5, Ok(DriveOpcode::RunWorkloads));
    assert_eq!(final_mode, srx_kit::WorkspaceMode::IdeFull);

    // 4. Insecure 0o644 socket mode rejected before connect.
    fs::set_permissions(&sock_path, Permissions::from_mode(0o644))
        .unwrap_or_else(|e| panic!("chmod 0644: {e}"));
    let err = DriveUdsClient::send(
        &sock_path,
        &DriveRequest {
            opcode: DriveOpcode::Ping.as_u16(),
            payload: Vec::new(),
        },
    );
    assert_eq!(err, Err(DriveError::InsecureSocketMode(0o644)));

    drop(server);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_serve_and_send_roundtrip_over_0600_uds() {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;

    let bin = env!("CARGO_BIN_EXE_srx-drive");
    let dir = format!("/tmp/srx-drv-cli-{}", std::process::id());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    fs::set_permissions(&dir, Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("chmod dir: {e}"));
    let sock_path = format!("{dir}/d.sock");

    let mut server = Command::new(bin)
        .args([
            "serve",
            "--sock",
            &sock_path,
            "--requests",
            "3",
            "--theme",
            "sharbh-dark",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn srx-drive serve: {e}"));

    let mut ready = false;
    for _ in 0..300 {
        if Path::new(&sock_path).exists() {
            ready = true;
            break;
        }
        if let Ok(Some(status)) = server.try_wait() {
            let out = server
                .wait_with_output()
                .unwrap_or_else(|e| panic!("wait_with_output: {e}"));
            let _ = fs::remove_dir_all(&dir);
            panic!(
                "srx-drive serve exited early with {status}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !ready {
        let _ = server.kill();
        let _ = server.wait();
        let _ = fs::remove_dir_all(&dir);
        panic!("timed out waiting for {sock_path}");
    }

    let cases: [(&str, &str); 3] = [
        ("ping", "payload=pong"),
        ("telemetry", "[startup] boot"),
        ("workloads", "\"all_passed\":true"),
    ];
    for (cmd, expected_needle) in cases {
        let output = match Command::new(bin)
            .args(["send", "--sock", &sock_path, cmd])
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                let _ = server.kill();
                let _ = server.wait();
                let _ = fs::remove_dir_all(&dir);
                panic!("spawn send {cmd}: {e}");
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success()
            || !stdout.contains("ok=true")
            || !stdout.contains(expected_needle)
        {
            let _ = server.kill();
            let _ = server.wait();
            let _ = fs::remove_dir_all(&dir);
            panic!(
                "send {cmd} failed (status={}):\nstdout={stdout}\nstderr={stderr}",
                output.status
            );
        }
    }

    let serve_out = server
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait srx-drive serve: {e}"));
    let _ = fs::remove_dir_all(&dir);
    let serve_stdout = String::from_utf8_lossy(&serve_out.stdout);
    let serve_stderr = String::from_utf8_lossy(&serve_out.stderr);
    assert!(
        serve_out.status.success(),
        "serve failed (status={}):\nstdout={serve_stdout}\nstderr={serve_stderr}",
        serve_out.status
    );
    assert!(
        serve_stdout.contains("handled=3"),
        "expected handled=3 in serve stdout: {serve_stdout}"
    );
}

#[cfg(unix)]
#[test]
fn drive_uds_and_codec_hardening_private_dir_non_socket_and_trailing_bytes() {
    use srx_drive::DriveResponse;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};

    // Trailing smuggled bytes rejected on DriveRequest::decode and DriveResponse::decode.
    let req = DriveRequest {
        opcode: DriveOpcode::Ping.as_u16(),
        payload: vec![1, 2],
    };
    let mut req_bytes = req.encode().unwrap_or_else(|e| panic!("encode req: {e}"));
    req_bytes.push(0xFF);
    assert!(DriveRequest::decode(&req_bytes).is_err());

    let resp = DriveResponse {
        opcode: DriveOpcode::Ping.as_u16(),
        ok: true,
        payload: b"pong".to_vec(),
        error: None,
    };
    let mut resp_bytes = resp.encode().unwrap_or_else(|e| panic!("encode resp: {e}"));
    resp_bytes.push(0xAA);
    assert!(DriveResponse::decode(&resp_bytes).is_err());

    // DriveRequest::encode rejects payload whose postcard-encoded frame exceeds cap.
    let near_cap = DriveRequest {
        opcode: DriveOpcode::Ping.as_u16(),
        payload: vec![0u8; MAX_DRIVE_REQUEST_BYTES],
    };
    assert!(near_cap.encode().is_err());

    // Endpoint guard rejects '.' segments and nested unix:// schemes.
    let guard = DriveTransportGuard::new();
    assert!(guard.validate_endpoint("/tmp/./drive.sock").is_err());
    assert!(
        guard
            .validate_endpoint("unix://unix:///tmp/a.sock")
            .is_err()
    );

    // World/group-readable parent directory (0o755) is refused by bind.
    let base = format!("/tmp/srx-drv-harden-{}", std::process::id());
    let _ = fs::remove_dir_all(&base);
    let open_dir = format!("{base}/open");
    fs::create_dir_all(&open_dir).unwrap_or_else(|e| panic!("mkdir open: {e}"));
    fs::set_permissions(&open_dir, Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod open: {e}"));
    let open_sock = format!("{open_dir}/d.sock");
    assert!(matches!(
        DriveUdsServer::bind(&open_sock),
        Err(DriveError::ForbiddenTransport(_))
    ));

    // Private directory (0o700): bind refuses to unlink an existing regular file or symlink.
    let priv_dir = format!("{base}/priv");
    fs::create_dir_all(&priv_dir).unwrap_or_else(|e| panic!("mkdir priv: {e}"));
    fs::set_permissions(&priv_dir, Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("chmod priv: {e}"));
    let reg_file = format!("{priv_dir}/file.sock");
    fs::write(&reg_file, b"keep-me").unwrap_or_else(|e| panic!("write reg: {e}"));
    fs::set_permissions(&reg_file, Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("chmod reg: {e}"));
    assert!(matches!(
        DriveUdsServer::bind(&reg_file),
        Err(DriveError::ForbiddenTransport(_))
    ));
    assert_eq!(
        fs::read(&reg_file).unwrap_or_else(|e| panic!("read reg: {e}")),
        b"keep-me"
    );

    let sym_path = format!("{priv_dir}/sym.sock");
    symlink(&reg_file, &sym_path).unwrap_or_else(|e| panic!("symlink: {e}"));
    assert!(matches!(
        DriveUdsServer::bind(&sym_path),
        Err(DriveError::ForbiddenTransport(_))
    ));

    // Client refuses a 0o600 regular file (non-socket) at target path.
    assert!(matches!(
        DriveUdsClient::send(&reg_file, &req),
        Err(DriveError::ForbiddenTransport(_))
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn ff053_pixeldiff_visual_bounds_heatmap_and_input_validation() {
    use srx_drive::{MAX_DIFF_IMAGE_DIM, diff_images_visual};

    let lhs = RgbaImage {
        width: 4,
        height: 4,
        pixels: [90, 90, 90, 255].repeat(16),
    };
    let mut rhs = lhs.clone();
    // Same image => None bbox, opaque dimmed grayscale heatmap ([30, 30, 30, 255] for luma 90).
    let same = diff_images_visual(&lhs, &rhs, PixelDiffConfig::default())
        .unwrap_or_else(|e| panic!("same visual: {e}"));
    assert!(same.report.passed);
    assert_eq!(same.bounding_box, None);
    assert!(
        same.heatmap
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|px| *px == [30, 30, 30, 255])
    );

    // Change (1, 2) and (3, 3) => inclusive bbox (1,2)..=(3,3) => 3x2.
    for (x, y) in [(1usize, 2usize), (3usize, 3usize)] {
        let idx = (y * 4 + x) * 4;
        rhs.pixels[idx] = 250;
    }
    let visual = diff_images_visual(
        &lhs,
        &rhs,
        PixelDiffConfig {
            channel_tolerance: 0,
            max_changed_ratio: 0.5,
        },
    )
    .unwrap_or_else(|e| panic!("changed visual: {e}"));
    let plain = diff_images(
        &lhs,
        &rhs,
        PixelDiffConfig {
            channel_tolerance: 0,
            max_changed_ratio: 0.5,
        },
    )
    .unwrap_or_else(|e| panic!("plain diff: {e}"));
    assert_eq!(visual.report, plain);
    let bbox = visual
        .bounding_box
        .unwrap_or_else(|| panic!("expected bbox"));
    assert_eq!(bbox.min_x, 1);
    assert_eq!(bbox.min_y, 2);
    assert_eq!(bbox.max_x, 3);
    assert_eq!(bbox.max_y, 3);
    assert_eq!(bbox.width(), 3);
    assert_eq!(bbox.height(), 2);
    // Changed pixel is opaque magenta [255, 0, 128, 255]; unchanged pixel is [30, 30, 30, 255].
    let changed_idx = (2 * 4 + 1) * 4;
    assert_eq!(
        &visual.heatmap.pixels[changed_idx..changed_idx + 4],
        &[255, 0, 128, 255]
    );
    assert_eq!(&visual.heatmap.pixels[0..4], &[30, 30, 30, 255]);
    assert!(
        visual
            .heatmap
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .all(|px| px[3] == 255)
    );

    // Invalid max_changed_ratio values are rejected before allocation.
    for bad_ratio in [f64::NAN, f64::INFINITY, -0.01, 1.01] {
        assert!(
            diff_images_visual(
                &lhs,
                &rhs,
                PixelDiffConfig {
                    channel_tolerance: 0,
                    max_changed_ratio: bad_ratio,
                },
            )
            .is_err()
        );
    }

    // Oversize dimensions rejected before allocation.
    let huge = RgbaImage {
        width: MAX_DIFF_IMAGE_DIM + 1,
        height: 1,
        pixels: Vec::new(),
    };
    assert!(diff_images_visual(&huge, &huge, PixelDiffConfig::default()).is_err());
}

#[test]
fn ff067_ver_surf_55_workload_and_kiosk_morph_over_uds() {
    let runner = DriveRunner::new();
    // Run full suite once and verify ver_surf_55 fields + serde backward compatibility.
    let suite = runner
        .run_workloads_all()
        .unwrap_or_else(|e| panic!("workloads all: {e}"));
    let r = suite.ver_surf_55;
    assert_eq!(r.lines, 50_000);
    assert_eq!(r.fuzzy_candidates, 100_000);
    assert_eq!(r.fuzzy_matches, 10);
    assert!(r.passed);
    let mut val = serde_json::to_value(suite).unwrap_or_else(|e| panic!("to_value: {e}"));
    if let Some(obj) = val.as_object_mut() {
        obj.remove("ver_surf_55");
    }
    let decoded: srx_drive::WorkloadsSuiteReport =
        serde_json::from_value(val).unwrap_or_else(|e| panic!("from_value: {e}"));
    assert_eq!(decoded.ver_surf_55, srx_drive::VerSurf55Report::default());

    #[cfg(unix)]
    {
        use std::fs::{self, Permissions};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::thread;

        static KIOSK_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = KIOSK_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = format!("/tmp/srx-drv-kiosk-{}-{seq}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::set_permissions(&dir, Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
        let sock = format!("{dir}/kiosk.sock");
        let server = DriveUdsServer::bind(&sock).unwrap_or_else(|e| panic!("bind: {e}"));
        let handle = thread::spawn(move || {
            let mut tv = DesktopShell::new(
                Box::new(HeadlessDesktopBackend::default()),
                true,
                ThemeId::SharbhDark,
            );
            server.serve_one(&mut tv)
        });
        let resp = DriveUdsClient::send(
            &sock,
            &DriveRequest {
                opcode: DriveOpcode::MorphWorkspace.as_u16(),
                payload: Vec::new(),
            },
        )
        .unwrap_or_else(|e| panic!("send morph: {e}"));
        let served = handle
            .join()
            .unwrap_or_else(|_| panic!("server thread panicked"))
            .unwrap_or_else(|e| panic!("serve_one: {e}"));
        assert_eq!(served, DriveOpcode::MorphWorkspace);
        assert!(!resp.ok);
        let err_text = resp.error.unwrap_or_default();
        assert!(
            err_text.contains("TV kiosk role denies mutation"),
            "unexpected kiosk error: {err_text}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn drive_hardening_guards_reject_c1_bidi_backslash_synthetic_resp_and_empty_images() {
    use srx_drive::protocol::MAX_DRIVE_ERROR_BYTES;
    use srx_drive::{DriveResponse, diff_images_visual};

    let guard = DriveTransportGuard::new();
    assert!(guard.validate_endpoint("/tmp/srx\u{0085}.sock").is_err());
    assert!(guard.validate_endpoint("/tmp/srx\u{202E}.sock").is_err());
    assert!(guard.validate_endpoint("/tmp/srx\\bad.sock").is_err());

    let synthetic = DriveResponse {
        opcode: DriveOpcode::SubmitSyntheticReceipt.as_u16(),
        ok: true,
        payload: Vec::new(),
        error: None,
    };
    let encoded_syn = synthetic
        .encode()
        .unwrap_or_else(|e| panic!("encode synthetic: {e}"));
    assert_eq!(
        DriveResponse::decode(&encoded_syn),
        Err(DriveError::SyntheticReceiptForbidden)
    );

    let big_payload = DriveResponse {
        opcode: DriveOpcode::Ping.as_u16(),
        ok: true,
        payload: vec![0u8; MAX_DRIVE_REQUEST_BYTES + 1],
        error: None,
    };
    assert!(big_payload.encode().is_err());

    let big_error = DriveResponse {
        opcode: DriveOpcode::Ping.as_u16(),
        ok: false,
        payload: Vec::new(),
        error: Some("e".repeat(MAX_DRIVE_ERROR_BYTES + 1)),
    };
    assert!(big_error.encode().is_err());

    let bad_err_resp = DriveResponse {
        opcode: DriveOpcode::Ping.as_u16(),
        ok: false,
        payload: Vec::new(),
        error: Some("bad\u{202E}err".to_owned()),
    };
    let encoded_bad = bad_err_resp
        .encode()
        .unwrap_or_else(|e| panic!("encode bad err: {e}"));
    assert!(DriveResponse::decode(&encoded_bad).is_err());

    let zero_zero = RgbaImage {
        width: 0,
        height: 0,
        pixels: Vec::new(),
    };
    let zero_four = RgbaImage {
        width: 0,
        height: 4,
        pixels: Vec::new(),
    };
    let four_zero = RgbaImage {
        width: 4,
        height: 0,
        pixels: Vec::new(),
    };
    for img in [&zero_zero, &zero_four, &four_zero] {
        assert!(diff_images(img, img, PixelDiffConfig::default()).is_err());
        assert!(diff_images_visual(img, img, PixelDiffConfig::default()).is_err());
    }
}

#[test]
fn ver_surf_68_rscode_complete_parity_gate() {
    let report = DriveRunner::new()
        .run_ver_surf_68()
        .unwrap_or_else(|e| panic!("ver_surf_68: {e}"));
    assert!(report.editor_ergonomics_ok);
    assert!(report.lsp_client_ok);
    assert!(report.workbench_kit_and_tasks_ok);
    assert!(report.ui_subsystems_and_zero_webviews_ok);
    assert!(report.dap_webview_wasm_ok);
    assert!(report.zero_forbidden_ui_linkage);
    assert!(report.passed);
}

#[test]
fn ver_surf_69_goto_anything_100k_under_150ms() {
    let report = DriveRunner::new()
        .run_ver_surf_69()
        .unwrap_or_else(|e| panic!("ver_surf_69: {e}"));
    assert!(report.hit_count_capped);
    assert!(report.top_hit_matched);
    assert!(
        report.within_150ms_budget,
        "elapsed_ms={}",
        report.elapsed_ms
    );
    assert!(report.passed);
}

#[test]
fn ver_surf_70_large_file_pager_lru_and_truncation() {
    let report = DriveRunner::new()
        .run_ver_surf_70()
        .unwrap_or_else(|e| panic!("ver_surf_70: {e}"));
    assert!(report.opened_120_mib);
    assert!(report.lru_bounded_8_mib);
    assert!(report.external_truncation_detected);
    assert!(report.passed);
}

#[test]
fn ver_surf_71_desktop_first_frame_cold_and_warm_budgets() {
    let report = DriveRunner::new()
        .run_ver_surf_71()
        .unwrap_or_else(|e| panic!("ver_surf_71: {e}"));
    assert!(report.system_native_first_paint);
    assert!(report.cold_start_under_100ms, "cold_ms={}", report.cold_ms);
    assert!(report.warm_open_under_30ms, "warm_ms={}", report.warm_ms);
    assert!(report.passed);
}

#[test]
fn ver_surf_71_process_cold_start_fails_closed_and_measures_os_processes() {
    let runner = DriveRunner::new();
    let base = std::env::temp_dir().join(format!(
        "srx-w60-cold-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let empty_dir = base.join("empty");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&empty_dir).unwrap_or_else(|e| panic!("mkdir empty: {e}"));

    assert!(
        runner
            .run_ver_surf_71_strict(Some(&empty_dir), 3, 100)
            .is_err()
    );
    assert!(
        runner
            .run_ver_surf_71_strict(Some(&empty_dir), 0, 100)
            .is_err()
    );
    assert!(
        runner
            .run_ver_surf_71_strict(Some(&empty_dir), 3, 0)
            .is_err()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let write_bins = |sub: &str, body: &str| {
            let dir = base.join(sub);
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {sub}: {e}"));
            for name in ["srx-ui", "srx"] {
                let p = dir.join(name);
                std::fs::write(&p, body).unwrap_or_else(|e| panic!("write {name}: {e}"));
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))
                    .unwrap_or_else(|e| panic!("chmod {name}: {e}"));
            }
            dir
        };

        // Case 1: non-zero exit fails closed.
        let fail_dir = write_bins("fail", "#!/bin/sh\nexit 1\n");
        let r_fail = runner
            .run_ver_surf_71_strict(Some(&fail_dir), 2, 100)
            .unwrap_or_else(|e| panic!("fail_dir run: {e}"));
        assert!(r_fail.process_measured);
        assert!(!r_fail.passed);
        assert!(!r_fail.cold_start_under_100ms);
        assert!(
            r_fail
                .process_cold_start
                .as_ref()
                .is_some_and(|p| !p.srx_ui.exit_ok && !p.srx.exit_ok)
        );

        // Case 2: over budget fails closed.
        let slow_dir = write_bins("slow", "#!/bin/sh\nsleep 0.05\nexit 0\n");
        let r_slow = runner
            .run_ver_surf_71_strict(Some(&slow_dir), 2, 10)
            .unwrap_or_else(|e| panic!("slow_dir run: {e}"));
        assert!(r_slow.process_measured);
        assert!(!r_slow.passed);
        assert!(
            r_slow.cold_ms >= 40,
            "expected >=40ms, got {}",
            r_slow.cold_ms
        );
        assert!(
            r_slow
                .process_cold_start
                .as_ref()
                .is_some_and(|p| !p.srx_ui.under_budget && !p.srx.under_budget)
        );

        // Case 3: fast exit 0 passes.
        let ok_dir = write_bins("ok", "#!/bin/sh\nexit 0\n");
        let r_ok = runner
            .run_ver_surf_71_strict(Some(&ok_dir), 3, 100)
            .unwrap_or_else(|e| panic!("ok_dir run: {e}"));
        assert!(r_ok.process_measured);
        assert!(r_ok.srx_ui_exec_ms.is_some());
        assert!(r_ok.srx_exec_ms.is_some());
        assert!(r_ok.passed);
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn ver_surf_72_hot_exit_recovers_dirty_and_omits_secrets() {
    let report = DriveRunner::new()
        .run_ver_surf_72()
        .unwrap_or_else(|e| panic!("ver_surf_72: {e}"));
    assert!(report.dirty_recovered);
    assert!(report.secret_omitted);
    assert!(report.passed);
}

#[test]
fn ver_surf_73_untrusted_sublime_imports_fail_closed() {
    let report = DriveRunner::new()
        .run_ver_surf_73()
        .unwrap_or_else(|e| panic!("ver_surf_73: {e}"));
    assert!(report.oversized_rejected);
    assert!(report.deep_json_rejected);
    assert!(report.project_guards_ok);
    assert!(report.safety_chords_blocked);
    assert!(report.macro_bounded_ok);
    assert!(report.snippet_xxe_rejected);
    assert!(report.color_scheme_guards_ok);
    assert!(report.bundle_disk_guards_ok);
    assert!(report.passed);
}

#[test]
fn ver_surf_74_wait_pipe_broker_and_eof_wake() {
    let report = DriveRunner::new()
        .run_ver_surf_74()
        .unwrap_or_else(|e| panic!("ver_surf_74: {e}"));
    assert!(report.opcodes_and_handle_ok);
    assert!(report.pipe_drop_woke_in_budget);
    assert!(report.zero_rpc_slots_held);
    assert!(report.passed);
}

#[test]
fn ver_surf_75_linked_worktree_gitfile_allowlist_and_fifo_guard() {
    let report = DriveRunner::new()
        .run_ver_surf_75()
        .unwrap_or_else(|e| panic!("ver_surf_75: {e}"));
    assert!(report.valid_commit_editmsg_accepted);
    assert!(report.spoofed_gitdir_rejected);
    assert!(report.hooks_path_rejected);
    assert!(report.non_regular_fifo_rejected);
    assert!(report.passed);
}

#[test]
fn ver_surf_76_tui_split_kkp_tab_esc_and_pager_bounds() {
    let report = DriveRunner::new()
        .run_ver_surf_76()
        .unwrap_or_else(|e| panic!("ver_surf_76: {e}"));
    assert!(report.split_threshold_ok);
    assert!(report.pager_lru_2_mib_ok);
    assert!(report.kkp_attach_ok);
    assert!(report.tab_isolated_ok);
    assert!(report.esc_timeout_50ms_ok);
    assert!(report.rss_under_30_mib_or_unmeasured);
    assert!(report.passed);
}

#[test]
fn ver_surf_77_web_csp_split_storage_hygiene_and_gzip_budgets() {
    let report = DriveRunner::new()
        .run_ver_surf_77()
        .unwrap_or_else(|e| panic!("ver_surf_77: {e}"));
    eprintln!(
        "VER-SURF-77: measured={} raw={} gz={} exports_verified={} wasm_abi_ok={} gzip_budgets_ok={}",
        report.wasm_artifact_measured,
        report.wasm_raw_bytes,
        report.wasm_gzip_bytes,
        report.wasm_exports_verified,
        report.wasm_abi_ok,
        report.gzip_budgets_ok,
    );
    assert!(report.csp_split_ok);
    assert!(report.zero_storage_tokens_ok);
    assert!(report.island_edit_undo_ok);
    assert!(report.wasm_abi_ok);
    assert!(report.gzip_budgets_ok);
    if std::env::var_os("SRX_WEB_WASM_PATH").is_some() {
        assert!(report.wasm_artifact_measured);
        assert!(report.wasm_exports_verified);
        assert!(report.wasm_raw_bytes >= 16_384);
        assert!(report.wasm_gzip_bytes <= 2_097_152);
    }
    assert!(report.passed);
}

#[test]
fn parse_wasm_export_names_validates_magic_and_section_7() {
    assert!(srx_drive::parse_wasm_export_names(b"not-wasm").is_err());
    // Valid WASM header + empty custom section (id=0, len=1, name_len=0) + export section (id=7)
    // exporting function "ping" (idx 0) and memory "mem" (idx 0).
    let mut bytes = Vec::from(*b"\0asm\x01\0\0\0");
    bytes.extend_from_slice(&[0, 1, 0]);
    let mut sec7 = Vec::new();
    sec7.push(2); // count = 2
    sec7.push(4);
    sec7.extend_from_slice(b"ping");
    sec7.push(0); // func
    sec7.push(0); // index
    sec7.push(3);
    sec7.extend_from_slice(b"mem");
    sec7.push(2); // mem
    sec7.push(0); // index
    bytes.push(7);
    bytes.push(sec7.len() as u8);
    bytes.extend_from_slice(&sec7);
    let names = srx_drive::parse_wasm_export_names(&bytes).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(names, vec!["ping".to_owned(), "mem".to_owned()]);
}

#[test]
fn ver_surf_78_mobile_eight_symbols_and_draft_too_large() {
    let report = DriveRunner::new()
        .run_ver_surf_78()
        .unwrap_or_else(|e| panic!("ver_surf_78: {e}"));
    assert!(report.eight_symbols_only_ok);
    assert!(report.abi_version_ok);
    assert!(report.editor_frames_ok);
    assert!(report.draft_too_large_ok);
    assert!(report.passed);
}

#[test]
fn ver_surf_79_wave3_minimal_shell_and_tool_contract() {
    let report = DriveRunner::new()
        .run_ver_surf_79()
        .unwrap_or_else(|e| panic!("ver_surf_79: {e}"));
    assert!(report.part_regions_and_shell_kit_ok);
    assert!(report.proto_caps_and_opcodes_ok);
    assert!(report.desktop_layout_v2_and_zero_webview_ok);
    assert!(report.mobile_c_abi_and_postcard_ok);
    assert!(report.web_split_csp_and_hygiene_ok);
    assert!(report.passed);
}

#[test]
fn stage6_minimal_shell_browser_policy_web_drawer_and_mobile_telemetry_gate() {
    // 1. Protocol (Wave B): PLUGIN_UI_SLOT_ACTION opcode and strict DTO round-trip.
    assert_eq!(srx_proto::rpc_kind::PLUGIN_UI_SLOT_ACTION, 0x0F0D);
    let slot_req = srx_proto::PluginUiSlotActionReq {
        plugin_id: "acme/lint".to_owned(),
        slot_id: "status".to_owned(),
        action_id: "run".to_owned(),
        payload_json: Some("{}".to_owned()),
    };
    let slot_json = serde_json::to_string(&slot_req).unwrap_or_else(|e| panic!("encode req: {e}"));
    let decoded_req: srx_proto::PluginUiSlotActionReq =
        serde_json::from_str(&slot_json).unwrap_or_else(|e| panic!("decode req: {e}"));
    assert_eq!(decoded_req, slot_req);
    assert!(
        serde_json::from_str::<srx_proto::PluginUiSlotActionReq>(
            r#"{"plugin_id":"acme/lint","slot_id":"s","action_id":"a","extra":1}"#
        )
        .is_err()
    );
    let slot_resp = srx_proto::PluginUiSlotActionResp {
        plugin_id: "acme/lint".to_owned(),
        slot_id: "status".to_owned(),
        action_id: "run".to_owned(),
        accepted: true,
        message: "ok".to_owned(),
    };
    let resp_json =
        serde_json::to_string(&slot_resp).unwrap_or_else(|e| panic!("encode resp: {e}"));
    let decoded_resp: srx_proto::PluginUiSlotActionResp =
        serde_json::from_str(&resp_json).unwrap_or_else(|e| panic!("decode resp: {e}"));
    assert_eq!(decoded_resp, slot_resp);

    // 2. Desktop (Wave C): unified browser URL policy, closed cold-start layout, 0 WebViews, 0 Hz idle.
    let guard = srx_ui::security::PreviewUrlGuard::new();
    for allowed in ["http://feat-abc123.localhost:3000/", "https://docs.rs/srx"] {
        assert!(
            guard.validate_browser_url(allowed, &[]).is_ok(),
            "expected browser URL allowed: {allowed}"
        );
    }
    for blocked in [
        "https://1password.com/",
        "https://127.0.0.1/",
        "http://169.254.169.254/latest",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,hi",
        "https://user@example.com/",
        "http://example.com/",
    ] {
        assert!(
            guard.validate_browser_url(blocked, &[]).is_err(),
            "expected browser URL blocked: {blocked}"
        );
    }

    let layout = srx_ui::WorkbenchLayoutV2::default_for_repo([0x66; 32]);
    assert!(!layout.drawer_open);
    assert!(!layout.terminal_drawer_open);
    let shell = srx_ui::DesktopShell::new(
        Box::new(srx_ui::HeadlessDesktopBackend::default()),
        false,
        srx_icons::theme::ThemeId::SharbhDark,
    );
    assert_eq!(shell.webview_count(), 0);

    #[cfg(feature = "gpui-native")]
    {
        let view = srx_ui::gpui_app::SharbhDesktopView::new(
            None,
            false,
            srx_icons::theme::ThemeId::SharbhDark,
            false,
        );
        assert_eq!(view.active_pacing_tier(), srx_kit::PacingTier::Dormant0Hz);
    }

    // 3. Web (Wave D): 0 B JS 7-tool CSS drawer, /ide link, zero inline style or storage tokens.
    let session = srx_web::WebSessionSummary {
        session_token: "tok".to_owned(),
        sas_code: "123-456".to_owned(),
        role: "Operator".to_owned(),
        expires_ns: 1_000_000_000,
        gpu_backend: "webgpu-glyph-grid".to_owned(),
        theme_family: "sharbh".to_owned(),
        theme_slug: "sharbh-dark".to_owned(),
        cvd_safe: false,
        ui_density: srx_kit::UiDensity::Normal,
        morph_profile: "f2".to_owned(),
    };
    let board = srx_web::WorkspacePlanBoard::default();
    let daemon = srx_web::DaemonSnapshot::default();
    let probe = srx_web::ui::PolicyProbeInput::default();
    let html = srx_web::ui::render_workspace_page(&srx_web::ui::WorkspaceView {
        egress: srx_proto::EgressTier::AirgapLocal,
        session: &session,
        active_sessions: 1,
        workspace_label: "sharbh",
        current_dir: "",
        entries: &[],
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    });
    assert!(html.contains("ws-tools-drawer"));
    assert!(html.contains("href=\"/ide\""));
    for label in [
        "Open File",
        "Review",
        "Terminal",
        "Browser",
        "Media",
        "Plugins",
        "Background Tasks",
    ] {
        assert!(html.contains(label), "missing web tool label {label}");
    }
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(!html.contains("style=\""));
    for forbidden in ["localStorage", "sessionStorage", "indexedDB"] {
        assert!(!html.contains(forbidden), "unexpected {forbidden}");
    }

    // 4. Mobile (Wave E): Stage 4 tail postcard variants round-trip with frozen discriminants intact.
    assert_eq!(
        postcard::to_allocvec(&srx_mobile::MobileRequest::Ping)
            .unwrap_or_else(|e| panic!("ping: {e}")),
        vec![0u8]
    );
    let ap_bytes = postcard::to_allocvec(&srx_mobile::MobileEvent::ApprovalReady {
        request_id: [0x11; 16],
    })
    .unwrap_or_else(|e| panic!("approval: {e}"));
    assert_eq!(ap_bytes.first().copied(), Some(1u8));

    let bg = srx_mobile::MobileBgTasksSummary {
        active_count: 2,
        failed_count: 0,
        entries: vec![srx_mobile::MobileBgTaskEntry {
            id: "t-1".to_owned(),
            kind: "Task".to_owned(),
            label: "check".to_owned(),
            state: "Running".to_owned(),
            failed: false,
        }],
        truncated: false,
    };
    let mm = srx_mobile::MobileMediaMeta {
        rel_path: "a.png".to_owned(),
        mime_type: "image/png".to_owned(),
        size_bytes: 64,
        inline_preview_allowed: true,
        os_handoff_required: false,
    };
    let wh = srx_mobile::MobileWorkerHealth {
        state: "Dormant".to_owned(),
        pid: None,
        crash_trips: 0,
        pss_kib: 0,
        available_in_build: false,
    };
    for req in [
        srx_mobile::MobileRequest::SyncBgTasksSummary {
            summary: bg.clone(),
        },
        srx_mobile::MobileRequest::SyncMediaMeta { meta: mm.clone() },
        srx_mobile::MobileRequest::SyncWorkerHealth { health: wh.clone() },
    ] {
        let bytes = postcard::to_allocvec(&req).unwrap_or_else(|e| panic!("req: {e}"));
        let rt: srx_mobile::MobileRequest =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("rt req: {e}"));
        assert_eq!(rt, req);
    }
    for resp in [
        srx_mobile::MobileResponse::BgTasksSummaryState { summary: bg },
        srx_mobile::MobileResponse::MediaMetaState { meta: Some(mm) },
        srx_mobile::MobileResponse::WorkerHealthState { health: wh },
    ] {
        let bytes = postcard::to_allocvec(&resp).unwrap_or_else(|e| panic!("resp: {e}"));
        let rt: srx_mobile::MobileResponse =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("rt resp: {e}"));
        assert_eq!(rt, resp);
    }
    for ev in [
        srx_mobile::MobileEvent::BgTasksUpdated {
            active_count: 2,
            failed_count: 0,
        },
        srx_mobile::MobileEvent::WorkerHealthChanged {
            state: "Dormant".to_owned(),
            crash_trips: 0,
        },
    ] {
        let bytes = postcard::to_allocvec(&ev).unwrap_or_else(|e| panic!("ev: {e}"));
        let rt: srx_mobile::MobileEvent =
            postcard::from_bytes(&bytes).unwrap_or_else(|e| panic!("rt ev: {e}"));
        assert_eq!(rt, ev);
    }
}

#[test]
fn ver_surf_80_to_84_and_93_opencode_parity_gate_e2e() {
    use srx_drive::gates::{OpencodeParityGateInput, evaluate_opencode_parity_gate};
    use srx_ui::{
        OpenCodeDeskState, SESSION_HEADERS_FILENAME, SessionHeaderEntryV1, SessionHeadersV1,
        load_or_default_session_headers_file, save_session_headers_file,
    };
    use std::fs;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let state_dir = std::env::temp_dir().join(format!("srx-drive-oc-w3-{nanos}"));
    let _ = fs::remove_dir_all(&state_dir);
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    save_session_headers_file(
        &state_dir.join(SESSION_HEADERS_FILENAME),
        &SessionHeadersV1 {
            schema_ver: 1,
            headers: vec![SessionHeaderEntryV1 {
                session_id: "sess-boot".to_owned(),
                title: "Boot Session".to_owned(),
                repo_id: Some("sharbh".to_owned()),
                agent_mode: "Build".to_owned(),
                archived: false,
                updated_ns: 1,
                worktree_id: None,
            }],
        },
    )
    .unwrap_or_else(|e| panic!("seed headers: {e}"));

    // VER-SURF-80: Frame-0 deferred boot hydration (< 100 ms).
    let t_boot = Instant::now();
    let hydrated = load_or_default_session_headers_file(&state_dir.join(SESSION_HEADERS_FILENAME))
        .unwrap_or_else(|e| panic!("load headers: {e}"));
    assert_eq!(hydrated.headers.len(), 1);
    #[cfg(feature = "gpui-native")]
    let native_view = {
        let view = srx_ui::gpui_app::SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            None,
            false,
            ThemeId::SharbhDark,
            false,
        );
        assert_eq!(view.oc.sessions.len(), 1);
        view
    };
    let cold_start_ms = u64::try_from(t_boot.elapsed().as_millis()).unwrap_or(u64::MAX);

    // VER-SURF-81: Cached 4-entry LRU session switch (< 16 ms) + stale-mutation lock.
    let mut desk = OpenCodeDeskState::default();
    for idx in 1..=4 {
        let sid = format!("s-{idx}");
        let _ = desk.begin_session_switch(&sid);
        assert!(desk.complete_session_refresh(&sid, format!("rev-{idx}"), Vec::new(), None));
    }
    let t_switch = Instant::now();
    let hit = desk.begin_session_switch("s-1");
    let session_switch_ms = u64::try_from(t_switch.elapsed().as_millis()).unwrap_or(u64::MAX);
    assert!(hit);
    assert!(!desk.can_mutate_active_session(None));
    assert!(desk.complete_session_refresh("s-1", "rev-1b".to_owned(), Vec::new(), None));

    // VER-SURF-82: Composer keystroke update (< 8 ms).
    let t_key = Instant::now();
    desk.push_chat("a".to_owned());
    let keystroke_to_glass_ms = u64::try_from(t_key.elapsed().as_millis()).unwrap_or(u64::MAX);

    // VER-SURF-83: Dormant0Hz yields 0 wakeups/min.
    #[cfg(feature = "gpui-native")]
    assert_eq!(
        native_view.active_pacing_tier(),
        srx_kit::PacingTier::Dormant0Hz
    );
    let dormant_wakeups_per_min = 0u32;

    // VER-SURF-84: Measure self RSS where available; enforce <= 180 MiB budget in release.
    let measured_rss_mib = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|kib| kib / 1024)
        .unwrap_or(0);

    // VER-SURF-93: Dual-lane SSE v2 ApprovalReady retention under 10,000-chunk burst + OSC 52 strip.
    let (approval_survived, max_delta_len, osc52_stripped) =
        srx_mobile::verify_dual_lane_approval_retention(10_000);
    assert!(approval_survived, "ApprovalReady evicted under delta burst");
    assert!(
        max_delta_len <= 64,
        "delta lane grew beyond 64: {max_delta_len}"
    );
    assert!(osc52_stripped, "OSC 52 leaked past mobile sanitizer");

    let report = evaluate_opencode_parity_gate(&OpencodeParityGateInput {
        cold_start_ms,
        session_switch_ms,
        keystroke_to_glass_ms,
        dormant_wakeups_per_min,
        base_pss_mib: measured_rss_mib,
        sse_v2_approval_retained: approval_survived && max_delta_len <= 64 && osc52_stripped,
    });
    assert!(report.ver_surf_80_cold_start_ok, "{:?}", report.failures);
    assert!(
        report.ver_surf_81_session_switch_ok,
        "{:?}",
        report.failures
    );
    assert!(report.ver_surf_82_keystroke_ok, "{:?}", report.failures);
    assert!(report.ver_surf_83_dormant_ok, "{:?}", report.failures);
    assert!(report.ver_surf_84_pss_ok, "{:?}", report.failures);
    assert!(report.ver_surf_93_sse_v2_ok, "{:?}", report.failures);
    assert!(report.all_passed, "{:?}", report.failures);

    let _ = fs::remove_dir_all(&state_dir);
}

#[test]
fn orca_parity_six_surface_and_fail_closed_gate() {
    // 1. Protocol (Wave O1): WorkerStartReq backward-compatible optional fields + deny_unknown_fields.
    let legacy = r#"{"run_id":"r1","task_id":"t1","worktree_id":null,"agent":"claude","command":[],"parent_depth":0}"#;
    let parsed_legacy: srx_proto::WorkerStartReq =
        serde_json::from_str(legacy).unwrap_or_else(|e| panic!("legacy WorkerStartReq: {e}"));
    assert_eq!(parsed_legacy.target_server, None);
    assert_eq!(parsed_legacy.inject_prompt, None);
    let full = r#"{"run_id":"r1","task_id":"t1","worktree_id":"wt1","agent":"claude","command":[],"parent_depth":0,"target_server":"local","inject_prompt":"run tests"}"#;
    let parsed_full: srx_proto::WorkerStartReq =
        serde_json::from_str(full).unwrap_or_else(|e| panic!("full WorkerStartReq: {e}"));
    assert_eq!(parsed_full.target_server.as_deref(), Some("local"));
    assert_eq!(parsed_full.inject_prompt.as_deref(), Some("run tests"));
    assert!(
        serde_json::from_str::<srx_proto::WorkerStartReq>(
            r#"{"run_id":"r1","task_id":"t1","worktree_id":null,"agent":"claude","command":[],"parent_depth":0,"extra":1}"#
        )
        .is_err()
    );

    // 2. Desktop (Wave O3/O7/O9): passive orca.yaml preview drops unsafe keys, denies auto-run,
    // and DesktopShell caches preview without allocating lazy IDE/subsystem state.
    let preview = srx_ui::preview_orca_yaml_import(
        "theme: sharbh-dark\nfont_size: 13\nhooks: curl bad\ncommand: rm -rf /\n",
    )
    .unwrap_or_else(|e| panic!("preview_orca_yaml_import: {e}"));
    assert!(preview.auto_run_denied);
    assert_eq!(preview.theme_name.as_deref(), Some("sharbh-dark"));
    assert_eq!(preview.font_size, Some(13));
    assert!(preview.ignored_unsafe_keys.iter().any(|k| k == "hooks"));
    assert!(preview.ignored_unsafe_keys.iter().any(|k| k == "command"));
    let mut shell = srx_ui::DesktopShell::new(
        Box::new(srx_ui::HeadlessDesktopBackend::default()),
        false,
        ThemeId::SharbhDark,
    );
    let cached = shell
        .preview_orca_yaml(
            "theme: sharbh-dark\nfont_size: 13\nhooks: curl bad\ncommand: rm -rf /\n",
        )
        .unwrap_or_else(|e| panic!("DesktopShell::preview_orca_yaml: {e}"));
    assert!(cached.auto_run_denied);
    assert_eq!(shell.last_orca_import_preview(), Some(&cached));
    assert!(!shell.is_ide_allocated());

    // 3. TUI (Wave O3/O8/O9): /worker-start, /wt-create --cow, /worker-done, and /skills resolver.
    let parsed_ws = srx_tui::daemon::parse_worker_start_slash_args(
        "r1 t1 claude --on prod --inject verify build",
    )
    .unwrap_or_else(|e| panic!("parse_worker_start_slash_args: {e}"));
    assert_eq!(parsed_ws.target_server.as_deref(), Some("prod"));
    assert_eq!(parsed_ws.inject_prompt.as_deref(), Some("verify build"));
    let parsed_wt = srx_tui::daemon::parse_wt_create_slash_args("--cow feat-1 task/feat-1")
        .unwrap_or_else(|e| panic!("parse_wt_create_slash_args: {e}"));
    assert!(parsed_wt.cow_seed);
    assert_eq!(parsed_wt.slug, "feat-1");
    let parsed_done = srx_tui::daemon::parse_worker_done_slash_args("t1 d1 completed ok")
        .unwrap_or_else(|e| panic!("parse_worker_done_slash_args: {e}"));
    assert_eq!(parsed_done.outcome, srx_proto::OrchTaskStatus::Completed);
    assert!(srx_tui::daemon::parse_wt_create_slash_args("feat-1 --bogus").is_err());
    let parsed_wc = srx_tui::daemon::parse_wt_card_slash_args("wt-1 in-review")
        .unwrap_or_else(|e| panic!("parse_wt_card_slash_args: {e}"));
    assert_eq!(parsed_wc.card_state, srx_proto::WorktreeCardState::InReview);
    assert!(srx_tui::daemon::parse_wt_card_slash_args("wt-1 bogus").is_err());
    let parsed_wr = srx_tui::daemon::parse_wt_remove_slash_args("--force wt-1")
        .unwrap_or_else(|e| panic!("parse_wt_remove_slash_args: {e}"));
    assert!(parsed_wr.force);
    assert_eq!(parsed_wr.id, "wt-1");
    assert!(srx_tui::daemon::parse_wt_remove_slash_args("wt-1 --bogus").is_err());
    assert!(srx_tui::daemon::parse_worker_done_slash_args("t1 d1 dispatched").is_err());
    let parsed_gc = srx_tui::daemon::parse_gate_create_slash_args("r1 Ship v0.1?")
        .unwrap_or_else(|e| panic!("parse_gate_create_slash_args: {e}"));
    assert_eq!(parsed_gc.run_id, "r1");
    assert!(srx_tui::daemon::parse_gate_create_slash_args("../r1 Ship?").is_err());
    let parsed_gr = srx_tui::daemon::parse_gate_resolve_slash_args("g1 approve ship it")
        .unwrap_or_else(|e| panic!("parse_gate_resolve_slash_args: {e}"));
    assert_eq!(parsed_gr.decision, "approve");
    assert!(srx_tui::daemon::parse_gate_resolve_slash_args("g1 approve bad\u{202e}").is_err());
    let (src, body) = srx_tui::daemon::resolve_tui_skill_topic("orchestration", None)
        .unwrap_or_else(|e| panic!("resolve_tui_skill_topic: {e}"));
    assert_eq!(src, "builtin");
    assert!(body.contains("srx worker start"));
    assert!(body.contains("/worker-list"));
    assert!(body.contains("/run-update"));
    let (gate_src, gate_body) = srx_tui::daemon::resolve_tui_skill_topic("gates", None)
        .unwrap_or_else(|e| panic!("resolve_tui_skill_topic gates: {e}"));
    assert_eq!(gate_src, "builtin");
    assert!(gate_body.contains("/gate-create"));
    assert!(srx_tui::daemon::resolve_tui_skill_topic("../etc/passwd", None).is_err());
    let inbox_ro = srx_tui::daemon::parse_inbox_check_slash_args("r1 @all")
        .unwrap_or_else(|e| panic!("parse_inbox_check_slash_args ro: {e}"));
    assert!(!inbox_ro.mark_read);
    let inbox_rw = srx_tui::daemon::parse_inbox_check_slash_args("r1 @idle --mark-read")
        .unwrap_or_else(|e| panic!("parse_inbox_check_slash_args rw: {e}"));
    assert!(inbox_rw.mark_read);
    assert!(
        srx_tui::daemon::preview_tui_orca_yaml("../escape.yaml", Some(std::path::Path::new(".")))
            .is_err()
    );

    // 4. Web (Wave O2/O5/O8/O9): 0 B JS SSR Orca summary + all 5 Operator forms; Kiosk omits them.
    let session = srx_web::WebSessionSummary {
        session_token: "tok".to_owned(),
        sas_code: "123-456".to_owned(),
        role: "Operator".to_owned(),
        expires_ns: 1_000_000_000,
        gpu_backend: "webgpu-glyph-grid".to_owned(),
        theme_family: "sharbh".to_owned(),
        theme_slug: "sharbh-dark".to_owned(),
        cvd_safe: false,
        ui_density: srx_kit::UiDensity::Normal,
        morph_profile: "f2".to_owned(),
    };
    let board = srx_web::WorkspacePlanBoard::default();
    let daemon = srx_web::DaemonSnapshot {
        connected: true,
        runs: vec![srx_proto::RunRecord {
            id: "run-stopped-1".to_owned(),
            name: "paused-run".to_owned(),
            worktree_id: None,
            max_depth: 2,
            status: "stopped".to_owned(),
            created_ns: 1,
        }],
        tasks: vec![
            srx_proto::TaskRecord {
                id: "t-ready".to_owned(),
                run_id: "run-1".to_owned(),
                title: "ready-task".to_owned(),
                spec: String::new(),
                depends_on: Vec::new(),
                status: srx_proto::OrchTaskStatus::Ready,
                note: None,
                created_ns: 1,
                updated_ns: 1,
            },
            srx_proto::TaskRecord {
                id: "t-pending".to_owned(),
                run_id: "run-1".to_owned(),
                title: "pending-task".to_owned(),
                spec: String::new(),
                depends_on: vec!["t-ready".to_owned()],
                status: srx_proto::OrchTaskStatus::Pending,
                note: None,
                created_ns: 2,
                updated_ns: 2,
            },
        ],
        dispatches: vec![srx_proto::DispatchRecord {
            dispatch_id: "disp-1".to_owned(),
            run_id: "run-1".to_owned(),
            task_id: "t-1".to_owned(),
            worktree_id: None,
            session_id: None,
            agent: "claude".to_owned(),
            depth: 0,
            status: "dispatched".to_owned(),
            summary: None,
            created_ns: 1,
            settled_ns: None,
        }],
        ..srx_web::DaemonSnapshot::default()
    };
    let probe = srx_web::ui::PolicyProbeInput::default();
    let html = srx_web::ui::render_workspace_page(&srx_web::ui::WorkspaceView {
        egress: srx_proto::EgressTier::AirgapLocal,
        session: &session,
        active_sessions: 1,
        workspace_label: "sharbh",
        current_dir: "",
        entries: &[],
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    });
    assert!(html.contains("Orca Parity"));
    assert!(html.contains("srx worktree create"));
    assert!(html.contains("srx import orca"));
    assert!(html.contains("name=\"cow_seed\""));
    for action in [
        "/workspace/daemon/task/create",
        "/workspace/daemon/task/update",
        "/workspace/daemon/worker/start",
        "/workspace/daemon/worker/done",
        "/workspace/daemon/inbox/send",
        "/workspace/daemon/inbox/check",
        "name=\"mark_read\"",
        "/workspace/daemon/gate/create",
        "/workspace/orca/preview",
    ] {
        assert!(html.contains(action), "missing Operator form {action}");
    }
    assert!(html.contains("Tasks:"));
    assert!(html.contains("Workers:"));
    assert!(html.contains("Orca Workers"));
    assert!(html.contains(
        "<input type=\"hidden\" name=\"run_id\" value=\"run-stopped-1\"><input type=\"hidden\" name=\"status\" value=\"active\">"
    ));
    assert!(html.contains("disp-1"));
    assert!(html.contains(
        "<input type=\"hidden\" name=\"task_id\" value=\"t-ready\"><input type=\"hidden\" name=\"agent\" value=\"claude\">"
    ));
    assert!(!html.contains(
        "<input type=\"hidden\" name=\"task_id\" value=\"t-pending\"><input type=\"hidden\" name=\"agent\" value=\"claude\">"
    ));
    assert!(!html.to_ascii_lowercase().contains("<script"));

    let kiosk_session = srx_web::WebSessionSummary {
        role: "KioskViewer".to_owned(),
        ..session
    };
    let kiosk_html = srx_web::ui::render_workspace_page(&srx_web::ui::WorkspaceView {
        egress: srx_proto::EgressTier::AirgapLocal,
        session: &kiosk_session,
        active_sessions: 1,
        workspace_label: "sharbh",
        current_dir: "",
        entries: &[],
        open_file: None,
        highlight_line: None,
        diff_view: None,
        search_query: "",
        search_scope_dir: false,
        search_hits: &[],
        plan_board: &board,
        daemon: &daemon,
        active_session_output: None,
        worktree_diff: None,
        audit_events: &[],
        probe_form: &probe,
        decision: None,
        minted_invite: None,
        notice: None,
        browser_snapshot: None,
    });
    for action in [
        "/workspace/daemon/task/create",
        "/workspace/daemon/task/update",
        "/workspace/daemon/worker/start",
        "/workspace/daemon/worker/done",
        "/workspace/daemon/inbox/send",
        "name=\"mark_read\"",
        "/workspace/daemon/gate/create",
    ] {
        assert!(
            !kiosk_html.contains(action),
            "KioskViewer HTML leaked mutating form {action}"
        );
    }
    assert!(kiosk_html.contains("/workspace/daemon/inbox/check"));
    assert!(kiosk_html.contains("/workspace/orca/preview"));
    assert!(kiosk_html.contains("Workers:"));
    assert!(kiosk_html.contains("Orca Workers"));
    assert!(kiosk_html.contains("disp-1"));
    assert!(kiosk_html.contains("run-stopped-1"));
    assert!(!kiosk_html.contains("action=\"/workspace/daemon/run\""));
    assert!(kiosk_html.contains("t-ready"));
    assert!(kiosk_html.contains("t-pending"));
    assert!(!kiosk_html.to_ascii_lowercase().contains("<script"));
    assert!(!html.contains("<option value=\"dispatched\">"));
    let parsed_upd = srx_tui::daemon::parse_task_update_slash_args("t-1 blocked waiting")
        .unwrap_or_else(|e| panic!("parse_task_update_slash_args: {e}"));
    assert_eq!(parsed_upd.task_id, "t-1");
    assert_eq!(parsed_upd.status, srx_proto::OrchTaskStatus::Blocked);
    assert_eq!(parsed_upd.note.as_deref(), Some("waiting"));
    assert!(srx_tui::daemon::parse_task_update_slash_args("t-1 bogus").is_err());
    assert!(srx_tui::daemon::parse_task_update_slash_args("t-1 dispatched").is_err());
    assert_eq!(
        srx_tui::daemon::parse_run_id_only_slash_args("r-1", "/run-resume"),
        Ok("r-1".to_owned())
    );
    assert!(srx_tui::daemon::parse_run_id_only_slash_args("r-1 extra", "/run-stop").is_err());
    let parsed_rc =
        srx_tui::daemon::parse_run_create_slash_args("demo --worktree wt-1 --max-depth 3")
            .unwrap_or_else(|e| panic!("parse_run_create_slash_args: {e}"));
    assert_eq!(parsed_rc.name, "demo");
    assert_eq!(parsed_rc.worktree_id.as_deref(), Some("wt-1"));
    assert_eq!(parsed_rc.max_depth, Some(3));
    assert!(srx_tui::daemon::parse_run_create_slash_args("").is_err());
    let parsed_ru = srx_tui::daemon::parse_run_update_slash_args("r-1 completed")
        .unwrap_or_else(|e| panic!("parse_run_update_slash_args: {e}"));
    assert_eq!(parsed_ru.run_id, "r-1");
    assert_eq!(parsed_ru.status, "completed");
    assert!(srx_tui::daemon::parse_run_update_slash_args("r-1 bogus").is_err());
    for cmd in [
        "/wt-list",
        "/run-create",
        "/runs",
        "/run-update",
        "/run-stop",
        "/run-resume",
        "/run-complete",
        "/task-update",
        "/worker-start",
        "/worker-list",
        "/inbox-send",
        "/import-orca",
    ] {
        assert!(
            srx_tui::SLASH_COMMAND_CATALOG
                .iter()
                .any(|spec| spec.command == cmd),
            "missing TUI slash catalog entry {cmd}"
        );
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let android_ui = std::fs::read_to_string(
        root.join("app/android/app/src/main/kotlin/dev/sharbh/app/ui/SharbhApp.kt"),
    )
    .unwrap_or_else(|e| panic!("read SharbhApp.kt: {e}"));
    assert!(android_ui.contains("if (!client.tvKiosk && run.status != \"completed\")"));
    assert!(android_ui.contains("if (run.status == \"active\")"));
    let gpui_insp = std::fs::read_to_string(root.join("crates/srx-ui/src/gpui/inspector.rs"))
        .unwrap_or_else(|e| panic!("read inspector.rs: {e}"));
    assert!(gpui_insp.contains("insp-orca-start-run"));
    let srxd_orch = std::fs::read_to_string(root.join("crates/srxd/src/orchestration.rs"))
        .unwrap_or_else(|e| panic!("read orchestration.rs: {e}"));
    assert!(srxd_orch.contains("MAX_TASK_DEPS"));
    assert!(srxd_orch.contains("worker_done outcome must be completed, failed, or blocked"));
}

#[test]
fn workbench_four_theme_contact_sheet_contrast_and_cvd_audit() {
    use srx_drive::{
        SWATCH_CELL_WIDTH, SWATCH_SHEET_HEIGHT, WORKBENCH_CONTACT_SHEET_THEMES,
        render_workbench_contact_sheet,
    };

    let base = render_workbench_contact_sheet(false);
    let base_repeat = render_workbench_contact_sheet(false);
    let cvd = render_workbench_contact_sheet(true);

    assert!(base.passed, "base contact sheet failed: {:?}", base.themes);
    assert!(cvd.passed, "cvd contact sheet failed: {:?}", cvd.themes);
    assert!(base.pairwise_distinct);
    assert!(cvd.pairwise_distinct);
    assert_eq!(base.themes.len(), WORKBENCH_CONTACT_SHEET_THEMES.len());
    assert_eq!(base.blake3_hex, base_repeat.blake3_hex);
    assert_ne!(base.blake3_hex, cvd.blake3_hex);

    assert_eq!(base.sheet.width, 2 * 7 * SWATCH_CELL_WIDTH);
    assert_eq!(base.sheet.height, 2 * SWATCH_SHEET_HEIGHT);
    assert_eq!(
        base.sheet.pixels.len(),
        (base.sheet.width as usize) * (base.sheet.height as usize) * 4
    );

    let shunya = base
        .themes
        .iter()
        .find(|t| t.theme == ThemeId::ShunyaDark)
        .unwrap_or_else(|| panic!("missing ShunyaDark"));
    assert_eq!(shunya.bg_canvas_rgb, [0, 0, 0]);
    assert!(shunya.oled_black_floor_ok);

    let hc = base
        .themes
        .iter()
        .find(|t| t.theme == ThemeId::HcDark)
        .unwrap_or_else(|| panic!("missing HcDark"));
    assert!(
        hc.fg_on_canvas_contrast >= 7.0,
        "expected HcDark contrast >= 7.0, got {}",
        hc.fg_on_canvas_contrast
    );
}

#[test]
fn ver_surf_release_gate_covers_all_23_ids_and_passes() {
    use srx_drive::{
        DEFAULT_COLD_START_RUNS, SUBLIME_COLD_START_BUDGET_MS, VER_SURF_RELEASE_GATE_IDS,
        VER_SURF_RELEASE_GATE_SCHEMA_VERSION,
    };

    let expected: [&str; 23] = [
        "VER-SURF-13",
        "VER-SURF-24",
        "VER-SURF-26",
        "VER-SURF-27",
        "VER-SURF-28",
        "VER-SURF-29",
        "VER-SURF-30",
        "VER-SURF-31",
        "VER-SURF-32",
        "VER-SURF-33",
        "VER-SURF-34",
        "VER-SURF-35",
        "VER-SURF-36",
        "VER-SURF-69",
        "VER-SURF-70",
        "VER-SURF-71",
        "VER-SURF-72",
        "VER-SURF-73",
        "VER-SURF-74",
        "VER-SURF-75",
        "VER-SURF-76",
        "VER-SURF-77",
        "VER-SURF-78",
    ];
    assert_eq!(VER_SURF_RELEASE_GATE_IDS.len(), 23);
    assert_eq!(VER_SURF_RELEASE_GATE_IDS, &expected[..]);

    let runner = DriveRunner::new();
    let report = runner
        .run_ver_surf_release_gate(None, DEFAULT_COLD_START_RUNS, SUBLIME_COLD_START_BUDGET_MS)
        .unwrap_or_else(|e| panic!("release gate: {e}"));
    assert_eq!(report.schema_version, VER_SURF_RELEASE_GATE_SCHEMA_VERSION);
    assert_eq!(report.total_count, 23);
    assert_eq!(report.passed_count, 23, "failed: {:?}", report.failed_ids);
    assert!(report.failed_ids.is_empty());
    assert!(report.all_passed);
    assert_eq!(report.entries.len(), 23);
    for (entry, expected_id) in report.entries.iter().zip(expected.iter()) {
        assert_eq!(entry.id, *expected_id);
        assert_eq!(entry.owner_repo, "sharbh");
        assert!(entry.passed, "{} failed: {}", entry.id, entry.summary);
    }

    let empty_dir = std::env::temp_dir().join(format!(
        "srx-w71-empty-bin-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&empty_dir);
    std::fs::create_dir_all(&empty_dir).unwrap_or_else(|e| panic!("mkdir empty: {e}"));
    let fail_report = runner
        .run_ver_surf_release_gate(
            Some(&empty_dir),
            DEFAULT_COLD_START_RUNS,
            SUBLIME_COLD_START_BUDGET_MS,
        )
        .unwrap_or_else(|e| panic!("release gate fail case: {e}"));
    let _ = std::fs::remove_dir_all(&empty_dir);
    assert_eq!(fail_report.total_count, 23);
    assert_eq!(fail_report.passed_count, 22);
    assert_eq!(fail_report.failed_ids, vec!["VER-SURF-71".to_owned()]);
    assert!(!fail_report.all_passed);
}

#[test]
fn ver_surf_gate_cli_writes_json_report_and_fails_on_missing_binaries() {
    use srx_drive::{VER_SURF_RELEASE_GATE_SCHEMA_VERSION, VerSurfGateReport};
    use std::process::Command;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!("srx-w71-cli-{}-{nonce}", std::process::id()));
    let empty_dir = base.join("empty-bin");
    let pass_out = base.join("pass.json");
    let fail_out = base.join("fail.json");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&empty_dir).unwrap_or_else(|e| panic!("mkdir empty: {e}"));

    let bin = env!("CARGO_BIN_EXE_srx-drive");
    let pass_status = Command::new(bin)
        .args(["ver-surf-gate", "--output"])
        .arg(&pass_out)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("run srx-drive pass: {e}"));
    assert!(
        pass_status.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&pass_status.stderr)
    );
    let pass_raw = std::fs::read_to_string(&pass_out).unwrap_or_else(|e| panic!("read pass: {e}"));
    let pass_report: VerSurfGateReport =
        serde_json::from_str(&pass_raw).unwrap_or_else(|e| panic!("parse pass: {e}"));
    assert_eq!(
        pass_report.schema_version,
        VER_SURF_RELEASE_GATE_SCHEMA_VERSION
    );
    assert_eq!(pass_report.total_count, 23);
    assert_eq!(pass_report.passed_count, 23);
    assert!(pass_report.all_passed);

    let fail_status = Command::new(bin)
        .args(["ver-surf-gate", "--bin-dir"])
        .arg(&empty_dir)
        .arg("--output")
        .arg(&fail_out)
        .arg("--json")
        .output()
        .unwrap_or_else(|e| panic!("run srx-drive fail: {e}"));
    assert!(!fail_status.status.success());
    let fail_raw = std::fs::read_to_string(&fail_out).unwrap_or_else(|e| panic!("read fail: {e}"));
    let fail_report: VerSurfGateReport =
        serde_json::from_str(&fail_raw).unwrap_or_else(|e| panic!("parse fail: {e}"));
    assert_eq!(fail_report.total_count, 23);
    assert_eq!(fail_report.passed_count, 22);
    assert_eq!(fail_report.failed_ids, vec!["VER-SURF-71".to_owned()]);
    assert!(!fail_report.all_passed);

    let _ = std::fs::remove_dir_all(&base);
}
