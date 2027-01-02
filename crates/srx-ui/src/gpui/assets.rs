//! Cached Metal vector IR icon renderer backed by `srx-icons` (`IconPathCache`, `K-INV-15`).

use crate::gpui::tokens::{file_tint_color, rgba8};
use crate::icons::{IconCacheKey, IconPathCache};
use gpui::{
    IntoElement, LineCap, LineJoin, PathBuilder, PathStyle, Rgba, StrokeOptions, Styled, canvas,
    point, px,
};
use srx_icons::theme::{ChromeTokens, Rgba8, SyntaxTokens};
use srx_icons::{FileIcon, IconId, IconStyle, OpticalSize, TrinityIcon, UiIcon, resolve_file_icon};
use std::cell::RefCell;

thread_local! {
    static ICON_CACHE: RefCell<IconPathCache> = RefCell::new(IconPathCache::new());
}

/// Decodes and caches the embedded v4 Sharbh brand emblem (`brand/assets/icon.jpg`).
#[must_use]
pub fn sharbh_brand_icon_image() -> Option<std::sync::Arc<gpui::RenderImage>> {
    static BRAND_ICON: std::sync::OnceLock<Option<std::sync::Arc<gpui::RenderImage>>> =
        std::sync::OnceLock::new();
    BRAND_ICON
        .get_or_init(|| {
            let bytes = include_bytes!("../../../../brand/assets/icon.jpg");
            let decoded = crate::media::decode_local_raster_bounded(bytes).ok()?;
            crate::gpui::overlays::decoded_raster_to_render_image(&decoded)
        })
        .clone()
}

/// Maps workbench icon slugs onto canonical first-party `srx-icons` [`UiIcon`] identifiers.
#[must_use]
pub fn resolve_ui_icon(name: &str) -> UiIcon {
    match name {
        "terminal" => UiIcon::Terminal,
        "code" => UiIcon::FileCode,
        "folder" => UiIcon::Folder,
        "folder-open" => UiIcon::FolderOpen,
        "file" => UiIcon::File,
        "chevron-right" => UiIcon::ChevronRight,
        "chevron-down" => UiIcon::ChevronDown,
        "git-branch" => UiIcon::GitBranch,
        "fork" => UiIcon::GitFork,
        "worktree" => UiIcon::Worktree,
        "search" => UiIcon::Search,
        "settings" => UiIcon::Settings,
        "split-h" => UiIcon::SplitHorizontal,
        "split-v" => UiIcon::SplitVertical,
        "panel-left" => UiIcon::SidebarLeft,
        "panel-right" => UiIcon::SidebarRight,
        "shield" => UiIcon::Shield,
        "check" => UiIcon::Check,
        "x" => UiIcon::Close,
        "plus" => UiIcon::Plus,
        "command" => UiIcon::CommandPalette,
        "layers" => UiIcon::Layers,
        "diff" => UiIcon::FileDiff,
        "trash" => UiIcon::Trash,
        "copy" => UiIcon::Copy,
        "refresh" => UiIcon::Refresh,
        "play" => UiIcon::Play,
        "alert" => UiIcon::Warning,
        "arrow-down" => UiIcon::ArrowDown,
        "package" => UiIcon::Package,
        _ => UiIcon::Info,
    }
}

/// Maps workbench icon slugs across Trinity, [`UiIcon`], and [`FileIcon`] glyphs.
#[must_use]
pub fn resolve_icon_id(name: &str) -> IconId {
    if let Some(trinity) = TrinityIcon::ALL.iter().copied().find(|t| t.id() == name) {
        return IconId::Trinity(trinity);
    }
    let mapped = resolve_ui_icon(name);
    if mapped != UiIcon::Info || name == "info" {
        return IconId::Ui(mapped);
    }
    if let Some(ui) = srx_icons::lookup_ui_icon(name) {
        return IconId::Ui(ui.icon);
    }
    if let Some(file) = srx_icons::lookup_file_icon(name) {
        return IconId::File(file.icon);
    }
    IconId::Ui(UiIcon::Info)
}

/// Maps non-finite or non-positive icon sizes to `16.0` px and clamps positive sizes to `1.0..=1024.0` (`#1054`).
#[must_use]
pub(crate) fn sanitize_icon_size_px(size_px: f32) -> f32 {
    if !size_px.is_finite() || size_px <= 0.0 {
        16.0
    } else {
        size_px.clamp(1.0, 1024.0)
    }
}

/// Selects the nearest optical stroke tier for a target pixel dimension.
#[must_use]
pub fn optical_size_for(size_px: f32) -> OpticalSize {
    let size_px = sanitize_icon_size_px(size_px);
    if size_px <= 17.0 {
        OpticalSize::Size16
    } else if size_px <= 22.0 {
        OpticalSize::Size20
    } else if size_px <= 36.0 {
        OpticalSize::Size24
    } else {
        OpticalSize::Size48Tv
    }
}

/// Renders a crisp cached vector IR [`IconId`] via Metal `PathBuilder` with explicit [`IconStyle`].
pub fn icon_id_styled(
    id: IconId,
    size_px: f32,
    style: IconStyle,
    color: Rgba8,
) -> impl IntoElement {
    let size_px = sanitize_icon_size_px(size_px);
    let key = IconCacheKey::new(id, optical_size_for(size_px), style);
    let tess = ICON_CACHE.with(|cache| cache.borrow_mut().get_or_tessellate(key));
    let target_color = rgba8(color);
    let base_size = tess.size_px.max(1.0);
    let scale = (size_px / base_size).max(0.1);
    let stroke_width = (tess.stroke_width_px * scale).max(1.0);

    canvas(
        |_, _, _| {},
        move |bounds, (), window, _| {
            let ox = bounds.origin.x;
            let oy = bounds.origin.y;

            for fill in &tess.fills {
                if fill.points.len() < 3 {
                    continue;
                }
                let mut builder = PathBuilder::fill();
                let (x0, y0) = fill.points[0];
                builder.move_to(point(ox + px(x0 * scale), oy + px(y0 * scale)));
                for &(x, y) in &fill.points[1..] {
                    builder.line_to(point(ox + px(x * scale), oy + px(y * scale)));
                }
                builder.close();
                if let Ok(path) = builder.build() {
                    let fill_color = if fill.translucent {
                        Rgba {
                            r: target_color.r,
                            g: target_color.g,
                            b: target_color.b,
                            a: target_color.a * 0.22,
                        }
                    } else {
                        target_color
                    };
                    window.paint_path(path, fill_color);
                }
            }

            for stroke in &tess.strokes {
                if stroke.points.len() < 2 {
                    continue;
                }
                let mut builder = PathBuilder::stroke(px(stroke_width)).with_style(
                    PathStyle::Stroke(StrokeOptions {
                        line_width: stroke_width,
                        line_cap: LineCap::Round,
                        line_join: LineJoin::Round,
                        ..Default::default()
                    }),
                );
                if let Some((dash, gap)) = stroke.dashed {
                    builder = builder.dash_array(&[px(dash * scale), px(gap * scale)]);
                }
                let (x0, y0) = stroke.points[0];
                builder.move_to(point(ox + px(x0 * scale), oy + px(y0 * scale)));
                for &(x, y) in &stroke.points[1..] {
                    builder.line_to(point(ox + px(x * scale), oy + px(y * scale)));
                }
                if stroke.closed {
                    builder.close();
                }
                if let Ok(path) = builder.build() {
                    window.paint_path(path, target_color);
                }
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
}

/// Renders a crisp cached outline vector IR [`IconId`] via Metal `PathBuilder` tinted with `color`.
pub fn icon_id(id: IconId, size_px: f32, color: Rgba8) -> impl IntoElement {
    icon_id_styled(id, size_px, IconStyle::Outline, color)
}

/// Renders a crisp cached vector IR icon via Metal `PathBuilder` tinted with `color`.
pub fn icon(name: &str, size_px: f32, color: Rgba8) -> impl IntoElement {
    icon_id(resolve_icon_id(name), size_px, color)
}

/// Renders a BiDi-safe clean-room `FileIcon` tinted with non-alarm `SyntaxTokens` (`INV-SURF-13`).
pub fn file_icon(
    path: &str,
    is_dir: bool,
    is_open: bool,
    size_px: f32,
    syn: &SyntaxTokens,
    chrome: &ChromeTokens,
) -> impl IntoElement {
    let resolved = resolve_file_icon(path, is_dir);
    let icon_variant = if is_dir && is_open && resolved.icon == FileIcon::Folder {
        FileIcon::FolderOpen
    } else {
        resolved.icon
    };
    let color = if resolved.suspicious_name {
        chrome.fg_muted
    } else {
        file_tint_color(icon_variant.tint(), syn)
    };
    icon_id(IconId::File(icon_variant), size_px, color)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpui::tokens::{
        allows_elevation_shadow, allows_elevation_shadow_for_intent, chrome_border,
        file_tint_color, pane_border, zone1_accent_border, zone1_overlay_bg,
    };
    use srx_icons::FileTint;
    use srx_icons::theme::{ThemeId, spec_for};

    #[test]
    fn brand_mark_resolves_to_trinity_not_info_fallback() {
        assert_eq!(
            resolve_icon_id("sharbh-mark"),
            IconId::Trinity(TrinityIcon::SharbhMark)
        );
        assert_eq!(
            resolve_icon_id("sharbh-mono"),
            IconId::Trinity(TrinityIcon::SharbhMono)
        );
        assert_eq!(
            resolve_icon_id("sharbh-change-id"),
            IconId::Trinity(TrinityIcon::SharbhChangeId)
        );
        assert_eq!(
            resolve_icon_id("sharbh-checkpoint"),
            IconId::Trinity(TrinityIcon::SharbhCheckpoint)
        );
        assert_eq!(
            resolve_icon_id("shulni-lang"),
            IconId::Trinity(TrinityIcon::ShulniLang)
        );
        assert_eq!(
            resolve_icon_id("prangri-gui"),
            IconId::Trinity(TrinityIcon::PrangriGui)
        );
        assert_eq!(resolve_icon_id("file-rust"), IconId::File(FileIcon::Rust));
        assert_eq!(resolve_ui_icon("fork"), UiIcon::GitFork);
        assert_eq!(resolve_ui_icon("chevron-right"), UiIcon::ChevronRight);
        assert_eq!(resolve_ui_icon("chevron-down"), UiIcon::ChevronDown);
        assert_eq!(resolve_ui_icon("folder-open"), UiIcon::FolderOpen);
    }

    #[test]
    #[allow(deprecated)]
    fn density_profile_maps_workspace_modes() {
        use crate::gpui::tokens::DensityProfile;
        use srx_kit::WorkspaceMode;
        let spacious = DensityProfile::for_mode(WorkspaceMode::ThreadFirst);
        let compact = DensityProfile::for_mode(WorkspaceMode::IdeFull);
        assert_eq!(spacious, DensityProfile::Spacious);
        assert_eq!(compact, DensityProfile::Compact);
        assert_eq!(spacious.card_pad_px(), 12.0);
        assert_eq!(spacious.section_gap_px(), 12.0);
        assert_eq!(compact.card_pad_px(), 8.0);
        assert_eq!(compact.section_gap_px(), 8.0);
    }

    #[test]
    fn file_tint_maps_strictly_to_syntax_tokens_without_alarm_colors() {
        let spec = spec_for(ThemeId::SharbhDark, false);
        let syn = spec.syntax();
        let chrome = spec.chrome();
        let tints = [
            (FileTint::Keyword, syn.keyword),
            (FileTint::KeywordControl, syn.keyword_control),
            (FileTint::Function, syn.function),
            (FileTint::TypeName, syn.type_name),
            (FileTint::String, syn.string),
            (FileTint::Number, syn.number),
            (FileTint::Constant, syn.constant),
            (FileTint::Comment, syn.comment),
            (FileTint::Operator, syn.operator),
            (FileTint::Property, syn.property),
            (FileTint::Attribute, syn.attribute),
            (FileTint::MacroCall, syn.macro_call),
            (FileTint::Tag, syn.tag),
        ];
        for (tint, expected) in tints {
            let actual = file_tint_color(tint, syn);
            assert_eq!(actual, expected);
            assert_ne!(actual, chrome.status_fail);
        }
    }

    #[test]
    fn border_and_shadow_helpers_honor_hc_and_shunya_rules() {
        let hc_chrome = spec_for(ThemeId::HcDark, false).chrome();
        assert_eq!(
            chrome_border(ThemeId::HcDark, hc_chrome),
            hc_chrome.border_default
        );
        assert_eq!(
            pane_border(true, ThemeId::HcDark, hc_chrome),
            hc_chrome.focus_ring
        );
        assert_eq!(
            pane_border(false, ThemeId::HcDark, hc_chrome),
            hc_chrome.border_default
        );

        let dark_chrome = spec_for(ThemeId::SharbhDark, false).chrome();
        assert_eq!(
            chrome_border(ThemeId::SharbhDark, dark_chrome),
            dark_chrome.border_subtle
        );
        assert!(!allows_elevation_shadow(ThemeId::ShunyaDark));
        assert!(allows_elevation_shadow(ThemeId::SharbhDark));
    }

    #[test]
    fn morph_effect_intent_gates_shadows_and_zone1_linear_scrim() {
        let flat = srx_kit::EffectIntent {
            profile: srx_proto::FidelityProfile::Flat,
            effect_mix_bps: 4_000,
            blur_enabled: false,
            shadow_enabled: false,
            motion_horizon_ms: 0,
            shader_pass: srx_kit::ShaderPassId::None,
            color_space: srx_kit::DisplayColorSpace::Srgb,
        };
        let balanced = srx_kit::EffectIntent {
            profile: srx_proto::FidelityProfile::Balanced,
            effect_mix_bps: 6_000,
            blur_enabled: false,
            shadow_enabled: true,
            motion_horizon_ms: 150,
            shader_pass: srx_kit::ShaderPassId::None,
            color_space: srx_kit::DisplayColorSpace::Srgb,
        };
        let full_blur = srx_kit::EffectIntent {
            profile: srx_proto::FidelityProfile::Optical,
            effect_mix_bps: 10_000,
            blur_enabled: true,
            shadow_enabled: true,
            motion_horizon_ms: 300,
            shader_pass: srx_kit::ShaderPassId::None,
            color_space: srx_kit::DisplayColorSpace::HdrEdr,
        };

        assert!(!allows_elevation_shadow_for_intent(
            ThemeId::SharbhDark,
            flat
        ));
        assert!(allows_elevation_shadow_for_intent(
            ThemeId::SharbhDark,
            balanced
        ));
        assert!(!allows_elevation_shadow_for_intent(
            ThemeId::ShunyaDark,
            full_blur
        ));

        let dark_spec = spec_for(ThemeId::SharbhDark, false);
        let hc_spec = spec_for(ThemeId::HcDark, false);
        let oled_spec = spec_for(ThemeId::ShunyaDark, false);
        assert_eq!(
            zone1_overlay_bg(ThemeId::SharbhDark, dark_spec, balanced).a,
            1.0
        );
        assert_eq!(zone1_overlay_bg(ThemeId::HcDark, hc_spec, full_blur).a, 1.0);
        assert_eq!(
            zone1_overlay_bg(ThemeId::ShunyaDark, oled_spec, full_blur).a,
            1.0
        );
        let blur_bg = zone1_overlay_bg(ThemeId::SharbhDark, dark_spec, full_blur);
        assert!((0.70..=1.0).contains(&blur_bg.a), "alpha={}", blur_bg.a);

        assert_eq!(
            zone1_accent_border(ThemeId::SharbhDark, dark_spec.chrome(), full_blur),
            dark_spec.chrome().accent_primary
        );
        assert_eq!(
            zone1_accent_border(ThemeId::HcDark, hc_spec.chrome(), full_blur),
            hc_spec.chrome().border_default
        );
    }

    #[test]
    fn trinity_shulni_and_prangri_icons_resolve_cleanly() {
        assert_eq!(
            resolve_icon_id("shulni-lang"),
            IconId::Trinity(TrinityIcon::ShulniLang)
        );
        assert_eq!(
            resolve_icon_id("prangri-gui"),
            IconId::Trinity(TrinityIcon::PrangriGui)
        );
        assert_eq!(
            resolve_file_icon("wave3/pn_core/src/overlay.sn", false).icon,
            FileIcon::Shulni
        );
    }

    #[test]
    fn sanitize_icon_size_and_optical_tier_guard_non_finite_1054() {
        assert_eq!(sanitize_icon_size_px(f32::NAN), 16.0);
        assert_eq!(sanitize_icon_size_px(f32::INFINITY), 16.0);
        assert_eq!(sanitize_icon_size_px(f32::NEG_INFINITY), 16.0);
        assert_eq!(sanitize_icon_size_px(0.0), 16.0);
        assert_eq!(sanitize_icon_size_px(-8.0), 16.0);
        assert_eq!(sanitize_icon_size_px(0.25), 1.0);
        assert_eq!(sanitize_icon_size_px(16.0), 16.0);
        assert_eq!(sanitize_icon_size_px(20.0), 20.0);
        assert_eq!(sanitize_icon_size_px(30.0), 30.0);
        assert_eq!(sanitize_icon_size_px(48.0), 48.0);
        assert_eq!(sanitize_icon_size_px(2048.0), 1024.0);

        assert_eq!(optical_size_for(f32::NAN), OpticalSize::Size16);
        assert_eq!(optical_size_for(f32::INFINITY), OpticalSize::Size16);
        assert_eq!(optical_size_for(-8.0), OpticalSize::Size16);
        assert_eq!(optical_size_for(16.0), OpticalSize::Size16);
        assert_eq!(optical_size_for(20.0), OpticalSize::Size20);
        assert_eq!(optical_size_for(30.0), OpticalSize::Size24);
        assert_eq!(optical_size_for(48.0), OpticalSize::Size48Tv);
        assert_eq!(optical_size_for(2048.0), OpticalSize::Size48Tv);
    }
}
