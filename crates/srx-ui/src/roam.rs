//! Desktop GPUI Pi Roam presenter state across all 6 `PartRegion` entities (`FF-241..=FF-248`).
//!
//! Pure Rust, zero `unsafe`, zero `WebKit`/`WebView2` linkage (`ADR-0001`).

use srx_kit::roam::RoamUiExtensionRegistry;
use srx_kit::{ROAM_ONBOARDING_STEPS, RoamSessionInfoTab, RoamWidgetSlot, RoamWorkspaceState};
use srx_proto::{
    BUILTIN_ROAM_PLUGINS, RoamAppSpecDto, RoamChatMode, RoamInboxItemDto, RoamInviteDto,
    RoamPlaceDto, RoamPlaceKind, RoamPluginRowDto, RoamPluginSourceKind, RoamPluginVerdict,
    RoamRole,
};

/// Active top-level Roam application surface rendered inside `MainStage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RoamMainApp {
    #[default]
    Home,
    Coding,
    Canvas,
    Widgets,
}

/// Active panel rendered inside the Desktop GPUI `MainStageOverlay::Roam` stage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RoamStagePanel {
    #[default]
    Home,
    Canvas,
    Widgets,
    Inbox,
    Invites,
    StepsInfo,
    Plugins,
    Docs,
}

impl RoamStagePanel {
    /// Returns the short UI label for this Roam stage panel.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Canvas => "Canvas",
            Self::Widgets => "Widgets",
            Self::Inbox => "Inbox",
            Self::Invites => "Invites & Roles",
            Self::StepsInfo => "Steps & Info",
            Self::Plugins => "Plugins",
            Self::Docs => "Docs",
        }
    }
}

/// Overlay hosted inside `OverlayHost` for Roam workflows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RoamOverlay {
    #[default]
    None,
    Inbox,
    InvitesAndRoles,
    Onboarding,
}

/// Headless pure-Rust Desktop controller state for Pi Roam parity across 6 `PartRegion` entities:
/// - `TopBar`: presence badge count & pending Inbox badge count
/// - `WorkspaceRail`: Places/Things tree (`Content first` vs `All things`), Pinned & Archive
/// - `MainStage`: Home, Coding, Canvas, Widgets, Chat Mode, and `ReturnsDoc` reclaim banner
/// - `ToolDrawer`: Steps timeline and 6-tab `Session Info` inspector
/// - `OverlayHost`: `Cmd+K` Roam actions, `Cmd+,` 12 settings, Inbox, Invites/Roles, Onboarding
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoamDesktopState {
    pub workspace: RoamWorkspaceState,
    pub main_app: RoamMainApp,
    pub overlay: RoamOverlay,
    pub info_tab: RoamSessionInfoTab,
    pub steps_info: Option<srx_proto::RoamStepsInfoResp>,
    pub canvas_ops: Vec<srx_proto::RoamCanvasOpDto>,
    pub widgets: Vec<RoamWidgetSlot>,
    pub plugins: Vec<RoamPluginRowDto>,
    pub active_doc_id: Option<String>,
    pub active_doc_outline: bool,
    pub active_doc_section: Option<String>,
    pub active_doc_resp: Option<srx_proto::RoamDocsResp>,
    pub move_preview: Option<srx_proto::RoamPlaceMoveResp>,
    pub search_hits: Vec<srx_proto::RoamMessageHitDto>,
    pub last_read_mark_ns: Option<i64>,
    pub show_archived_places: bool,
    pub apps: Vec<RoamAppSpecDto>,
    pub ui_extensions: RoamUiExtensionRegistry,
    pub reclaimed_prompts: Vec<String>,
    pub kiosk_tv: bool,
    pub last_notice: Option<String>,
    pub place_draft: String,
    pub thing_draft: String,
    pub search_query: String,
    pub handoff_draft: String,
    pub stage_panel: RoamStagePanel,
    pub canvas_draft: String,
    pub canvas_tool: srx_proto::RoamCanvasTool,
    pub principal_draft: String,
}

impl Default for RoamDesktopState {
    fn default() -> Self {
        let mut ws = RoamWorkspaceState {
            active_app: "home".to_owned(),
            active_place_id: "global".to_owned(),
            ..RoamWorkspaceState::default()
        };
        ws.places.push(RoamPlaceDto {
            place_id: "global".to_owned(),
            parent_id: None,
            kind: RoamPlaceKind::Global,
            title: "Global".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: true,
            archived: false,
            updated_ns: 0,
        });
        let plugins = BUILTIN_ROAM_PLUGINS
            .iter()
            .map(|spec| RoamPluginRowDto {
                name: spec.name.to_owned(),
                title: spec.title.to_owned(),
                description: spec.description.to_owned(),
                version: None,
                source: RoamPluginSourceKind::Builtin,
                path: format!("builtin://{}", spec.name),
                required: spec.required,
                enabled: true,
                verdict: RoamPluginVerdict::Active,
                requires: Vec::new(),
                warnings: Vec::new(),
                reason: None,
            })
            .collect();
        let apps = vec![
            RoamAppSpecDto {
                app_id: "home".to_owned(),
                title: "Home".to_owned(),
                listed: true,
                custom_chrome: false,
                extend_into_title_bar: false,
            },
            RoamAppSpecDto {
                app_id: "coding".to_owned(),
                title: "Coding".to_owned(),
                listed: true,
                custom_chrome: false,
                extend_into_title_bar: false,
            },
            RoamAppSpecDto {
                app_id: "canvas".to_owned(),
                title: "Canvas".to_owned(),
                listed: true,
                custom_chrome: false,
                extend_into_title_bar: false,
            },
            RoamAppSpecDto {
                app_id: "widgets".to_owned(),
                title: "Widgets".to_owned(),
                listed: true,
                custom_chrome: false,
                extend_into_title_bar: false,
            },
        ];
        Self {
            workspace: ws,
            main_app: RoamMainApp::Home,
            overlay: RoamOverlay::None,
            info_tab: RoamSessionInfoTab::Overview,
            steps_info: None,
            canvas_ops: Vec::new(),
            widgets: Vec::new(),
            plugins,
            active_doc_id: None,
            active_doc_outline: false,
            active_doc_section: None,
            active_doc_resp: None,
            move_preview: None,
            search_hits: Vec::new(),
            last_read_mark_ns: None,
            show_archived_places: false,
            apps,
            ui_extensions: RoamUiExtensionRegistry::default(),
            reclaimed_prompts: Vec::new(),
            kiosk_tv: false,
            last_notice: None,
            place_draft: String::new(),
            thing_draft: String::new(),
            search_query: String::new(),
            handoff_draft: String::new(),
            stage_panel: RoamStagePanel::Home,
            canvas_draft: String::new(),
            canvas_tool: srx_proto::RoamCanvasTool::Text,
            principal_draft: String::new(),
        }
    }
}

impl RoamDesktopState {
    /// Returns pending Unified Inbox request count for `TopBar`.
    #[must_use]
    pub fn pending_inbox_count(&self) -> usize {
        self.workspace
            .inbox
            .iter()
            .filter(|i| i.status == "pending")
            .count()
    }

    /// Returns active presence member count for `TopBar`.
    #[must_use]
    pub fn presence_count(&self) -> usize {
        self.workspace.presence.len()
    }

    /// Toggles `Content first` vs `All things` in `WorkspaceRail`.
    pub fn toggle_show_all_things(&mut self) {
        self.workspace.show_all_things = !self.workspace.show_all_things;
    }

    /// Toggles visibility of archived Places in `WorkspaceRail`.
    pub fn toggle_show_archived_places(&mut self) {
        self.show_archived_places = !self.show_archived_places;
    }

    /// Switches `Chat Mode` (`Normal` vs `ChatMode`) in `MainStage`.
    pub fn set_chat_mode(&mut self, mode: RoamChatMode) {
        self.workspace.chat_mode = mode;
    }

    /// Selects the active Roam Place by ID when non-empty.
    pub fn select_place(&mut self, place_id: &str) {
        let trimmed = place_id.trim();
        if !trimmed.is_empty() {
            self.workspace.active_place_id = trimmed.to_owned();
        }
    }

    /// Returns the display title of the active Roam Place, falling back to its ID.
    #[must_use]
    pub fn active_place_title(&self) -> &str {
        self.workspace
            .places
            .iter()
            .find(|p| p.place_id == self.workspace.active_place_id)
            .map(|p| p.title.as_str())
            .filter(|t| !t.trim().is_empty())
            .unwrap_or(self.workspace.active_place_id.as_str())
    }

    /// Resolves effective inherited Things for the active Roam Place.
    #[must_use]
    pub fn effective_things_for_active_place(&self) -> Vec<srx_kit::roam::RoamResolvedThing> {
        srx_kit::roam::resolve_inherited_things(
            &self.workspace.places,
            &self.workspace.things,
            &self.workspace.active_place_id,
        )
    }

    /// Cycles `Chat Mode` (`Auto -> People -> Agent -> Auto`) unless in read-only `kiosk_tv` mode.
    pub fn cycle_chat_mode(&mut self) -> Result<RoamChatMode, String> {
        if self.kiosk_tv {
            return Err("TV kiosk mode is strictly read-only.".to_owned());
        }
        let next = match self.workspace.chat_mode {
            RoamChatMode::Auto => RoamChatMode::People,
            RoamChatMode::People => RoamChatMode::Agent,
            RoamChatMode::Agent => RoamChatMode::Auto,
        };
        self.workspace.chat_mode = next;
        Ok(next)
    }

    /// Records reclaimed prompts returned when `Stop` aborts an active run (`ReturnsDoc`).
    pub fn record_stop_returns(&mut self, prompts: Vec<String>) {
        self.reclaimed_prompts = prompts;
        if !self.reclaimed_prompts.is_empty() {
            self.last_notice = Some(format!(
                "Reclaimed {} queued prompt(s) into composer.",
                self.reclaimed_prompts.len()
            ));
        }
    }

    /// Creates a scoped invite unless running in read-only `kiosk_tv` mode or requesting `Admin`/`None`.
    pub fn create_invite(&mut self, invite: RoamInviteDto) -> Result<(), String> {
        if self.kiosk_tv {
            return Err("TV kiosk mode is strictly read-only.".to_owned());
        }
        if invite.scope_place_id.trim().is_empty() {
            return Err("Invite scope_place_id must not be empty.".to_owned());
        }
        if invite.slug.trim().is_empty() {
            return Err("Invite slug must not be empty.".to_owned());
        }
        if invite.role == RoamRole::Admin {
            return Err("Invite links cannot grant Admin directly.".to_owned());
        }
        if invite.role == RoamRole::None {
            return Err("Invite links must grant a non-None role.".to_owned());
        }
        self.workspace.invites.push(invite);
        Ok(())
    }

    /// Resolves a pending Inbox item unless running in read-only `kiosk_tv` mode.
    pub fn resolve_inbox_item(&mut self, request_id: &str, status: &str) -> Result<(), String> {
        if self.kiosk_tv {
            return Err("TV kiosk mode is strictly read-only.".to_owned());
        }
        let next_status = status.trim();
        if next_status.is_empty() {
            return Err("Inbox resolution status must not be empty.".to_owned());
        }
        if let Some(item) = self
            .workspace
            .inbox
            .iter_mut()
            .find(|i: &&mut RoamInboxItemDto| i.request_id == request_id)
        {
            if item.status != "pending" {
                return Err(format!(
                    "Inbox request '{request_id}' is already resolved ({}).",
                    item.status
                ));
            }
            item.status = next_status.to_owned();
            Ok(())
        } else {
            Err(format!("Unknown inbox request: {request_id}"))
        }
    }

    /// Toggles an optional Roam plugin. Refuses read-only `kiosk_tv` mode, refused/shadowed rows, and required built-ins.
    pub fn toggle_plugin(&mut self, name: &str, enabled: bool) -> Result<(), String> {
        if self.kiosk_tv {
            return Err("TV kiosk mode is strictly read-only.".to_owned());
        }
        let name = name.trim();
        if name.is_empty() {
            return Err("Plugin name must not be empty.".to_owned());
        }
        let idx = self
            .plugins
            .iter()
            .position(|p| p.name == name && p.verdict != RoamPluginVerdict::Shadowed)
            .or_else(|| self.plugins.iter().position(|p| p.name == name))
            .ok_or_else(|| format!("Unknown Roam plugin: {name}"))?;
        let row = &mut self.plugins[idx];
        if matches!(
            row.verdict,
            RoamPluginVerdict::Refused
                | RoamPluginVerdict::RefusedStillRunning
                | RoamPluginVerdict::Shadowed
        ) {
            return Err(format!(
                "Roam plugin '{name}' cannot be toggled while {:?}.",
                row.verdict
            ));
        }
        if !enabled && row.required {
            return Err(format!("Required Roam plugin '{name}' cannot turn off."));
        }
        row.enabled = enabled;
        row.verdict = if enabled {
            RoamPluginVerdict::Active
        } else {
            RoamPluginVerdict::Off
        };
        Ok(())
    }

    /// Returns the label for the active onboarding step (0..12).
    #[must_use]
    pub fn onboarding_step_label(&self) -> &'static str {
        let idx = usize::from(self.workspace.onboarding.current_step.min(11));
        ROAM_ONBOARDING_STEPS[idx]
    }

    /// Returns the live summary text for `self.info_tab`, or an offline fallback when unhydrated.
    #[must_use]
    pub fn active_info_summary(&self) -> String {
        let Some(info) = &self.steps_info else {
            return format!(
                "{}: daemon offline — connect srxd for live session telemetry.",
                self.info_tab.label()
            );
        };
        match self.info_tab {
            RoamSessionInfoTab::Overview => info.overview.clone(),
            RoamSessionInfoTab::Trace => info.trace_summary.clone(),
            RoamSessionInfoTab::Prompt => info.prompt_summary.clone(),
            RoamSessionInfoTab::Context => info.context_summary.clone(),
            RoamSessionInfoTab::Data => info.data_summary.clone(),
            RoamSessionInfoTab::Tasks => info.tasks_summary.clone(),
        }
    }
}

#[cfg(test)]
mod roam_ui_tests {
    use super::*;
    use srx_proto::RoamRequestKind;

    #[test]
    fn desktop_state_covers_six_regions_and_enforces_tv_kiosk_refusal() {
        let mut st = RoamDesktopState::default();
        assert_eq!(st.workspace.places.len(), 1);
        assert_eq!(st.onboarding_step_label(), ROAM_ONBOARDING_STEPS[0]);
        st.toggle_show_all_things();
        assert!(st.workspace.show_all_things);
        assert!(!st.show_archived_places);
        st.toggle_show_archived_places();
        assert!(st.show_archived_places);
        st.record_stop_returns(vec!["retry build".to_owned()]);
        assert_eq!(st.reclaimed_prompts.len(), 1);

        st.workspace.inbox.push(RoamInboxItemDto {
            request_id: "req-1".to_owned(),
            place_id: "global".to_owned(),
            session_id: "s-1".to_owned(),
            kind: RoamRequestKind::Question,
            title: "Approve?".to_owned(),
            detail_json: "{}".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            resolved_ns: None,
        });
        assert_eq!(st.pending_inbox_count(), 1);

        st.kiosk_tv = true;
        assert!(st.resolve_inbox_item("req-1", "submitted").is_err());
        assert!(
            st.create_invite(RoamInviteDto {
                invite_id: "inv-1".to_owned(),
                slug: "abc".to_owned(),
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Viewer,
                max_uses: 1,
                used_count: 0,
                expires_ns: 10,
                revoked_ns: None,
            })
            .is_err()
        );
        st.kiosk_tv = false;
        assert!(
            st.create_invite(RoamInviteDto {
                invite_id: "inv-admin".to_owned(),
                slug: "bad".to_owned(),
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Admin,
                max_uses: 1,
                used_count: 0,
                expires_ns: 10,
                revoked_ns: None,
            })
            .is_err()
        );
        assert!(st.resolve_inbox_item("req-1", "submitted").is_ok());

        for tab in RoamSessionInfoTab::ALL {
            st.info_tab = tab;
            assert!(st.active_info_summary().contains("daemon offline"));
        }
        st.steps_info = Some(srx_proto::RoamStepsInfoResp {
            session_id: "default".to_owned(),
            steps: Vec::new(),
            overview: "ov".to_owned(),
            trace_summary: "tr".to_owned(),
            prompt_summary: "pr".to_owned(),
            context_summary: "cx".to_owned(),
            data_summary: "da".to_owned(),
            tasks_summary: "ta".to_owned(),
        });
        let expected = ["ov", "tr", "pr", "cx", "da", "ta"];
        for (tab, exp) in RoamSessionInfoTab::ALL.iter().copied().zip(expected) {
            st.info_tab = tab;
            assert_eq!(st.active_info_summary(), exp);
        }
        assert_eq!(st.pending_inbox_count(), 0);
        assert_eq!(st.plugins.len(), 44);
        assert_eq!(st.plugins.iter().filter(|p| p.required).count(), 6);
        assert!(st.toggle_plugin("srx.auth", false).is_err());
        assert!(st.toggle_plugin("srx.canvas", false).is_ok());
        assert!(
            !st.plugins
                .iter()
                .any(|p| p.name == "srx.canvas" && p.enabled)
        );
        st.kiosk_tv = true;
        assert!(st.toggle_plugin("srx.canvas", true).is_err());
    }

    #[test]
    fn desktop_state_rejects_bad_invites_double_resolve_and_refused_or_shadowed_toggles() {
        let mut st = RoamDesktopState::default();
        let bad_invites = [
            RoamInviteDto {
                invite_id: "inv-none".to_owned(),
                slug: "ok".to_owned(),
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::None,
                max_uses: 1,
                used_count: 0,
                expires_ns: 10,
                revoked_ns: None,
            },
            RoamInviteDto {
                invite_id: "inv-place".to_owned(),
                slug: "ok".to_owned(),
                scope_place_id: "  ".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Viewer,
                max_uses: 1,
                used_count: 0,
                expires_ns: 10,
                revoked_ns: None,
            },
            RoamInviteDto {
                invite_id: "inv-slug".to_owned(),
                slug: "  ".to_owned(),
                scope_place_id: "global".to_owned(),
                scope_thing_id: None,
                role: RoamRole::Viewer,
                max_uses: 1,
                used_count: 0,
                expires_ns: 10,
                revoked_ns: None,
            },
        ];
        for inv in bad_invites {
            assert!(st.create_invite(inv).is_err());
        }

        st.workspace.inbox.push(RoamInboxItemDto {
            request_id: "req-once".to_owned(),
            place_id: "global".to_owned(),
            session_id: "s-1".to_owned(),
            kind: RoamRequestKind::Question,
            title: "Once?".to_owned(),
            detail_json: "{}".to_owned(),
            status: "pending".to_owned(),
            created_ns: 1,
            resolved_ns: None,
        });
        assert!(st.resolve_inbox_item("req-once", "  ").is_err());
        assert!(st.resolve_inbox_item("req-once", " submitted ").is_ok());
        assert_eq!(st.workspace.inbox[0].status, "submitted");
        assert!(st.resolve_inbox_item("req-once", "declined").is_err());

        let mk_plugin = |name: &str, verdict: RoamPluginVerdict| RoamPluginRowDto {
            name: name.to_owned(),
            title: name.to_owned(),
            description: "demo".to_owned(),
            version: Some("1.0.0".to_owned()),
            source: RoamPluginSourceKind::InstanceFolder,
            path: format!("inst/{name}"),
            required: false,
            enabled: verdict == RoamPluginVerdict::Active,
            verdict,
            requires: Vec::new(),
            warnings: Vec::new(),
            reason: None,
        };
        st.plugins = vec![
            mk_plugin("acme.refused", RoamPluginVerdict::Refused),
            mk_plugin("acme.running", RoamPluginVerdict::RefusedStillRunning),
            mk_plugin("acme.only-shadow", RoamPluginVerdict::Shadowed),
            mk_plugin("acme.dup", RoamPluginVerdict::Shadowed),
            mk_plugin("acme.dup", RoamPluginVerdict::Active),
        ];
        assert!(st.toggle_plugin("  ", false).is_err());
        assert!(st.toggle_plugin("acme.refused", true).is_err());
        assert!(st.toggle_plugin("acme.running", false).is_err());
        assert!(st.toggle_plugin("acme.only-shadow", true).is_err());
        assert!(st.toggle_plugin(" acme.dup ", false).is_ok());
        assert_eq!(st.plugins[3].verdict, RoamPluginVerdict::Shadowed);
        assert_eq!(st.plugins[4].verdict, RoamPluginVerdict::Off);
    }

    #[test]
    fn desktop_roam_select_place_inherited_things_and_cycle_chat_mode() {
        let mut st = RoamDesktopState::default();
        assert_eq!(st.active_place_title(), "Global");
        st.workspace.places.push(RoamPlaceDto {
            place_id: "p-1".to_owned(),
            parent_id: Some("global".to_owned()),
            kind: RoamPlaceKind::Project,
            title: "Project One".to_owned(),
            private_flag: false,
            inherit_things: true,
            pinned: false,
            archived: false,
            updated_ns: 1,
        });
        st.workspace.things.push(srx_proto::RoamThingDto {
            thing_id: "t-global".to_owned(),
            place_id: "global".to_owned(),
            kind: srx_proto::RoamThingKind::Instructions,
            inherit_mode: srx_proto::RoamInheritMode::Inherit,
            title: "Rule".to_owned(),
            payload_json: r#"{"body":"Pure Rust"}"#.to_owned(),
            updated_ns: 1,
        });
        st.select_place(" p-1 ");
        assert_eq!(st.active_place_title(), "Project One");
        let eff = st.effective_things_for_active_place();
        assert_eq!(eff.len(), 1);
        assert_eq!(eff[0].inherited_from.as_deref(), Some("global"));

        assert_eq!(st.cycle_chat_mode(), Ok(RoamChatMode::People));
        assert_eq!(st.cycle_chat_mode(), Ok(RoamChatMode::Agent));
        assert_eq!(st.cycle_chat_mode(), Ok(RoamChatMode::Auto));
        st.kiosk_tv = true;
        assert!(st.cycle_chat_mode().is_err());
    }
}
