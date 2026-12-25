//! Clean-room `K-INV-15`-compliant headless collaboration workbench model for Wave 4 Zed parity:
//! peer presence, remote cursors, cycle-free follow mode, channel tree, and audio-first calls
//! (`FF-105`, `FF-163`). Zero external Zed Cloud endpoints.

use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use std::collections::{BTreeMap, BTreeSet};

const MAX_RELAY_URL_BYTES: usize = 512;
const MAX_ID_BYTES: usize = 128;
const MAX_DISPLAY_NAME_BYTES: usize = 128;
const MAX_DOC_PATH_BYTES: usize = 512;
const MAX_PEERS: usize = 256;
const MAX_CHANNELS: usize = 256;

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn has_unsafe_text_char(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_invisible_or_bidi(c))
}

fn validate_endpoint_no_zed_cloud(url: &str) -> Result<(), SurfaceError> {
    let normalized: String = url
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_or_bidi(*c) && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if normalized.contains("zed.dev") || normalized.contains("zed.industries") {
        return Err(SurfaceError::Platform(
            "external Zed Cloud endpoints are refused".to_owned(),
        ));
    }
    Ok(())
}

fn validate_relay_url(url: &str) -> Result<(), SurfaceError> {
    if url.is_empty()
        || url.len() > MAX_RELAY_URL_BYTES
        || url.trim() != url
        || has_unsafe_text_char(url)
        || url.chars().any(char::is_whitespace)
    {
        return Err(SurfaceError::Platform("invalid relay URL".to_owned()));
    }
    validate_endpoint_no_zed_cloud(url)?;
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("wss://"))
        .ok_or_else(|| {
            SurfaceError::Platform("relay URL must use https:// or wss://".to_owned())
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.starts_with(':') {
        return Err(SurfaceError::Platform(
            "relay URL missing valid host authority".to_owned(),
        ));
    }
    Ok(())
}

fn validate_peer_id(id: &str) -> Result<(), SurfaceError> {
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || id.trim() != id
        || has_unsafe_text_char(id)
        || id.chars().any(char::is_whitespace)
    {
        return Err(SurfaceError::Platform("invalid peer ID".to_owned()));
    }
    Ok(())
}

fn validate_display_text(text: &str) -> Result<(), SurfaceError> {
    if text.is_empty()
        || text.len() > MAX_DISPLAY_NAME_BYTES
        || text.trim() != text
        || has_unsafe_text_char(text)
    {
        return Err(SurfaceError::Platform("invalid display text".to_owned()));
    }
    Ok(())
}

fn validate_doc_path(path: &str) -> Result<(), SurfaceError> {
    if path.is_empty()
        || path.len() > MAX_DOC_PATH_BYTES
        || path.trim() != path
        || has_unsafe_text_char(path)
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(SurfaceError::Platform("invalid document path".to_owned()));
    }
    Ok(())
}

fn validate_channel_id(id: &str) -> Result<(), SurfaceError> {
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || id.trim() != id
        || has_unsafe_text_char(id)
        || id.contains("..")
        || id
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ':' | '/' | '\\'))
    {
        return Err(SurfaceError::Platform("invalid channel ID".to_owned()));
    }
    Ok(())
}

/// One remote peer's presence and cursor position inside [`CollabWorkbenchModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiPeerPresence {
    pub peer_id: String,
    pub display_name: String,
    pub doc_path: String,
    pub line: usize,
    pub col: usize,
    pub muted: bool,
    pub deafened: bool,
}

/// One collaboration channel shown in the Collab panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiCollabChannel {
    pub id: String,
    pub name: String,
    pub notes_doc_id: String,
    pub members: BTreeSet<String>,
}

/// Headless collaboration workbench state (strictly read-only on TV kiosks).
#[derive(Debug, Default)]
pub struct CollabWorkbenchModel {
    pub local_peer_id: String,
    pub relay_url: Option<String>,
    pub following_peer: Option<String>,
    peer_follows: BTreeMap<String, String>,
    peers: BTreeMap<String, UiPeerPresence>,
    channels: BTreeMap<String, UiCollabChannel>,
    pub in_call: bool,
    pub local_muted: bool,
    pub local_deafened: bool,
    pub screen_share_active: bool,
}

impl CollabWorkbenchModel {
    pub fn new(local_peer_id: impl Into<String>) -> Self {
        Self {
            local_peer_id: local_peer_id.into(),
            ..Self::default()
        }
    }

    pub fn peers(&self) -> &BTreeMap<String, UiPeerPresence> {
        &self.peers
    }

    pub fn channels(&self) -> &BTreeMap<String, UiCollabChannel> {
        &self.channels
    }

    /// Configures a self-hosted P2P relay URL, rejecting external Zed Cloud endpoints.
    pub fn set_relay_url(
        &mut self,
        url: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let url = url.into();
        validate_relay_url(&url)?;
        self.relay_url = Some(url);
        Ok(())
    }

    /// Updates incoming remote peer presence (allowed on TV kiosks for read-only viewing).
    pub fn upsert_peer_presence(&mut self, presence: UiPeerPresence) -> Result<(), SurfaceError> {
        validate_peer_id(&presence.peer_id)?;
        validate_display_text(&presence.display_name)?;
        validate_doc_path(&presence.doc_path)?;
        if !self.peers.contains_key(&presence.peer_id) && self.peers.len() >= MAX_PEERS {
            return Err(SurfaceError::Platform(
                "collab peer capacity exceeded".to_owned(),
            ));
        }
        self.peers.insert(presence.peer_id.clone(), presence);
        Ok(())
    }

    pub fn set_peer_follow(&mut self, follower: impl Into<String>, target: Option<String>) {
        let f = follower.into();
        if validate_peer_id(&f).is_err() {
            return;
        }
        match target {
            Some(t) if t != f => {
                if validate_peer_id(&t).is_err() {
                    return;
                }
                if !self.peer_follows.contains_key(&f) && self.peer_follows.len() >= MAX_PEERS {
                    return;
                }
                self.peer_follows.insert(f, t);
            }
            _ => {
                self.peer_follows.remove(&f);
            }
        }
    }

    /// Starts following a remote peer unless doing so creates a follow cycle.
    pub fn follow_peer(&mut self, target_id: &str) -> Result<(), SurfaceError> {
        validate_peer_id(target_id)?;
        if target_id == self.local_peer_id {
            return Err(SurfaceError::Platform("cannot follow self".to_owned()));
        }
        let mut cursor = Some(target_id);
        let mut visited = BTreeSet::new();
        while let Some(id) = cursor {
            if id == self.local_peer_id {
                return Err(SurfaceError::Platform("follow cycle rejected".to_owned()));
            }
            if !visited.insert(id) {
                return Err(SurfaceError::Platform(
                    "remote follow cycle rejected".to_owned(),
                ));
            }
            cursor = self.peer_follows.get(id).map(String::as_str);
        }
        self.following_peer = Some(target_id.to_owned());
        Ok(())
    }

    pub fn unfollow(&mut self) {
        self.following_peer = None;
    }

    /// Auto-unfollows on local edit and returns `true` if follow mode disengaged.
    pub fn on_local_edit(&mut self) -> bool {
        self.following_peer.take().is_some()
    }

    pub fn synced_cursor(&self) -> Option<(&str, usize, usize)> {
        let id = self.following_peer.as_deref()?;
        let p = self.peers.get(id)?;
        Some((p.doc_path.as_str(), p.line, p.col))
    }

    pub fn remote_cursors_for_doc(&self, doc_path: &str) -> Vec<&UiPeerPresence> {
        self.peers
            .values()
            .filter(|p| p.doc_path == doc_path)
            .collect()
    }

    pub fn create_channel(
        &mut self,
        id: impl Into<String>,
        name: impl Into<String>,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let id = id.into();
        let name = name.into();
        validate_channel_id(&id)?;
        validate_display_text(&name)?;
        if !self.channels.contains_key(&id) && self.channels.len() >= MAX_CHANNELS {
            return Err(SurfaceError::Platform(
                "collab channel capacity exceeded".to_owned(),
            ));
        }
        let notes_doc_id = format!("srx:channel:{id}:notes");
        let mut members = BTreeSet::new();
        members.insert(self.local_peer_id.clone());
        self.channels.insert(
            id.clone(),
            UiCollabChannel {
                id,
                name,
                notes_doc_id,
                members,
            },
        );
        Ok(())
    }

    pub fn join_call(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.in_call = true;
        self.screen_share_active = false;
        Ok(())
    }

    pub fn leave_call(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.in_call = false;
        self.screen_share_active = false;
        Ok(())
    }

    pub fn toggle_mute(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.local_muted = !self.local_muted;
        Ok(self.local_muted)
    }

    pub fn toggle_deafen(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.local_deafened = !self.local_deafened;
        if self.local_deafened {
            self.local_muted = true;
        }
        Ok(self.local_deafened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_peer(id: &str) -> UiPeerPresence {
        UiPeerPresence {
            peer_id: id.to_owned(),
            display_name: "Peer".to_owned(),
            doc_path: "src/lib.rs".to_owned(),
            line: 1,
            col: 1,
            muted: false,
            deafened: false,
        }
    }

    #[test]
    fn relay_url_blocks_invisible_zed_bypass_and_unsafe_schemes() {
        let mut model = CollabWorkbenchModel::new("alice");
        for bad in [
            "https://z\u{200B}ed.dev/relay",
            "wss://collab.zed\u{E0041}.industries",
            "http://relay.sharbh.local",
            "javascript:alert(1)",
            "https://",
            "https://user@relay.sharbh.local",
            " https://relay.sharbh.local",
            "https://relay.sharbh.local\nX-Inject: 1",
        ] {
            assert!(
                model.set_relay_url(bad, false).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(
            model
                .set_relay_url("wss://relay.sharbh.local", false)
                .is_ok()
        );
    }

    #[test]
    fn presence_and_channel_validate_hygiene_and_enforce_caps() -> Result<(), SurfaceError> {
        let mut model = CollabWorkbenchModel::new("alice");

        let mut bad_doc = sample_peer("bob");
        bad_doc.doc_path = "../secret.rs".to_owned();
        assert!(model.upsert_peer_presence(bad_doc).is_err());

        let mut bad_name = sample_peer("bob");
        bad_name.display_name = "Bob\u{200B}".to_owned();
        assert!(model.upsert_peer_presence(bad_name).is_err());

        assert!(model.create_channel("eng:notes", "Eng", false).is_err());
        assert!(model.create_channel("eng", "Eng\u{E0020}", false).is_err());

        for i in 0..MAX_PEERS {
            model.upsert_peer_presence(sample_peer(&format!("peer-{i}")))?;
        }
        assert!(
            model
                .upsert_peer_presence(sample_peer("peer-overflow"))
                .is_err()
        );
        // Updating an existing peer still succeeds at capacity.
        model.upsert_peer_presence(sample_peer("peer-0"))?;

        for i in 0..MAX_CHANNELS {
            model.create_channel(format!("chan-{i}"), format!("Channel {i}"), false)?;
        }
        assert!(
            model
                .create_channel("chan-overflow", "Overflow", false)
                .is_err()
        );
        Ok(())
    }
}
