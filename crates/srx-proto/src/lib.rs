#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust wire contracts, framed RPC codecs, and IPC traits for Sharbh.

extern crate alloc;

pub mod auth;
pub mod blob;
pub mod checkers;
pub mod codec;
pub mod contract;
pub mod daemon_rpc;
pub mod discovery;
pub mod envelopes;
pub mod evolution;
pub mod frontier;
pub mod gateway;
#[cfg(feature = "ed25519")]
pub mod gateway_attestation;
pub mod grounding;
pub mod havo;
pub mod hub;
pub mod identity;
pub mod ids;
pub mod ingress;
#[cfg(feature = "std")]
pub mod ipc;
pub mod llm;
pub mod mesh;
pub mod offsets;
pub mod osc;
pub mod plan;
pub mod policy;
pub mod protocols;
pub mod ptc;
#[cfg(feature = "ed25519")]
pub mod quorum_crypto;
pub mod report;
pub mod review;
pub mod roam;
pub mod sdlc;
pub mod secret;
pub mod spaces;
pub mod speculate;
pub mod surfaces;
pub mod twin;
pub mod unicode;
pub mod untrusted;
pub mod verify;
pub mod version;
pub mod viewport;
pub mod xr;

pub use auth::*;
pub use blob::*;
pub use checkers::*;
pub use codec::{
    EXT_TAG_CAMPAIGN_ID, EXT_TAG_PARENT_SPAN_ID, EXT_TAG_RUN_ID, EXT_TAG_TRACE_ID,
    EXT_TLV_MUST_UNDERSTAND, ExtTlvEntry, FRAME_HEADER_LEN, FRAME_HEADER_VERSION, FrameFlags,
    FrameHeader, MAX_EXT_TLV_ENTRIES, SWARM_TRACE_KNOWN_TAGS, StreamSeqTracker, SwarmTraceExt,
    crc32_ieee_pure, crc32c_pure, decode_ext_tlv, decode_frame, decode_frame_header,
    decode_worker_frame, decode_worker_frame_header, encode_ext_tlv, encode_frame,
    encode_worker_frame,
};
pub use contract::*;
pub use daemon_rpc::*;
pub use discovery::*;
pub use envelopes::*;
pub use evolution::*;
pub use frontier::*;
pub use gateway::*;
#[cfg(feature = "ed25519")]
pub use gateway_attestation::*;
pub use grounding::*;
pub use havo::*;
pub use hub::*;
pub use identity::*;
pub use ids::*;
pub use ingress::*;
#[cfg(all(feature = "std", any(unix, windows)))]
pub use ipc::LocalRpcClient;
#[cfg(all(feature = "std", unix))]
pub use ipc::UnixUdsTransport;
#[cfg(feature = "std")]
pub use ipc::{
    KIND_CLIENT_HELLO, KIND_READY, KIND_SERVER_HELLO, LocalIpcTransport, OwnedIpcHandle,
    adopt_inherited_worker_fd, read_wire_frame, write_wire_frame,
};
#[cfg(feature = "std")]
pub use ipc::{
    NO_DURABLE_STATE_DIR, WINDOWS_PIPE_NAMES_CHANGED, default_daemon_state_dir, ipc_endpoint,
};
#[cfg(all(feature = "std", windows))]
pub use ipc::{WindowsPipeTransport, legacy_windows_pipe_name, verify_windows_admin_owned_handle};
pub use llm::*;
pub use mesh::*;
pub use offsets::*;
pub use osc::{MAX_OSC_BYTES, Osc133Marker, Osc7501State, OscEvent, parse_osc_sequence};
pub use plan::*;
pub use policy::*;
pub use protocols::*;
pub use ptc::*;
#[cfg(feature = "ed25519")]
pub use quorum_crypto::*;
pub use report::*;
pub use review::*;
pub use roam::*;
pub use sdlc::*;
pub use secret::SecretDigest;
pub use spaces::*;
pub use speculate::*;
pub use surfaces::*;
pub use twin::*;
pub use unicode::{is_bidi_override, is_invisible_format, is_invisible_or_control};
pub use untrusted::{
    MAX_PENDING_WEB_CONTEXT_BYTES, PromptSpan, contains_untrusted_web, frame_untrusted_web,
    split_untrusted_web,
};
pub use verify::*;
pub use version::*;
pub use viewport::*;
pub use xr::*;
