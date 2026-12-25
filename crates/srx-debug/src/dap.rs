//! Framed Debug Adapter Protocol (DAP) codec and session state machine (`FF-056`).

use crate::types::DebugError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// Maximum permitted DAP message payload size (`2 MiB`).
pub const MAX_DAP_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum permitted DAP header block size (`8 KiB`).
pub const MAX_DAP_HEADER_BYTES: usize = 8_192;
/// Maximum permitted header lines inside one DAP frame.
pub const MAX_DAP_HEADERS: usize = 16;
/// Maximum pending `setBreakpoints` requests tracked for response correlation.
const MAX_PENDING_BP_REQUESTS: usize = 256;
/// Maximum distinct files retained inside `DapSessionState::breakpoints`.
const MAX_TRACKED_BP_FILES: usize = 256;
/// Maximum breakpoint specifications accepted per `setBreakpoints` call.
const MAX_BP_SPECS_PER_FILE: usize = 256;

/// One framed DAP protocol message (`request`, `response`, or `event`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum DapMessage {
    Request {
        seq: u64,
        command: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        arguments: Option<serde_json::Value>,
    },
    Response {
        seq: u64,
        request_seq: u64,
        success: bool,
        command: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        body: Option<serde_json::Value>,
    },
    Event {
        seq: u64,
        event: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        body: Option<serde_json::Value>,
    },
}

/// Encodes one [`DapMessage`] with a `Content-Length` header.
pub fn encode_dap_frame(msg: &DapMessage) -> Result<Vec<u8>, DebugError> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| DebugError::InvalidFrame(format!("encode dap json failed: {e}")))?;
    if payload.len() > MAX_DAP_FRAME_BYTES {
        return Err(DebugError::InvalidFrame(format!(
            "dap frame size {} exceeds {MAX_DAP_FRAME_BYTES} bytes",
            payload.len()
        )));
    }
    let header = format!("Content-Length: {}\r\n\r\n", payload.len());
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn parse_dap_headers(header_str: &str) -> Result<usize, DebugError> {
    let mut content_length: Option<usize> = None;
    let mut header_count: usize = 0;
    for line in header_str.split("\r\n") {
        if line.contains(['\r', '\n']) {
            return Err(DebugError::InvalidFrame(
                "bare CR or LF inside dap header".to_owned(),
            ));
        }
        header_count = header_count.saturating_add(1);
        if header_count > MAX_DAP_HEADERS {
            return Err(DebugError::InvalidFrame(format!(
                "dap header count exceeds {MAX_DAP_HEADERS}"
            )));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(DebugError::InvalidFrame(format!(
                "malformed dap header line: {line}"
            )));
        };
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(DebugError::InvalidFrame(
                "invalid dap header name".to_owned(),
            ));
        }
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return Err(DebugError::InvalidFrame(
                "invalid control character in dap header value".to_owned(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(DebugError::InvalidFrame(
                    "duplicate Content-Length header".to_owned(),
                ));
            }
            let trimmed = val.trim_matches([' ', '\t']);
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DebugError::InvalidFrame(
                    "invalid Content-Length integer".to_owned(),
                ));
            }
            let parsed = trimmed.parse::<usize>().map_err(|_| {
                DebugError::InvalidFrame("invalid Content-Length integer".to_owned())
            })?;
            content_length = Some(parsed);
        }
    }
    let Some(len) = content_length else {
        return Err(DebugError::InvalidFrame(
            "missing Content-Length header".to_owned(),
        ));
    };
    if len == 0 || len > MAX_DAP_FRAME_BYTES {
        return Err(DebugError::InvalidFrame(format!(
            "Content-Length {len} outside 1..={MAX_DAP_FRAME_BYTES}"
        )));
    }
    Ok(len)
}

/// Decodes one complete DAP frame from `buf`, returning `Ok(None)` when incomplete.
pub fn decode_dap_frame(buf: &[u8]) -> Result<Option<(DapMessage, usize)>, DebugError> {
    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > MAX_DAP_HEADER_BYTES {
            return Err(DebugError::InvalidFrame(
                "dap header terminator missing within 8 KiB".to_owned(),
            ));
        }
        return Ok(None);
    };
    if header_end > MAX_DAP_HEADER_BYTES {
        return Err(DebugError::InvalidFrame(
            "dap header exceeds 8 KiB limit".to_owned(),
        ));
    }
    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| DebugError::InvalidFrame("dap header must be valid UTF-8".to_owned()))?;
    let len = parse_dap_headers(header_str)?;
    let body_start = header_end + 4;
    let total_len = body_start
        .checked_add(len)
        .ok_or_else(|| DebugError::InvalidFrame("dap frame length overflow".to_owned()))?;
    if buf.len() < total_len {
        return Ok(None);
    }
    let msg = serde_json::from_slice::<DapMessage>(&buf[body_start..total_len])
        .map_err(|e| DebugError::InvalidFrame(format!("decode dap json failed: {e}")))?;
    validate_dap_message(&msg)?;
    Ok(Some((msg, total_len)))
}

/// Reads one bounded DAP frame from `reader`, returning `Ok(None)` on clean EOF.
pub fn read_dap_frame_from_reader<R: std::io::Read>(
    reader: &mut R,
) -> Result<Option<DapMessage>, DebugError> {
    let mut header = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if header.is_empty() {
                    return Ok(None);
                }
                return Err(DebugError::InvalidFrame(
                    "unexpected EOF inside dap header".to_owned(),
                ));
            }
            Ok(_) => {
                header.push(byte[0]);
                if header.ends_with(b"\r\n\r\n") {
                    break;
                }
                if header.len() > MAX_DAP_HEADER_BYTES + 4 {
                    return Err(DebugError::InvalidFrame(
                        "dap header terminator missing within 8 KiB".to_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(DebugError::InvalidFrame(format!(
                    "read dap header failed: {e}"
                )));
            }
        }
    }
    let header_end = header.len() - 4;
    let header_str = std::str::from_utf8(&header[..header_end])
        .map_err(|_| DebugError::InvalidFrame("dap header must be valid UTF-8".to_owned()))?;
    let len = parse_dap_headers(header_str)?;
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .map_err(|e| DebugError::InvalidFrame(format!("read dap body failed: {e}")))?;
    let msg = serde_json::from_slice::<DapMessage>(&body)
        .map_err(|e| DebugError::InvalidFrame(format!("decode dap json failed: {e}")))?;
    validate_dap_message(&msg)?;
    Ok(Some(msg))
}

fn is_valid_dap_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.trim() == s && !s.chars().any(char::is_control)
}

fn validate_dap_message(msg: &DapMessage) -> Result<(), DebugError> {
    match msg {
        DapMessage::Request { command, .. } | DapMessage::Response { command, .. } => {
            if !is_valid_dap_ident(command) {
                return Err(DebugError::InvalidFrame(
                    "invalid dap command identifier".to_owned(),
                ));
            }
        }
        DapMessage::Event { event, .. } => {
            if !is_valid_dap_ident(event) {
                return Err(DebugError::InvalidFrame(
                    "invalid dap event identifier".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Requested source breakpoint or non-pausing `logMessage` logpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakpointSpec {
    pub file_path: String,
    pub line: u32,
    pub condition: Option<String>,
    pub log_message: Option<String>,
}

/// Adapter-acknowledged breakpoint state tracked inside [`DapSessionState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakpointState {
    pub id: u32,
    pub verified: bool,
    pub spec: BreakpointSpec,
}

/// Pure state machine managing DAP sequence numbers, breakpoints, and lifecycle events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DapSessionState {
    next_seq: u64,
    pub initialized: bool,
    pub attached: bool,
    pub terminated: bool,
    pub stopped_thread_id: Option<u32>,
    pub breakpoints: BTreeMap<String, Vec<BreakpointState>>,
    pending_bp_requests: BTreeMap<u64, String>,
}

impl Default for DapSessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl DapSessionState {
    pub const fn new() -> Self {
        Self {
            next_seq: 1,
            initialized: false,
            attached: false,
            terminated: false,
            stopped_thread_id: None,
            breakpoints: BTreeMap::new(),
            pending_bp_requests: BTreeMap::new(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    /// Builds a DAP `initialize` request.
    pub fn build_initialize_request(&mut self, adapter_id: &str) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "initialize".to_owned(),
            arguments: Some(json!({
                "clientID": "srx-debug",
                "adapterID": adapter_id,
                "linesStartAt1": true,
                "columnsStartAt1": true,
                "supportsLogPoints": true,
                "supportsDisassembleRequest": true,
            })),
        }
    }

    /// Builds a DAP `setBreakpoints` request supporting non-pausing `logMessage` probes.
    pub fn build_set_breakpoints_request(
        &mut self,
        file_path: &str,
        specs: &[BreakpointSpec],
    ) -> DapMessage {
        let bounded = &specs[..specs.len().min(MAX_BP_SPECS_PER_FILE)];
        let bps: Vec<serde_json::Value> = bounded
            .iter()
            .map(|spec| {
                let mut obj = serde_json::Map::new();
                obj.insert("line".to_owned(), json!(spec.line));
                if let Some(cond) = &spec.condition {
                    obj.insert("condition".to_owned(), json!(cond));
                }
                if let Some(log_msg) = &spec.log_message {
                    obj.insert("logMessage".to_owned(), json!(log_msg));
                }
                serde_json::Value::Object(obj)
            })
            .collect();
        let tracked = bounded
            .iter()
            .enumerate()
            .map(|(idx, spec)| BreakpointState {
                id: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                verified: false,
                spec: spec.clone(),
            })
            .collect();
        if !self.breakpoints.contains_key(file_path)
            && self.breakpoints.len() >= MAX_TRACKED_BP_FILES
        {
            let _ = self.breakpoints.pop_first();
        }
        self.breakpoints.insert(file_path.to_owned(), tracked);
        let seq = self.alloc_seq();
        if self.pending_bp_requests.len() >= MAX_PENDING_BP_REQUESTS {
            let _ = self.pending_bp_requests.pop_first();
        }
        self.pending_bp_requests.insert(seq, file_path.to_owned());
        DapMessage::Request {
            seq,
            command: "setBreakpoints".to_owned(),
            arguments: Some(json!({
                "source": { "path": file_path },
                "breakpoints": bps,
            })),
        }
    }

    /// Builds a DAP `setExceptionBreakpoints` request.
    pub fn build_set_exception_breakpoints_request(&mut self, filters: &[&str]) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "setExceptionBreakpoints".to_owned(),
            arguments: Some(json!({ "filters": filters })),
        }
    }

    /// Builds a DAP `evaluate` request.
    pub fn build_evaluate_request(
        &mut self,
        expression: &str,
        frame_id: Option<u64>,
        context: &str,
    ) -> DapMessage {
        let mut args = serde_json::Map::new();
        args.insert("expression".to_owned(), json!(expression));
        args.insert("context".to_owned(), json!(context));
        if let Some(fid) = frame_id {
            args.insert("frameId".to_owned(), json!(fid));
        }
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "evaluate".to_owned(),
            arguments: Some(serde_json::Value::Object(args)),
        }
    }

    /// Builds a DAP `disassemble` request anchored at `memory_reference`.
    pub fn build_disassemble_request(
        &mut self,
        memory_reference: &str,
        instruction_offset: i64,
        instruction_count: u32,
    ) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "disassemble".to_owned(),
            arguments: Some(json!({
                "memoryReference": memory_reference,
                "instructionOffset": instruction_offset,
                "instructionCount": instruction_count,
                "resolveSymbols": true,
            })),
        }
    }

    /// Builds a DAP `disconnect` request.
    pub fn build_disconnect_request(&mut self, terminate_debuggee: bool) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "disconnect".to_owned(),
            arguments: Some(json!({ "terminateDebuggee": terminate_debuggee })),
        }
    }

    /// Builds a safe detach `disconnect` request with `terminateDebuggee: false` (`specs/agent.md`).
    pub fn build_safe_detach_request(&mut self) -> DapMessage {
        self.build_disconnect_request(false)
    }

    /// Updates session state from an incoming DAP `response`.
    pub fn apply_response(&mut self, resp: &DapMessage) {
        let DapMessage::Response {
            request_seq,
            success,
            command,
            body,
            ..
        } = resp
        else {
            return;
        };
        if !*success {
            if command == "setBreakpoints" {
                let _ = self.pending_bp_requests.remove(request_seq);
            }
            return;
        }
        match command.as_str() {
            "initialize" => self.initialized = true,
            "attach" | "launch" => self.attached = true,
            "disconnect" => {
                self.attached = false;
                self.stopped_thread_id = None;
                self.terminated = true;
            }
            "setBreakpoints" => {
                if let Some(items) = body
                    .as_ref()
                    .and_then(|b| b.get("breakpoints"))
                    .and_then(serde_json::Value::as_array)
                    && let Some(path) = self.pending_bp_requests.remove(request_seq)
                    && let Some(list) = self.breakpoints.get_mut(&path)
                {
                    for (slot, item) in list.iter_mut().zip(items.iter()) {
                        if let Some(v) = item.get("verified").and_then(serde_json::Value::as_bool) {
                            slot.verified = v;
                        }
                        if let Some(id) = item.get("id").and_then(serde_json::Value::as_u64) {
                            slot.id = u32::try_from(id).unwrap_or(slot.id);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Updates session state from an incoming DAP `event`.
    pub fn apply_event(&mut self, evt: &DapMessage) {
        let DapMessage::Event { event, body, .. } = evt else {
            return;
        };
        match event.as_str() {
            "initialized" => self.initialized = true,
            "stopped" => {
                self.stopped_thread_id = body
                    .as_ref()
                    .and_then(|b| b.get("threadId"))
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|id| u32::try_from(id).ok());
            }
            "continued" => self.stopped_thread_id = None,
            "terminated" | "exited" => {
                self.attached = false;
                self.stopped_thread_id = None;
                self.terminated = true;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dap_headers_reject_control_chars_and_unicode_whitespace() {
        let nul_hdr = b"Content-Length: 2\r\nX-Test: a\0b\r\n\r\n{}";
        assert!(decode_dap_frame(nul_hdr).is_err());

        let nbsp_hdr = "Content-Length: \u{00A0}2\r\n\r\n{}";
        assert!(decode_dap_frame(nbsp_hdr.as_bytes()).is_err());

        let empty_cmd =
            b"Content-Length: 39\r\n\r\n{\"type\":\"request\",\"seq\":1,\"command\":\"\"}";
        assert!(decode_dap_frame(empty_cmd).is_err());
    }

    #[test]
    fn failed_set_breakpoints_response_clears_pending_correlation() {
        let mut session = DapSessionState::new();
        let req = session.build_set_breakpoints_request(
            "src/lib.rs",
            &[BreakpointSpec {
                file_path: "src/lib.rs".to_owned(),
                line: 10,
                condition: None,
                log_message: None,
            }],
        );
        let req_seq = match req {
            DapMessage::Request { seq, .. } => seq,
            _ => 0,
        };
        assert_eq!(session.pending_bp_requests.len(), 1);
        session.apply_response(&DapMessage::Response {
            seq: 2,
            request_seq: req_seq,
            success: false,
            command: "setBreakpoints".to_owned(),
            message: Some("adapter error".to_owned()),
            body: None,
        });
        assert!(session.pending_bp_requests.is_empty());
    }
}
