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
/// Maximum DAP events buffered per session and mismatched messages drained per request.
///
/// Events do not count toward the drain limit, because the console ring bounds output.
const MAX_DAP_DRAINED_EVENTS: usize = 256;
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

/// Reads one bounded DAP frame from any buffered `BufRead` without 1-byte header syscalls.
pub fn read_dap_frame_from_bufread<R: std::io::BufRead>(
    reader: &mut R,
) -> Result<Option<DapMessage>, DebugError> {
    let mut header = Vec::with_capacity(64);
    let mut line = Vec::with_capacity(64);
    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| DebugError::InvalidFrame(format!("read dap header failed: {e}")))?;
        if n == 0 {
            if header.is_empty() {
                return Ok(None);
            }
            return Err(DebugError::InvalidFrame(
                "unexpected EOF inside dap header".to_owned(),
            ));
        }
        if header.len().saturating_add(line.len()) > MAX_DAP_HEADER_BYTES + 4 {
            return Err(DebugError::InvalidFrame(
                "dap header terminator missing within 8 KiB".to_owned(),
            ));
        }
        header.extend_from_slice(&line);
        if header.ends_with(b"\r\n\r\n") {
            break;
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
    /// Last `continue` request as `(seq, threadId)` for response correlation.
    pending_continue: Option<(u64, u32)>,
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
            pending_continue: None,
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
                "pathFormat": "path",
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

    /// Builds a DAP `launch` request.
    pub fn build_launch_request(&mut self, arguments: serde_json::Value) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "launch".to_owned(),
            arguments: Some(arguments),
        }
    }

    /// Builds a DAP `attach` request.
    pub fn build_attach_request(&mut self, arguments: serde_json::Value) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "attach".to_owned(),
            arguments: Some(arguments),
        }
    }

    /// Builds a DAP `configurationDone` request.
    pub fn build_configuration_done_request(&mut self) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "configurationDone".to_owned(),
            arguments: None,
        }
    }

    /// Builds a DAP `threads` request.
    pub fn build_threads_request(&mut self) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "threads".to_owned(),
            arguments: None,
        }
    }

    /// Builds a DAP `stackTrace` request for `thread_id`.
    pub fn build_stack_trace_request(
        &mut self,
        thread_id: u32,
        start_frame: Option<u32>,
        levels: Option<u32>,
    ) -> DapMessage {
        let mut args = serde_json::Map::new();
        args.insert("threadId".to_owned(), json!(thread_id));
        if let Some(start) = start_frame {
            args.insert("startFrame".to_owned(), json!(start));
        }
        if let Some(lv) = levels {
            args.insert("levels".to_owned(), json!(lv));
        }
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "stackTrace".to_owned(),
            arguments: Some(serde_json::Value::Object(args)),
        }
    }

    /// Builds a DAP `scopes` request for `frame_id`.
    pub fn build_scopes_request(&mut self, frame_id: u64) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "scopes".to_owned(),
            arguments: Some(json!({ "frameId": frame_id })),
        }
    }

    /// Builds a DAP `variables` request for `variables_reference`.
    pub fn build_variables_request(&mut self, variables_reference: u64) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "variables".to_owned(),
            arguments: Some(json!({ "variablesReference": variables_reference })),
        }
    }

    /// Builds a DAP `continue` request for `thread_id`.
    pub fn build_continue_request(&mut self, thread_id: u32) -> DapMessage {
        let seq = self.alloc_seq();
        self.pending_continue = Some((seq, thread_id));
        DapMessage::Request {
            seq,
            command: "continue".to_owned(),
            arguments: Some(json!({ "threadId": thread_id })),
        }
    }

    /// Builds a DAP `next` (step over) request for `thread_id`.
    pub fn build_next_request(&mut self, thread_id: u32) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "next".to_owned(),
            arguments: Some(json!({ "threadId": thread_id })),
        }
    }

    /// Builds a DAP `stepIn` request for `thread_id`.
    pub fn build_step_in_request(&mut self, thread_id: u32) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "stepIn".to_owned(),
            arguments: Some(json!({ "threadId": thread_id })),
        }
    }

    /// Builds a DAP `stepOut` request for `thread_id`.
    pub fn build_step_out_request(&mut self, thread_id: u32) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "stepOut".to_owned(),
            arguments: Some(json!({ "threadId": thread_id })),
        }
    }

    /// Builds a DAP `pause` request for `thread_id`.
    pub fn build_pause_request(&mut self, thread_id: u32) -> DapMessage {
        DapMessage::Request {
            seq: self.alloc_seq(),
            command: "pause".to_owned(),
            arguments: Some(json!({ "threadId": thread_id })),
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
            "continue" => {
                // DAP adapters do not send `continued` for a `continue` request, so
                // the response itself marks the stopped thread as resumed. A `stopped`
                // event that arrives first removes `pending_continue` and keeps the stop.
                let all_threads = body
                    .as_ref()
                    .and_then(|b| b.get("allThreadsContinued"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                if let Some((seq, tid)) = self.pending_continue
                    && seq == *request_seq
                {
                    self.pending_continue = None;
                    if all_threads || Some(tid) == self.stopped_thread_id {
                        self.stopped_thread_id = None;
                    }
                }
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
                self.pending_continue = None;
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

/// Exchanges one DAP request over buffered duplex streams using `SystemDebugClock`.
#[cfg(feature = "worker")]
pub fn exchange_dap_request<R: std::io::BufRead, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    state: &mut DapSessionState,
    console: &mut crate::disasm::AnsiDebugConsole,
    drained_events: &mut Vec<DapMessage>,
    req: &DapMessage,
) -> Result<DapMessage, DebugError> {
    exchange_dap_request_with_clock(
        reader,
        writer,
        state,
        console,
        drained_events,
        req,
        &crate::types::SystemDebugClock,
    )
}

/// Exchanges one DAP request over buffered duplex streams with an injected [`crate::types::EngineClock`].
pub fn exchange_dap_request_with_clock<R: std::io::BufRead, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    state: &mut DapSessionState,
    console: &mut crate::disasm::AnsiDebugConsole,
    drained_events: &mut Vec<DapMessage>,
    req: &DapMessage,
    clock: &dyn crate::types::EngineClock,
) -> Result<DapMessage, DebugError> {
    let DapMessage::Request { seq: req_seq, .. } = req else {
        return Err(DebugError::InvalidFrame(
            "expected DapMessage::Request".to_owned(),
        ));
    };
    let req_seq = *req_seq;
    let frame = encode_dap_frame(req)?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| DebugError::InvalidFrame(format!("write dap request failed: {e}")))?;

    let mut drained = 0usize;
    loop {
        let Some(msg) = read_dap_frame_from_bufread(reader)? else {
            return Err(DebugError::InvalidFrame(
                "DAP adapter closed stream before sending response".to_owned(),
            ));
        };
        match &msg {
            DapMessage::Event { event, body, .. } => {
                state.apply_event(&msg);
                if event == "output"
                    && let Some(text) = body
                        .as_ref()
                        .and_then(|b| b.get("output"))
                        .and_then(serde_json::Value::as_str)
                {
                    let category = match body
                        .as_ref()
                        .and_then(|b| b.get("category"))
                        .and_then(serde_json::Value::as_str)
                    {
                        Some("stderr") => crate::disasm::ConsoleCategory::Stderr,
                        Some("telemetry") => crate::disasm::ConsoleCategory::Telemetry,
                        Some("console") => crate::disasm::ConsoleCategory::Console,
                        _ => crate::disasm::ConsoleCategory::Stdout,
                    };
                    let now_ns = clock.now_ns();
                    console.push(category, text, now_ns);
                }
                if drained_events.len() < MAX_DAP_DRAINED_EVENTS {
                    drained_events.push(msg);
                }
            }
            DapMessage::Response { request_seq, .. } if *request_seq == req_seq => {
                state.apply_response(&msg);
                return Ok(msg);
            }
            _ => {
                drained += 1;
            }
        }
        if drained > MAX_DAP_DRAINED_EVENTS {
            return Err(DebugError::InvalidFrame(format!(
                "DAP message drain limit ({MAX_DAP_DRAINED_EVENTS}) exceeded"
            )));
        }
    }
}

/// Live sandboxed DAP client backed by [`srx_sandbox::LocalSandboxProvider::spawn_piped`].
#[cfg(feature = "worker")]
pub struct SandboxedDapClient {
    provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
    handle: srx_sandbox::SandboxHandle,
    peer_id: String,
    pid: u32,
    started_ns: i64,
    stderr_drain: Option<srx_sandbox::StderrDrainHandle>,
    reaped: bool,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    state: DapSessionState,
    console: crate::disasm::AnsiDebugConsole,
    drained_events: Vec<DapMessage>,
}

#[cfg(feature = "worker")]
fn now_epoch_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[cfg(feature = "worker")]
fn dap_peer_id(spec: &srx_sandbox::SandboxSpec) -> String {
    let name = spec
        .command
        .first()
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("adapter");
    format!("dap:{name}")
}

#[cfg(feature = "worker")]
impl SandboxedDapClient {
    fn build_dap_sandbox_spec(
        plan: &crate::sandbox::ConfinedAdapterPlan,
        workspace_root: &std::path::Path,
        env: BTreeMap<String, String>,
    ) -> srx_sandbox::SandboxSpec {
        let mut command = Vec::with_capacity(1 + plan.args.len());
        command.push(plan.program.to_string_lossy().into_owned());
        command.extend(plan.args.iter().cloned());
        srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([0u8; 16]),
            requested_tier: plan.sandbox_tier,
            egress_tier: plan.egress_tier,
            worktree_root: workspace_root.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command,
            clean_env: env,
            wall_timeout: std::time::Duration::from_secs(3600),
            memory_limit_bytes: 2 * 1024 * 1024 * 1024,
            cpu_quota_percent: 200,
            max_pids: 128,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: true,
        }
    }

    /// Spawns a confined DAP adapter from `plan` via `provider.spawn_piped`.
    pub fn spawn_confined(
        plan: &crate::sandbox::ConfinedAdapterPlan,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        workspace_root: &std::path::Path,
        env: BTreeMap<String, String>,
    ) -> Result<Self, DebugError> {
        let spec = Self::build_dap_sandbox_spec(plan, workspace_root, env);
        Self::spawn_piped_spec(&spec, provider)
    }

    /// Spawns a confined DAP adapter from `plan` with `bin-locks.toml` pinning enforced.
    pub fn spawn_confined_pinned(
        plan: &crate::sandbox::ConfinedAdapterPlan,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        workspace_root: &std::path::Path,
        env: BTreeMap<String, String>,
        lock_path: &std::path::Path,
        policy: &srx_sandbox::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(Self, srx_sandbox::PinVerifyOutcome), DebugError> {
        let spec = Self::build_dap_sandbox_spec(plan, workspace_root, env);
        Self::spawn_piped_spec_pinned(&spec, provider, lock_path, policy, now_secs)
    }

    /// Spawns a confined DAP adapter directly from a [`srx_sandbox::SandboxSpec`].
    pub fn spawn_piped_spec(
        spec: &srx_sandbox::SandboxSpec,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
    ) -> Result<Self, DebugError> {
        let started_ns = now_epoch_ns();
        let peer_id = dap_peer_id(spec);
        let child = provider
            .spawn_piped(spec)
            .map_err(|e| DebugError::PolicyDenied(format!("sandboxed DAP spawn failed: {e}")))?;
        let stderr_drain = Some(srx_sandbox::spawn_stderr_ring_drain(
            child.stderr,
            srx_sandbox::MAX_STDERR_RING_BYTES,
        ));
        Ok(Self {
            provider,
            handle: child.handle,
            peer_id,
            pid: child.pid,
            started_ns,
            stderr_drain,
            reaped: false,
            stdin: child.stdin,
            stdout: std::io::BufReader::new(child.stdout),
            state: DapSessionState::new(),
            console: crate::disasm::AnsiDebugConsole::new(),
            drained_events: Vec::new(),
        })
    }

    /// Spawns a confined DAP adapter from `spec` with `bin-locks.toml` pinning enforced.
    pub fn spawn_piped_spec_pinned(
        spec: &srx_sandbox::SandboxSpec,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        lock_path: &std::path::Path,
        policy: &srx_sandbox::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(Self, srx_sandbox::PinVerifyOutcome), DebugError> {
        let started_ns = now_epoch_ns();
        let peer_id = dap_peer_id(spec);
        let (child, outcome) = provider
            .spawn_piped_pinned(spec, lock_path, policy, now_secs)
            .map_err(|e| {
                DebugError::PolicyDenied(format!("sandboxed pinned DAP spawn failed: {e}"))
            })?;
        let stderr_drain = Some(srx_sandbox::spawn_stderr_ring_drain(
            child.stderr,
            srx_sandbox::MAX_STDERR_RING_BYTES,
        ));
        Ok((
            Self {
                provider,
                handle: child.handle,
                peer_id,
                pid: child.pid,
                started_ns,
                stderr_drain,
                reaped: false,
                stdin: child.stdin,
                stdout: std::io::BufReader::new(child.stdout),
                state: DapSessionState::new(),
                console: crate::disasm::AnsiDebugConsole::new(),
                drained_events: Vec::new(),
            },
            outcome,
        ))
    }

    /// Returns the spawned adapter process ID.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns `(contents, truncated_bytes, redacted_count)` from the scrubbed `stderr` ring buffer.
    #[must_use]
    pub fn stderr_snapshot(&self) -> (String, u64, u64) {
        self.stderr_drain
            .as_ref()
            .map_or_else(Default::default, srx_sandbox::StderrDrainHandle::snapshot)
    }

    /// Terminates the adapter tree, joins `stderr` draining, and returns a uniform reap record.
    pub fn reap_recorded(
        &mut self,
        reason: srx_sandbox::SandboxReapReason,
    ) -> Result<srx_sandbox::SandboxProcessReapRecord, DebugError> {
        let rec = self
            .provider
            .reap_tree_recorded(
                &self.handle,
                &self.peer_id,
                self.pid,
                self.started_ns,
                reason,
                self.stderr_drain.take(),
                std::time::Duration::from_millis(200),
            )
            .map_err(|e| DebugError::PolicyDenied(format!("sandboxed DAP reap failed: {e}")))?;
        self.reaped = true;
        Ok(rec)
    }

    /// Returns the active [`DapSessionState`].
    pub const fn state(&self) -> &DapSessionState {
        &self.state
    }

    /// Returns mutable access to the active [`DapSessionState`].
    pub fn state_mut(&mut self) -> &mut DapSessionState {
        &mut self.state
    }

    /// Returns the secret-scrubbed [`crate::disasm::AnsiDebugConsole`].
    pub const fn console(&self) -> &crate::disasm::AnsiDebugConsole {
        &self.console
    }

    /// Takes buffered DAP events drained during prior requests.
    pub fn take_events(&mut self) -> Vec<DapMessage> {
        std::mem::take(&mut self.drained_events)
    }

    /// Sends `req` and waits for the matching DAP response while draining events.
    pub fn send_request_and_wait(&mut self, req: DapMessage) -> Result<DapMessage, DebugError> {
        exchange_dap_request(
            &mut self.stdout,
            &mut self.stdin,
            &mut self.state,
            &mut self.console,
            &mut self.drained_events,
            &req,
        )
    }

    /// Sends DAP `initialize` and waits for the adapter response.
    pub fn initialize(&mut self, adapter_id: &str) -> Result<DapMessage, DebugError> {
        let req = self.state.build_initialize_request(adapter_id);
        self.send_request_and_wait(req)
    }

    /// Sends DAP `configurationDone` and waits for the adapter response.
    pub fn configuration_done(&mut self) -> Result<DapMessage, DebugError> {
        let req = self.state.build_configuration_done_request();
        self.send_request_and_wait(req)
    }

    /// Sends DAP `setBreakpoints` and updates tracked breakpoint verification state.
    pub fn set_breakpoints(
        &mut self,
        file_path: &str,
        specs: &[BreakpointSpec],
    ) -> Result<DapMessage, DebugError> {
        let req = self.state.build_set_breakpoints_request(file_path, specs);
        self.send_request_and_wait(req)
    }

    /// Evaluates an expression only after passing [`crate::sandbox::evaluate_dap_expression_policy`].
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_checked(
        &mut self,
        expression: &str,
        frame_id: Option<u64>,
        context: &str,
        approval_granted: bool,
        policy: &dyn srx_policy::PolicyEngine,
        base_ctx: &srx_policy::PolicyContext,
        now_ns: i64,
    ) -> Result<DapMessage, DebugError> {
        crate::sandbox::evaluate_dap_expression_policy(
            expression,
            approval_granted,
            policy,
            base_ctx,
            now_ns,
        )?;
        let req = self
            .state
            .build_evaluate_request(expression, frame_id, context);
        self.send_request_and_wait(req)
    }

    /// Sends a safe detach `disconnect` request (`terminateDebuggee: false`).
    pub fn safe_detach(&mut self) -> Result<DapMessage, DebugError> {
        let req = self.state.build_safe_detach_request();
        self.send_request_and_wait(req)
    }
}

#[cfg(feature = "worker")]
impl Drop for SandboxedDapClient {
    fn drop(&mut self) {
        if !self.reaped {
            use srx_sandbox::SandboxProvider;
            let _ = self.provider.terminate_tree(&self.handle);
            self.reaped = true;
        }
        if let Some(drain) = self.stderr_drain.take() {
            let _ = drain.finish();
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

    fn stopped_event(thread_id: u32) -> DapMessage {
        DapMessage::Event {
            seq: 1,
            event: "stopped".to_owned(),
            body: Some(json!({ "reason": "breakpoint", "threadId": thread_id })),
        }
    }

    /// Sends one `continue` request; the adapter replies with `before` and then the response.
    fn exchange_continue_frames(
        state: &mut DapSessionState,
        thread_id: u32,
        before: &[DapMessage],
        success: bool,
        body: serde_json::Value,
    ) -> Result<usize, Box<dyn std::error::Error>> {
        let req = state.build_continue_request(thread_id);
        let DapMessage::Request { seq: req_seq, .. } = req else {
            return Err("expected continue request".into());
        };
        let mut wire = Vec::new();
        for msg in before {
            wire.extend_from_slice(&encode_dap_frame(msg)?);
        }
        wire.extend_from_slice(&encode_dap_frame(&DapMessage::Response {
            seq: 100,
            request_seq: req_seq,
            success,
            command: "continue".to_owned(),
            message: None,
            body: Some(body),
        })?);
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(wire));
        let mut writer = Vec::new();
        let mut console = crate::disasm::AnsiDebugConsole::new();
        let mut events = Vec::new();
        let resp = exchange_dap_request_with_clock(
            &mut reader,
            &mut writer,
            state,
            &mut console,
            &mut events,
            &req,
            &crate::types::FixedClock(100_000),
        )?;
        let DapMessage::Response { success: got, .. } = resp else {
            return Err("expected continue response".into());
        };
        assert_eq!(got, success);
        Ok(events.len())
    }

    fn exchange_continue(
        state: &mut DapSessionState,
        thread_id: u32,
        body: serde_json::Value,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let drained = exchange_continue_frames(state, thread_id, &[], true, body)?;
        assert_eq!(drained, 0);
        Ok(())
    }

    #[test]
    fn continue_response_clears_stopped_thread_without_continued_event()
    -> Result<(), Box<dyn std::error::Error>> {
        let stopped = stopped_event(1);
        let mut state = DapSessionState::new();
        state.apply_event(&stopped);
        assert_eq!(state.stopped_thread_id, Some(1));
        exchange_continue(&mut state, 1, json!({ "allThreadsContinued": true }))?;
        assert_eq!(state.stopped_thread_id, None);

        state.apply_event(&stopped);
        exchange_continue(&mut state, 1, json!({}))?;
        assert_eq!(state.stopped_thread_id, None);

        state.apply_event(&stopped);
        exchange_continue(&mut state, 2, json!({ "allThreadsContinued": false }))?;
        assert_eq!(state.stopped_thread_id, Some(1));
        exchange_continue(&mut state, 1, json!({ "allThreadsContinued": false }))?;
        assert_eq!(state.stopped_thread_id, None);
        Ok(())
    }

    #[test]
    fn continue_response_keeps_stop_reported_before_response()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = DapSessionState::new();
        let body = json!({ "allThreadsContinued": true });
        let drained = exchange_continue_frames(&mut state, 1, &[stopped_event(1)], true, body)?;
        assert_eq!(drained, 1);
        assert_eq!(state.stopped_thread_id, Some(1));
        Ok(())
    }

    #[test]
    fn continue_response_failure_keeps_stopped_thread() -> Result<(), Box<dyn std::error::Error>> {
        let mut state = DapSessionState::new();
        state.apply_event(&stopped_event(1));
        let drained = exchange_continue_frames(&mut state, 1, &[], false, json!({}))?;
        assert_eq!(drained, 0);
        assert_eq!(state.stopped_thread_id, Some(1));
        Ok(())
    }

    #[test]
    fn continue_response_with_unknown_seq_keeps_stopped_thread() {
        let mut state = DapSessionState::new();
        state.apply_event(&stopped_event(1));
        let req_seq = match state.build_continue_request(1) {
            DapMessage::Request { seq, .. } => seq,
            _ => 0,
        };
        let before = state.clone();
        state.apply_response(&DapMessage::Response {
            seq: 100,
            request_seq: req_seq.saturating_add(50),
            success: true,
            command: "continue".to_owned(),
            message: None,
            body: Some(json!({ "allThreadsContinued": true })),
        });
        assert_eq!(state.stopped_thread_id, Some(1));
        assert_eq!(state, before);
    }

    #[test]
    fn bufread_decodes_consecutive_frames_and_lifecycle_builders() {
        let mut session = DapSessionState::new();
        let reqs = vec![
            session.build_launch_request(json!({ "program": "/bin/app" })),
            session.build_attach_request(json!({ "pid": 42 })),
            session.build_configuration_done_request(),
            session.build_threads_request(),
            session.build_stack_trace_request(1, Some(0), Some(10)),
            session.build_scopes_request(7),
            session.build_variables_request(9),
            session.build_continue_request(1),
            session.build_next_request(1),
            session.build_step_in_request(1),
            session.build_step_out_request(1),
            session.build_pause_request(1),
        ];
        let expected_cmds = [
            "launch",
            "attach",
            "configurationDone",
            "threads",
            "stackTrace",
            "scopes",
            "variables",
            "continue",
            "next",
            "stepIn",
            "stepOut",
            "pause",
        ];
        let mut wire = Vec::new();
        for r in &reqs {
            if let Ok(bytes) = encode_dap_frame(r) {
                wire.extend_from_slice(&bytes);
            }
        }
        let mut cursor = std::io::BufReader::new(std::io::Cursor::new(wire));
        for expected in expected_cmds {
            let msg = read_dap_frame_from_bufread(&mut cursor)
                .ok()
                .flatten()
                .unwrap_or_else(|| panic!("missing frame for {expected}"));
            match msg {
                DapMessage::Request { command, .. } => assert_eq!(command, expected),
                _ => panic!("expected request for {expected}"),
            }
        }
        assert!(matches!(read_dap_frame_from_bufread(&mut cursor), Ok(None)));
    }

    #[test]
    fn exchange_dap_request_drains_output_events_scrubs_secrets_and_updates_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let mut incoming = Vec::new();
        incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Event {
            seq: 1,
            event: "output".to_owned(),
            body: Some(json!({
                "category": "stdout",
                "output": format!("leaked {secret}\n")
            })),
        })?);
        incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Response {
            seq: 2,
            request_seq: 1,
            success: true,
            command: "initialize".to_owned(),
            message: None,
            body: Some(json!({})),
        })?);
        incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Response {
            seq: 3,
            request_seq: 2,
            success: true,
            command: "setBreakpoints".to_owned(),
            message: None,
            body: Some(json!({ "breakpoints": [{ "id": 7, "verified": true }] })),
        })?);
        incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Response {
            seq: 4,
            request_seq: 3,
            success: true,
            command: "disconnect".to_owned(),
            message: None,
            body: None,
        })?);

        let mut reader = std::io::BufReader::new(std::io::Cursor::new(incoming));
        let mut writer = Vec::new();
        let mut state = DapSessionState::new();
        let mut console = crate::disasm::AnsiDebugConsole::new();
        let mut events = Vec::new();

        let init_req = state.build_initialize_request("lldb-dap");
        let init_resp = exchange_dap_request_with_clock(
            &mut reader,
            &mut writer,
            &mut state,
            &mut console,
            &mut events,
            &init_req,
            &crate::types::FixedClock(123_456),
        )?;
        assert!(state.initialized);
        assert!(matches!(
            init_resp,
            DapMessage::Response { success: true, .. }
        ));
        assert_eq!(events.len(), 1);
        let entry = console.entries().front().ok_or("missing console entry")?;
        assert_eq!(entry.timestamp_ns, 123_456);
        assert!(!entry.plain_text.contains(&secret));

        let bp_req = state.build_set_breakpoints_request(
            "src/lib.rs",
            &[BreakpointSpec {
                file_path: "src/lib.rs".to_owned(),
                line: 42,
                condition: None,
                log_message: None,
            }],
        );
        let _ = exchange_dap_request_with_clock(
            &mut reader,
            &mut writer,
            &mut state,
            &mut console,
            &mut events,
            &bp_req,
            &crate::types::FixedClock(123_457),
        )?;
        assert!(state.breakpoints["src/lib.rs"][0].verified);
        assert_eq!(state.breakpoints["src/lib.rs"][0].id, 7);

        let detach_req = state.build_safe_detach_request();
        let _ = exchange_dap_request_with_clock(
            &mut reader,
            &mut writer,
            &mut state,
            &mut console,
            &mut events,
            &detach_req,
            &crate::types::FixedClock(123_458),
        )?;
        assert!(state.terminated);
        Ok(())
    }

    #[test]
    fn exchange_dap_request_accepts_response_after_more_output_events_than_drain_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = DapSessionState::new();
        let req = state.build_pause_request(1);
        let DapMessage::Request { seq: req_seq, .. } = req else {
            return Err("expected pause request".into());
        };
        let event_count = MAX_DAP_DRAINED_EVENTS + 44;
        let mut incoming = Vec::new();
        for n in 0..event_count {
            incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Event {
                seq: u64::try_from(n)? + 1,
                event: "output".to_owned(),
                body: Some(json!({ "category": "stdout", "output": format!("line {n}\n") })),
            })?);
        }
        incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Response {
            seq: u64::try_from(event_count)? + 1,
            request_seq: req_seq,
            success: true,
            command: "pause".to_owned(),
            message: None,
            body: None,
        })?);

        let mut reader = std::io::BufReader::new(std::io::Cursor::new(incoming));
        let mut writer = Vec::new();
        let mut console = crate::disasm::AnsiDebugConsole::new();
        let mut events = Vec::new();
        let resp = exchange_dap_request_with_clock(
            &mut reader,
            &mut writer,
            &mut state,
            &mut console,
            &mut events,
            &req,
            &crate::types::FixedClock(200_000),
        )
        .unwrap_or_else(|e| panic!("pause response after {event_count} output events: {e}"));
        assert!(matches!(
            resp,
            DapMessage::Response { success: true, request_seq, .. } if request_seq == req_seq
        ));
        assert!(!console.is_empty());
        assert!(console.len() <= crate::disasm::MAX_CONSOLE_ENTRIES);
        assert_eq!(events.len(), MAX_DAP_DRAINED_EVENTS);
        Ok(())
    }

    #[test]
    fn exchange_dap_request_rejects_more_mismatched_responses_than_drain_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut state = DapSessionState::new();
        let req = state.build_threads_request();
        let DapMessage::Request { seq: req_seq, .. } = req else {
            return Err("expected threads request".into());
        };
        let stale_count = MAX_DAP_DRAINED_EVENTS + 1;
        let mut incoming = Vec::new();
        for n in 0..stale_count {
            incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Response {
                seq: u64::try_from(n)? + 1,
                request_seq: req_seq + 1_000,
                success: true,
                command: "threads".to_owned(),
                message: None,
                body: None,
            })?);
        }
        incoming.extend_from_slice(&encode_dap_frame(&DapMessage::Response {
            seq: u64::try_from(stale_count)? + 1,
            request_seq: req_seq,
            success: true,
            command: "threads".to_owned(),
            message: None,
            body: None,
        })?);

        let mut reader = std::io::BufReader::new(std::io::Cursor::new(incoming));
        let mut writer = Vec::new();
        let mut console = crate::disasm::AnsiDebugConsole::new();
        let mut events = Vec::new();
        let result = exchange_dap_request_with_clock(
            &mut reader,
            &mut writer,
            &mut state,
            &mut console,
            &mut events,
            &req,
            &crate::types::FixedClock(300_000),
        );
        assert!(matches!(
            result,
            Err(DebugError::InvalidFrame(ref reason)) if reason.contains("drain limit")
        ));
        Ok(())
    }

    #[cfg(all(unix, feature = "worker"))]
    #[test]
    fn sandboxed_dap_client_spawns_via_spawn_piped_and_terminates_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([9u8; 16]),
            requested_tier: srx_proto::SandboxTier::Tier3WorktreeOnly,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: std::env::temp_dir().to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec!["/bin/cat".to_owned()],
            clean_env: BTreeMap::new(),
            wall_timeout: std::time::Duration::from_secs(30),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let mut client = SandboxedDapClient::spawn_piped_spec(&spec, provider)?;
        let req = client.state_mut().build_threads_request();
        let wire = encode_dap_frame(&req)?;
        client.stdin.write_all(&wire)?;
        client.stdin.flush()?;
        let echoed = read_dap_frame_from_bufread(&mut client.stdout)?;
        assert_eq!(echoed, Some(req));
        drop(client);
        Ok(())
    }

    #[cfg(all(unix, feature = "worker"))]
    #[test]
    fn sandboxed_dap_client_spawn_piped_spec_pinned_tofu_and_blocks_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-dap-pinned-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let real_bin = dir.join("mock-dap-bin");
        let link_bin = dir.join("mock-dap-link");
        let lock_path = dir.join("state").join(srx_sandbox::BIN_LOCKS_FILENAME);
        std::fs::write(&real_bin, b"#!/bin/sh\nexec /bin/cat\n")?;
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755))?;
        symlink(&real_bin, &link_bin)?;

        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([10u8; 16]),
            requested_tier: srx_proto::SandboxTier::Tier3WorktreeOnly,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: dir.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec![link_bin.to_string_lossy().into_owned()],
            clean_env: BTreeMap::new(),
            wall_timeout: std::time::Duration::from_secs(30),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let policy = srx_sandbox::BinLockPolicy {
            tool_id: "dap:mock".to_owned(),
            provenance: srx_sandbox::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        let (mut c1, out1) = SandboxedDapClient::spawn_piped_spec_pinned(
            &spec,
            std::sync::Arc::clone(&provider),
            &lock_path,
            &policy,
            20,
        )?;
        assert!(matches!(out1, srx_sandbox::PinVerifyOutcome::AutoPinned(_)));
        let req = c1.state_mut().build_threads_request();
        let wire = encode_dap_frame(&req)?;
        c1.stdin.write_all(&wire)?;
        c1.stdin.flush()?;
        assert_eq!(read_dap_frame_from_bufread(&mut c1.stdout)?, Some(req));
        drop(c1);

        let (c2, out2) = SandboxedDapClient::spawn_piped_spec_pinned(
            &spec,
            std::sync::Arc::clone(&provider),
            &lock_path,
            &policy,
            21,
        )?;
        assert!(matches!(out2, srx_sandbox::PinVerifyOutcome::Verified(_)));
        drop(c2);

        std::fs::write(&real_bin, b"#!/bin/sh\necho drifted\n")?;
        assert!(
            SandboxedDapClient::spawn_piped_spec_pinned(&spec, provider, &lock_path, &policy, 22,)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(all(unix, feature = "worker"))]
    #[test]
    fn sandboxed_dap_client_drains_scrubbed_stderr_and_records_reap()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        let fake_gh = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let spec = srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([11u8; 16]),
            requested_tier: srx_proto::SandboxTier::Tier3WorktreeOnly,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: std::env::temp_dir().to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command: vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                format!("printf 'leak={fake_gh}\\n' >&2; exec /bin/cat"),
            ],
            clean_env: BTreeMap::new(),
            wall_timeout: std::time::Duration::from_secs(30),
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 32,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let mut client = SandboxedDapClient::spawn_piped_spec(&spec, provider)?;
        let req = client.state_mut().build_threads_request();
        let wire = encode_dap_frame(&req)?;
        client.stdin.write_all(&wire)?;
        client.stdin.flush()?;
        assert_eq!(read_dap_frame_from_bufread(&mut client.stdout)?, Some(req));
        let rec = client.reap_recorded(srx_sandbox::SandboxReapReason::Shutdown)?;
        assert!(rec.peer_id.starts_with("dap:"));
        assert!(rec.pid > 0);
        assert!(rec.reaped_ns >= rec.started_ns);
        assert!(!rec.stderr_tail.contains(&fake_gh));
        assert!(rec.stderr_redacted_count >= 1);
        Ok(())
    }
}
