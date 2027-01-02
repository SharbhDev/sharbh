//! Pure-Rust JSON-RPC 2.0 LSP 3.17 client wired to [`DefaultLspPool`] (`FF-147`).
//!
//! Enforces bounded `Content-Length` frames, sanitized `env_clear()` process spawning,
//! BiDi/control guards, `LinearSecretMatcher` checks, and automatic draining of
//! `textDocument/publishDiagnostics` notifications during request/response exchanges.

use crate::lsp::DefaultLspPool;
use crate::store::is_bidi_override;
use crate::types::{IndexError, LspPool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Maximum JSON-RPC 2.0 LSP frame body size (`8 MiB`).
pub const MAX_LSP_FRAME_BYTES: usize = 8 * 1024 * 1024;
const LSP_READ_CHUNK_BYTES: usize = 64 * 1024;
const LSP_STACK_CHUNK_BYTES: usize = 16 * 1024;

/// Maximum byte length for one HTTP-style LSP header line.
pub const MAX_LSP_HEADER_LINE_BYTES: usize = 4_096;

/// Maximum header lines permitted before the blank `\r\n` separator.
pub const MAX_LSP_HEADERS: usize = 32;

/// Maximum diagnostics retained per document URI.
pub const MAX_LSP_DIAGNOSTICS_PER_DOC: usize = 4_096;

/// Maximum distinct document URIs tracked in diagnostics cache.
pub const MAX_LSP_DIAGNOSTIC_DOCS: usize = 2_048;

/// Maximum completion items parsed from a completion response.
pub const MAX_LSP_COMPLETIONS: usize = 512;

/// Maximum document or workspace symbols parsed from a symbol response.
pub const MAX_LSP_SYMBOLS: usize = 4_096;

/// Maximum notifications drained while waiting for one matching RPC response.
const MAX_DRAINED_NOTIFICATIONS: usize = 1_024;
const MAX_LSP_LEADING_BLANK_LINES: usize = 8;
const MAX_LSP_COMMAND_BYTES: usize = 4_096;
const MAX_LSP_ARGS: usize = 128;
const MAX_LSP_ARG_BYTES: usize = 16_384;
const MAX_LSP_ENV_ENTRIES: usize = 64;
const MAX_LSP_ENV_VALUE_BYTES: usize = 16_384;
const MAX_LSP_URI_BYTES: usize = 4_096;
const MAX_LSP_SYMBOL_DEPTH: usize = 32;
const MAX_LSP_EDITS_PER_DOC: usize = 4_096;
const MAX_LSP_SEMANTIC_TOKEN_INTS: usize = 262_144;

/// JSON-RPC 2.0 error object returned by an LSP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspRpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

/// Decoded JSON-RPC 2.0 message category.
#[derive(Debug, Clone, PartialEq)]
pub enum LspMessage {
    Request {
        id: Value,
        method: String,
        params: Option<Value>,
    },
    Response {
        id: Value,
        result: Option<Value>,
        error: Option<LspRpcError>,
    },
    Notification {
        method: String,
        params: Option<Value>,
    },
}

/// Classifies a raw JSON-RPC 2.0 payload into [`LspMessage`].
pub fn classify_lsp_message(val: &Value) -> Result<LspMessage, IndexError> {
    let obj = val
        .as_object()
        .ok_or_else(|| IndexError::InvalidInput("LSP message must be a JSON object".to_owned()))?;
    let id = obj.get("id").cloned();
    let method = obj.get("method").and_then(Value::as_str).map(str::to_owned);
    match (id, method) {
        (Some(id), Some(method)) => Ok(LspMessage::Request {
            id,
            method,
            params: obj.get("params").cloned(),
        }),
        (Some(id), None) => {
            let error = match obj.get("error") {
                Some(err_val) => {
                    let code = err_val
                        .get("code")
                        .and_then(Value::as_i64)
                        .unwrap_or(-32603);
                    let message = err_val
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown LSP error")
                        .to_owned();
                    let data = err_val.get("data").cloned();
                    Some(LspRpcError {
                        code,
                        message,
                        data,
                    })
                }
                None => None,
            };
            Ok(LspMessage::Response {
                id,
                result: obj.get("result").cloned(),
                error,
            })
        }
        (None, Some(method)) => Ok(LspMessage::Notification {
            method,
            params: obj.get("params").cloned(),
        }),
        (None, None) => Err(IndexError::InvalidInput(
            "LSP message missing both id and method".to_owned(),
        )),
    }
}

/// Encodes `payload` using LSP `Content-Length: <n>\r\n\r\n<json>` framing.
pub fn encode_lsp_frame(payload: &Value) -> Result<Vec<u8>, IndexError> {
    let body = serde_json::to_vec(payload)
        .map_err(|e| IndexError::InvalidInput(format!("LSP JSON encode failed: {e}")))?;
    if body.len() > MAX_LSP_FRAME_BYTES {
        return Err(IndexError::InvalidInput(format!(
            "LSP frame exceeds {MAX_LSP_FRAME_BYTES} bytes"
        )));
    }
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, IndexError> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| IndexError::InvalidInput(format!("LSP read error: {e}")))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(IndexError::InvalidInput(
                "truncated LSP header before newline".to_owned(),
            ));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            if buf.len().saturating_add(chunk_len) > max_bytes {
                return Err(IndexError::InvalidInput(
                    "LSP header line exceeds limit".to_owned(),
                ));
            }
            buf.extend_from_slice(&available[..chunk_len]);
            reader.consume(chunk_len);
            let line = String::from_utf8(buf).map_err(|e| {
                IndexError::InvalidInput(format!("invalid UTF-8 in LSP header: {e}"))
            })?;
            return Ok(Some(line));
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(IndexError::InvalidInput(
                "LSP header line exceeds limit".to_owned(),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

/// Decodes one LSP `Content-Length` frame from `reader`.
///
/// Returns `Ok(None)` on clean EOF before any header line.
pub fn decode_lsp_frame<R: BufRead>(reader: &mut R) -> Result<Option<Value>, IndexError> {
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;
    let mut leading_blanks = 0usize;

    loop {
        let Some(raw_line) = read_bounded_line(reader, MAX_LSP_HEADER_LINE_BYTES)? else {
            if header_count == 0 {
                return Ok(None);
            }
            return Err(IndexError::InvalidInput(
                "unexpected EOF inside LSP headers".to_owned(),
            ));
        };
        let without_lf = raw_line.strip_suffix('\n').unwrap_or(&raw_line);
        let line = without_lf.strip_suffix('\r').unwrap_or(without_lf);
        if line.contains('\0') || line.contains('\r') {
            return Err(IndexError::InvalidInput(
                "LSP header line contains NUL or bare CR".to_owned(),
            ));
        }
        if line.is_empty() {
            if header_count == 0 {
                leading_blanks += 1;
                if leading_blanks > MAX_LSP_LEADING_BLANK_LINES {
                    return Err(IndexError::InvalidInput(
                        "too many leading blank lines in LSP frame".to_owned(),
                    ));
                }
                continue;
            }
            break;
        }
        if line.chars().any(char::is_control) {
            return Err(IndexError::InvalidInput(
                "LSP header line contains control characters".to_owned(),
            ));
        }
        header_count += 1;
        if header_count > MAX_LSP_HEADERS {
            return Err(IndexError::InvalidInput(
                "LSP header count exceeds limit".to_owned(),
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(IndexError::InvalidInput(
                "malformed LSP header without colon".to_owned(),
            ));
        };
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(IndexError::InvalidInput(
                "invalid LSP header name".to_owned(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(IndexError::InvalidInput(
                    "duplicate Content-Length header".to_owned(),
                ));
            }
            let trimmed_val = val.trim();
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IndexError::InvalidInput(
                    "invalid Content-Length header".to_owned(),
                ));
            }
            let parsed = trimmed_val.parse::<usize>().map_err(|_| {
                IndexError::InvalidInput("invalid Content-Length header".to_owned())
            })?;
            if parsed == 0 || parsed > MAX_LSP_FRAME_BYTES {
                return Err(IndexError::InvalidInput(format!(
                    "LSP Content-Length {parsed} out of bounds 1..={MAX_LSP_FRAME_BYTES}"
                )));
            }
            content_length = Some(parsed);
        }
    }

    let len = content_length
        .ok_or_else(|| IndexError::InvalidInput("missing Content-Length header".to_owned()))?;
    let mut body = Vec::with_capacity(len.min(LSP_READ_CHUNK_BYTES));
    let mut chunk = [0u8; LSP_STACK_CHUNK_BYTES];
    while body.len() < len {
        let want = (len - body.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => {
                return Err(IndexError::InvalidInput(
                    "truncated LSP body: unexpected EOF".to_owned(),
                ));
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(IndexError::InvalidInput(format!("truncated LSP body: {e}")));
            }
        }
    }
    let parsed: Value = serde_json::from_slice(&body)
        .map_err(|e| IndexError::InvalidInput(format!("invalid LSP JSON body: {e}")))?;
    Ok(Some(parsed))
}

fn contains_ctrl_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || is_bidi_override(c)
            || matches!(
                c,
                '\u{00AD}' | '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}'
            )
    })
}

fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.ends_with("_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper.contains("_CREDENTIAL")
        || upper.contains("_AUTH")
        || upper.contains("_COOKIE")
        || upper.contains("_PRIVATE")
        || upper.starts_with("AWS_")
        || upper.starts_with("OPENAI_")
        || upper.starts_with("ANTHROPIC_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("GOOGLE_")
        || upper.starts_with("AZURE_")
        || upper.starts_with("HF_")
        || upper.starts_with("SRX_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("LD_")
        || matches!(
            upper.as_str(),
            "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "IFS"
                | "CDPATH"
                | "PROMPT_COMMAND"
                | "SHELLOPTS"
                | "PS4"
                | "PYTHONSTARTUP"
                | "PYTHONPATH"
                | "PYTHONHOME"
                | "PYTHONUSERBASE"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "RUBYOPT"
                | "RUBYLIB"
                | "PERL5OPT"
                | "PERL5LIB"
                | "GIT_SSH_COMMAND"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_EXEC_PATH"
                | "GIT_TEMPLATE_DIR"
                | "GIT_EXTERNAL_DIFF"
                | "GIT_ASKPASS"
                | "SSH_ASKPASS"
                | "RUSTC_WRAPPER"
                | "RUSTFLAGS"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "SSLKEYLOGFILE"
        )
}

/// Sanitized launch configuration for a sandboxed stdio LSP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspServerSpec {
    pub language_id: String,
    pub command: String,
    pub args: Vec<String>,
    pub workspace_root: PathBuf,
    pub env_allowlist: BTreeMap<String, String>,
}

impl LspServerSpec {
    /// Validates command, args, language ID, and env allowlist fail-closed.
    pub fn validate(&self) -> Result<(), IndexError> {
        if self.language_id.trim().is_empty() || contains_ctrl_or_bidi(&self.language_id) {
            return Err(IndexError::InvalidInput(
                "LSP language_id must be non-empty and free of control/BiDi characters".to_owned(),
            ));
        }
        if self.command.trim().is_empty()
            || self.command.len() > MAX_LSP_COMMAND_BYTES
            || self.command.trim_start().starts_with('-')
            || contains_ctrl_or_bidi(&self.command)
        {
            return Err(IndexError::InvalidInput(
                "LSP command must be non-empty, bounded, not start with '-', and free of control/BiDi characters".to_owned(),
            ));
        }
        if self.command != self.command.trim()
            || self.command.starts_with("\\\\")
            || self.command.starts_with("//")
        {
            return Err(IndexError::InvalidInput(
                "LSP command must not have leading/trailing whitespace or UNC prefix".to_owned(),
            ));
        }
        let after_drive = if self.command.len() >= 2
            && self.command.as_bytes()[0].is_ascii_alphabetic()
            && self.command.as_bytes()[1] == b':'
        {
            &self.command[2..]
        } else {
            self.command.as_str()
        };
        if after_drive.contains(':') {
            return Err(IndexError::InvalidInput(
                "LSP command must not contain NTFS alternate data streams".to_owned(),
            ));
        }
        let lower_cmd = self
            .command
            .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
            .to_ascii_lowercase();
        if [
            ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".com", ".js", ".jse", ".wsh", ".wsf", ".hta",
            ".pif", ".scr", ".msi", ".msc", ".cpl",
        ]
        .iter()
        .any(|ext| lower_cmd.ends_with(ext))
        {
            return Err(IndexError::InvalidInput(
                "LSP script wrapper execution blocked (CVE-2024-24576)".to_owned(),
            ));
        }
        if self.args.len() > MAX_LSP_ARGS {
            return Err(IndexError::InvalidInput(format!(
                "LSP args count exceeds {MAX_LSP_ARGS}"
            )));
        }
        for arg in &self.args {
            if arg.len() > MAX_LSP_ARG_BYTES || contains_ctrl_or_bidi(arg) {
                return Err(IndexError::InvalidInput(
                    "LSP arg exceeds size limit or contains control or BiDi characters".to_owned(),
                ));
            }
        }
        let root_str = self.workspace_root.to_string_lossy();
        if root_str.is_empty() || contains_ctrl_or_bidi(&root_str) {
            return Err(IndexError::InvalidInput(
                "LSP workspace_root must be non-empty and free of control/BiDi characters"
                    .to_owned(),
            ));
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.workspace_root)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(IndexError::InvalidInput(
                "LSP workspace_root must not be a symlink or non-directory".to_owned(),
            ));
        }
        if self.env_allowlist.len() > MAX_LSP_ENV_ENTRIES {
            return Err(IndexError::InvalidInput(format!(
                "LSP env allowlist exceeds {MAX_LSP_ENV_ENTRIES} entries"
            )));
        }

        let matcher = LinearSecretMatcher::new();
        for (k, v) in &self.env_allowlist {
            if k.trim().is_empty()
                || k.contains('=')
                || k.chars().any(char::is_whitespace)
                || v.len() > MAX_LSP_ENV_VALUE_BYTES
                || contains_ctrl_or_bidi(k)
                || contains_ctrl_or_bidi(v)
            {
                return Err(IndexError::InvalidInput(
                    "LSP env entry contains invalid key, oversized value, or control/BiDi characters".to_owned(),
                ));
            }
            if is_forbidden_env_key(k) {
                return Err(IndexError::InvalidInput(format!(
                    "forbidden LSP environment key: {k}"
                )));
            }
            if matches!(matcher.scan(v.as_bytes()), ScrubStatus::SecretFound { .. }) {
                return Err(IndexError::SecretBlocked);
            }
        }
        Ok(())
    }
}

/// UTF-16 code-unit position per LSP 3.17.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LspPosition {
    pub line: u32,
    pub character: u32,
}

/// Half-open UTF-16 document range per LSP 3.17.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LspRange {
    pub start: LspPosition,
    pub end: LspPosition,
}

/// Document URI and range pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspLocation {
    pub uri: String,
    pub range: LspRange,
}

/// Diagnostic severity levels per LSP 3.17.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum LspDiagnosticSeverity {
    Error = 1,
    Warning = 2,
    Information = 3,
    Hint = 4,
}

impl LspDiagnosticSeverity {
    fn from_lsp_u64(v: u64) -> Self {
        match v {
            1 => Self::Error,
            2 => Self::Warning,
            3 => Self::Information,
            _ => Self::Hint,
        }
    }
}

/// Parsed LSP diagnostic item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspDiagnostic {
    pub range: LspRange,
    pub severity: LspDiagnosticSeverity,
    pub code: Option<String>,
    pub source: Option<String>,
    pub message: String,
}

/// Hover documentation response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspHover {
    pub contents_markdown: String,
    pub range: Option<LspRange>,
}

/// Completion item summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspCompletionItem {
    pub label: String,
    pub kind: Option<u32>,
    pub detail: Option<String>,
    pub insert_text: Option<String>,
    pub filter_text: Option<String>,
    pub sort_text: Option<String>,
}

/// Single callable overload signature metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspSignatureInfo {
    pub label: String,
    pub documentation: Option<String>,
    pub parameters: Vec<String>,
}

/// Response to `textDocument/signatureHelp`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LspSignatureHelp {
    pub signatures: Vec<LspSignatureInfo>,
    pub active_signature: Option<u32>,
    pub active_parameter: Option<u32>,
}

/// Hierarchical document symbol node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspDocumentSymbol {
    pub name: String,
    pub detail: Option<String>,
    pub kind: u32,
    pub range: LspRange,
    pub selection_range: LspRange,
    pub children: Vec<LspDocumentSymbol>,
}

/// Workspace-wide symbol search result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspWorkspaceSymbol {
    pub name: String,
    pub kind: u32,
    pub location: LspLocation,
    pub container_name: Option<String>,
}

/// Single range replacement edit returned by formatting, rename, or code actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspTextEdit {
    pub range: LspRange,
    pub new_text: String,
}

/// Multi-file edit map keyed by document URI.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LspWorkspaceEdit {
    pub changes: BTreeMap<String, Vec<LspTextEdit>>,
}

/// Quick-fix or refactor code action item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspCodeAction {
    pub title: String,
    pub kind: Option<String>,
    pub is_preferred: bool,
    pub edit: Option<LspWorkspaceEdit>,
}

/// Inline type or parameter hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspInlayHint {
    pub position: LspPosition,
    pub label: String,
    pub kind: Option<u32>,
}

/// Actionable lens attached to a document range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspCodeLens {
    pub range: LspRange,
    pub command_title: Option<String>,
    pub command_id: Option<String>,
}

/// Encoded delta semantic tokens payload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LspSemanticTokens {
    pub result_id: Option<String>,
    pub data: Vec<u32>,
}

/// Server-provided folding range (`0`-based inclusive lines).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspFoldingRange {
    pub start_line: u32,
    pub end_line: u32,
    pub kind: Option<String>,
}

/// Document color literal span.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LspColorInfo {
    pub range: LspRange,
    pub red: f64,
    pub green: f64,
    pub blue: f64,
    pub alpha: f64,
}

/// Call or type hierarchy entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspHierarchyItem {
    pub name: String,
    pub kind: u32,
    pub uri: String,
    pub range: LspRange,
    pub selection_range: LspRange,
}

/// Maximum `workspace/configuration` items acknowledged in one server request.
const MAX_WORKSPACE_CONFIG_ITEMS: usize = 256;

/// Capability summary reported by an LSP server during `initialize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LspServerCapabilities {
    pub position_encoding: srx_proto::PositionEncoding,
    pub hover: bool,
    pub completion: bool,
    pub signature_help: bool,
    pub definition: bool,
    pub declaration: bool,
    pub type_definition: bool,
    pub implementation: bool,
    pub references: bool,
    pub document_symbol: bool,
    pub workspace_symbol: bool,
    pub code_action: bool,
    pub rename: bool,
    pub inlay_hint: bool,
    pub code_lens: bool,
    pub semantic_tokens: bool,
    pub folding_range: bool,
    pub linked_editing: bool,
    pub document_color: bool,
    pub formatting: bool,
    pub call_hierarchy: bool,
    pub type_hierarchy: bool,
    pub pull_diagnostics: bool,
    pub inline_completion: bool,
}

impl LspServerCapabilities {
    fn from_value(caps: &Value) -> Self {
        let has = |k: &str| {
            caps.get(k).is_some_and(|v| match v {
                Value::Bool(b) => *b,
                Value::Null => false,
                _ => true,
            })
        };
        let position_encoding = caps
            .get("positionEncoding")
            .and_then(Value::as_str)
            .and_then(srx_proto::PositionEncoding::from_lsp_str)
            .unwrap_or(srx_proto::PositionEncoding::Utf16);
        Self {
            position_encoding,
            hover: has("hoverProvider"),
            completion: has("completionProvider"),
            signature_help: has("signatureHelpProvider"),
            definition: has("definitionProvider"),
            declaration: has("declarationProvider"),
            type_definition: has("typeDefinitionProvider"),
            implementation: has("implementationProvider"),
            references: has("referencesProvider"),
            document_symbol: has("documentSymbolProvider"),
            workspace_symbol: has("workspaceSymbolProvider"),
            code_action: has("codeActionProvider"),
            rename: has("renameProvider"),
            inlay_hint: has("inlayHintProvider"),
            code_lens: has("codeLensProvider"),
            semantic_tokens: has("semanticTokensProvider"),
            folding_range: has("foldingRangeProvider"),
            linked_editing: has("linkedEditingRangeProvider"),
            document_color: has("colorProvider"),
            formatting: has("documentFormattingProvider"),
            call_hierarchy: has("callHierarchyProvider"),
            type_hierarchy: has("typeHierarchyProvider"),
            pull_diagnostics: has("diagnosticProvider"),
            inline_completion: has("inlineCompletionProvider"),
        }
    }
}

/// Abstract bidirectional transport for JSON-RPC 2.0 LSP messages.
pub trait LspTransport: Send {
    fn send(&mut self, msg: &Value) -> Result<(), IndexError>;
    fn recv(&mut self) -> Result<Option<Value>, IndexError>;
}

/// Deterministic in-memory transport for unit and integration testing.
#[derive(Debug, Default)]
pub struct InMemoryLspTransport {
    pub sent: Vec<Value>,
    incoming: VecDeque<Value>,
}

impl InMemoryLspTransport {
    /// Creates an empty in-memory transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues a server-to-client message for subsequent `recv()` calls.
    pub fn push_incoming(&mut self, msg: Value) {
        self.incoming.push_back(msg);
    }
}

impl LspTransport for InMemoryLspTransport {
    fn send(&mut self, msg: &Value) -> Result<(), IndexError> {
        self.sent.push(msg.clone());
        Ok(())
    }

    fn recv(&mut self) -> Result<Option<Value>, IndexError> {
        Ok(self.incoming.pop_front())
    }
}

/// Stdio transport owning a sanitized child language server process.
pub struct StdioLspTransport {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl StdioLspTransport {
    /// Validates `spec` and spawns the server with `env_clear()` and allowlisted variables only.
    pub fn spawn(spec: &LspServerSpec) -> Result<Self, IndexError> {
        spec.validate()?;
        let mut cmd = Command::new(&spec.command);
        cmd.args(&spec.args)
            .current_dir(&spec.workspace_root)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in &spec.env_allowlist {
            cmd.env(k, v);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| IndexError::InvalidInput(format!("failed to spawn LSP server: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| IndexError::InvalidInput("LSP stdin pipe unavailable".to_owned()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| IndexError::InvalidInput("LSP stdout pipe unavailable".to_owned()))?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }
}

impl LspTransport for StdioLspTransport {
    fn send(&mut self, msg: &Value) -> Result<(), IndexError> {
        let frame = encode_lsp_frame(msg)?;
        self.stdin
            .write_all(&frame)
            .map_err(|e| IndexError::InvalidInput(format!("LSP write failed: {e}")))?;
        self.stdin
            .flush()
            .map_err(|e| IndexError::InvalidInput(format!("LSP flush failed: {e}")))?;
        Ok(())
    }

    fn recv(&mut self) -> Result<Option<Value>, IndexError> {
        decode_lsp_frame(&mut self.stdout)
    }
}

impl Drop for StdioLspTransport {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Sandboxed LSP transport backed by [`srx_sandbox::LocalSandboxProvider::spawn_piped`].
pub struct SandboxedLspTransport {
    provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
    handle: srx_sandbox::SandboxHandle,
    peer_id: String,
    pid: u32,
    started_ns: i64,
    stderr_drain: Option<srx_sandbox::StderrDrainHandle>,
    reaped: bool,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

fn now_epoch_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

impl SandboxedLspTransport {
    fn build_lsp_sandbox_spec(
        spec: &LspServerSpec,
        tier: srx_proto::SandboxTier,
    ) -> Result<srx_sandbox::SandboxSpec, IndexError> {
        spec.validate()?;
        let mut command = Vec::with_capacity(1 + spec.args.len());
        command.push(spec.command.clone());
        command.extend(spec.args.iter().cloned());
        Ok(srx_sandbox::SandboxSpec {
            session_id: srx_proto::SessionId([0u8; 16]),
            requested_tier: tier,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
            worktree_root: spec.workspace_root.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command,
            clean_env: spec.env_allowlist.clone(),
            wall_timeout: std::time::Duration::from_secs(3600),
            memory_limit_bytes: 2 * 1024 * 1024 * 1024,
            cpu_quota_percent: 200,
            max_pids: 128,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        })
    }

    /// Validates `spec` and spawns the language server through `provider.spawn_piped`.
    pub fn spawn(
        spec: &LspServerSpec,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        tier: srx_proto::SandboxTier,
    ) -> Result<Self, IndexError> {
        let sandbox_spec = Self::build_lsp_sandbox_spec(spec, tier)?;
        let started_ns = now_epoch_ns();
        let peer_id = format!("lsp:{}", spec.language_id);
        let child = provider
            .spawn_piped(&sandbox_spec)
            .map_err(|e| IndexError::InvalidInput(format!("sandboxed LSP spawn failed: {e}")))?;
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
            stdout: BufReader::new(child.stdout),
        })
    }

    /// Validates `spec`, enforces `bin-locks.toml` pinning (or TOFU auto-pin for operator-local
    /// read-only air-gapped tools), and spawns via `provider.spawn_piped_pinned`.
    pub fn spawn_pinned(
        spec: &LspServerSpec,
        provider: std::sync::Arc<srx_sandbox::LocalSandboxProvider>,
        tier: srx_proto::SandboxTier,
        lock_path: &std::path::Path,
        policy: &srx_sandbox::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(Self, srx_sandbox::PinVerifyOutcome), IndexError> {
        let sandbox_spec = Self::build_lsp_sandbox_spec(spec, tier)?;
        let started_ns = now_epoch_ns();
        let peer_id = format!("lsp:{}", spec.language_id);
        let (child, outcome) = provider
            .spawn_piped_pinned(&sandbox_spec, lock_path, policy, now_secs)
            .map_err(|e| {
                IndexError::InvalidInput(format!("sandboxed pinned LSP spawn failed: {e}"))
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
                stdout: BufReader::new(child.stdout),
            },
            outcome,
        ))
    }

    /// Returns the spawned language server process ID.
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

    /// Terminates the server tree, joins `stderr` draining, and returns a uniform reap record.
    pub fn reap_recorded(
        &mut self,
        reason: srx_sandbox::SandboxReapReason,
    ) -> Result<srx_sandbox::SandboxProcessReapRecord, IndexError> {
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
            .map_err(|e| IndexError::InvalidInput(format!("sandboxed LSP reap failed: {e}")))?;
        self.reaped = true;
        Ok(rec)
    }
}

impl LspTransport for SandboxedLspTransport {
    fn send(&mut self, msg: &Value) -> Result<(), IndexError> {
        let frame = encode_lsp_frame(msg)?;
        self.stdin
            .write_all(&frame)
            .map_err(|e| IndexError::InvalidInput(format!("sandboxed LSP write failed: {e}")))?;
        self.stdin
            .flush()
            .map_err(|e| IndexError::InvalidInput(format!("sandboxed LSP flush failed: {e}")))?;
        Ok(())
    }

    fn recv(&mut self) -> Result<Option<Value>, IndexError> {
        decode_lsp_frame(&mut self.stdout)
    }
}

impl Drop for SandboxedLspTransport {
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

/// Pure-Rust JSON-RPC 2.0 LSP 3.17 client over any [`LspTransport`].
pub struct LspClient<T: LspTransport> {
    transport: T,
    next_id: u64,
    initialized: bool,
    capabilities: LspServerCapabilities,
    diagnostics: BTreeMap<String, Vec<LspDiagnostic>>,
}

impl<T: LspTransport> LspClient<T> {
    /// Creates a new uninitialized LSP client wrapping `transport`.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            next_id: 1,
            initialized: false,
            capabilities: LspServerCapabilities::default(),
            diagnostics: BTreeMap::new(),
        }
    }

    /// Returns whether `initialize` has succeeded.
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns cached server capabilities.
    pub const fn capabilities(&self) -> &LspServerCapabilities {
        &self.capabilities
    }

    /// Returns published diagnostics for `uri`.
    pub fn diagnostics_for(&self, uri: &str) -> &[LspDiagnostic] {
        self.diagnostics.get(uri).map_or(&[], Vec::as_slice)
    }

    /// Returns all cached diagnostics keyed by document URI.
    pub const fn all_diagnostics(&self) -> &BTreeMap<String, Vec<LspDiagnostic>> {
        &self.diagnostics
    }

    /// Returns mutable access to the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), IndexError> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        self.transport.send(&msg)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, IndexError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.transport.send(&req)?;

        let mut drained = 0usize;
        loop {
            let Some(raw) = self.transport.recv()? else {
                return Err(IndexError::InvalidInput(format!(
                    "LSP transport closed while awaiting response for {method}"
                )));
            };
            match classify_lsp_message(&raw)? {
                LspMessage::Response {
                    id: resp_id,
                    result,
                    error,
                } => {
                    if resp_id.as_u64() != Some(id) {
                        drained += 1;
                        if drained > MAX_DRAINED_NOTIFICATIONS {
                            return Err(IndexError::InvalidInput(
                                "LSP message drain limit exceeded".to_owned(),
                            ));
                        }
                        continue;
                    }
                    if let Some(err) = error {
                        return Err(IndexError::InvalidInput(format!(
                            "LSP error {} on {method}: {}",
                            err.code, err.message
                        )));
                    }
                    return Ok(result.unwrap_or(Value::Null));
                }
                LspMessage::Notification {
                    method: n_method,
                    params: n_params,
                } => {
                    self.handle_notification(&n_method, n_params.as_ref());
                    drained += 1;
                    if drained > MAX_DRAINED_NOTIFICATIONS {
                        return Err(IndexError::InvalidInput(
                            "LSP message drain limit exceeded".to_owned(),
                        ));
                    }
                }
                LspMessage::Request {
                    id: srv_id,
                    method: srv_method,
                    params: srv_params,
                } => {
                    let reply = match srv_method.as_str() {
                        "client/registerCapability"
                        | "client/unregisterCapability"
                        | "window/workDoneProgress/create" => json!({
                            "jsonrpc": "2.0",
                            "id": srv_id,
                            "result": Value::Null,
                        }),
                        "workspace/configuration" => {
                            let count = srv_params
                                .as_ref()
                                .and_then(|p| p.get("items"))
                                .and_then(Value::as_array)
                                .map_or(0, |items| items.len().min(MAX_WORKSPACE_CONFIG_ITEMS));
                            let result: Vec<Value> = (0..count).map(|_| json!({})).collect();
                            json!({
                                "jsonrpc": "2.0",
                                "id": srv_id,
                                "result": result,
                            })
                        }
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": srv_id,
                            "error": { "code": -32601, "message": "method not supported" },
                        }),
                    };
                    let _ = self.transport.send(&reply);
                    drained += 1;
                    if drained > MAX_DRAINED_NOTIFICATIONS {
                        return Err(IndexError::InvalidInput(
                            "LSP message drain limit exceeded".to_owned(),
                        ));
                    }
                }
            }
        }
    }

    fn handle_notification(&mut self, method: &str, params: Option<&Value>) {
        if method == "textDocument/publishDiagnostics"
            && let Some(p) = params
            && let Some(uri) = p.get("uri").and_then(Value::as_str)
        {
            if uri.is_empty() || uri.len() > MAX_LSP_URI_BYTES || contains_ctrl_or_bidi(uri) {
                return;
            }
            let mut parsed = Vec::new();
            if let Some(arr) = p.get("diagnostics").and_then(Value::as_array) {
                for item in arr.iter().take(MAX_LSP_DIAGNOSTICS_PER_DOC) {
                    if let Some(diag) = parse_diagnostic(item) {
                        parsed.push(diag);
                    }
                }
            }
            if parsed.is_empty() {
                self.diagnostics.remove(uri);
            } else if self.diagnostics.contains_key(uri)
                || self.diagnostics.len() < MAX_LSP_DIAGNOSTIC_DOCS
            {
                self.diagnostics.insert(uri.to_owned(), parsed);
            }
        }
    }

    /// Performs LSP `initialize` and `initialized` handshake.
    pub fn initialize(&mut self, root_uri: &str) -> Result<LspServerCapabilities, IndexError> {
        let params = json!({
            "processId": std::process::id(),
            "rootUri": root_uri,
            "capabilities": {
                "general": {
                    "positionEncodings": ["utf-8", "utf-16"],
                },
                "textDocument": {
                    "hover": { "contentFormat": ["markdown", "plaintext"] },
                    "completion": { "completionItem": { "snippetSupport": true } },
                    "signatureHelp": {},
                    "documentSymbol": { "hierarchicalDocumentSymbolSupport": true },
                    "publishDiagnostics": {},
                    "diagnostic": {
                        "dynamicRegistration": false,
                        "relatedDocumentSupport": false,
                    },
                    "inlineCompletion": {},
                    "codeAction": {},
                    "rename": {},
                    "inlayHint": {},
                    "codeLens": {},
                    "semanticTokens": {},
                    "foldingRange": {},
                    "linkedEditingRange": {},
                    "colorProvider": {},
                    "formatting": {},
                    "callHierarchy": {},
                    "typeHierarchy": {},
                },
                "workspace": {
                    "symbol": {},
                    "applyEdit": true,
                },
            },
        });
        let result = self.request("initialize", params)?;
        let caps = result
            .get("capabilities")
            .map(LspServerCapabilities::from_value)
            .unwrap_or_default();
        self.capabilities = caps;
        self.notify("initialized", json!({}))?;
        self.initialized = true;
        Ok(caps)
    }

    /// Sends `shutdown` followed by `exit` notification.
    pub fn shutdown(&mut self) -> Result<(), IndexError> {
        let _ = self.request("shutdown", Value::Null)?;
        self.notify("exit", Value::Null)?;
        self.initialized = false;
        Ok(())
    }

    /// Sends `textDocument/didOpen`.
    pub fn did_open(
        &mut self,
        uri: &str,
        language_id: &str,
        version: i32,
        text: &str,
    ) -> Result<(), IndexError> {
        self.notify(
            "textDocument/didOpen",
            json!({
                "textDocument": {
                    "uri": uri,
                    "languageId": language_id,
                    "version": version,
                    "text": text,
                }
            }),
        )
    }

    /// Sends a full-document `textDocument/didChange`.
    pub fn did_change_full(
        &mut self,
        uri: &str,
        version: i32,
        text: &str,
    ) -> Result<(), IndexError> {
        self.notify(
            "textDocument/didChange",
            json!({
                "textDocument": { "uri": uri, "version": version },
                "contentChanges": [{ "text": text }],
            }),
        )
    }

    /// Sends an incremental ranged `textDocument/didChange`.
    pub fn did_change_incremental(
        &mut self,
        uri: &str,
        version: i32,
        range: LspRange,
        text: &str,
    ) -> Result<(), IndexError> {
        self.notify(
            "textDocument/didChange",
            json!({
                "textDocument": { "uri": uri, "version": version },
                "contentChanges": [{ "range": range_to_json(range), "text": text }],
            }),
        )
    }

    /// Sends `textDocument/didSave`.
    pub fn did_save(&mut self, uri: &str, text: Option<&str>) -> Result<(), IndexError> {
        let mut params = json!({ "textDocument": { "uri": uri } });
        if let Some(t) = text
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("text".to_owned(), Value::String(t.to_owned()));
        }
        self.notify("textDocument/didSave", params)
    }

    /// Sends `textDocument/didClose`.
    pub fn did_close(&mut self, uri: &str) -> Result<(), IndexError> {
        self.notify(
            "textDocument/didClose",
            json!({ "textDocument": { "uri": uri } }),
        )
    }

    /// Queries LSP 3.17/3.18 pull diagnostics (`textDocument/diagnostic`).
    pub fn pull_diagnostics(
        &mut self,
        uri: &str,
        previous_result_id: Option<&str>,
    ) -> Result<(Option<String>, Vec<LspDiagnostic>), IndexError> {
        let mut params = json!({ "textDocument": { "uri": uri } });
        if let Some(prev) = previous_result_id
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert(
                "previousResultId".to_owned(),
                Value::String(prev.to_owned()),
            );
        }
        let res = self.request("textDocument/diagnostic", params)?;
        let result_id = res
            .get("resultId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if res.get("kind").and_then(Value::as_str) == Some("unchanged") {
            let cached = self.diagnostics_for(uri).to_vec();
            return Ok((result_id, cached));
        }
        let mut parsed = Vec::new();
        if let Some(arr) = res.get("items").and_then(Value::as_array) {
            for item in arr.iter().take(MAX_LSP_DIAGNOSTICS_PER_DOC) {
                if let Some(diag) = parse_diagnostic(item) {
                    parsed.push(diag);
                }
            }
        }
        if !uri.is_empty() && uri.len() <= MAX_LSP_URI_BYTES && !contains_ctrl_or_bidi(uri) {
            if parsed.is_empty() {
                self.diagnostics.remove(uri);
            } else if self.diagnostics.contains_key(uri)
                || self.diagnostics.len() < MAX_LSP_DIAGNOSTIC_DOCS
            {
                self.diagnostics.insert(uri.to_owned(), parsed.clone());
            }
        }
        Ok((result_id, parsed))
    }

    /// Sends an LSP `$/cancelRequest` notification for request `id`.
    pub fn cancel_request(&mut self, id: u64) -> Result<(), IndexError> {
        self.notify("$/cancelRequest", json!({ "id": id }))
    }

    /// Queries `textDocument/hover`.
    pub fn hover(&mut self, uri: &str, pos: LspPosition) -> Result<Option<LspHover>, IndexError> {
        let res = self.request("textDocument/hover", text_doc_pos_params(uri, pos))?;
        Ok(parse_hover(&res))
    }

    /// Queries `textDocument/completion`.
    pub fn completion(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspCompletionItem>, IndexError> {
        let res = self.request("textDocument/completion", text_doc_pos_params(uri, pos))?;
        Ok(parse_completions(&res))
    }

    /// Queries `textDocument/signatureHelp`.
    pub fn signature_help(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Option<LspSignatureHelp>, IndexError> {
        let res = self.request("textDocument/signatureHelp", text_doc_pos_params(uri, pos))?;
        Ok(parse_signature_help(&res))
    }

    /// Queries `textDocument/definition`.
    pub fn goto_definition(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspLocation>, IndexError> {
        let res = self.request("textDocument/definition", text_doc_pos_params(uri, pos))?;
        Ok(parse_locations(&res))
    }

    /// Queries `textDocument/declaration`.
    pub fn goto_declaration(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspLocation>, IndexError> {
        let res = self.request("textDocument/declaration", text_doc_pos_params(uri, pos))?;
        Ok(parse_locations(&res))
    }

    /// Queries `textDocument/typeDefinition`.
    pub fn goto_type_definition(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspLocation>, IndexError> {
        let res = self.request("textDocument/typeDefinition", text_doc_pos_params(uri, pos))?;
        Ok(parse_locations(&res))
    }

    /// Queries `textDocument/implementation`.
    pub fn goto_implementation(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspLocation>, IndexError> {
        let res = self.request("textDocument/implementation", text_doc_pos_params(uri, pos))?;
        Ok(parse_locations(&res))
    }

    /// Queries `textDocument/references`.
    pub fn references(
        &mut self,
        uri: &str,
        pos: LspPosition,
        include_declaration: bool,
    ) -> Result<Vec<LspLocation>, IndexError> {
        let params = json!({
            "textDocument": { "uri": uri },
            "position": pos_to_json(pos),
            "context": { "includeDeclaration": include_declaration },
        });
        let res = self.request("textDocument/references", params)?;
        Ok(parse_locations(&res))
    }

    /// Queries `textDocument/documentSymbol`.
    pub fn document_symbols(&mut self, uri: &str) -> Result<Vec<LspDocumentSymbol>, IndexError> {
        let res = self.request(
            "textDocument/documentSymbol",
            json!({ "textDocument": { "uri": uri } }),
        )?;
        Ok(parse_document_symbols(&res))
    }

    /// Queries `workspace/symbol`.
    pub fn workspace_symbols(
        &mut self,
        query: &str,
    ) -> Result<Vec<LspWorkspaceSymbol>, IndexError> {
        let res = self.request("workspace/symbol", json!({ "query": query }))?;
        Ok(parse_workspace_symbols(&res))
    }

    /// Queries `textDocument/codeAction`.
    pub fn code_actions(
        &mut self,
        uri: &str,
        range: LspRange,
        diagnostics: &[LspDiagnostic],
    ) -> Result<Vec<LspCodeAction>, IndexError> {
        let diag_json: Vec<Value> = diagnostics.iter().map(diagnostic_to_json).collect();
        let params = json!({
            "textDocument": { "uri": uri },
            "range": range_to_json(range),
            "context": { "diagnostics": diag_json },
        });
        let res = self.request("textDocument/codeAction", params)?;
        Ok(parse_code_actions(&res))
    }

    /// Queries `textDocument/rename`.
    pub fn rename(
        &mut self,
        uri: &str,
        pos: LspPosition,
        new_name: &str,
    ) -> Result<Option<LspWorkspaceEdit>, IndexError> {
        let params = json!({
            "textDocument": { "uri": uri },
            "position": pos_to_json(pos),
            "newName": new_name,
        });
        let res = self.request("textDocument/rename", params)?;
        Ok(parse_workspace_edit(&res))
    }

    /// Queries `textDocument/inlayHint`.
    pub fn inlay_hints(
        &mut self,
        uri: &str,
        range: LspRange,
    ) -> Result<Vec<LspInlayHint>, IndexError> {
        let params = json!({
            "textDocument": { "uri": uri },
            "range": range_to_json(range),
        });
        let res = self.request("textDocument/inlayHint", params)?;
        Ok(parse_inlay_hints(&res))
    }

    /// Queries `textDocument/codeLens`.
    pub fn code_lens(&mut self, uri: &str) -> Result<Vec<LspCodeLens>, IndexError> {
        let res = self.request(
            "textDocument/codeLens",
            json!({ "textDocument": { "uri": uri } }),
        )?;
        Ok(parse_code_lenses(&res))
    }

    /// Queries `textDocument/semanticTokens/full`.
    pub fn semantic_tokens_full(
        &mut self,
        uri: &str,
    ) -> Result<Option<LspSemanticTokens>, IndexError> {
        let res = self.request(
            "textDocument/semanticTokens/full",
            json!({ "textDocument": { "uri": uri } }),
        )?;
        Ok(parse_semantic_tokens(&res))
    }

    /// Queries `textDocument/foldingRange`.
    pub fn folding_ranges(&mut self, uri: &str) -> Result<Vec<LspFoldingRange>, IndexError> {
        let res = self.request(
            "textDocument/foldingRange",
            json!({ "textDocument": { "uri": uri } }),
        )?;
        Ok(parse_folding_ranges(&res))
    }

    /// Queries `textDocument/linkedEditingRange`.
    pub fn linked_editing_ranges(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspRange>, IndexError> {
        let res = self.request(
            "textDocument/linkedEditingRange",
            text_doc_pos_params(uri, pos),
        )?;
        let Some(arr) = res.get("ranges").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        Ok(arr.iter().filter_map(parse_range).collect())
    }

    /// Queries `textDocument/documentColor`.
    pub fn document_colors(&mut self, uri: &str) -> Result<Vec<LspColorInfo>, IndexError> {
        let res = self.request(
            "textDocument/documentColor",
            json!({ "textDocument": { "uri": uri } }),
        )?;
        Ok(parse_colors(&res))
    }

    /// Queries `textDocument/formatting`.
    pub fn formatting(
        &mut self,
        uri: &str,
        tab_size: u32,
        insert_spaces: bool,
    ) -> Result<Vec<LspTextEdit>, IndexError> {
        let params = json!({
            "textDocument": { "uri": uri },
            "options": { "tabSize": tab_size, "insertSpaces": insert_spaces },
        });
        let res = self.request("textDocument/formatting", params)?;
        Ok(parse_text_edits(&res))
    }

    /// Queries `textDocument/prepareCallHierarchy`.
    pub fn prepare_call_hierarchy(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspHierarchyItem>, IndexError> {
        let res = self.request(
            "textDocument/prepareCallHierarchy",
            text_doc_pos_params(uri, pos),
        )?;
        Ok(parse_hierarchy_items(&res))
    }

    /// Queries `textDocument/prepareTypeHierarchy`.
    pub fn prepare_type_hierarchy(
        &mut self,
        uri: &str,
        pos: LspPosition,
    ) -> Result<Vec<LspHierarchyItem>, IndexError> {
        let res = self.request(
            "textDocument/prepareTypeHierarchy",
            text_doc_pos_params(uri, pos),
        )?;
        Ok(parse_hierarchy_items(&res))
    }
}

/// Bridges active LSP sessions onto [`DefaultLspPool`] for LRU RSS budget enforcement.
pub struct LspPoolSessionTracker {
    pool: DefaultLspPool,
}

impl LspPoolSessionTracker {
    /// Creates a tracker wrapping `pool`.
    pub fn new(pool: DefaultLspPool) -> Self {
        Self { pool }
    }

    /// Touches one `(language, worktree_id)` session in the LRU pool.
    pub async fn touch_session(&self, language: &str, worktree_id: &str) -> Result<(), IndexError> {
        self.pool.touch(language, worktree_id).await
    }

    /// Records observed RSS bytes for `(language, worktree_id)`.
    pub fn record_session_rss(
        &self,
        language: &str,
        worktree_id: &str,
        rss_bytes: u64,
    ) -> Result<(), IndexError> {
        self.pool.record_rss(language, worktree_id, rss_bytes)
    }

    /// Evicts least-recently-used sessions until total RSS fits `max_bytes`.
    pub async fn evict_to_budget(&self, max_bytes: u64) -> Result<u32, IndexError> {
        self.pool.evict_lru_to_budget(max_bytes).await
    }

    /// Returns total recorded RSS bytes across active sessions.
    pub fn total_rss_bytes(&self) -> u64 {
        self.pool.total_rss_bytes()
    }
}

fn pos_to_json(p: LspPosition) -> Value {
    json!({ "line": p.line, "character": p.character })
}

fn range_to_json(r: LspRange) -> Value {
    json!({ "start": pos_to_json(r.start), "end": pos_to_json(r.end) })
}

fn text_doc_pos_params(uri: &str, pos: LspPosition) -> Value {
    json!({
        "textDocument": { "uri": uri },
        "position": pos_to_json(pos),
    })
}

fn diagnostic_to_json(d: &LspDiagnostic) -> Value {
    json!({
        "range": range_to_json(d.range),
        "severity": d.severity as u8,
        "code": d.code,
        "source": d.source,
        "message": d.message,
    })
}

fn parse_pos(v: &Value) -> Option<LspPosition> {
    let line = u32::try_from(v.get("line")?.as_u64()?).ok()?;
    let character = u32::try_from(v.get("character")?.as_u64()?).ok()?;
    Some(LspPosition { line, character })
}

fn parse_range(v: &Value) -> Option<LspRange> {
    Some(LspRange {
        start: parse_pos(v.get("start")?)?,
        end: parse_pos(v.get("end")?)?,
    })
}

fn parse_location(v: &Value) -> Option<LspLocation> {
    let uri = v
        .get("uri")
        .or_else(|| v.get("targetUri"))?
        .as_str()?
        .to_owned();
    let range = v
        .get("range")
        .or_else(|| v.get("targetSelectionRange"))
        .or_else(|| v.get("targetRange"))
        .and_then(parse_range)?;
    Some(LspLocation { uri, range })
}

fn parse_locations(v: &Value) -> Vec<LspLocation> {
    match v {
        Value::Null => Vec::new(),
        Value::Array(arr) => arr
            .iter()
            .take(MAX_LSP_SYMBOLS)
            .filter_map(parse_location)
            .collect(),
        obj @ Value::Object(_) => parse_location(obj).into_iter().collect(),
        _ => Vec::new(),
    }
}

fn parse_diagnostic(v: &Value) -> Option<LspDiagnostic> {
    let range = parse_range(v.get("range")?)?;
    let severity = v.get("severity").and_then(Value::as_u64).map_or(
        LspDiagnosticSeverity::Hint,
        LspDiagnosticSeverity::from_lsp_u64,
    );
    let code = v.get("code").and_then(|c| match c {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    let source = v.get("source").and_then(Value::as_str).map(str::to_owned);
    let message = v.get("message")?.as_str()?.to_owned();
    Some(LspDiagnostic {
        range,
        severity,
        code,
        source,
        message,
    })
}

fn parse_hover(v: &Value) -> Option<LspHover> {
    if v.is_null() {
        return None;
    }
    let contents = v.get("contents")?;
    let contents_markdown = match contents {
        Value::String(s) => s.clone(),
        Value::Object(obj) => obj
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s.as_str()),
                Value::Object(o) => o.get("value").and_then(Value::as_str),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n\n"),
        _ => String::new(),
    };
    Some(LspHover {
        contents_markdown,
        range: v.get("range").and_then(parse_range),
    })
}

fn parse_completions(v: &Value) -> Vec<LspCompletionItem> {
    let items: &[Value] = match v {
        Value::Array(arr) => arr.as_slice(),
        Value::Object(obj) => obj
            .get("items")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice),
        _ => &[],
    };
    items
        .iter()
        .take(MAX_LSP_COMPLETIONS)
        .filter_map(|item| {
            Some(LspCompletionItem {
                label: item.get("label")?.as_str()?.to_owned(),
                kind: item
                    .get("kind")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok()),
                detail: item
                    .get("detail")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                insert_text: item
                    .get("insertText")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                filter_text: item
                    .get("filterText")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                sort_text: item
                    .get("sortText")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        })
        .collect()
}

fn parse_signature_help(v: &Value) -> Option<LspSignatureHelp> {
    if v.is_null() {
        return None;
    }
    let arr = v.get("signatures")?.as_array()?;
    let signatures = arr
        .iter()
        .take(64)
        .filter_map(|s| {
            let label = s.get("label")?.as_str()?.to_owned();
            let documentation = s.get("documentation").and_then(|d| match d {
                Value::String(st) => Some(st.clone()),
                Value::Object(o) => o.get("value").and_then(Value::as_str).map(str::to_owned),
                _ => None,
            });
            let parameters = s
                .get("parameters")
                .and_then(Value::as_array)
                .map(|params| {
                    params
                        .iter()
                        .take(64)
                        .filter_map(|p| p.get("label").and_then(Value::as_str).map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            Some(LspSignatureInfo {
                label,
                documentation,
                parameters,
            })
        })
        .collect();
    Some(LspSignatureHelp {
        signatures,
        active_signature: v
            .get("activeSignature")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
        active_parameter: v
            .get("activeParameter")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok()),
    })
}

fn parse_document_symbol_node(
    v: &Value,
    depth: usize,
    remaining: &mut usize,
) -> Option<LspDocumentSymbol> {
    if depth > MAX_LSP_SYMBOL_DEPTH || *remaining == 0 {
        return None;
    }
    *remaining -= 1;
    let name = v.get("name")?.as_str()?.to_owned();
    let kind = u32::try_from(v.get("kind")?.as_u64()?).ok()?;
    let detail = v.get("detail").and_then(Value::as_str).map(str::to_owned);
    let range = v
        .get("range")
        .and_then(parse_range)
        .or_else(|| v.get("location").and_then(parse_location).map(|l| l.range))?;
    let selection_range = v
        .get("selectionRange")
        .and_then(parse_range)
        .unwrap_or(range);
    let mut children = Vec::new();
    if let Some(arr) = v.get("children").and_then(Value::as_array) {
        for item in arr {
            if *remaining == 0 {
                break;
            }
            if let Some(child) = parse_document_symbol_node(item, depth + 1, remaining) {
                children.push(child);
            }
        }
    }
    Some(LspDocumentSymbol {
        name,
        detail,
        kind,
        range,
        selection_range,
        children,
    })
}

fn parse_document_symbols(v: &Value) -> Vec<LspDocumentSymbol> {
    let mut remaining = MAX_LSP_SYMBOLS;
    let mut out = Vec::new();
    if let Some(arr) = v.as_array() {
        for item in arr {
            if remaining == 0 {
                break;
            }
            if let Some(sym) = parse_document_symbol_node(item, 0, &mut remaining) {
                out.push(sym);
            }
        }
    }
    out
}

fn parse_workspace_symbols(v: &Value) -> Vec<LspWorkspaceSymbol> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_SYMBOLS)
                .filter_map(|s| {
                    Some(LspWorkspaceSymbol {
                        name: s.get("name")?.as_str()?.to_owned(),
                        kind: u32::try_from(s.get("kind")?.as_u64()?).ok()?,
                        location: parse_location(s.get("location")?)?,
                        container_name: s
                            .get("containerName")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_text_edits(v: &Value) -> Vec<LspTextEdit> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_EDITS_PER_DOC)
                .filter_map(|e| {
                    Some(LspTextEdit {
                        range: parse_range(e.get("range")?)?,
                        new_text: e.get("newText")?.as_str()?.to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_workspace_edit(v: &Value) -> Option<LspWorkspaceEdit> {
    if v.is_null() {
        return None;
    }
    let mut changes = BTreeMap::new();
    if let Some(map) = v.get("changes").and_then(Value::as_object) {
        for (uri, edits_val) in map.iter().take(MAX_LSP_DIAGNOSTIC_DOCS) {
            if uri.is_empty() || uri.len() > MAX_LSP_URI_BYTES || contains_ctrl_or_bidi(uri) {
                continue;
            }
            changes.insert(uri.clone(), parse_text_edits(edits_val));
        }
    }
    Some(LspWorkspaceEdit { changes })
}

fn parse_code_actions(v: &Value) -> Vec<LspCodeAction> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_COMPLETIONS)
                .filter_map(|a| {
                    Some(LspCodeAction {
                        title: a.get("title")?.as_str()?.to_owned(),
                        kind: a.get("kind").and_then(Value::as_str).map(str::to_owned),
                        is_preferred: a
                            .get("isPreferred")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        edit: a.get("edit").and_then(parse_workspace_edit),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_inlay_hints(v: &Value) -> Vec<LspInlayHint> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_SYMBOLS)
                .filter_map(|h| {
                    let label = match h.get("label")? {
                        Value::String(s) => s.clone(),
                        Value::Array(parts) => parts
                            .iter()
                            .take(64)
                            .filter_map(|p| p.get("value").and_then(Value::as_str))
                            .collect::<String>(),
                        _ => return None,
                    };
                    Some(LspInlayHint {
                        position: parse_pos(h.get("position")?)?,
                        label,
                        kind: h
                            .get("kind")
                            .and_then(Value::as_u64)
                            .and_then(|n| u32::try_from(n).ok()),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_code_lenses(v: &Value) -> Vec<LspCodeLens> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_SYMBOLS)
                .filter_map(|l| {
                    let cmd = l.get("command");
                    Some(LspCodeLens {
                        range: parse_range(l.get("range")?)?,
                        command_title: cmd
                            .and_then(|c| c.get("title"))
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        command_id: cmd
                            .and_then(|c| c.get("command"))
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_semantic_tokens(v: &Value) -> Option<LspSemanticTokens> {
    if v.is_null() {
        return None;
    }
    let data = v
        .get("data")?
        .as_array()?
        .iter()
        .take(MAX_LSP_SEMANTIC_TOKEN_INTS)
        .filter_map(|n| n.as_u64().and_then(|u| u32::try_from(u).ok()))
        .collect();
    let result_id = v.get("resultId").and_then(Value::as_str).map(str::to_owned);
    Some(LspSemanticTokens { result_id, data })
}

fn parse_folding_ranges(v: &Value) -> Vec<LspFoldingRange> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_SYMBOLS)
                .filter_map(|f| {
                    Some(LspFoldingRange {
                        start_line: u32::try_from(f.get("startLine")?.as_u64()?).ok()?,
                        end_line: u32::try_from(f.get("endLine")?.as_u64()?).ok()?,
                        kind: f.get("kind").and_then(Value::as_str).map(str::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_color_channel(v: Option<&Value>) -> Option<f64> {
    let val = v?.as_f64()?;
    if val.is_finite() && (0.0..=1.0).contains(&val) {
        Some(val)
    } else {
        None
    }
}

fn parse_colors(v: &Value) -> Vec<LspColorInfo> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_SYMBOLS)
                .filter_map(|c| {
                    let color = c.get("color")?;
                    Some(LspColorInfo {
                        range: parse_range(c.get("range")?)?,
                        red: parse_color_channel(color.get("red"))?,
                        green: parse_color_channel(color.get("green"))?,
                        blue: parse_color_channel(color.get("blue"))?,
                        alpha: parse_color_channel(color.get("alpha"))?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_hierarchy_items(v: &Value) -> Vec<LspHierarchyItem> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .take(MAX_LSP_SYMBOLS)
                .filter_map(|h| {
                    Some(LspHierarchyItem {
                        name: h.get("name")?.as_str()?.to_owned(),
                        kind: u32::try_from(h.get("kind")?.as_u64()?).ok()?,
                        uri: h.get("uri")?.as_str()?.to_owned(),
                        range: parse_range(h.get("range")?)?,
                        selection_range: parse_range(h.get("selectionRange")?)?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod batch_ah_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn decode_lsp_frame_reads_incrementally_and_rejects_bad_headers() {
        // Advertise 8 MiB payload with only 2 bytes -> errors cleanly without OOM.
        let truncated = format!("Content-Length: {MAX_LSP_FRAME_BYTES}\r\n\r\n{{}}");
        let mut cursor = Cursor::new(truncated.into_bytes());
        assert!(decode_lsp_frame(&mut cursor).is_err());

        // Trailing space inside header name rejected.
        let mut bad_name = Cursor::new(b"Content-Length : 2\r\n\r\n{}".to_vec());
        assert!(decode_lsp_frame(&mut bad_name).is_err());

        // Valid multi-chunk (> 64 KiB) frame decodes intact.
        let msg = json!({
            "jsonrpc": "2.0",
            "method": "test/large",
            "params": { "blob": "a".repeat(LSP_READ_CHUNK_BYTES + 2048) }
        });
        let wire = encode_lsp_frame(&msg).unwrap_or_else(|e| panic!("encode: {e}"));
        let mut ok_cursor = Cursor::new(wire);
        let decoded = decode_lsp_frame(&mut ok_cursor).unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(decoded, Some(msg));
    }

    #[test]
    fn lsp_server_spec_blocks_script_wrappers_and_tag_chars() {
        for cmd in [
            "server.bat",
            "lsp.CMD",
            "run.ps1",
            "x.vbs",
            "y.com",
            "lsp\u{E0001}",
        ] {
            let spec = LspServerSpec {
                language_id: "rust".to_owned(),
                command: cmd.to_owned(),
                args: Vec::new(),
                workspace_root: PathBuf::from("."),
                env_allowlist: BTreeMap::new(),
            };
            assert!(spec.validate().is_err(), "expected rejection for {cmd:?}");
        }
    }

    #[test]
    fn lsp_server_spec_blocks_trailing_dot_space_unc_ads_and_padded_env_keys() {
        for cmd in [
            "server.bat ",
            "server.cmd.",
            "script.hta",
            "\\\\evil\\share\\lsp.exe",
            "//evil/share/lsp",
            "lsp.exe:stream",
        ] {
            let spec = LspServerSpec {
                language_id: "rust".to_owned(),
                command: cmd.to_owned(),
                args: Vec::new(),
                workspace_root: PathBuf::from("."),
                env_allowlist: BTreeMap::new(),
            };
            assert!(spec.validate().is_err(), "expected rejection for {cmd:?}");
        }

        for bad_env in [
            " LD_PRELOAD",
            "NODE_OPTIONS ",
            "RUSTC_WRAPPER",
            "HTTP_PROXY",
        ] {
            let spec = LspServerSpec {
                language_id: "rust".to_owned(),
                command: "rust-analyzer".to_owned(),
                args: Vec::new(),
                workspace_root: PathBuf::from("."),
                env_allowlist: BTreeMap::from([(bad_env.to_owned(), "evil".to_owned())]),
            };
            assert!(
                spec.validate().is_err(),
                "expected env rejection for {bad_env:?}"
            );
        }
    }

    #[test]
    fn lsp318_initialize_server_requests_pull_diagnostics_and_cancel()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut tx = InMemoryLspTransport::new();
        tx.push_incoming(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "capabilities": {
                    "positionEncoding": "utf-8",
                    "diagnosticProvider": { "interFileDependencies": false },
                    "inlineCompletionProvider": true,
                }
            }
        }));
        let mut client = LspClient::new(tx);
        let caps = client.initialize("file:///repo")?;
        assert_eq!(caps.position_encoding, srx_proto::PositionEncoding::Utf8);
        assert!(caps.pull_diagnostics);
        assert!(caps.inline_completion);
        let init_caps = &client.transport_mut().sent[0]["params"]["capabilities"];
        assert_eq!(
            init_caps["general"]["positionEncodings"],
            json!(["utf-8", "utf-16"])
        );
        assert_eq!(
            init_caps["textDocument"]["diagnostic"]["dynamicRegistration"],
            json!(false)
        );
        assert!(init_caps["textDocument"].get("inlineCompletion").is_some());

        // Queue server-to-client requests before pull_diagnostics response.
        let srv = client.transport_mut();
        srv.push_incoming(json!({
            "jsonrpc": "2.0",
            "id": 90,
            "method": "window/workDoneProgress/create",
            "params": { "token": "t1" }
        }));
        srv.push_incoming(json!({
            "jsonrpc": "2.0",
            "id": 91,
            "method": "client/registerCapability",
            "params": { "registrations": [] }
        }));
        srv.push_incoming(json!({
            "jsonrpc": "2.0",
            "id": 92,
            "method": "workspace/configuration",
            "params": { "items": vec![json!({}); 300] }
        }));
        srv.push_incoming(json!({
            "jsonrpc": "2.0",
            "id": 93,
            "method": "custom/unsupported",
            "params": {}
        }));
        srv.push_incoming(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "kind": "full",
                "resultId": "rev-1",
                "items": [{
                    "range": { "start": { "line": 1, "character": 0 }, "end": { "line": 1, "character": 4 } },
                    "severity": 1,
                    "message": "boom"
                }]
            }
        }));
        let (rid, diags) = client.pull_diagnostics("file:///repo/src/lib.rs", None)?;
        assert_eq!(rid.as_deref(), Some("rev-1"));
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].message, "boom");

        let sent = &client.transport_mut().sent;
        assert!(
            sent.iter()
                .any(|m| m["id"] == 90 && m.get("result") == Some(&Value::Null))
        );
        assert!(
            sent.iter()
                .any(|m| m["id"] == 91 && m.get("result") == Some(&Value::Null))
        );
        assert!(sent.iter().any(|m| {
            m["id"] == 92
                && m["result"]
                    .as_array()
                    .is_some_and(|a| a.len() == MAX_WORKSPACE_CONFIG_ITEMS)
        }));
        assert!(
            sent.iter()
                .any(|m| m["id"] == 93 && m["error"]["code"] == -32601)
        );

        client.transport_mut().push_incoming(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "result": { "kind": "unchanged", "resultId": "rev-1" }
        }));
        let (rid2, diags2) = client.pull_diagnostics("file:///repo/src/lib.rs", Some("rev-1"))?;
        assert_eq!(rid2.as_deref(), Some("rev-1"));
        assert_eq!(diags2.len(), 1);

        client.cancel_request(77)?;
        assert!(
            client
                .transport_mut()
                .sent
                .iter()
                .any(|m| m["method"] == "$/cancelRequest" && m["params"]["id"] == 77)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sandboxed_lsp_transport_round_trips_frame_and_terminates_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let spec = LspServerSpec {
            language_id: "text".to_owned(),
            command: "/bin/cat".to_owned(),
            args: Vec::new(),
            workspace_root: std::env::temp_dir(),
            env_allowlist: BTreeMap::new(),
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let mut tx = SandboxedLspTransport::spawn(
            &spec,
            provider,
            srx_proto::SandboxTier::Tier3WorktreeOnly,
        )?;
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
        tx.send(&msg)?;
        let echoed = tx.recv()?;
        assert_eq!(echoed, Some(msg));
        drop(tx);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sandboxed_lsp_transport_spawn_pinned_tofu_and_blocks_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-lsp-pinned-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let real_bin = dir.join("mock-lsp-bin");
        let link_bin = dir.join("mock-lsp-link");
        let lock_path = dir.join("state").join(srx_sandbox::BIN_LOCKS_FILENAME);
        std::fs::write(&real_bin, b"#!/bin/sh\nexec /bin/cat\n")?;
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755))?;
        symlink(&real_bin, &link_bin)?;

        let spec = LspServerSpec {
            language_id: "text".to_owned(),
            command: link_bin.to_string_lossy().into_owned(),
            args: Vec::new(),
            workspace_root: dir.clone(),
            env_allowlist: BTreeMap::new(),
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let policy = srx_sandbox::BinLockPolicy {
            tool_id: "lsp:mock".to_owned(),
            provenance: srx_sandbox::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: srx_proto::EgressTier::AirgapLocal,
        };
        let (mut tx1, out1) = SandboxedLspTransport::spawn_pinned(
            &spec,
            std::sync::Arc::clone(&provider),
            srx_proto::SandboxTier::Tier3WorktreeOnly,
            &lock_path,
            &policy,
            10,
        )?;
        assert!(matches!(out1, srx_sandbox::PinVerifyOutcome::AutoPinned(_)));
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
        tx1.send(&msg)?;
        assert_eq!(tx1.recv()?, Some(msg));
        drop(tx1);

        let (tx2, out2) = SandboxedLspTransport::spawn_pinned(
            &spec,
            std::sync::Arc::clone(&provider),
            srx_proto::SandboxTier::Tier3WorktreeOnly,
            &lock_path,
            &policy,
            11,
        )?;
        assert!(matches!(out2, srx_sandbox::PinVerifyOutcome::Verified(_)));
        drop(tx2);

        std::fs::write(&real_bin, b"#!/bin/sh\necho drifted\n")?;
        assert!(
            SandboxedLspTransport::spawn_pinned(
                &spec,
                provider,
                srx_proto::SandboxTier::Tier3WorktreeOnly,
                &lock_path,
                &policy,
                12,
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sandboxed_lsp_transport_drains_scrubbed_stderr_and_records_reap()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake_gh = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let spec = LspServerSpec {
            language_id: "rust".to_owned(),
            command: "/bin/sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                format!("printf 'leak={fake_gh}\\n' >&2; exec /bin/cat"),
            ],
            workspace_root: std::env::temp_dir(),
            env_allowlist: BTreeMap::new(),
        };
        let provider = std::sync::Arc::new(srx_sandbox::LocalSandboxProvider::new(false));
        let mut tx = SandboxedLspTransport::spawn(
            &spec,
            provider,
            srx_proto::SandboxTier::Tier3WorktreeOnly,
        )?;
        let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
        tx.send(&msg)?;
        assert_eq!(tx.recv()?, Some(msg));
        let rec = tx.reap_recorded(srx_sandbox::SandboxReapReason::Shutdown)?;
        assert_eq!(rec.peer_id, "lsp:rust");
        assert!(rec.pid > 0);
        assert!(rec.reaped_ns >= rec.started_ns);
        assert!(!rec.stderr_tail.contains(&fake_gh));
        assert!(rec.stderr_redacted_count >= 1);
        Ok(())
    }
}
