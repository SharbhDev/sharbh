use crate::error::SiteError;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const MAX_FILES: usize = 20_000;
const MAX_DEPLOY_ASSET_BYTES: u64 = 25 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 12 * 1024 * 1024;
const MAX_BATCH_ITEMS: usize = 500;
const MAX_ERROR_BODY_CHARS: usize = 400;

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct DeployOptions {
    pub dir: PathBuf,
    pub project: String,
    pub branch: String,
    pub account_id: Option<String>,
    pub commit_hash: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct DeployReport {
    pub project: String,
    pub branch: String,
    pub dry_run: bool,
    pub total_files: usize,
    pub unique_assets: usize,
    pub uploaded_assets: usize,
    pub batch_count: usize,
    pub has_headers: bool,
    pub has_redirects: bool,
    pub deployment_id: Option<String>,
    pub deployment_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AssetPayload {
    pub key: String,
    pub content_type: &'static str,
    pub value_base64: String,
    pub json_len: usize,
}

#[derive(Debug, Clone)]
pub struct DeployBundle {
    pub manifest: BTreeMap<String, String>,
    pub assets: BTreeMap<String, AssetPayload>,
    pub headers_path: Option<PathBuf>,
    pub redirects_path: Option<PathBuf>,
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn create(label: &str, bytes: &[u8]) -> Result<Self, SiteError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!(
            "srx-site-cf-{label}-{}-{nanos}-{seq}.tmp",
            std::process::id()
        ));
        let mut file = File::create(&path)?;
        file.write_all(bytes)?;
        file.flush()?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Clone, Copy)]
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(self) -> [u32; 8] {
        let out = compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        [
            out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
        ]
    }

    fn root_hash_bytes(self) -> [u8; 32] {
        let out = compress(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        );
        let mut bytes = [0u8; 32];
        for (i, word) in out[..8].iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round_fn(state: &mut [u32; 16], m: &[u32; 16]) {
    // Columns
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Diagonals
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut next = [0u32; 16];
    for (i, &src) in MSG_PERMUTATION.iter().enumerate() {
        next[i] = m[src];
    }
    *m = next;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        round_fn(&mut state, &m);
        if r < 6 {
            permute(&mut m);
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn words_from_block(block: &[u8]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (i, word) in words.iter_mut().enumerate() {
        let start = i * 4;
        if start < block.len() {
            let mut buf = [0u8; 4];
            let copy_len = (block.len() - start).min(4);
            buf[..copy_len].copy_from_slice(&block[start..start + copy_len]);
            *word = u32::from_le_bytes(buf);
        }
    }
    words
}

fn parent_output(left_cv: [u32; 8], right_cv: [u32; 8]) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Output {
        input_cv: BLAKE3_IV,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT,
    }
}

fn chunk_output(chunk: &[u8], chunk_counter: u64) -> Output {
    let mut cv = BLAKE3_IV;
    let mut blocks_compressed: u32 = 0;
    let mut offset = 0usize;

    while chunk.len().saturating_sub(offset) > BLOCK_LEN {
        let start_flag = if blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        };
        let words = words_from_block(&chunk[offset..offset + BLOCK_LEN]);
        let compressed = compress(&cv, &words, chunk_counter, BLOCK_LEN as u32, start_flag);
        cv = [
            compressed[0],
            compressed[1],
            compressed[2],
            compressed[3],
            compressed[4],
            compressed[5],
            compressed[6],
            compressed[7],
        ];
        blocks_compressed += 1;
        offset += BLOCK_LEN;
    }

    let start_flag = if blocks_compressed == 0 {
        CHUNK_START
    } else {
        0
    };
    let tail = &chunk[offset..];
    Output {
        input_cv: cv,
        block_words: words_from_block(tail),
        counter: chunk_counter,
        block_len: tail.len() as u32,
        flags: start_flag | CHUNK_END,
    }
}

pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    if input.len() <= CHUNK_LEN {
        return chunk_output(input, 0).root_hash_bytes();
    }

    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let mut offset = 0usize;
    let mut chunk_counter: u64 = 0;

    while input.len() - offset > CHUNK_LEN {
        let mut new_cv =
            chunk_output(&input[offset..offset + CHUNK_LEN], chunk_counter).chaining_value();
        chunk_counter += 1;
        offset += CHUNK_LEN;

        let mut total_chunks = chunk_counter;
        while total_chunks & 1 == 0 {
            if let Some(left) = cv_stack.pop() {
                new_cv = parent_output(left, new_cv).chaining_value();
            }
            total_chunks >>= 1;
        }
        cv_stack.push(new_cv);
    }

    let mut output = chunk_output(&input[offset..], chunk_counter);
    while let Some(left) = cv_stack.pop() {
        output = parent_output(left, output.chaining_value());
    }
    output.root_hash_bytes()
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = ((a as u32) << 16) | ((b as u32) << 8) | (c as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

pub fn hash_pages_asset(bytes: &[u8], rel_path: &str) -> (String, String) {
    let b64 = base64_encode(bytes);
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let mut material = Vec::with_capacity(b64.len() + ext.len());
    material.extend_from_slice(b64.as_bytes());
    material.extend_from_slice(ext.as_bytes());
    let digest = blake3_hash(&material);
    let mut hex = String::with_capacity(32);
    for byte in &digest[..16] {
        hex.push_str(&format!("{byte:02x}"));
    }
    (hex, b64)
}

pub fn content_type_for_path(rel_path: &str) -> &'static str {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "wasm" => "application/wasm",
        "json" => "application/json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        "yaml" | "yml" => "text/yaml; charset=utf-8",
        "lark" | "sn" | "md" | "toml" | "bib" => "text/plain; charset=utf-8",
        "jsonl" => "application/x-ndjson; charset=utf-8",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "mp4" => "video/mp4",
        "m4a" => "audio/mp4",
        "opus" => "audio/ogg; codecs=opus",
        "vtt" => "text/vtt; charset=utf-8",
        _ => "application/octet-stream",
    }
}

const MAX_DEPLOY_WALK_DEPTH: usize = 64;

fn walk_bundle_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    files: &mut Vec<(String, PathBuf)>,
) -> Result<(), SiteError> {
    if depth > MAX_DEPLOY_WALK_DEPTH {
        return Err(SiteError::DeployFailure(format!(
            "Deploy bundle nesting exceeded {MAX_DEPLOY_WALK_DEPTH} under '{}'.",
            dir.display()
        )));
    }
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_bundle_files(root, &path, depth + 1, files)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| SiteError::DeployFailure("Failed to strip bundle root.".to_owned()))?
                .to_string_lossy()
                .replace('\\', "/");
            files.push((rel, path));
        }
    }
    Ok(())
}

pub fn collect_deploy_bundle(dir: &Path) -> Result<DeployBundle, SiteError> {
    let dir_meta = fs::symlink_metadata(dir).map_err(|_| {
        SiteError::InvalidManifest(format!(
            "Deploy directory '{}' does not exist.",
            dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(SiteError::InvalidManifest(format!(
            "Deploy directory '{}' must be a regular non-symlink directory.",
            dir.display()
        )));
    }
    let mut files = Vec::new();
    walk_bundle_files(dir, dir, 0, &mut files)?;

    let mut manifest = BTreeMap::new();
    let mut assets = BTreeMap::new();
    let mut headers_path = None;
    let mut redirects_path = None;

    for (rel, path) in files {
        if rel == "_headers" {
            headers_path = Some(path);
            continue;
        }
        if rel == "_redirects" {
            redirects_path = Some(path);
            continue;
        }
        let bytes = if rel.starts_with("assets/pitch/media/") {
            crate::read_regular_bytes_capped(&path, crate::theme::MAX_PITCH_MEDIA_FILE_BYTES)?
        } else {
            crate::read_regular_bytes_capped(&path, MAX_DEPLOY_ASSET_BYTES)?
        };
        let (key, value_base64) = hash_pages_asset(&bytes, &rel);
        let content_type = content_type_for_path(&rel);
        let manifest_key = format!("/{rel}");
        manifest.insert(manifest_key, key.clone());
        assets.entry(key.clone()).or_insert_with(|| {
            let json_len = key.len() + value_base64.len() + content_type.len() + 80;
            AssetPayload {
                key,
                content_type,
                value_base64,
                json_len,
            }
        });
    }

    if manifest.is_empty() {
        return Err(SiteError::DeployFailure(
            "Deploy bundle contains zero static files.".to_owned(),
        ));
    }
    if manifest.len() > MAX_FILES {
        return Err(SiteError::DeployFailure(format!(
            "Deploy bundle has {} files, exceeding Cloudflare Pages limit of {MAX_FILES}.",
            manifest.len()
        )));
    }

    Ok(DeployBundle {
        manifest,
        assets,
        headers_path,
        redirects_path,
    })
}

fn plan_upload_batches<'a>(
    assets: &'a BTreeMap<String, AssetPayload>,
    missing: &BTreeSet<String>,
) -> Result<Vec<Vec<&'a AssetPayload>>, SiteError> {
    let mut batches: Vec<Vec<&'a AssetPayload>> = Vec::new();
    let mut current: Vec<&'a AssetPayload> = Vec::new();
    let mut current_bytes = 2usize;

    for (key, payload) in assets {
        if !missing.contains(key) {
            continue;
        }
        if payload.json_len + 3 > MAX_BATCH_BYTES {
            return Err(SiteError::BudgetExceeded(format!(
                "Asset '{key}' encoded payload ({} B) exceeds single-batch limit ({MAX_BATCH_BYTES} B).",
                payload.json_len + 3
            )));
        }
        if !current.is_empty()
            && (current.len() >= MAX_BATCH_ITEMS
                || current_bytes + payload.json_len + 1 > MAX_BATCH_BYTES)
        {
            batches.push(current);
            current = Vec::new();
            current_bytes = 2;
        }
        current_bytes += payload.json_len + 1;
        current.push(payload);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    Ok(batches)
}

fn json_escape_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn encode_hashes_json(hashes: impl IntoIterator<Item = String>) -> String {
    let mut out = String::from("{\"hashes\":[");
    for (i, h) in hashes.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape_string(&h));
        out.push('"');
    }
    out.push_str("]}");
    out
}

fn encode_manifest_json(manifest: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (i, (k, v)) in manifest.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape_string(k));
        out.push_str("\":\"");
        out.push_str(&json_escape_string(v));
        out.push('"');
    }
    out.push('}');
    out
}

fn encode_upload_batch_json(batch: &[&AssetPayload]) -> String {
    let mut out = String::from("[");
    for (i, item) in batch.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"key\":\"");
        out.push_str(&json_escape_string(&item.key));
        out.push_str("\",\"value\":\"");
        out.push_str(&item.value_base64);
        out.push_str("\",\"metadata\":{\"contentType\":\"");
        out.push_str(item.content_type);
        out.push_str("\"},\"base64\":true}");
    }
    out.push(']');
    out
}

fn parse_json_string_at(bytes: &[u8], start_quote: usize) -> Option<(String, usize)> {
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let mut i = start_quote + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 5]).ok()?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                    i += 4;
                }
                _ => out.push(esc as char),
            }
            i += 1;
        } else {
            let s = std::str::from_utf8(&bytes[i..]).ok()?;
            let ch = s.chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn find_json_field_value_start(body: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    let bytes = body.as_bytes();
    while let Some(rel) = body[search_from..].find(&needle) {
        let pos = search_from + rel;
        let mut idx = pos + needle.len();
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if bytes.get(idx) == Some(&b':') {
            idx += 1;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            return Some(idx);
        }
        search_from = pos + needle.len();
    }
    None
}

fn json_check_success(body: &str, context: &str) -> Result<(), SiteError> {
    if let Some(start) = find_json_field_value_start(body, "success")
        && body[start..].starts_with("true")
    {
        return Ok(());
    }
    let snippet: String = body.chars().take(MAX_ERROR_BODY_CHARS).collect();
    Err(SiteError::DeployFailure(format!(
        "{context} returned error response: {snippet}"
    )))
}

fn json_extract_string_field(body: &str, key: &str) -> Option<String> {
    let start = find_json_field_value_start(body, key)?;
    let (val, _) = parse_json_string_at(body.as_bytes(), start)?;
    Some(val)
}

fn json_extract_string_array(body: &str, key: &str) -> Result<Vec<String>, SiteError> {
    let Some(start) = find_json_field_value_start(body, key) else {
        return Err(SiteError::DeployFailure(format!(
            "Cloudflare response missing '{key}' array."
        )));
    };
    let bytes = body.as_bytes();
    if bytes.get(start) != Some(&b'[') {
        return Err(SiteError::DeployFailure(format!(
            "Cloudflare response field '{key}' is not an array."
        )));
    }
    let mut out = Vec::new();
    let mut i = start + 1;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        match bytes.get(i) {
            Some(b']') => return Ok(out),
            Some(b'"') => {
                let Some((val, next_i)) = parse_json_string_at(bytes, i) else {
                    return Err(SiteError::DeployFailure(format!(
                        "Unterminated string in '{key}' array."
                    )));
                };
                out.push(val);
                i = next_i;
            }
            _ => {
                return Err(SiteError::DeployFailure(format!(
                    "Unexpected token in '{key}' array."
                )));
            }
        }
    }
}

fn validate_secret_token(token: &str, label: &str) -> Result<(), SiteError> {
    if token.is_empty() {
        return Err(SiteError::DeployFailure(format!(
            "Missing required secret '{label}'."
        )));
    }
    if token
        .chars()
        .any(|c| matches!(c, '"' | '\\' | '\r' | '\n' | '\0'))
    {
        return Err(SiteError::DeployFailure(format!(
            "Secret '{label}' contains invalid control or quote characters."
        )));
    }
    Ok(())
}

fn run_curl(token: &str, args: &[String], context: &str) -> Result<String, SiteError> {
    validate_secret_token(token, "authorization token")?;
    let mut cmd = ProcessCommand::new("curl");
    cmd.args([
        "-q",
        "-fsS",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "4",
        "--retry-delay",
        "2",
        "--retry-all-errors",
        "--connect-timeout",
        "15",
        "--max-time",
        "120",
        "-K",
        "-",
    ])
    .args(args);

    let cfg = format!("header = \"Authorization: Bearer {token}\"\n");
    let output = crate::run_command_bounded(
        &mut cmd,
        Some(cfg.as_bytes()),
        crate::CURL_CMD_TIMEOUT,
        crate::MAX_CMD_STDOUT_BYTES,
        crate::MAX_CMD_STDERR_BYTES,
    )
    .map_err(|err| SiteError::DeployFailure(format!("Failed to execute curl: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).replace(token, "[REDACTED]");
        let snippet: String = stderr.chars().take(MAX_ERROR_BODY_CHARS).collect();
        return Err(SiteError::DeployFailure(format!(
            "{context} failed ({}): {snippet}",
            output.status
        )));
    }
    String::from_utf8(output.stdout).map_err(|_| {
        SiteError::DeployFailure(format!("{context} returned non-UTF-8 response body."))
    })
}

pub fn deploy_pages(opts: &DeployOptions) -> Result<DeployReport, SiteError> {
    if opts.project.trim().is_empty() {
        return Err(SiteError::CliUsage(
            "deploy requires non-empty '--project <name>'.".to_owned(),
        ));
    }
    if opts.branch.trim().is_empty() {
        return Err(SiteError::CliUsage(
            "deploy requires non-empty '--branch <name>'.".to_owned(),
        ));
    }

    let bundle = collect_deploy_bundle(&opts.dir)?;
    let total_files = bundle.manifest.len();
    let unique_assets = bundle.assets.len();
    let all_hashes: BTreeSet<String> = bundle.assets.keys().cloned().collect();

    if opts.dry_run {
        let batches = plan_upload_batches(&bundle.assets, &all_hashes)?;
        return Ok(DeployReport {
            project: opts.project.clone(),
            branch: opts.branch.clone(),
            dry_run: true,
            total_files,
            unique_assets,
            uploaded_assets: 0,
            batch_count: batches.len(),
            has_headers: bundle.headers_path.is_some(),
            has_redirects: bundle.redirects_path.is_some(),
            deployment_id: None,
            deployment_url: None,
        });
    }

    let api_token = env::var("CLOUDFLARE_API_TOKEN").map_err(|_| {
        SiteError::DeployFailure("CLOUDFLARE_API_TOKEN environment variable is not set.".to_owned())
    })?;
    validate_secret_token(&api_token, "CLOUDFLARE_API_TOKEN")?;

    let account_id = match &opts.account_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_owned(),
        _ => env::var("CLOUDFLARE_ACCOUNT_ID").map_err(|_| {
            SiteError::DeployFailure(
                "CLOUDFLARE_ACCOUNT_ID environment variable is not set.".to_owned(),
            )
        })?,
    };
    if account_id.trim().is_empty() {
        return Err(SiteError::DeployFailure(
            "CLOUDFLARE_ACCOUNT_ID is empty.".to_owned(),
        ));
    }

    // Step 1: Acquire short-lived Pages upload JWT.
    let token_url = format!(
        "{CF_API_BASE}/accounts/{account_id}/pages/projects/{}/upload-token",
        opts.project
    );
    let token_body = run_curl(&api_token, &[token_url], "GET upload-token")?;
    json_check_success(&token_body, "GET upload-token")?;
    let upload_jwt = json_extract_string_field(&token_body, "jwt").ok_or_else(|| {
        SiteError::DeployFailure("GET upload-token response missing 'jwt' field.".to_owned())
    })?;

    // Step 2: Check which asset hashes are missing on Cloudflare's edge.
    let check_payload = encode_hashes_json(all_hashes.iter().cloned());
    let check_guard = TempFileGuard::create("check-missing", check_payload.as_bytes())?;
    let check_url = format!("{CF_API_BASE}/pages/assets/check-missing");
    let check_body = run_curl(
        &upload_jwt,
        &[
            "-X".to_owned(),
            "POST".to_owned(),
            "-H".to_owned(),
            "Content-Type: application/json".to_owned(),
            "--data-binary".to_owned(),
            format!("@{}", check_guard.path().display()),
            check_url,
        ],
        "POST check-missing",
    )?;
    json_check_success(&check_body, "POST check-missing")?;
    let missing_vec = json_extract_string_array(&check_body, "result")?;
    let missing: BTreeSet<String> = missing_vec.into_iter().collect();

    // Step 3: Upload missing assets in bounded JSON batches.
    let batches = plan_upload_batches(&bundle.assets, &missing)?;
    let mut uploaded_assets = 0usize;
    let upload_url = format!("{CF_API_BASE}/pages/assets/upload");
    for (idx, batch) in batches.iter().enumerate() {
        let batch_json = encode_upload_batch_json(batch);
        let batch_guard = TempFileGuard::create(&format!("upload-{idx}"), batch_json.as_bytes())?;
        let upload_body = run_curl(
            &upload_jwt,
            &[
                "-X".to_owned(),
                "POST".to_owned(),
                "-H".to_owned(),
                "Content-Type: application/json".to_owned(),
                "--data-binary".to_owned(),
                format!("@{}", batch_guard.path().display()),
                upload_url.clone(),
            ],
            "POST assets/upload",
        )?;
        json_check_success(&upload_body, "POST assets/upload")?;
        uploaded_assets += batch.len();
    }

    // Step 4: Register all hashes in the project asset ledger.
    let upsert_guard = TempFileGuard::create("upsert-hashes", check_payload.as_bytes())?;
    let upsert_url = format!("{CF_API_BASE}/pages/assets/upsert-hashes");
    let upsert_body = run_curl(
        &upload_jwt,
        &[
            "-X".to_owned(),
            "POST".to_owned(),
            "-H".to_owned(),
            "Content-Type: application/json".to_owned(),
            "--data-binary".to_owned(),
            format!("@{}", upsert_guard.path().display()),
            upsert_url,
        ],
        "POST upsert-hashes",
    )?;
    json_check_success(&upsert_body, "POST upsert-hashes")?;

    // Step 5: Create the Pages deployment with manifest and edge config files.
    let manifest_json = encode_manifest_json(&bundle.manifest);
    let manifest_guard = TempFileGuard::create("manifest", manifest_json.as_bytes())?;
    let deploy_url = format!(
        "{CF_API_BASE}/accounts/{account_id}/pages/projects/{}/deployments",
        opts.project
    );
    let mut form_args = vec![
        "-X".to_owned(),
        "POST".to_owned(),
        "-F".to_owned(),
        format!(
            "manifest=<{};type=application/json",
            manifest_guard.path().display()
        ),
        "-F".to_owned(),
        format!("branch={}", opts.branch),
        "-F".to_owned(),
        "commit_dirty=false".to_owned(),
    ];
    if let Some(sha) = &opts.commit_hash
        && !sha.trim().is_empty()
    {
        form_args.push("-F".to_owned());
        form_args.push(format!("commit_hash={}", sha.trim()));
    }
    if let Some(headers) = &bundle.headers_path {
        form_args.push("-F".to_owned());
        form_args.push(format!("_headers=@{};type=text/plain", headers.display()));
    }
    if let Some(redirects) = &bundle.redirects_path {
        form_args.push("-F".to_owned());
        form_args.push(format!(
            "_redirects=@{};type=text/plain",
            redirects.display()
        ));
    }
    form_args.push(deploy_url);

    let deploy_body = run_curl(&api_token, &form_args, "POST deployments")?;
    json_check_success(&deploy_body, "POST deployments")?;

    Ok(DeployReport {
        project: opts.project.clone(),
        branch: opts.branch.clone(),
        dry_run: false,
        total_files,
        unique_assets,
        uploaded_assets,
        batch_count: batches.len(),
        has_headers: bundle.headers_path.is_some(),
        has_redirects: bundle.redirects_path.is_some(),
        deployment_id: json_extract_string_field(&deploy_body, "id"),
        deployment_url: json_extract_string_field(&deploy_body, "url"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    #[test]
    fn blake3_matches_official_test_vectors() {
        assert_eq!(
            to_hex(&blake3_hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            to_hex(&blake3_hash(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        let two_chunks: Vec<u8> = (0..2048).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            to_hex(&blake3_hash(&two_chunks)),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn json_helpers_parse_cloudflare_envelopes() -> Result<(), SiteError> {
        let token_body = r#"{"result":{"jwt":"header.payload.sig"},"success":true,"errors":[]}"#;
        json_check_success(token_body, "test")?;
        assert_eq!(
            json_extract_string_field(token_body, "jwt").as_deref(),
            Some("header.payload.sig")
        );

        let missing_body = r#"{"result":["abc123","def456"],"success": true,"errors":[]}"#;
        json_check_success(missing_body, "test")?;
        assert_eq!(
            json_extract_string_array(missing_body, "result")?,
            vec!["abc123".to_owned(), "def456".to_owned()]
        );

        let err_body = r#"{"result":null,"success":false,"errors":[{"message":"bad token"}]}"#;
        assert!(json_check_success(err_body, "test").is_err());
        Ok(())
    }

    #[test]
    fn secret_token_validator_rejects_injection_chars() {
        assert!(validate_secret_token("cf_valid_token-123", "tok").is_ok());
        assert!(validate_secret_token("", "tok").is_err());
        assert!(validate_secret_token("bad\"token", "tok").is_err());
        assert!(validate_secret_token("bad\ntoken", "tok").is_err());
        assert!(validate_secret_token("bad\\token", "tok").is_err());
    }

    #[test]
    fn walk_bundle_files_skips_symlink_cycles_and_enforces_depth() -> Result<(), SiteError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-walk-{}-{nanos}", std::process::id()));
        let sub = dir.join("assets");
        let _ = fs::create_dir_all(&sub);
        let _ = fs::write(dir.join("index.html"), b"<html></html>");
        let _ = fs::write(sub.join("app.css"), b"body{}");
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&dir, sub.join("loop"));
            let outside = dir.join("outside.txt");
            let _ = fs::write(&outside, b"secret");
            let _ = std::os::unix::fs::symlink(&outside, sub.join("leak.txt"));
        }

        let mut files = Vec::new();
        walk_bundle_files(&dir, &dir, 0, &mut files)?;
        assert!(files.iter().any(|(r, _)| r == "index.html"));
        assert!(files.iter().any(|(r, _)| r == "assets/app.css"));
        assert!(!files.iter().any(|(r, _)| r.contains("leak.txt")));

        let mut over = Vec::new();
        assert!(walk_bundle_files(&dir, &dir, MAX_DEPLOY_WALK_DEPTH + 1, &mut over).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn collect_bundle_reads_regular_assets_via_capped_nofollow_reader() -> Result<(), SiteError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-bundle-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("index.html"), b"<html>ok</html>")?;
        #[cfg(unix)]
        {
            let outside = dir.join("outside.bin");
            fs::write(&outside, b"secret")?;
            std::os::unix::fs::symlink(&outside, dir.join("sym.html"))?;
        }

        let bundle = collect_deploy_bundle(&dir)?;
        assert!(bundle.manifest.contains_key("/index.html"));
        assert!(!bundle.manifest.contains_key("/sym.html"));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
