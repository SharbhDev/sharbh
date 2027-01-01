//! Zero-JS strict-CSP SSR supervision view for split-tier browser takeover (`ADR-0037`).
//!
//! Emits zero `<script>`, zero inline `style=`, zero cookies, and zero Web Storage.

use crate::error::WebError;
use srx_proto::{ViewportFramePullResp, ViewportSessionDto, ViewportTakeoverStateDto};

/// Maximum dirty rectangles composited in one viewport frame (`ADR-0037`).
pub const MAX_VIEWPORT_FRAME_TILES: usize = 64;
/// Maximum decoded QOI tile or composited PNG canvas width (`1280 px`).
pub const MAX_VIEWPORT_FRAME_WIDTH: u32 = 1_280;
/// Maximum decoded QOI tile or composited PNG canvas height (`720 px`).
pub const MAX_VIEWPORT_FRAME_HEIGHT: u32 = 720;
/// Maximum raw QOI payload size accepted per dirty tile (`64 KiB`).
pub const MAX_VIEWPORT_QOI_BYTES: usize = 64 * 1024;
/// Maximum PNG payload size served on `GET /browser/frame` (`2 MiB`).
pub const MAX_VIEWPORT_PNG_BYTES: usize = 2 * 1024 * 1024;

const QOI_HEADER_BYTES: usize = 14;
const QOI_END_MARKER: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];
const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const PNG_IEND_CHUNK: [u8; 12] = [0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82];
const MAX_ZLIB_STORED_BLOCK: usize = 65_535;
const SLATE_BG_RGBA: [u8; 4] = [15, 23, 42, 255];

fn qoi_index_hash(px: [u8; 4]) -> usize {
    (usize::from(px[0]) * 3
        + usize::from(px[1]) * 5
        + usize::from(px[2]) * 7
        + usize::from(px[3]) * 11)
        % 64
}

/// Decodes a validated QOI (`qoif`) buffer into tightly packed RGBA8 pixels.
pub fn decode_qoi_rgba(qoi: &[u8]) -> Result<(u32, u32, Vec<u8>), WebError> {
    if qoi.len() > MAX_VIEWPORT_QOI_BYTES {
        return Err(WebError::BadRequest(
            "QOI tile payload exceeds 64 KiB cap.".to_owned(),
        ));
    }
    if qoi.len() < QOI_HEADER_BYTES + 1 + QOI_END_MARKER.len() {
        return Err(WebError::BadRequest(
            "QOI tile buffer truncated.".to_owned(),
        ));
    }
    if &qoi[0..4] != b"qoif" {
        return Err(WebError::BadRequest("QOI tile invalid magic.".to_owned()));
    }
    let width = u32::from_be_bytes([qoi[4], qoi[5], qoi[6], qoi[7]]);
    let height = u32::from_be_bytes([qoi[8], qoi[9], qoi[10], qoi[11]]);
    if width == 0
        || height == 0
        || width > MAX_VIEWPORT_FRAME_WIDTH
        || height > MAX_VIEWPORT_FRAME_HEIGHT
    {
        return Err(WebError::BadRequest(
            "QOI tile dimensions out of bounds.".to_owned(),
        ));
    }
    let channels = qoi[12];
    let colorspace = qoi[13];
    if !(3..=4).contains(&channels) || colorspace > 1 {
        return Err(WebError::BadRequest(
            "QOI tile header channels or colorspace invalid.".to_owned(),
        ));
    }
    if !qoi.ends_with(&QOI_END_MARKER) {
        return Err(WebError::BadRequest(
            "QOI tile missing end marker.".to_owned(),
        ));
    }
    let body = &qoi[QOI_HEADER_BYTES..qoi.len() - QOI_END_MARKER.len()];
    let total_pixels = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .ok_or_else(|| WebError::BadRequest("QOI tile pixel count overflow.".to_owned()))?;
    let total_bytes = total_pixels
        .checked_mul(4)
        .ok_or_else(|| WebError::BadRequest("QOI tile RGBA size overflow.".to_owned()))?;

    let mut out = Vec::with_capacity(total_bytes);
    let mut index = [[0u8; 4]; 64];
    let mut px = [0u8, 0u8, 0u8, 255u8];
    let mut written = 0usize;
    let mut i = 0usize;

    while i < body.len() {
        let op = body[i];
        match op {
            0xFE => {
                if i + 4 > body.len() {
                    return Err(WebError::BadRequest("QOI RGB op truncated.".to_owned()));
                }
                px[0] = body[i + 1];
                px[1] = body[i + 2];
                px[2] = body[i + 3];
                i += 4;
                if written >= total_pixels {
                    return Err(WebError::BadRequest(
                        "QOI tile decoded pixels exceed header dimensions.".to_owned(),
                    ));
                }
                index[qoi_index_hash(px)] = px;
                out.extend_from_slice(&px);
                written += 1;
            }
            0xFF => {
                if i + 5 > body.len() {
                    return Err(WebError::BadRequest("QOI RGBA op truncated.".to_owned()));
                }
                px = [body[i + 1], body[i + 2], body[i + 3], body[i + 4]];
                i += 5;
                if written >= total_pixels {
                    return Err(WebError::BadRequest(
                        "QOI tile decoded pixels exceed header dimensions.".to_owned(),
                    ));
                }
                index[qoi_index_hash(px)] = px;
                out.extend_from_slice(&px);
                written += 1;
            }
            0xC0..=0xFD => {
                let run = usize::from((op & 0x3F) + 1);
                i += 1;
                let next_written = written.checked_add(run).ok_or_else(|| {
                    WebError::BadRequest("QOI RUN pixel count overflow.".to_owned())
                })?;
                if next_written > total_pixels {
                    return Err(WebError::BadRequest(
                        "QOI tile RUN exceeds header dimensions.".to_owned(),
                    ));
                }
                for _ in 0..run {
                    out.extend_from_slice(&px);
                }
                written = next_written;
            }
            0x80..=0xBF => {
                if i + 2 > body.len() {
                    return Err(WebError::BadRequest("QOI LUMA op truncated.".to_owned()));
                }
                let b2 = body[i + 1];
                i += 2;
                let vg = i32::from(op & 0x3F) - 32;
                let dr = vg + (i32::from((b2 >> 4) & 0x0F) - 8);
                let db = vg + (i32::from(b2 & 0x0F) - 8);
                px[0] = px[0].wrapping_add(dr as u8);
                px[1] = px[1].wrapping_add(vg as u8);
                px[2] = px[2].wrapping_add(db as u8);
                if written >= total_pixels {
                    return Err(WebError::BadRequest(
                        "QOI tile decoded pixels exceed header dimensions.".to_owned(),
                    ));
                }
                index[qoi_index_hash(px)] = px;
                out.extend_from_slice(&px);
                written += 1;
            }
            0x40..=0x7F => {
                i += 1;
                let dr = i32::from((op >> 4) & 0x03) - 2;
                let dg = i32::from((op >> 2) & 0x03) - 2;
                let db = i32::from(op & 0x03) - 2;
                px[0] = px[0].wrapping_add(dr as u8);
                px[1] = px[1].wrapping_add(dg as u8);
                px[2] = px[2].wrapping_add(db as u8);
                if written >= total_pixels {
                    return Err(WebError::BadRequest(
                        "QOI tile decoded pixels exceed header dimensions.".to_owned(),
                    ));
                }
                index[qoi_index_hash(px)] = px;
                out.extend_from_slice(&px);
                written += 1;
            }
            0x00..=0x3F => {
                i += 1;
                px = index[usize::from(op)];
                if written >= total_pixels {
                    return Err(WebError::BadRequest(
                        "QOI tile decoded pixels exceed header dimensions.".to_owned(),
                    ));
                }
                index[qoi_index_hash(px)] = px;
                out.extend_from_slice(&px);
                written += 1;
            }
        }
    }

    if written != total_pixels {
        out.fill(0);
        return Err(WebError::BadRequest(
            "QOI tile decoded pixel count does not match header dimensions.".to_owned(),
        ));
    }
    Ok((width, height, out))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes tightly packed RGBA8 pixels as a lossless stored-block PNG in pure Rust.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, WebError> {
    if width == 0
        || height == 0
        || width > MAX_VIEWPORT_FRAME_WIDTH
        || height > MAX_VIEWPORT_FRAME_HEIGHT
    {
        return Err(WebError::BadRequest(
            "PNG dimensions out of bounds.".to_owned(),
        ));
    }
    let w = usize::try_from(width)
        .map_err(|_| WebError::BadRequest("PNG width overflow.".to_owned()))?;
    let h = usize::try_from(height)
        .map_err(|_| WebError::BadRequest("PNG height overflow.".to_owned()))?;
    let row_bytes = w
        .checked_mul(4)
        .ok_or_else(|| WebError::BadRequest("PNG row stride overflow.".to_owned()))?;
    let expected = row_bytes
        .checked_mul(h)
        .ok_or_else(|| WebError::BadRequest("PNG pixel size overflow.".to_owned()))?;
    if rgba.len() != expected {
        return Err(WebError::BadRequest(
            "PNG RGBA buffer length does not match dimensions.".to_owned(),
        ));
    }

    let raw_len = h
        .checked_mul(row_bytes + 1)
        .ok_or_else(|| WebError::BadRequest("PNG scanline size overflow.".to_owned()))?;
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0); // filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    let block_count = raw.len().div_ceil(MAX_ZLIB_STORED_BLOCK);
    let mut zlib = Vec::with_capacity(2 + raw.len() + block_count * 5 + 4);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut offset = 0usize;
    while offset < raw.len() {
        let end = (offset + MAX_ZLIB_STORED_BLOCK).min(raw.len());
        let is_final = u8::from(end == raw.len());
        let len = (end - offset) as u16;
        let nlen = !len;
        zlib.push(is_final);
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&nlen.to_le_bytes());
        zlib.extend_from_slice(&raw[offset..end]);
        offset = end;
    }
    let checksum = adler32(&raw);
    zlib.extend_from_slice(&checksum.to_be_bytes());
    raw.fill(0);

    let mut png = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    png.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    ihdr[10] = 0; // compression deflate
    ihdr[11] = 0; // filter adaptive
    ihdr[12] = 0; // interlace none
    push_png_chunk(&mut png, *b"IHDR", &ihdr);
    push_png_chunk(&mut png, *b"IDAT", &zlib);
    push_png_chunk(&mut png, *b"IEND", &[]);
    zlib.fill(0);
    if png.len() > MAX_VIEWPORT_PNG_BYTES {
        png.fill(0);
        return Err(WebError::BadRequest(
            "Encoded PNG frame exceeds 2 MiB cap.".to_owned(),
        ));
    }
    Ok(png)
}

fn validate_png_header(png: &[u8]) -> Result<(), WebError> {
    if png.len() < 45 || png.len() > MAX_VIEWPORT_PNG_BYTES || !png.starts_with(&PNG_SIGNATURE) {
        return Err(WebError::BadRequest(
            "Viewport PNG frame is invalid or exceeds 2 MiB.".to_owned(),
        ));
    }
    let ihdr_len = u32::from_be_bytes([png[8], png[9], png[10], png[11]]);
    if ihdr_len != 13 || &png[12..16] != b"IHDR" {
        return Err(WebError::BadRequest(
            "Viewport PNG IHDR chunk is invalid.".to_owned(),
        ));
    }
    let width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let height = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    if width == 0
        || height == 0
        || width > MAX_VIEWPORT_FRAME_WIDTH
        || height > MAX_VIEWPORT_FRAME_HEIGHT
    {
        return Err(WebError::BadRequest(
            "Viewport PNG dimensions out of bounds.".to_owned(),
        ));
    }
    let ihdr_crc = u32::from_be_bytes([png[29], png[30], png[31], png[32]]);
    if crc32_ieee(&png[12..29]) != ihdr_crc {
        return Err(WebError::BadRequest(
            "Viewport PNG IHDR CRC mismatch.".to_owned(),
        ));
    }
    if !png.ends_with(&PNG_IEND_CHUNK) {
        return Err(WebError::BadRequest(
            "Viewport PNG missing valid IEND trailer.".to_owned(),
        ));
    }
    let mut pos = PNG_SIGNATURE.len();
    let mut saw_idat = false;
    while pos < png.len() {
        let len_end = pos
            .checked_add(4)
            .filter(|&e| e <= png.len())
            .ok_or_else(|| {
                WebError::BadRequest("Viewport PNG chunk header truncated.".to_owned())
            })?;
        let chunk_len = usize::try_from(u32::from_be_bytes([
            png[pos],
            png[pos + 1],
            png[pos + 2],
            png[pos + 3],
        ]))
        .map_err(|_| WebError::BadRequest("Viewport PNG chunk length overflow.".to_owned()))?;
        let type_end = len_end
            .checked_add(4)
            .filter(|&e| e <= png.len())
            .ok_or_else(|| WebError::BadRequest("Viewport PNG chunk type truncated.".to_owned()))?;
        let data_end = type_end
            .checked_add(chunk_len)
            .filter(|&e| e <= png.len())
            .ok_or_else(|| WebError::BadRequest("Viewport PNG chunk data truncated.".to_owned()))?;
        let chunk_end = data_end
            .checked_add(4)
            .filter(|&e| e <= png.len())
            .ok_or_else(|| WebError::BadRequest("Viewport PNG chunk CRC truncated.".to_owned()))?;
        let chunk_type = &png[len_end..type_end];
        if chunk_type == b"IDAT" {
            saw_idat = true;
        } else if chunk_type == b"IEND" {
            if chunk_len != 0 || chunk_end != png.len() {
                return Err(WebError::BadRequest(
                    "Viewport PNG contains misplaced IEND or trailing bytes.".to_owned(),
                ));
            }
            pos = chunk_end;
            break;
        }
        pos = chunk_end;
    }
    if pos != png.len() || !saw_idat {
        return Err(WebError::BadRequest(
            "Viewport PNG missing IDAT chunk or contains trailing data.".to_owned(),
        ));
    }
    Ok(())
}

/// Composites validated Tier B QOI dirty tiles into a PNG, or validates and returns Tier A PNG bytes.
pub fn render_viewport_frame_png(
    resp: &ViewportFramePullResp,
) -> Result<Option<Vec<u8>>, WebError> {
    if !resp.tiles.is_empty() {
        if resp.session.width == 0
            || resp.session.height == 0
            || resp.session.width > MAX_VIEWPORT_FRAME_WIDTH
            || resp.session.height > MAX_VIEWPORT_FRAME_HEIGHT
        {
            return Err(WebError::BadRequest(
                "Viewport session dimensions out of bounds.".to_owned(),
            ));
        }
        if resp.tiles.len() > MAX_VIEWPORT_FRAME_TILES {
            return Err(WebError::BadRequest(
                "Viewport frame exceeds 64 dirty tiles.".to_owned(),
            ));
        }
        let mut min_x = u32::MAX;
        let mut min_y = u32::MAX;
        let mut max_x = 0u32;
        let mut max_y = 0u32;
        for tile in &resp.tiles {
            if tile.width == 0 || tile.height == 0 {
                return Err(WebError::BadRequest(
                    "Viewport dirty tile dimensions must be positive.".to_owned(),
                ));
            }
            let tx = u32::from(tile.x);
            let ty = u32::from(tile.y);
            let ex = tx.checked_add(u32::from(tile.width)).ok_or_else(|| {
                WebError::BadRequest("Viewport dirty tile x overflow.".to_owned())
            })?;
            let ey = ty.checked_add(u32::from(tile.height)).ok_or_else(|| {
                WebError::BadRequest("Viewport dirty tile y overflow.".to_owned())
            })?;
            if ex > resp.session.width || ey > resp.session.height {
                return Err(WebError::BadRequest(
                    "Viewport dirty tile exceeds session bounds.".to_owned(),
                ));
            }
            min_x = min_x.min(tx);
            min_y = min_y.min(ty);
            max_x = max_x.max(ex);
            max_y = max_y.max(ey);
        }
        let canvas_w = max_x
            .checked_sub(min_x)
            .ok_or_else(|| WebError::BadRequest("Invalid canvas width.".to_owned()))?;
        let canvas_h = max_y
            .checked_sub(min_y)
            .ok_or_else(|| WebError::BadRequest("Invalid canvas height.".to_owned()))?;
        if canvas_w == 0
            || canvas_h == 0
            || canvas_w > MAX_VIEWPORT_FRAME_WIDTH
            || canvas_h > MAX_VIEWPORT_FRAME_HEIGHT
        {
            return Err(WebError::BadRequest(
                "Composited viewport canvas dimensions out of bounds.".to_owned(),
            ));
        }
        let cw = usize::try_from(canvas_w)
            .map_err(|_| WebError::BadRequest("Canvas width overflow.".to_owned()))?;
        let ch = usize::try_from(canvas_h)
            .map_err(|_| WebError::BadRequest("Canvas height overflow.".to_owned()))?;
        let canvas_bytes = cw
            .checked_mul(ch)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| WebError::BadRequest("Canvas byte size overflow.".to_owned()))?;
        let mut canvas = Vec::with_capacity(canvas_bytes);
        for _ in 0..(cw * ch) {
            canvas.extend_from_slice(&SLATE_BG_RGBA);
        }
        for tile in &resp.tiles {
            let (tw, th, mut decoded) = decode_qoi_rgba(&tile.qoi_bytes)?;
            if tw != u32::from(tile.width) || th != u32::from(tile.height) {
                decoded.fill(0);
                canvas.fill(0);
                return Err(WebError::BadRequest(
                    "Decoded QOI tile dimensions do not match rect.".to_owned(),
                ));
            }
            let dst_x = usize::try_from(u32::from(tile.x) - min_x)
                .map_err(|_| WebError::BadRequest("Tile dst_x overflow.".to_owned()))?;
            let dst_y = usize::try_from(u32::from(tile.y) - min_y)
                .map_err(|_| WebError::BadRequest("Tile dst_y overflow.".to_owned()))?;
            let tile_w = usize::from(tile.width);
            let tile_h = usize::from(tile.height);
            for row in 0..tile_h {
                let src_start = row * tile_w * 4;
                let dst_start = ((dst_y + row) * cw + dst_x) * 4;
                canvas[dst_start..dst_start + tile_w * 4]
                    .copy_from_slice(&decoded[src_start..src_start + tile_w * 4]);
            }
            decoded.fill(0);
        }
        let png = encode_rgba_png(canvas_w, canvas_h, &canvas)?;
        canvas.fill(0);
        return Ok(Some(png));
    }

    if let Some(png) = &resp.png_bytes {
        validate_png_header(png)?;
        return Ok(Some(png.clone()));
    }

    Ok(None)
}

fn is_bidi_or_invisible(ch: char) -> bool {
    srx_proto::is_invisible_format(ch)
}

fn esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if (ch.is_control() && ch != '\n') || is_bidi_or_invisible(ch) {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Read-only view model rendered by [`render_browser_takeover_page`].
pub struct BrowserTakeoverViewModel<'a> {
    pub session: Option<&'a ViewportSessionDto>,
    pub dirty_rect_count: usize,
    pub byte_len: u64,
    pub has_frame: bool,
    pub frame_format: Option<&'a str>,
    pub status_message: Option<&'a str>,
    pub error_message: Option<&'a str>,
    pub daemon_connected: bool,
    pub session_token: Option<&'a str>,
}

fn state_label(state: &ViewportTakeoverStateDto) -> String {
    match state {
        ViewportTakeoverStateDto::AgentActive => "AgentActive".to_owned(),
        ViewportTakeoverStateDto::HumanTakeoverRequested {
            requested_ns,
            expires_ns,
        } => format!("HumanTakeoverRequested (req={requested_ns}, exp={expires_ns})"),
        ViewportTakeoverStateDto::HumanTakeoverActive => "HumanTakeoverActive".to_owned(),
        ViewportTakeoverStateDto::Closed => "Closed".to_owned(),
    }
}

/// Renders `GET /browser` and `POST /browser` as strict zero-JS HTML compatible with `DOCUMENT_CSP`.
pub fn render_browser_takeover_page(vm: &BrowserTakeoverViewModel<'_>) -> String {
    let token_input = vm
        .session_token
        .filter(|t| !t.is_empty())
        .map(|t| {
            format!(
                "<input type=\"hidden\" name=\"session_token\" value=\"{}\">",
                esc(t)
            )
        })
        .unwrap_or_default();
    let has_operator = !token_input.is_empty();

    let daemon_badge = if vm.daemon_connected {
        "<span class=\"badge badge-ok\">Daemon: connected</span>"
    } else {
        "<span class=\"badge badge-warn\">Daemon: disconnected</span>"
    };
    let auth_badge = if has_operator {
        "<span class=\"badge badge-ok\">Operator session active</span>"
    } else {
        "<span class=\"badge\">Read-only session</span>"
    };

    let mut body = String::new();
    body.push_str("<section class=\"card\">");
    body.push_str("<h1>Browser Takeover Supervision</h1>");
    body.push_str("<div class=\"vp-meta-row\">");
    body.push_str(daemon_badge);
    body.push_str(auth_badge);
    body.push_str("<span class=\"badge\">0 B JS</span>");
    body.push_str("<span class=\"badge\">form-action &#x27;self&#x27;</span>");
    body.push_str("<span class=\"badge\">Tier A Allowlist</span>");
    body.push_str("<span class=\"badge\">Tier B Fail-Closed</span>");
    body.push_str("<span class=\"badge\">TvKiosk Denied</span>");
    body.push_str("</div>");
    body.push_str(
        "<p class=\"muted\"><strong>Posture (ADR-0037):</strong> Zero-JS supervised browser viewport \
with strict CSP, Operator RBAC, and fail-closed egress controls.</p>",
    );
    if let Some(msg) = vm.status_message {
        body.push_str("<div class=\"alert alert-ok\" role=\"status\"><strong>Status:</strong> ");
        body.push_str(&esc(msg));
        body.push_str("</div>");
    }
    if let Some(err) = vm.error_message {
        body.push_str("<div class=\"alert alert-bad\" role=\"alert\"><strong>Error:</strong> ");
        body.push_str(&esc(err));
        body.push_str("</div>");
    }
    body.push_str("</section>");

    let active_sid = vm.session.map(|s| s.session_id.as_str()).unwrap_or("");
    let esc_sid = esc(active_sid);

    body.push_str("<section class=\"card card-spacer\">");
    if let Some(sess) = vm.session {
        body.push_str("<h2>Active Viewport Session</h2>");
        body.push_str(&format!(
            "<dl class=\"kv\">\
<dt>session_id</dt><dd>{}</dd>\
<dt>tier</dt><dd>{}</dd>\
<dt>origin</dt><dd>{}</dd>\
<dt>viewport</dt><dd>{}x{}</dd>\
<dt>frame_seq</dt><dd>{}</dd>\
<dt>dirty_rect_count</dt><dd>{}</dd>\
<dt>byte_len</dt><dd>{}</dd>\
<dt>state</dt><dd>{}</dd>\
</dl>",
            esc(&sess.session_id),
            esc(sess.tier.as_cedar_str()),
            esc(&sess.origin),
            sess.width,
            sess.height,
            sess.frame_seq,
            vm.dirty_rect_count,
            vm.byte_len,
            esc(&state_label(&sess.state)),
        ));
        if vm.has_frame {
            let fmt_label = esc(vm.frame_format.unwrap_or("PNG"));
            body.push_str(&format!(
                "<figure class=\"vp-frame\"><img src=\"/browser/frame?session={esc_sid}&amp;seq={}\" \
alt=\"Viewport frame for {esc_sid}\"><figcaption>Live {fmt_label} frame (seq {})</figcaption></figure>",
                sess.frame_seq, sess.frame_seq
            ));
        } else {
            body.push_str("<div class=\"alert\">No rendered frame available yet.</div>");
        }
    } else {
        body.push_str("<h2>Active Viewport Session</h2>");
        body.push_str("<p class=\"muted\">No active viewport session selected.</p>");
    }
    body.push_str("</section>");

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Open Viewport Session</h2>");
    body.push_str(&format!(
        "<form method=\"post\" action=\"/browser/open\">\
{token_input}\
<div class=\"row\">\
<div><label class=\"field-lbl\" for=\"vp-open-sid\">Session ID</label>\
<input id=\"vp-open-sid\" type=\"text\" name=\"session_id\" value=\"vp-1\" required></div>\
<div><label class=\"field-lbl\" for=\"vp-open-url\">URL</label>\
<input id=\"vp-open-url\" type=\"text\" name=\"url\" placeholder=\"https://portal.example.com\" required></div>\
<div><label class=\"field-lbl\" for=\"vp-open-w\">Width</label>\
<input id=\"vp-open-w\" type=\"text\" name=\"width\" value=\"1280\"></div>\
<div><label class=\"field-lbl\" for=\"vp-open-h\">Height</label>\
<input id=\"vp-open-h\" type=\"text\" name=\"height\" value=\"720\"></div>\
</div>\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Open</button></div>\
</form>"
    ));
    body.push_str("</section>");

    body.push_str("<section class=\"card card-spacer\">");
    body.push_str("<h2>Session Controls</h2>");
    body.push_str("<div class=\"vp-controls\">");
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/browser/pull\">\
<h3>Pull Frame</h3>\
{token_input}\
<label class=\"field-lbl\" for=\"vp-pull-sid\">Session ID</label>\
<input id=\"vp-pull-sid\" type=\"text\" name=\"session_id\" value=\"{esc_sid}\" placeholder=\"session_id\" required>\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Pull Frame</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/browser/takeover\">\
<h3>Request Takeover</h3>\
{token_input}\
<label class=\"field-lbl\" for=\"vp-req-sid\">Session ID</label>\
<input id=\"vp-req-sid\" type=\"text\" name=\"session_id\" value=\"{esc_sid}\" placeholder=\"session_id\" required>\
<input type=\"hidden\" name=\"accept\" value=\"false\">\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Request Takeover</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/browser/takeover\">\
<h3>Accept Takeover</h3>\
{token_input}\
<label class=\"field-lbl\" for=\"vp-acc-sid\">Session ID</label>\
<input id=\"vp-acc-sid\" type=\"text\" name=\"session_id\" value=\"{esc_sid}\" placeholder=\"session_id\" required>\
<input type=\"hidden\" name=\"accept\" value=\"true\">\
<div class=\"btn-row\"><button class=\"btn btn-primary\" type=\"submit\">Accept Takeover</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/browser/resume\">\
<h3>Resume Agent</h3>\
{token_input}\
<label class=\"field-lbl\" for=\"vp-res-sid\">Session ID</label>\
<input id=\"vp-res-sid\" type=\"text\" name=\"session_id\" value=\"{esc_sid}\" placeholder=\"session_id\" required>\
<div class=\"btn-row\"><button class=\"btn\" type=\"submit\">Resume Agent</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form\" method=\"post\" action=\"/browser/close\">\
<h3>Close Session</h3>\
{token_input}\
<label class=\"field-lbl\" for=\"vp-cls-sid\">Session ID</label>\
<input id=\"vp-cls-sid\" type=\"text\" name=\"session_id\" value=\"{esc_sid}\" placeholder=\"session_id\" required>\
<div class=\"btn-row\"><button class=\"btn btn-danger\" type=\"submit\">Close Session</button></div></form>"
    ));
    body.push_str(&format!(
        "<form class=\"vp-ctrl-form vp-ctrl-form--wide\" method=\"post\" action=\"/browser/input\">\
<h3>Send Input</h3>\
{token_input}\
<div class=\"vp-input-row\">\
<div><label class=\"field-lbl\" for=\"vp-inp-sid\">Session ID</label>\
<input id=\"vp-inp-sid\" type=\"text\" name=\"session_id\" value=\"{esc_sid}\" placeholder=\"session_id\" required></div>\
<div><label class=\"field-lbl\" for=\"vp-inp-kind\">Event Kind</label>\
<select id=\"vp-inp-kind\" name=\"kind\"><option value=\"click\">click</option><option value=\"move\">move</option>\
<option value=\"type\">type</option><option value=\"text\">text</option>\
<option value=\"key\">key</option><option value=\"scroll\">scroll</option>\
<option value=\"pinch\">pinch</option></select></div>\
<div><label class=\"field-lbl\" for=\"vp-inp-payload\">Payload JSON</label>\
<input id=\"vp-inp-payload\" type=\"text\" name=\"payload_json\" value=\"{{}}\" required></div>\
<button class=\"btn btn-primary\" type=\"submit\">Send Input</button>\
</div></form>"
    ));
    body.push_str("</div></section>");

    let supervision_nav = crate::ui::render_operator_supervision_nav(&token_input);

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Browser Takeover · Sharbh</title>\
<link rel=\"stylesheet\" href=\"/assets/app.css\">\
<link rel=\"stylesheet\" href=\"/assets/theme/sharbh/dark/std.css\">\
</head>\
<body>\
<header class=\"site-header\"><div class=\"header-inner\">\
<a class=\"brand\" href=\"/\"><span class=\"brand-mark\">SR</span>SHARBH WEB <span class=\"badge badge-ok\">ADR-0037</span></a>\
<nav class=\"nav-primary\" aria-label=\"Browser takeover navigation\">\
<a href=\"/\">Workspace</a>\
{supervision_nav}\
</nav>\
</div></header>\
<main class=\"wrap\">{body}</main>\
<footer class=\"footer\">Sharbh Web &middot; Apache-2.0 &middot; 0 Cookies &middot; 0 Web Storage &middot; 0 B JS</footer>\
</body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::ViewportTierDto;

    #[test]
    fn renders_zero_js_page_with_all_six_forms_and_escaping() {
        let sess = ViewportSessionDto {
            session_id: "vp-1".to_owned(),
            tier: ViewportTierDto::TierA,
            origin: "https://portal.example.com/<script>alert(1)</script>\u{202E}".to_owned(),
            width: 1280,
            height: 720,
            frame_seq: 4,
            state: ViewportTakeoverStateDto::HumanTakeoverActive,
        };
        let html = render_browser_takeover_page(&BrowserTakeoverViewModel {
            session: Some(&sess),
            dirty_rect_count: 1,
            byte_len: 68,
            has_frame: true,
            frame_format: Some("QOI -> PNG"),
            status_message: Some("ok <b>done</b>"),
            error_message: Some("err\u{202E}\"'"),
            daemon_connected: true,
            session_token: None,
        });
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        assert!(!html.contains('\u{202E}'));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("HumanTakeoverActive"));
        assert!(html.contains("TierA"));
        assert!(html.contains("href=\"/spaces\""));
        assert!(html.contains("href=\"/assets/app.css\""));
        assert!(html.contains("href=\"/assets/theme/sharbh/dark/std.css\""));
        assert!(html.contains("value=\"text\""));
        assert!(html.contains("value=\"move\""));
        assert!(html.contains("<img src=\"/browser/frame?session=vp-1&amp;seq=4\""));
        assert!(html.contains("Live QOI -&gt; PNG frame (seq 4)"));
        assert!(!html.contains("name=\"session_token\""));
        for action in [
            "action=\"/browser/open\"",
            "action=\"/browser/pull\"",
            "action=\"/browser/takeover\"",
            "action=\"/browser/input\"",
            "action=\"/browser/resume\"",
            "action=\"/browser/close\"",
        ] {
            assert!(html.contains(action), "missing form action {action}");
        }

        let no_frame = render_browser_takeover_page(&BrowserTakeoverViewModel {
            session: Some(&sess),
            dirty_rect_count: 0,
            byte_len: 0,
            has_frame: false,
            frame_format: None,
            status_message: None,
            error_message: None,
            daemon_connected: true,
            session_token: None,
        });
        assert!(!no_frame.contains("<img"));
        assert!(no_frame.contains("No rendered frame available yet."));
    }

    #[test]
    fn renders_session_token_in_all_action_forms_when_operator_active() {
        let html = render_browser_takeover_page(&BrowserTakeoverViewModel {
            session: None,
            dirty_rect_count: 0,
            byte_len: 0,
            has_frame: false,
            frame_format: None,
            status_message: None,
            error_message: None,
            daemon_connected: false,
            session_token: Some("tok-\"op\"&1"),
        });
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        assert!(html.contains("href=\"/assets/app.css\""));
        assert!(html.contains("Operator session active"));
        let needle =
            "<input type=\"hidden\" name=\"session_token\" value=\"tok-&quot;op&quot;&amp;1\">";
        // 7 action forms (/browser/open, /browser/pull, 2x /browser/takeover, /browser/resume, /browser/close, /browser/input) + 10 nav forms
        assert_eq!(html.matches(needle).count(), 17);
        for action in [
            "action=\"/roam\"",
            "action=\"/review\"",
            "action=\"/contracts\"",
            "action=\"/repro\"",
            "action=\"/twin\"",
            "action=\"/speculate\"",
            "action=\"/checkers\"",
        ] {
            assert!(html.contains(action), "missing {action}");
        }
    }

    fn test_qoi_with_all_ops() -> (Vec<u8>, Vec<[u8; 4]>) {
        // 4x2 = 8 pixels exercising RGBA, RGB, DIFF, LUMA, RUN, and INDEX ops.
        let mut qoi = Vec::new();
        qoi.extend_from_slice(b"qoif");
        qoi.extend_from_slice(&4u32.to_be_bytes());
        qoi.extend_from_slice(&2u32.to_be_bytes());
        qoi.push(4);
        qoi.push(0);

        let mut expected = Vec::new();
        // p0: RGBA (10, 20, 30, 255)
        let p0 = [10u8, 20, 30, 255];
        qoi.extend_from_slice(&[0xFF, p0[0], p0[1], p0[2], p0[3]]);
        expected.push(p0);
        // p1: DIFF (+1, 0, -1) -> (11, 20, 29, 255)
        let p1 = [11u8, 20, 29, 255];
        qoi.push(0x40 | (3 << 4) | (2 << 2) | 1);
        expected.push(p1);
        // p2: LUMA vg=+2, dr=+1 (vg-1), db=+3 (vg+1) -> (12, 22, 32, 255)
        let p2 = [12u8, 22, 32, 255];
        qoi.extend_from_slice(&[0x80 | 34, (7 << 4) | 9]);
        expected.push(p2);
        // p3, p4: RUN of 2 pixels equal to p2
        qoi.push(0xC0 | 1);
        expected.push(p2);
        expected.push(p2);
        // p5: RGB (200, 100, 50, 255)
        let p5 = [200u8, 100, 50, 255];
        qoi.extend_from_slice(&[0xFE, p5[0], p5[1], p5[2]]);
        expected.push(p5);
        // p6: INDEX pointing to p0
        let idx_p0 = qoi_index_hash(p0) as u8;
        qoi.push(idx_p0);
        expected.push(p0);
        // p7: RUN of 1 pixel equal to p0
        qoi.push(0xC0);
        expected.push(p0);

        qoi.extend_from_slice(&QOI_END_MARKER);
        (qoi, expected)
    }

    fn verify_stored_png_chunks(png: &[u8], expected_w: u32, expected_h: u32) -> Vec<u8> {
        assert!(png.starts_with(&PNG_SIGNATURE));
        let mut pos = 8usize;
        let mut saw_ihdr = false;
        let mut saw_iend = false;
        let mut idat = Vec::new();
        while pos < png.len() {
            let len =
                u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let ty = [png[pos + 4], png[pos + 5], png[pos + 6], png[pos + 7]];
            let data = &png[pos + 8..pos + 8 + len];
            let stored_crc = u32::from_be_bytes([
                png[pos + 8 + len],
                png[pos + 8 + len + 1],
                png[pos + 8 + len + 2],
                png[pos + 8 + len + 3],
            ]);
            assert_eq!(crc32_ieee(&png[pos + 4..pos + 8 + len]), stored_crc);
            match &ty {
                b"IHDR" => {
                    assert_eq!(len, 13);
                    assert_eq!(
                        u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
                        expected_w
                    );
                    assert_eq!(
                        u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
                        expected_h
                    );
                    assert_eq!(data[8], 8);
                    assert_eq!(data[9], 6);
                    saw_ihdr = true;
                }
                b"IDAT" => idat.extend_from_slice(data),
                b"IEND" => saw_iend = true,
                _ => {}
            }
            pos += 12 + len;
        }
        assert!(saw_ihdr && saw_iend);
        assert_eq!(&idat[0..2], &[0x78, 0x01]);
        let stored_len = u16::from_le_bytes([idat[3], idat[4]]) as usize;
        let stored_nlen = u16::from_le_bytes([idat[5], idat[6]]);
        assert_eq!(stored_nlen, !(stored_len as u16));
        let raw = idat[7..7 + stored_len].to_vec();
        let stored_adler = u32::from_be_bytes([
            idat[7 + stored_len],
            idat[7 + stored_len + 1],
            idat[7 + stored_len + 2],
            idat[7 + stored_len + 3],
        ]);
        assert_eq!(adler32(&raw), stored_adler);
        raw
    }

    #[test]
    fn decodes_all_qoi_ops_and_roundtrips_stored_png() {
        let (qoi, expected) = test_qoi_with_all_ops();
        let (w, h, rgba) = match decode_qoi_rgba(&qoi) {
            Ok(v) => v,
            Err(e) => panic!("decode_qoi_rgba failed: {e}"),
        };
        assert_eq!((w, h), (4, 2));
        for (idx, px) in expected.iter().enumerate() {
            assert_eq!(&rgba[idx * 4..idx * 4 + 4], px);
        }
        let png = match encode_rgba_png(w, h, &rgba) {
            Ok(v) => v,
            Err(e) => panic!("encode_rgba_png failed: {e}"),
        };
        let raw = verify_stored_png_chunks(&png, 4, 2);
        let row_stride = 1 + 4 * 4;
        assert_eq!(raw.len(), 2 * row_stride);
        assert_eq!(raw[0], 0);
        assert_eq!(raw[row_stride], 0);
        assert_eq!(&raw[1..17], &rgba[0..16]);
        assert_eq!(&raw[row_stride + 1..row_stride + 17], &rgba[16..32]);
    }

    #[test]
    fn composites_multiple_tiles_and_fails_closed_on_malformed_inputs() {
        let make_solid_qoi = |w: u16, h: u16, rgba: [u8; 4]| {
            let mut q = Vec::new();
            q.extend_from_slice(b"qoif");
            q.extend_from_slice(&u32::from(w).to_be_bytes());
            q.extend_from_slice(&u32::from(h).to_be_bytes());
            q.push(4);
            q.push(0);
            q.extend_from_slice(&[0xFF, rgba[0], rgba[1], rgba[2], rgba[3]]);
            let rem = usize::from(w) * usize::from(h) - 1;
            if rem > 0 {
                q.push(0xC0 | ((rem - 1) as u8));
            }
            q.extend_from_slice(&QOI_END_MARKER);
            q
        };
        let sess = ViewportSessionDto {
            session_id: "tb-1".to_owned(),
            tier: ViewportTierDto::TierB,
            origin: "https://untrusted.example.invalid".to_owned(),
            width: 1280,
            height: 720,
            frame_seq: 1,
            state: ViewportTakeoverStateDto::AgentActive,
        };
        let red = [255u8, 0, 0, 255];
        let blue = [0u8, 0, 255, 255];
        let resp = ViewportFramePullResp {
            session: sess.clone(),
            dirty_rect_count: 2,
            byte_len: 56,
            tiles: vec![
                srx_proto::ViewportDirtyTileDto {
                    x: 0,
                    y: 0,
                    width: 4,
                    height: 4,
                    qoi_bytes: make_solid_qoi(4, 4, red),
                },
                srx_proto::ViewportDirtyTileDto {
                    x: 4,
                    y: 0,
                    width: 4,
                    height: 4,
                    qoi_bytes: make_solid_qoi(4, 4, blue),
                },
            ],
            png_bytes: None,
        };
        let png = match render_viewport_frame_png(&resp) {
            Ok(Some(v)) => v,
            other => panic!("expected composited PNG, got {other:?}"),
        };
        let raw = verify_stored_png_chunks(&png, 8, 4);
        assert_eq!(&raw[1..5], &red);
        assert_eq!(&raw[1 + 4 * 4..1 + 4 * 4 + 4], &blue);

        // Bad QOI magic fails closed.
        let mut bad_magic = make_solid_qoi(4, 4, red);
        bad_magic[0] = b'X';
        assert!(decode_qoi_rgba(&bad_magic).is_err());

        // Truncated op fails closed.
        let mut trunc = Vec::from(b"qoif".as_slice());
        trunc.extend_from_slice(&2u32.to_be_bytes());
        trunc.extend_from_slice(&2u32.to_be_bytes());
        trunc.extend_from_slice(&[4, 0, 0xFE, 1, 2]);
        trunc.extend_from_slice(&QOI_END_MARKER);
        assert!(decode_qoi_rgba(&trunc).is_err());

        // Out-of-bounds tile fails closed.
        let mut oob = resp.clone();
        oob.tiles[0].x = 1278;
        assert!(render_viewport_frame_png(&oob).is_err());

        // > 64 tiles fails closed.
        let mut too_many = resp;
        let sample = too_many.tiles[0].clone();
        too_many.tiles = vec![sample; MAX_VIEWPORT_FRAME_TILES + 1];
        assert!(render_viewport_frame_png(&too_many).is_err());

        // Invalid Tier A PNG signature fails closed.
        let bad_png_resp = ViewportFramePullResp {
            session: sess.clone(),
            dirty_rect_count: 1,
            byte_len: 40,
            tiles: Vec::new(),
            png_bytes: Some(vec![0u8; 40]),
        };
        assert!(render_viewport_frame_png(&bad_png_resp).is_err());

        // Valid encoded PNG passes Tier A validation.
        let valid_png = encode_rgba_png(4, 4, &[0xAAu8; 4 * 4 * 4])
            .unwrap_or_else(|e| panic!("encode valid png: {e}"));
        let ok_png_resp = ViewportFramePullResp {
            session: sess.clone(),
            dirty_rect_count: 1,
            byte_len: valid_png.len() as u64,
            tiles: Vec::new(),
            png_bytes: Some(valid_png.clone()),
        };
        assert!(matches!(
            render_viewport_frame_png(&ok_png_resp),
            Ok(Some(_))
        ));

        // Oversized IHDR dimension bomb (65535x65535 with valid CRC + IDAT + IEND) fails closed.
        let mut bomb = Vec::from(PNG_SIGNATURE.as_slice());
        let mut bomb_ihdr = [0u8; 13];
        bomb_ihdr[0..4].copy_from_slice(&65_535u32.to_be_bytes());
        bomb_ihdr[4..8].copy_from_slice(&65_535u32.to_be_bytes());
        bomb_ihdr[8] = 8;
        bomb_ihdr[9] = 6;
        push_png_chunk(&mut bomb, *b"IHDR", &bomb_ihdr);
        push_png_chunk(
            &mut bomb,
            *b"IDAT",
            &[
                0x78, 0x01, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
            ],
        );
        bomb.extend_from_slice(&PNG_IEND_CHUNK);
        assert!(
            render_viewport_frame_png(&ViewportFramePullResp {
                session: sess.clone(),
                dirty_rect_count: 1,
                byte_len: bomb.len() as u64,
                tiles: Vec::new(),
                png_bytes: Some(bomb),
            })
            .is_err()
        );

        // Corrupted IHDR CRC fails closed.
        let mut bad_crc = valid_png.clone();
        bad_crc[30] ^= 0xFF;
        assert!(
            render_viewport_frame_png(&ViewportFramePullResp {
                session: sess.clone(),
                dirty_rect_count: 1,
                byte_len: bad_crc.len() as u64,
                tiles: Vec::new(),
                png_bytes: Some(bad_crc),
            })
            .is_err()
        );

        // Trailing polyglot bytes after IEND fail closed.
        let mut trailing = valid_png;
        trailing.extend_from_slice(b"<script>alert(1)</script>");
        assert!(
            render_viewport_frame_png(&ViewportFramePullResp {
                session: sess.clone(),
                dirty_rect_count: 1,
                byte_len: trailing.len() as u64,
                tiles: Vec::new(),
                png_bytes: Some(trailing),
            })
            .is_err()
        );

        // Missing IDAT chunk fails closed.
        let mut no_idat = Vec::from(PNG_SIGNATURE.as_slice());
        let mut ok_ihdr = [0u8; 13];
        ok_ihdr[0..4].copy_from_slice(&4u32.to_be_bytes());
        ok_ihdr[4..8].copy_from_slice(&4u32.to_be_bytes());
        ok_ihdr[8] = 8;
        ok_ihdr[9] = 6;
        push_png_chunk(&mut no_idat, *b"IHDR", &ok_ihdr);
        no_idat.extend_from_slice(&PNG_IEND_CHUNK);
        assert!(
            render_viewport_frame_png(&ViewportFramePullResp {
                session: sess,
                dirty_rect_count: 1,
                byte_len: no_idat.len() as u64,
                tiles: Vec::new(),
                png_bytes: Some(no_idat),
            })
            .is_err()
        );
    }

    #[test]
    fn adr0034_viewport_esc_strips_fillers_and_tag_chars() {
        assert_eq!(
            esc("a\u{180E}\u{2028}\u{3164}\u{FFA0}\u{FFF9}\u{E0061}\nb"),
            "a\nb"
        );
    }
}
