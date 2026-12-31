//! Pure-Rust canonical bencode and `BEP 52` / hybrid `.torrent` codec (`ADR-0016`).
//!
//! Enforces strict size (`16 MiB`), nesting depth (`32`), file count (`10_000`),
//! piece length (`16 KiB..=16 MiB` power of 2), piece count (`262_144`), `BEP 47`
//! symlink/exec attribute rejection, and 3-OS path aliasing checks.

use super::CollabError;
use sha2::{Digest, Sha256};
use srx_proto::{
    MAX_BLOB_FILE_COUNT, MAX_BLOB_PIECE_COUNT, MAX_BLOB_PIECE_LENGTH, MIN_BLOB_PIECE_LENGTH,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum permitted bencode metadata payload size (`16 MiB`).
pub const MAX_BENCODE_METADATA_BYTES: usize = 16 * 1024 * 1024;
/// Maximum permitted bencode container nesting depth (`32`).
pub const MAX_BENCODE_DEPTH: usize = 32;
/// Maximum permitted AST items decoded from one bencode payload (`65_536`).
pub const MAX_BENCODE_ITEMS: usize = 65_536;
/// Maximum directory depth allowed for any `BEP 52` torrent path (`32`).
pub const MAX_TORRENT_PATH_DEPTH: usize = 32;
/// Standard `BEP 52` Merkle block size (`16 KiB`).
pub const BEP52_BLOCK_BYTES: usize = 16 * 1024;
const MAX_REL_PATH_BYTES: usize = 4096;

/// Combines two 32-byte `BEP 52` Merkle tree nodes with `SHA-256(left || right)`.
pub fn bep52_sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Returns the `16 KiB` leaf count under one `BEP 52` piece-layer node of a `file_len` file.
///
/// A file of one piece or less has no piece layer, so its node covers
/// `next_power_of_two(blocks)` leaves. A larger file uses `piece_length / 16 KiB` leaves for
/// each piece, and zero leaves fill the short last piece to that width.
pub fn bep52_piece_leaves(file_len: u64, piece_length: u32) -> usize {
    let blocks = file_len
        .min(u64::from(piece_length))
        .div_ceil(BEP52_BLOCK_BYTES as u64);
    usize::try_from(blocks.max(1))
        .unwrap_or(1)
        .next_power_of_two()
}

/// Returns the `BEP 52` piece-layer padding hash for `piece_length`.
///
/// `BEP 52` sets the padding leaves to zero. So a padding node in the piece layer is the root
/// of a zero-leaf subtree: `pad(0) = [0; 32]` and `pad(k + 1) = SHA-256(pad(k) || pad(k))`.
/// The subtree width is [`bep52_piece_leaves`] for a full piece. That width is a power of two,
/// so the pad and the piece hashes agree also when `piece_length` is not a power of two.
pub fn bep52_piece_pad(piece_length: u32) -> [u8; 32] {
    let width = bep52_piece_leaves(u64::from(piece_length), piece_length);
    let mut pad = [0u8; 32];
    for _ in 0..width.trailing_zeros() {
        pad = bep52_sha256_pair(&pad, &pad);
    }
    pad
}

/// Computes the `BEP 52` piece-layer `SHA-256` Merkle hash over `16 KiB` blocks.
///
/// `piece_leaves` is the subtree width from [`bep52_piece_leaves`]. Zero leaves fill the
/// blocks after the end of `piece_bytes`.
pub fn compute_bep52_piece_hash(piece_bytes: &[u8], piece_leaves: usize) -> [u8; 32] {
    if piece_bytes.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = piece_bytes
        .chunks(BEP52_BLOCK_BYTES)
        .map(|chunk| Sha256::digest(chunk).into())
        .collect();
    let target_len = level.len().max(piece_leaves).next_power_of_two();
    level.resize(target_len, [0u8; 32]);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(bep52_sha256_pair(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// Reduces piece-layer `SHA-256` hashes into the full-file `BEP 52` Merkle root.
///
/// `piece_pad` from [`bep52_piece_pad`] fills the piece layer to a power of two.
pub fn compute_bep52_merkle_root_from_pieces(
    piece_hashes: &[[u8; 32]],
    piece_pad: &[u8; 32],
) -> [u8; 32] {
    if piece_hashes.is_empty() {
        return [0u8; 32];
    }
    if piece_hashes.len() == 1 {
        return piece_hashes[0];
    }
    let mut level = piece_hashes.to_vec();
    let target_len = level.len().next_power_of_two();
    level.resize(target_len, *piece_pad);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(bep52_sha256_pair(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// `(pieces_root, piece_hashes)` pair returned by [`compute_bep52_file_piece_hashes`].
pub type Bep52FilePieceHashes = (Option<[u8; 32]>, Vec<[u8; 32]>);

/// Computes `(pieces_root, piece_hashes)` for a file according to `BEP 52`.
///
/// Empty files return `(None, Vec::new())`.
pub fn compute_bep52_file_piece_hashes(
    file_bytes: &[u8],
    piece_length: u32,
) -> Result<Bep52FilePieceHashes, CollabError> {
    if !(MIN_BLOB_PIECE_LENGTH..=MAX_BLOB_PIECE_LENGTH).contains(&piece_length)
        || !piece_length.is_power_of_two()
    {
        return Err(CollabError::Transport(format!(
            "BEP 52 piece length {piece_length} outside 16 KiB..=16 MiB power of 2"
        )));
    }
    if file_bytes.is_empty() {
        return Ok((None, Vec::new()));
    }
    let piece_leaves = bep52_piece_leaves(file_bytes.len() as u64, piece_length);
    let pieces: Vec<[u8; 32]> = file_bytes
        .chunks(piece_length as usize)
        .map(|piece| compute_bep52_piece_hash(piece, piece_leaves))
        .collect();
    if pieces.len() > MAX_BLOB_PIECE_COUNT as usize {
        return Err(CollabError::Transport(format!(
            "BEP 52 file piece count {} exceeds {MAX_BLOB_PIECE_COUNT}",
            pieces.len()
        )));
    }
    let root = compute_bep52_merkle_root_from_pieces(&pieces, &bep52_piece_pad(piece_length));
    Ok((Some(root), pieces))
}

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Canonical bencode AST value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BencodeValue {
    Bytes(Vec<u8>),
    Int(i64),
    List(Vec<BencodeValue>),
    Dict(BTreeMap<Vec<u8>, BencodeValue>),
}

/// One validated file entry extracted from a `BEP 52` `file tree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bep52FileEntry {
    pub rel_path: String,
    pub byte_len: u64,
    pub pieces_root: Option<[u8; 32]>,
}

/// Parsed and validated `BEP 52` / hybrid `.torrent` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBep52Torrent {
    pub name: String,
    pub private: bool,
    pub piece_length: u32,
    pub total_bytes: u64,
    pub btmh_sha256: [u8; 32],
    pub btih_sha1: Option<[u8; 20]>,
    pub files: Vec<Bep52FileEntry>,
    pub piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
}

struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    items_seen: usize,
}

impl<'a> Decoder<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn take(&mut self) -> Result<u8, CollabError> {
        let b = self
            .peek()
            .ok_or_else(|| CollabError::Transport("unexpected EOF in bencode".to_owned()))?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<BencodeValue, CollabError> {
        if depth > MAX_BENCODE_DEPTH {
            return Err(CollabError::Transport(format!(
                "bencode nesting depth exceeds {MAX_BENCODE_DEPTH}"
            )));
        }
        self.items_seen = self.items_seen.saturating_add(1);
        if self.items_seen > MAX_BENCODE_ITEMS {
            return Err(CollabError::Transport(format!(
                "bencode item count exceeds {MAX_BENCODE_ITEMS}"
            )));
        }
        match self.peek() {
            Some(b'i') => self.parse_int().map(BencodeValue::Int),
            Some(b'l') => self.parse_list(depth + 1).map(BencodeValue::List),
            Some(b'd') => self.parse_dict(depth + 1).map(BencodeValue::Dict),
            Some(b'0'..=b'9') => self.parse_bytes().map(BencodeValue::Bytes),
            Some(other) => Err(CollabError::Transport(format!(
                "invalid bencode token byte 0x{other:02x}"
            ))),
            None => Err(CollabError::Transport("empty bencode value".to_owned())),
        }
    }

    fn parse_int(&mut self) -> Result<i64, CollabError> {
        let _ = self.take()?; // 'i'
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'e' {
                let raw = &self.bytes[start..self.pos];
                self.pos += 1;
                if raw.is_empty() {
                    return Err(CollabError::Transport("empty bencode integer".to_owned()));
                }
                let valid_digits = if raw[0] == b'-' {
                    raw.len() >= 2 && raw[1] != b'0' && raw[1..].iter().all(u8::is_ascii_digit)
                } else {
                    (raw.len() == 1 || raw[0] != b'0') && raw.iter().all(u8::is_ascii_digit)
                };
                if !valid_digits {
                    return Err(CollabError::Transport(
                        "non-canonical bencode integer".to_owned(),
                    ));
                }
                let s = std::str::from_utf8(raw)
                    .map_err(|_| CollabError::Transport("non-UTF-8 bencode integer".to_owned()))?;
                return s.parse::<i64>().map_err(|_| {
                    CollabError::Transport("bencode integer out of i64 range".to_owned())
                });
            }
            self.pos += 1;
        }
        Err(CollabError::Transport(
            "unterminated bencode integer".to_owned(),
        ))
    }

    fn parse_bytes(&mut self) -> Result<Vec<u8>, CollabError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b':' {
                let len_raw = &self.bytes[start..self.pos];
                self.pos += 1;
                if len_raw.is_empty() || (len_raw.len() > 1 && len_raw[0] == b'0') {
                    return Err(CollabError::Transport(
                        "non-canonical bencode string length".to_owned(),
                    ));
                }
                let len_s = std::str::from_utf8(len_raw).map_err(|_| {
                    CollabError::Transport("non-UTF-8 bencode string length".to_owned())
                })?;
                let len: usize = len_s.parse().map_err(|_| {
                    CollabError::Transport("invalid bencode string length".to_owned())
                })?;
                let end = self
                    .pos
                    .checked_add(len)
                    .ok_or_else(|| CollabError::Transport("bencode length overflow".to_owned()))?;
                if end > self.bytes.len() {
                    return Err(CollabError::Transport(
                        "truncated bencode byte string".to_owned(),
                    ));
                }
                let out = self.bytes[self.pos..end].to_vec();
                self.pos = end;
                return Ok(out);
            }
            if !b.is_ascii_digit() {
                return Err(CollabError::Transport(
                    "invalid bencode string length char".to_owned(),
                ));
            }
            self.pos += 1;
        }
        Err(CollabError::Transport(
            "unterminated bencode string length".to_owned(),
        ))
    }

    fn parse_list(&mut self, depth: usize) -> Result<Vec<BencodeValue>, CollabError> {
        let _ = self.take()?; // 'l'
        let mut out = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'e' {
                self.pos += 1;
                return Ok(out);
            }
            out.push(self.parse_value(depth)?);
        }
        Err(CollabError::Transport(
            "unterminated bencode list".to_owned(),
        ))
    }

    fn parse_dict(&mut self, depth: usize) -> Result<BTreeMap<Vec<u8>, BencodeValue>, CollabError> {
        let _ = self.take()?; // 'd'
        let mut out = BTreeMap::new();
        let mut prev_key: Option<Vec<u8>> = None;
        while let Some(b) = self.peek() {
            if b == b'e' {
                self.pos += 1;
                return Ok(out);
            }
            let key = self.parse_bytes()?;
            if let Some(prev) = &prev_key
                && key <= *prev
            {
                return Err(CollabError::Transport(
                    "bencode dictionary keys must be unique and strictly sorted".to_owned(),
                ));
            }
            prev_key = Some(key.clone());
            let val = self.parse_value(depth)?;
            out.insert(key, val);
        }
        Err(CollabError::Transport(
            "unterminated bencode dictionary".to_owned(),
        ))
    }
}

/// Decodes one canonical bencode value from the front of `input` and returns the value plus
/// bytes consumed, without rejecting trailing bytes (used by `BEP 9` `ut_metadata` frames).
pub fn decode_bencode_prefix(input: &[u8]) -> Result<(BencodeValue, usize), CollabError> {
    if input.len() > MAX_BENCODE_METADATA_BYTES {
        return Err(CollabError::PointerTooLarge {
            bytes: input.len(),
            max_bytes: MAX_BENCODE_METADATA_BYTES,
        });
    }
    let mut dec = Decoder {
        bytes: input,
        pos: 0,
        items_seen: 0,
    };
    let val = dec.parse_value(0)?;
    Ok((val, dec.pos))
}

/// Decodes one canonical bencode document with strict size, depth, and key-order limits.
pub fn decode_bencode(input: &[u8]) -> Result<BencodeValue, CollabError> {
    let (val, consumed) = decode_bencode_prefix(input)?;
    if consumed != input.len() {
        return Err(CollabError::Transport(
            "trailing bytes after bencode value".to_owned(),
        ));
    }
    Ok(val)
}

/// Encodes a [`BencodeValue`] in canonical byte order.
pub fn encode_bencode(val: &BencodeValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(val, &mut out);
    out
}

fn encode_into(val: &BencodeValue, out: &mut Vec<u8>) {
    match val {
        BencodeValue::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        BencodeValue::Int(i) => {
            out.push(b'i');
            out.extend_from_slice(i.to_string().as_bytes());
            out.push(b'e');
        }
        BencodeValue::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        BencodeValue::Dict(map) => {
            out.push(b'd');
            for (k, v) in map {
                out.extend_from_slice(k.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(k);
                encode_into(v, out);
            }
            out.push(b'e');
        }
    }
}

/// Validates a torrent relative file path across POSIX, APFS, and Windows NTFS rules.
pub fn validate_torrent_rel_path(rel_path: &str) -> Result<String, CollabError> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_REL_PATH_BYTES
        || rel_path.starts_with('/')
        || rel_path.contains(['\\', '\0', ':'])
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Transport(format!(
            "unsafe torrent relative path '{rel_path}'"
        )));
    }
    let mut normalized = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case(".git")
            || seg.ends_with('.')
            || seg.ends_with(' ')
        {
            return Err(CollabError::Transport(format!(
                "invalid torrent path segment '{seg}'"
            )));
        }
        let stem = seg.split('.').next().unwrap_or(seg).trim();
        if WINDOWS_RESERVED_NAMES.contains(&stem.to_ascii_lowercase().as_str()) {
            return Err(CollabError::Transport(format!(
                "Windows reserved torrent path segment '{seg}'"
            )));
        }
        normalized.push(seg);
    }
    if normalized.len() > MAX_TORRENT_PATH_DEPTH {
        return Err(CollabError::Transport(format!(
            "torrent path depth exceeds {MAX_TORRENT_PATH_DEPTH}"
        )));
    }
    Ok(normalized.join("/"))
}

fn validate_torrent_name(name: &str) -> Result<String, CollabError> {
    if name.contains('/') {
        return Err(CollabError::Transport(
            "BEP 52 info.name must be a single path segment".to_owned(),
        ));
    }
    validate_torrent_rel_path(name)
}

/// Checks file-list bounds, case-insensitive collisions (APFS/NTFS), and file/dir prefix clashes.
pub fn validate_file_list_collisions(files: &[Bep52FileEntry]) -> Result<(), CollabError> {
    if files.is_empty() || files.len() > MAX_BLOB_FILE_COUNT as usize {
        return Err(CollabError::Transport(format!(
            "torrent file count {} outside 1..={MAX_BLOB_FILE_COUNT}",
            files.len()
        )));
    }
    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
    for entry in files {
        let clean = validate_torrent_rel_path(&entry.rel_path)?;
        let folded = clean.to_ascii_lowercase();
        if !seen_files.insert(folded.clone()) || seen_dirs.contains(&folded) {
            return Err(CollabError::Transport(format!(
                "torrent path collision on '{clean}'"
            )));
        }
        let parts: Vec<&str> = folded.split('/').collect();
        for depth in 1..parts.len() {
            let dir = parts[..depth].join("/");
            if seen_files.contains(&dir) {
                return Err(CollabError::Transport(format!(
                    "torrent file/directory collision on '{dir}'"
                )));
            }
            seen_dirs.insert(dir);
        }
    }
    Ok(())
}

fn dict_get<'a>(dict: &'a BTreeMap<Vec<u8>, BencodeValue>, key: &[u8]) -> Option<&'a BencodeValue> {
    dict.get(key)
}

fn walk_file_tree(
    node: &BTreeMap<Vec<u8>, BencodeValue>,
    prefix: &[String],
    out: &mut Vec<Bep52FileEntry>,
) -> Result<(), CollabError> {
    for (k, v) in node {
        let name = std::str::from_utf8(k)
            .map_err(|_| CollabError::Transport("non-UTF-8 file tree key".to_owned()))?;
        if name.is_empty() || name.contains('/') {
            return Err(CollabError::Transport(
                "invalid file tree key segment".to_owned(),
            ));
        }
        let BencodeValue::Dict(child) = v else {
            return Err(CollabError::Transport(
                "file tree entry must be a bencode dict".to_owned(),
            ));
        };
        if let Some(leaf_val) = dict_get(child, b"") {
            let BencodeValue::Dict(meta) = leaf_val else {
                return Err(CollabError::Transport(
                    "file tree leaf metadata must be a dict".to_owned(),
                ));
            };
            if child.len() != 1 {
                return Err(CollabError::Transport(format!(
                    "hybrid leaf and directory dict rejected for '{name}'"
                )));
            }
            if dict_get(meta, b"symlink path").is_some() {
                return Err(CollabError::Transport(format!(
                    "BEP 47 symlink path rejected for '{name}'"
                )));
            }
            if let Some(attr_val) = dict_get(meta, b"attr") {
                let BencodeValue::Bytes(attr) = attr_val else {
                    return Err(CollabError::Transport(format!(
                        "BEP 47 attr must be byte string for '{name}'"
                    )));
                };
                if attr.iter().any(|&b| {
                    matches!(b, b'l' | b'x' | b'h') || !b.is_ascii() || b.is_ascii_control()
                }) {
                    return Err(CollabError::Transport(format!(
                        "BEP 47 symlink/exec/hidden attribute rejected for '{name}'"
                    )));
                }
            }
            let length_i = match dict_get(meta, b"length") {
                Some(BencodeValue::Int(n)) if *n >= 0 => *n as u64,
                _ => {
                    return Err(CollabError::Transport(format!(
                        "missing or negative length for '{name}'"
                    )));
                }
            };
            let pieces_root = match dict_get(meta, b"pieces root") {
                Some(BencodeValue::Bytes(b)) if b.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(b);
                    if arr == [0u8; 32] {
                        return Err(CollabError::Transport(
                            "BEP 52 pieces root must not be all zeros".to_owned(),
                        ));
                    }
                    Some(arr)
                }
                Some(_) => {
                    return Err(CollabError::Transport(
                        "BEP 52 pieces root must be 32 bytes".to_owned(),
                    ));
                }
                None => None,
            };
            if length_i > 0 && pieces_root.is_none() {
                return Err(CollabError::Transport(format!(
                    "non-empty BEP 52 file '{name}' missing pieces root"
                )));
            }
            if length_i == 0 && pieces_root.is_some() {
                return Err(CollabError::Transport(format!(
                    "empty BEP 52 file '{name}' must not carry pieces root"
                )));
            }
            let mut segs = prefix.to_vec();
            segs.push(name.to_owned());
            let rel_path = validate_torrent_rel_path(&segs.join("/"))?;
            if out.len() >= MAX_BLOB_FILE_COUNT as usize {
                return Err(CollabError::Transport(
                    "torrent file count exceeds maximum".to_owned(),
                ));
            }
            out.push(Bep52FileEntry {
                rel_path,
                byte_len: length_i,
                pieces_root,
            });
        } else {
            if child.is_empty() {
                return Err(CollabError::Transport(format!(
                    "empty directory node '{name}' rejected in file tree"
                )));
            }
            let mut segs = prefix.to_vec();
            segs.push(name.to_owned());
            walk_file_tree(child, &segs, out)?;
        }
    }
    Ok(())
}

fn parse_bep52_info_value(info_val: &BencodeValue) -> Result<ParsedBep52Torrent, CollabError> {
    let BencodeValue::Dict(info) = info_val else {
        return Err(CollabError::Transport(
            "torrent info must be a bencode dict".to_owned(),
        ));
    };
    let meta_version = match dict_get(info, b"meta version") {
        Some(BencodeValue::Int(v)) => *v,
        _ => {
            return Err(CollabError::Transport(
                "torrent missing BEP 52 meta version = 2".to_owned(),
            ));
        }
    };
    if meta_version != 2 {
        return Err(CollabError::Transport(format!(
            "unsupported BEP 52 meta version {meta_version}"
        )));
    }
    let name_bytes = match dict_get(info, b"name") {
        Some(BencodeValue::Bytes(b)) => b,
        _ => {
            return Err(CollabError::Transport(
                "torrent missing info.name".to_owned(),
            ));
        }
    };
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| CollabError::Transport("non-UTF-8 info.name".to_owned()))?
        .to_owned();
    let _ = validate_torrent_name(&name)?;
    let piece_length_i = match dict_get(info, b"piece length") {
        Some(BencodeValue::Int(v)) => u32::try_from(*v)
            .map_err(|_| CollabError::Transport("info.piece length out of u32 range".to_owned()))?,
        _ => {
            return Err(CollabError::Transport(
                "torrent missing valid info.piece length".to_owned(),
            ));
        }
    };
    if !(MIN_BLOB_PIECE_LENGTH..=MAX_BLOB_PIECE_LENGTH).contains(&piece_length_i)
        || !piece_length_i.is_power_of_two()
    {
        return Err(CollabError::Transport(format!(
            "BEP 52 piece length {piece_length_i} outside 16 KiB..=16 MiB power of 2"
        )));
    }
    let private = match dict_get(info, b"private") {
        None | Some(BencodeValue::Int(0)) => false,
        Some(BencodeValue::Int(1)) => true,
        Some(_) => {
            return Err(CollabError::Transport(
                "BEP 52 info.private must be 0 or 1".to_owned(),
            ));
        }
    };
    let Some(BencodeValue::Dict(file_tree)) = dict_get(info, b"file tree") else {
        return Err(CollabError::Transport(
            "torrent missing BEP 52 file tree".to_owned(),
        ));
    };
    let mut files = Vec::new();
    walk_file_tree(file_tree, &[], &mut files)?;
    validate_file_list_collisions(&files)?;

    let total_bytes: u64 = files
        .iter()
        .try_fold(0u64, |acc, f| acc.checked_add(f.byte_len))
        .ok_or_else(|| CollabError::Transport("torrent total_bytes overflow".to_owned()))?;
    let piece_count = total_bytes.div_ceil(u64::from(piece_length_i));
    if piece_count > u64::from(MAX_BLOB_PIECE_COUNT) {
        return Err(CollabError::Transport(format!(
            "torrent piece count {piece_count} exceeds {MAX_BLOB_PIECE_COUNT}"
        )));
    }

    let info_bytes = encode_bencode(info_val);
    let btmh_sha256: [u8; 32] = Sha256::digest(&info_bytes).into();
    let btih_sha1 = dict_get(info, b"pieces").map(|_| {
        // Presence of v1 `pieces` denotes hybrid v1+v2; deterministic placeholder rejected by
        // SHA-1 avoidance until optional Phase 5 `blob-bt` provides a v1 hash engine.
        [0u8; 20]
    });

    Ok(ParsedBep52Torrent {
        name,
        private,
        piece_length: piece_length_i,
        total_bytes,
        btmh_sha256,
        btih_sha1,
        files,
        piece_layers: BTreeMap::new(),
    })
}

/// Parses and validates a standalone canonical `BEP 52` `info` dictionary (used by `BEP 9`
/// `ut_metadata`).
pub fn parse_bep52_info_dict(raw_info: &[u8]) -> Result<ParsedBep52Torrent, CollabError> {
    let val = decode_bencode(raw_info)?;
    if encode_bencode(&val) != raw_info {
        return Err(CollabError::Transport(
            "BEP 52 info dict is not canonically bencoded".to_owned(),
        ));
    }
    parse_bep52_info_value(&val)
}

/// Extracts and validates the canonically encoded `info` dictionary bytes from a `.torrent` file.
pub fn extract_bep52_raw_info_dict(raw_torrent: &[u8]) -> Result<Vec<u8>, CollabError> {
    let BencodeValue::Dict(root) = decode_bencode(raw_torrent)? else {
        return Err(CollabError::Transport(
            "torrent root must be a bencode dict".to_owned(),
        ));
    };
    let Some(info_val) = dict_get(&root, b"info") else {
        return Err(CollabError::Transport(
            "torrent missing info dict".to_owned(),
        ));
    };
    let _ = parse_bep52_info_value(info_val)?;
    Ok(encode_bencode(info_val))
}

/// Parses and validates a `BEP 52` or hybrid v1+v2 `.torrent` document.
pub fn parse_bep52_torrent(raw: &[u8]) -> Result<ParsedBep52Torrent, CollabError> {
    let BencodeValue::Dict(root) = decode_bencode(raw)? else {
        return Err(CollabError::Transport(
            "torrent root must be a bencode dict".to_owned(),
        ));
    };
    let Some(info_val) = dict_get(&root, b"info") else {
        return Err(CollabError::Transport(
            "torrent missing info dict".to_owned(),
        ));
    };
    let mut parsed = parse_bep52_info_value(info_val)?;

    let expected_roots: BTreeSet<[u8; 32]> =
        parsed.files.iter().filter_map(|f| f.pieces_root).collect();
    let mut piece_layers = BTreeMap::new();
    let mut total_layer_hashes = 0usize;
    if let Some(layers_val) = dict_get(&root, b"piece layers") {
        let BencodeValue::Dict(layers) = layers_val else {
            return Err(CollabError::Transport(
                "piece layers must be a bencode dict".to_owned(),
            ));
        };
        for (k, v) in layers {
            if k.len() != 32 {
                return Err(CollabError::Transport(
                    "piece layers key must be 32 bytes".to_owned(),
                ));
            }
            let BencodeValue::Bytes(concat) = v else {
                return Err(CollabError::Transport(
                    "piece layers value must be byte string".to_owned(),
                ));
            };
            if concat.len() % 32 != 0 {
                return Err(CollabError::Transport(
                    "piece layers bytes must be multiple of 32".to_owned(),
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(k);
            if !expected_roots.contains(&key) {
                return Err(CollabError::Transport(
                    "piece layers key does not match any file pieces root".to_owned(),
                ));
            }
            let hashes = concat.as_chunks::<32>().0.to_vec();
            total_layer_hashes = total_layer_hashes.saturating_add(hashes.len());
            if total_layer_hashes > MAX_BLOB_PIECE_COUNT as usize {
                return Err(CollabError::Transport(format!(
                    "piece layers total hashes exceed {MAX_BLOB_PIECE_COUNT}"
                )));
            }
            piece_layers.insert(key, hashes);
        }
    }

    parsed.piece_layers = piece_layers;
    Ok(parsed)
}

fn build_bep52_root_dict(
    name: &str,
    private: bool,
    piece_length: u32,
    files: &[Bep52FileEntry],
    piece_layers: &BTreeMap<[u8; 32], Vec<[u8; 32]>>,
) -> Result<BTreeMap<Vec<u8>, BencodeValue>, CollabError> {
    let clean_name = validate_torrent_name(name)?;
    if !(MIN_BLOB_PIECE_LENGTH..=MAX_BLOB_PIECE_LENGTH).contains(&piece_length)
        || !piece_length.is_power_of_two()
    {
        return Err(CollabError::Transport(format!(
            "invalid BEP 52 piece length {piece_length}"
        )));
    }
    validate_file_list_collisions(files)?;

    let mut file_tree: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    for entry in files {
        let clean = validate_torrent_rel_path(&entry.rel_path)?;
        let segs: Vec<&str> = clean.split('/').collect();
        let mut cursor = &mut file_tree;
        for seg in &segs[..segs.len() - 1] {
            let slot = cursor
                .entry(seg.as_bytes().to_vec())
                .or_insert_with(|| BencodeValue::Dict(BTreeMap::new()));
            let BencodeValue::Dict(next) = slot else {
                return Err(CollabError::Transport(format!(
                    "torrent file/dir conflict on '{clean}'"
                )));
            };
            cursor = next;
        }
        let mut meta = BTreeMap::new();
        let len_i = i64::try_from(entry.byte_len)
            .map_err(|_| CollabError::Transport("file length exceeds i64".to_owned()))?;
        meta.insert(b"length".to_vec(), BencodeValue::Int(len_i));
        if let Some(root) = entry.pieces_root {
            meta.insert(b"pieces root".to_vec(), BencodeValue::Bytes(root.to_vec()));
        }
        let mut leaf = BTreeMap::new();
        leaf.insert(Vec::new(), BencodeValue::Dict(meta));
        let leaf_name = segs[segs.len() - 1].as_bytes().to_vec();
        cursor.insert(leaf_name, BencodeValue::Dict(leaf));
    }

    let mut info = BTreeMap::new();
    info.insert(b"file tree".to_vec(), BencodeValue::Dict(file_tree));
    info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(clean_name.into_bytes()),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    if private {
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
    }

    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    if !piece_layers.is_empty() {
        let mut layers = BTreeMap::new();
        for (k, hashes) in piece_layers {
            let mut concat = Vec::with_capacity(hashes.len() * 32);
            for h in hashes {
                concat.extend_from_slice(h);
            }
            layers.insert(k.to_vec(), BencodeValue::Bytes(concat));
        }
        root.insert(b"piece layers".to_vec(), BencodeValue::Dict(layers));
    }
    Ok(root)
}

/// Encodes a deterministic canonical `BEP 52` pure-v2 `.torrent` file.
pub fn encode_bep52_torrent_v2(
    name: &str,
    private: bool,
    piece_length: u32,
    files: &[Bep52FileEntry],
    piece_layers: &BTreeMap<[u8; 32], Vec<[u8; 32]>>,
) -> Result<Vec<u8>, CollabError> {
    let root = build_bep52_root_dict(name, private, piece_length, files, piece_layers)?;
    Ok(encode_bencode(&BencodeValue::Dict(root)))
}

/// Encodes a deterministic canonical `BEP 52` pure-v2 `.torrent` file with filtered `BEP 12`
/// (`announce` / `announce-list`) and `BEP 19` (`url-list`) advisory hints.
pub fn encode_bep52_torrent_v2_with_hints(
    name: &str,
    private: bool,
    piece_length: u32,
    files: &[Bep52FileEntry],
    piece_layers: &BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    hints: &Bep52TorrentHints,
) -> Result<Vec<u8>, CollabError> {
    let mut root = build_bep52_root_dict(name, private, piece_length, files, piece_layers)?;

    let mut trackers = Vec::new();
    for raw_t in &hints.trackers {
        if let Some(url) = accept_hint_url(raw_t.as_bytes(), false) {
            push_unique_capped(&mut trackers, url, MAX_TORRENT_TRACKER_HINTS);
        }
    }
    if let Some(first) = trackers.first() {
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(first.as_bytes().to_vec()),
        );
        if trackers.len() > 1 {
            let tiers = trackers
                .iter()
                .map(|t| BencodeValue::List(vec![BencodeValue::Bytes(t.as_bytes().to_vec())]))
                .collect();
            root.insert(b"announce-list".to_vec(), BencodeValue::List(tiers));
        }
    }

    let mut webseeds = Vec::new();
    for raw_ws in &hints.webseeds {
        if let Some(url) = accept_hint_url(raw_ws.as_bytes(), true) {
            push_unique_capped(&mut webseeds, url, MAX_TORRENT_WEBSEED_HINTS);
        }
    }
    if webseeds.len() == 1 {
        root.insert(
            b"url-list".to_vec(),
            BencodeValue::Bytes(webseeds[0].as_bytes().to_vec()),
        );
    } else if webseeds.len() > 1 {
        let items = webseeds
            .iter()
            .map(|w| BencodeValue::Bytes(w.as_bytes().to_vec()))
            .collect();
        root.insert(b"url-list".to_vec(), BencodeValue::List(items));
    }

    Ok(encode_bencode(&BencodeValue::Dict(root)))
}

/// Maximum number of `BEP 12` HTTP(S) tracker hints extracted from one `.torrent` file.
pub const MAX_TORRENT_TRACKER_HINTS: usize = 32;
/// Maximum number of `BEP 19` HTTPS WebSeed hints extracted from one `.torrent` file.
pub const MAX_TORRENT_WEBSEED_HINTS: usize = 16;
const MAX_TORRENT_HINT_URL_BYTES: usize = 2_048;

/// Advisory `BEP 12` (`announce` / `announce-list`) and `BEP 19` (`url-list`) hints extracted
/// from a `.torrent` file. Unsafe schemes (`udp://`, `file://`), credentials, fragments, and
/// non-ASCII/control characters are filtered out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bep52TorrentHints {
    pub trackers: Vec<String>,
    pub webseeds: Vec<String>,
}

fn accept_hint_url(bytes: &[u8], https_only: bool) -> Option<String> {
    if bytes.is_empty() || bytes.len() > MAX_TORRENT_HINT_URL_BYTES {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    if !s.is_ascii()
        || s.chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '#'))
    {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if !https_only {
        lower.strip_prefix("http://")?
    } else {
        return None;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(s.to_owned())
}

fn push_unique_capped(list: &mut Vec<String>, candidate: String, cap: usize) {
    if list.len() < cap && !list.contains(&candidate) {
        list.push(candidate);
    }
}

/// Extracts filtered, deduplicated `BEP 12` HTTP(S) tracker hints and `BEP 19` HTTPS WebSeed
/// hints from a bencoded `.torrent` document.
pub fn extract_bep52_torrent_hints(raw: &[u8]) -> Result<Bep52TorrentHints, CollabError> {
    let BencodeValue::Dict(root) = decode_bencode(raw)? else {
        return Err(CollabError::Transport(
            "torrent root must be a bencode dict".to_owned(),
        ));
    };
    let mut trackers = Vec::new();
    if let Some(BencodeValue::Bytes(ann)) = dict_get(&root, b"announce")
        && let Some(url) = accept_hint_url(ann, false)
    {
        push_unique_capped(&mut trackers, url, MAX_TORRENT_TRACKER_HINTS);
    }
    if let Some(BencodeValue::List(tiers)) = dict_get(&root, b"announce-list") {
        for tier in tiers {
            if trackers.len() >= MAX_TORRENT_TRACKER_HINTS {
                break;
            }
            if let BencodeValue::List(urls) = tier {
                for entry in urls {
                    if let BencodeValue::Bytes(raw_url) = entry
                        && let Some(url) = accept_hint_url(raw_url, false)
                    {
                        push_unique_capped(&mut trackers, url, MAX_TORRENT_TRACKER_HINTS);
                    }
                }
            }
        }
    }
    let mut webseeds = Vec::new();
    match dict_get(&root, b"url-list") {
        Some(BencodeValue::Bytes(single)) => {
            if let Some(url) = accept_hint_url(single, true) {
                push_unique_capped(&mut webseeds, url, MAX_TORRENT_WEBSEED_HINTS);
            }
        }
        Some(BencodeValue::List(items)) => {
            for item in items {
                if webseeds.len() >= MAX_TORRENT_WEBSEED_HINTS {
                    break;
                }
                if let BencodeValue::Bytes(raw_url) = item
                    && let Some(url) = accept_hint_url(raw_url, true)
                {
                    push_unique_capped(&mut webseeds, url, MAX_TORRENT_WEBSEED_HINTS);
                }
            }
        }
        _ => {}
    }
    Ok(Bep52TorrentHints { trackers, webseeds })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB16: usize = BEP52_BLOCK_BYTES;
    const Z: [u8; 32] = [0u8; 32];

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + 3) % 251) as u8).collect()
    }

    fn leaf(bytes: &[u8], block: usize) -> [u8; 32] {
        let start = block * KIB16;
        let end = (start + KIB16).min(bytes.len());
        Sha256::digest(&bytes[start..end]).into()
    }

    fn hashes(bytes: &[u8], piece_length: u32) -> ([u8; 32], Vec<[u8; 32]>) {
        match compute_bep52_file_piece_hashes(bytes, piece_length) {
            Ok((Some(root), pieces)) => (root, pieces),
            Ok((None, _)) => panic!("non-empty file returned no pieces_root"),
            Err(e) => panic!("compute_bep52_file_piece_hashes: {e}"),
        }
    }

    #[test]
    fn bep52_short_last_piece_pads_zero_leaves_to_piece_width() {
        // 32 KiB pieces, 48 KiB file: the last piece holds one block and one zero leaf.
        let bytes = payload(3 * KIB16);
        let (l0, l1, l2) = (leaf(&bytes, 0), leaf(&bytes, 1), leaf(&bytes, 2));
        let (root, pieces) = hashes(&bytes, 2 * KIB16 as u32);
        let p0 = bep52_sha256_pair(&l0, &l1);
        let p1 = bep52_sha256_pair(&l2, &Z);
        assert_eq!(pieces, vec![p0, p1], "piece[1] must be H(L2, Z), not L2");
        assert_eq!(root, bep52_sha256_pair(&p0, &p1));
    }

    #[test]
    fn bep52_piece_layer_pads_with_zero_subtree_roots() {
        // 3 full 32 KiB pieces: the 4th piece-layer node is H(Z, Z), not Z.
        let bytes = payload(6 * KIB16);
        let leaves: Vec<[u8; 32]> = (0..6).map(|b| leaf(&bytes, b)).collect();
        let p: Vec<[u8; 32]> = leaves
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| bep52_sha256_pair(&pair[0], &pair[1]))
            .collect();
        let (root, pieces) = hashes(&bytes, 2 * KIB16 as u32);
        assert_eq!(pieces, p);
        let pad = bep52_sha256_pair(&Z, &Z);
        let expected = bep52_sha256_pair(
            &bep52_sha256_pair(&p[0], &p[1]),
            &bep52_sha256_pair(&p[2], &pad),
        );
        assert_eq!(root, expected, "piece-layer pad must be H(Z, Z)");
    }

    #[test]
    fn bep52_single_piece_and_16k_piece_roots_keep_spec_shape() {
        // One block in a 32 KiB piece: no piece layer, the root is the block hash.
        let one = payload(KIB16);
        assert_eq!(
            hashes(&one, 2 * KIB16 as u32),
            (leaf(&one, 0), vec![leaf(&one, 0)])
        );

        // 48 KiB file in a 64 KiB piece: the root covers 4 leaves.
        let three = payload(3 * KIB16);
        let l: Vec<[u8; 32]> = (0..3).map(|b| leaf(&three, b)).collect();
        let root = bep52_sha256_pair(
            &bep52_sha256_pair(&l[0], &l[1]),
            &bep52_sha256_pair(&l[2], &Z),
        );
        assert_eq!(hashes(&three, 4 * KIB16 as u32), (root, vec![root]));

        // 16 KiB pieces: each piece is one leaf and the leaf pad is zero.
        let (root16, pieces16) = hashes(&three, KIB16 as u32);
        assert_eq!(pieces16, l);
        assert_eq!(root16, root);
    }

    #[test]
    fn bep52_piece_leaves_and_pad_follow_piece_width() {
        let k = KIB16 as u64;
        assert_eq!(bep52_piece_leaves(3 * k, 2 * KIB16 as u32), 2);
        assert_eq!(bep52_piece_leaves(k, 2 * KIB16 as u32), 1);
        assert_eq!(bep52_piece_leaves(3 * k, 4 * KIB16 as u32), 4);
        assert_eq!(bep52_piece_leaves(9 * k, 4 * KIB16 as u32), 4);
        let zz = bep52_sha256_pair(&Z, &Z);
        assert_eq!(bep52_piece_pad(KIB16 as u32), Z);
        assert_eq!(bep52_piece_pad(2 * KIB16 as u32), zz);
        assert_eq!(
            bep52_piece_pad(4 * KIB16 as u32),
            bep52_sha256_pair(&zz, &zz)
        );
    }
}
