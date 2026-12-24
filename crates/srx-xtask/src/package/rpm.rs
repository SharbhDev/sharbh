use super::deb::{
    read_regular_bytes_nofollow_capped, semver_to_rpm_version_release, write_atomic_nofollow,
};
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_RPM_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RPM_GZIP_STDOUT_BYTES: usize = 256 * 1024 * 1024;
const MAX_RPM_GZIP_STDERR_BYTES: usize = 64 * 1024;
const RPM_GZIP_TIMEOUT: Duration = Duration::from_secs(120);
const RPM_GZIP_POLL_INTERVAL: Duration = Duration::from_millis(10);

const RPM_LEAD_MAGIC: [u8; 4] = [0xED, 0xAB, 0xEE, 0xDB];
const RPM_HEADER_MAGIC: [u8; 8] = [0x8E, 0xAD, 0xE8, 0x01, 0x00, 0x00, 0x00, 0x00];

const RPM_TYPE_INT16: u32 = 3;
const RPM_TYPE_INT32: u32 = 4;
const RPM_TYPE_STRING: u32 = 6;
const RPM_TYPE_STRING_ARRAY: u32 = 8;
const RPM_TYPE_I18NSTRING: u32 = 9;

const RPMSIGTAG_SHA256: u32 = 273;
const RPMSIGTAG_SIZE: u32 = 1000;
const RPMSIGTAG_PAYLOADSIZE: u32 = 1007;

const RPMTAG_NAME: u32 = 1000;
const RPMTAG_VERSION: u32 = 1001;
const RPMTAG_RELEASE: u32 = 1002;
const RPMTAG_SUMMARY: u32 = 1004;
const RPMTAG_DESCRIPTION: u32 = 1005;
const RPMTAG_SIZE: u32 = 1009;
const RPMTAG_LICENSE: u32 = 1014;
const RPMTAG_GROUP: u32 = 1016;
const RPMTAG_URL: u32 = 1020;
const RPMTAG_OS: u32 = 1021;
const RPMTAG_ARCH: u32 = 1022;
const RPMTAG_FILESIZES: u32 = 1028;
const RPMTAG_FILEMODES: u32 = 1030;
const RPMTAG_FILEDIGESTS: u32 = 1035;
const RPMTAG_FILEFLAGS: u32 = 1037;
const RPMTAG_FILEUSERNAME: u32 = 1039;
const RPMTAG_FILEGROUPNAME: u32 = 1040;
const RPMTAG_DIRINDEXES: u32 = 1116;
const RPMTAG_BASENAMES: u32 = 1117;
const RPMTAG_DIRNAMES: u32 = 1118;
const RPMTAG_PAYLOADFORMAT: u32 = 1124;
const RPMTAG_PAYLOADCOMPRESSOR: u32 = 1125;
const RPMTAG_PAYLOADFLAGS: u32 = 1126;
const RPMTAG_FILEDIGESTALGO: u32 = 5011;

const PGPHASHALGO_SHA256: i32 = 8;
const MAX_RPM_DEPTH: usize = 32;

#[derive(Clone)]
struct Entry {
    rel_path: String,
    is_dir: bool,
    mode: u16,
    data: Vec<u8>,
}

enum HeaderVal {
    Int16Array(Vec<u16>),
    Int32(i32),
    Int32Array(Vec<i32>),
    String(String),
    StringArray(Vec<String>),
    I18nString(String),
}

struct HeaderBuilder {
    tags: BTreeMap<u32, HeaderVal>,
}

impl HeaderBuilder {
    fn new() -> Self {
        Self {
            tags: BTreeMap::new(),
        }
    }

    fn insert(&mut self, tag: u32, val: HeaderVal) {
        self.tags.insert(tag, val);
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        let mut index = Vec::with_capacity(self.tags.len() * 16);
        let mut store = Vec::new();

        for (&tag, val) in &self.tags {
            let (ty, count) = match val {
                HeaderVal::Int16Array(vals) => {
                    pad_to_align(&mut store, 2);
                    let offset = u32::try_from(store.len())
                        .map_err(|_| "RPM header store exceeds u32 limit.".to_owned())?;
                    for v in vals {
                        store.extend_from_slice(&v.to_be_bytes());
                    }
                    let count = u32::try_from(vals.len())
                        .map_err(|_| "RPM INT16 array exceeds u32 limit.".to_owned())?;
                    (RPM_TYPE_INT16, count).pipe_entry(&mut index, tag, offset)
                }
                HeaderVal::Int32(v) => {
                    pad_to_align(&mut store, 4);
                    let offset = u32::try_from(store.len())
                        .map_err(|_| "RPM header store exceeds u32 limit.".to_owned())?;
                    store.extend_from_slice(&v.to_be_bytes());
                    (RPM_TYPE_INT32, 1u32).pipe_entry(&mut index, tag, offset)
                }
                HeaderVal::Int32Array(vals) => {
                    pad_to_align(&mut store, 4);
                    let offset = u32::try_from(store.len())
                        .map_err(|_| "RPM header store exceeds u32 limit.".to_owned())?;
                    for v in vals {
                        store.extend_from_slice(&v.to_be_bytes());
                    }
                    let count = u32::try_from(vals.len())
                        .map_err(|_| "RPM INT32 array exceeds u32 limit.".to_owned())?;
                    (RPM_TYPE_INT32, count).pipe_entry(&mut index, tag, offset)
                }
                HeaderVal::String(s) => {
                    if s.as_bytes().contains(&0) {
                        return Err(format!("RPM string tag {tag} contains embedded NUL byte."));
                    }
                    let offset = u32::try_from(store.len())
                        .map_err(|_| "RPM header store exceeds u32 limit.".to_owned())?;
                    store.extend_from_slice(s.as_bytes());
                    store.push(0);
                    (RPM_TYPE_STRING, 1u32).pipe_entry(&mut index, tag, offset)
                }
                HeaderVal::StringArray(vals) => {
                    let offset = u32::try_from(store.len())
                        .map_err(|_| "RPM header store exceeds u32 limit.".to_owned())?;
                    for s in vals {
                        if s.as_bytes().contains(&0) {
                            return Err(format!(
                                "RPM string array tag {tag} contains embedded NUL byte."
                            ));
                        }
                        store.extend_from_slice(s.as_bytes());
                        store.push(0);
                    }
                    let count = u32::try_from(vals.len())
                        .map_err(|_| "RPM string array exceeds u32 limit.".to_owned())?;
                    (RPM_TYPE_STRING_ARRAY, count).pipe_entry(&mut index, tag, offset)
                }
                HeaderVal::I18nString(s) => {
                    if s.as_bytes().contains(&0) {
                        return Err(format!(
                            "RPM i18n string tag {tag} contains embedded NUL byte."
                        ));
                    }
                    let offset = u32::try_from(store.len())
                        .map_err(|_| "RPM header store exceeds u32 limit.".to_owned())?;
                    store.extend_from_slice(s.as_bytes());
                    store.push(0);
                    (RPM_TYPE_I18NSTRING, 1u32).pipe_entry(&mut index, tag, offset)
                }
            };
            let _ = (ty, count);
        }

        let tag_count = u32::try_from(self.tags.len())
            .map_err(|_| "RPM header tag count exceeds u32 limit.".to_owned())?;
        let store_len = u32::try_from(store.len())
            .map_err(|_| "RPM header store exceeds u32 limit.".to_owned())?;
        let mut out = Vec::with_capacity(16 + index.len() + store.len());
        out.extend_from_slice(&RPM_HEADER_MAGIC);
        out.extend_from_slice(&tag_count.to_be_bytes());
        out.extend_from_slice(&store_len.to_be_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(&store);
        Ok(out)
    }
}

trait EntryPush {
    fn pipe_entry(self, index: &mut Vec<u8>, tag: u32, offset: u32) -> (u32, u32);
}

impl EntryPush for (u32, u32) {
    fn pipe_entry(self, index: &mut Vec<u8>, tag: u32, offset: u32) -> (u32, u32) {
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&self.0.to_be_bytes());
        index.extend_from_slice(&offset.to_be_bytes());
        index.extend_from_slice(&self.1.to_be_bytes());
        self
    }
}

fn pad_to_align(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn collect_entries(
    root: &Path,
    current: &Path,
    depth: usize,
    remaining_bytes: &mut u64,
    out: &mut Vec<Entry>,
) -> Result<(), String> {
    if depth > MAX_RPM_DEPTH {
        return Err(format!(
            "RPM stage directory depth limit ({MAX_RPM_DEPTH}) exceeded at {}.",
            current.display()
        ));
    }
    let mut dir_items: Vec<_> = fs::read_dir(current)
        .map_err(|e| format!("Cannot read {}: {e}", current.display()))?
        .flatten()
        .collect();
    dir_items.sort_by_key(|e| e.file_name());

    for item in dir_items {
        let path = item.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| format!("Cannot strip prefix {}: {e}", path.display()))?;
        let mut parts = Vec::new();
        for comp in rel.components() {
            let s = comp.as_os_str().to_string_lossy();
            if s.as_bytes().contains(&0) || s == ".." {
                return Err(format!(
                    "RPM stage contains invalid path component in {}.",
                    rel.display()
                ));
            }
            parts.push(s.into_owned());
        }
        let rel_str = parts.join("/");
        if rel_str.is_empty() {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            out.push(Entry {
                rel_path: rel_str,
                is_dir: true,
                mode: 0o040755,
                data: Vec::new(),
            });
            collect_entries(root, &path, depth + 1, remaining_bytes, out)?;
        } else if meta.file_type().is_file() {
            let mode = if rel_str.starts_with("usr/bin/") {
                0o100755
            } else {
                0o100644
            };
            let data = read_regular_bytes_nofollow_capped(&path, *remaining_bytes)
                .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
            *remaining_bytes = remaining_bytes.saturating_sub(data.len() as u64);
            out.push(Entry {
                rel_path: rel_str,
                is_dir: false,
                mode,
                data,
            });
        }
    }
    Ok(())
}

fn write_cpio_entry(
    out: &mut Vec<u8>,
    ino: u32,
    mode: u32,
    nlink: u32,
    name: &str,
    data: &[u8],
) -> Result<(), String> {
    if name.as_bytes().contains(&0) {
        return Err("CPIO entry name contains embedded NUL byte.".to_owned());
    }
    let namesize = u32::try_from(name.len().saturating_add(1))
        .map_err(|_| "CPIO entry name exceeds u32 limit.".to_owned())?;
    let filesize = u32::try_from(data.len())
        .map_err(|_| format!("CPIO entry '{name}' exceeds u32 size limit."))?;
    let header = format!(
        "070701{ino:08X}{mode:08X}{uid:08X}{gid:08X}{nlink:08X}{mtime:08X}{filesize:08X}{devmaj:08X}{devmin:08X}{rdevmaj:08X}{rdevmin:08X}{namesize:08X}{check:08X}",
        uid = 0u32,
        gid = 0u32,
        mtime = 0u32,
        devmaj = 0u32,
        devmin = 0u32,
        rdevmaj = 0u32,
        rdevmin = 0u32,
        check = 0u32,
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    pad_to_align(out, 4);
    out.extend_from_slice(data);
    pad_to_align(out, 4);
    Ok(())
}

fn build_cpio_payload(entries: &[Entry]) -> Result<Vec<u8>, String> {
    let mut cpio = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let ino = u32::try_from(idx.saturating_add(1))
            .map_err(|_| "CPIO inode counter exceeds u32 limit.".to_owned())?;
        let name = format!("./{}", entry.rel_path);
        let nlink = if entry.is_dir { 2 } else { 1 };
        write_cpio_entry(
            &mut cpio,
            ino,
            u32::from(entry.mode),
            nlink,
            &name,
            &entry.data,
        )?;
    }
    write_cpio_entry(&mut cpio, 0, 0, 1, "TRAILER!!!", &[])?;
    Ok(cpio)
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new("gzip")
        .args(["-9", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start gzip: {e}"))?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Failed to open gzip stdin.".to_owned());
    };
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Failed to open gzip stdout.".to_owned());
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Failed to open gzip stderr.".to_owned());
    };

    let (write_res, status_res, stdout_res, stderr_res) = std::thread::scope(|s| {
        let stdout_handle =
            s.spawn(move || drain_bounded_stream(stdout_pipe, MAX_RPM_GZIP_STDOUT_BYTES));
        let stderr_handle =
            s.spawn(move || drain_bounded_stream(stderr_pipe, MAX_RPM_GZIP_STDERR_BYTES));
        let writer = s.spawn(move || {
            let res = stdin.write_all(data);
            drop(stdin);
            res
        });

        let deadline = Instant::now() + RPM_GZIP_TIMEOUT;
        let status_res = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(format!(
                            "gzip timed out after {}s while compressing RPM payload.",
                            RPM_GZIP_TIMEOUT.as_secs()
                        ));
                    }
                    std::thread::sleep(RPM_GZIP_POLL_INTERVAL);
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!("Failed waiting for gzip: {e}"));
                }
            }
        };

        let write_res = match writer.join() {
            Ok(res) => res.map_err(|e| format!("Failed to write gzip stdin: {e}")),
            Err(_) => Err("gzip writer thread panicked.".to_owned()),
        };
        let stdout_res = stdout_handle
            .join()
            .map_err(|_| "gzip stdout reader thread panicked.".to_owned());
        let stderr_res = stderr_handle
            .join()
            .map_err(|_| "gzip stderr reader thread panicked.".to_owned());
        (write_res, status_res, stdout_res, stderr_res)
    });

    let status = status_res?;
    let (stdout, stdout_truncated) = stdout_res?;
    let (stderr, _) = stderr_res?;
    if stdout_truncated {
        return Err(format!(
            "gzip output exceeded {MAX_RPM_GZIP_STDOUT_BYTES} B cap while compressing RPM payload."
        ));
    }
    if !status.success() {
        return Err(format!(
            "gzip exited with code {}: {}",
            status.code().unwrap_or(1),
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    write_res?;
    Ok(stdout)
}

fn encode_lead(name: &str, rpm_arch: &str) -> [u8; 96] {
    let mut lead = [0u8; 96];
    lead[0..4].copy_from_slice(&RPM_LEAD_MAGIC);
    lead[4] = 3; // major version 3
    lead[5] = 0; // minor version 0
    lead[6..8].copy_from_slice(&0u16.to_be_bytes()); // binary package
    let archnum: u16 = if rpm_arch == "aarch64" { 19 } else { 1 };
    lead[8..10].copy_from_slice(&archnum.to_be_bytes());
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(65);
    lead[10..10 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
    lead[76..78].copy_from_slice(&1u16.to_be_bytes()); // Linux OS
    lead[78..80].copy_from_slice(&5u16.to_be_bytes()); // RPMSIGTYPE_HEADERSIG
    lead
}

pub fn build_rpm_pure_rust(
    stage_root: &Path,
    out_rpm: &Path,
    version: &str,
    rpm_arch: &str,
) -> Result<(), String> {
    super::deb::validate_package_version(version)?;
    super::deb::validate_arch_token(rpm_arch)?;
    let stage_meta = fs::symlink_metadata(stage_root)
        .map_err(|e| format!("Cannot stat {}: {e}", stage_root.display()))?;
    if stage_meta.file_type().is_symlink() || !stage_meta.file_type().is_dir() {
        return Err(format!(
            "RPM stage directory '{}' must be a non-symlink directory.",
            stage_root.display()
        ));
    }
    let (rpm_ver, rpm_rel) = semver_to_rpm_version_release(version);
    let mut entries = Vec::new();
    let mut remaining_bytes = MAX_RPM_PAYLOAD_BYTES;
    collect_entries(
        stage_root,
        stage_root,
        0,
        &mut remaining_bytes,
        &mut entries,
    )?;
    if entries.is_empty() {
        return Err(format!(
            "Cannot build RPM from empty stage directory {}.",
            stage_root.display()
        ));
    }

    let cpio_raw = build_cpio_payload(&entries)?;
    let payload_gz = gzip_compress(&cpio_raw)?;

    let mut dir_map: BTreeMap<String, i32> = BTreeMap::new();
    let mut dir_names: Vec<String> = Vec::new();
    let mut dir_indexes: Vec<i32> = Vec::with_capacity(entries.len());
    let mut base_names: Vec<String> = Vec::with_capacity(entries.len());
    let mut file_sizes: Vec<i32> = Vec::with_capacity(entries.len());
    let mut file_modes: Vec<u16> = Vec::with_capacity(entries.len());
    let mut file_digests: Vec<String> = Vec::with_capacity(entries.len());
    let mut file_flags: Vec<i32> = Vec::with_capacity(entries.len());
    let mut file_users: Vec<String> = Vec::with_capacity(entries.len());
    let mut file_groups: Vec<String> = Vec::with_capacity(entries.len());
    let mut total_size: i64 = 0;

    for entry in &entries {
        let (dir_str, base_str) = match entry.rel_path.rsplit_once('/') {
            Some((d, b)) => (format!("/{d}/"), b.to_owned()),
            None => ("/".to_owned(), entry.rel_path.clone()),
        };
        let dir_idx = match dir_map.get(&dir_str) {
            Some(&idx) => idx,
            None => {
                let idx = i32::try_from(dir_names.len())
                    .map_err(|_| "RPM directory count exceeds i32 limit.".to_owned())?;
                dir_names.push(dir_str.clone());
                dir_map.insert(dir_str, idx);
                idx
            }
        };
        dir_indexes.push(dir_idx);
        base_names.push(base_str);
        if entry.is_dir {
            file_sizes.push(0);
            file_digests.push(String::new());
        } else {
            let sz = i64::try_from(entry.data.len())
                .map_err(|_| format!("RPM entry '{}' exceeds i64 size limit.", entry.rel_path))?;
            total_size = total_size
                .checked_add(sz)
                .ok_or_else(|| "RPM total size overflows i64.".to_owned())?;
            file_sizes.push(i32::try_from(entry.data.len()).map_err(|_| {
                format!(
                    "RPM entry '{}' exceeds 32-bit header size limit.",
                    entry.rel_path
                )
            })?);
            file_digests.push(sha256_hex(&entry.data));
        }
        file_modes.push(entry.mode);
        file_flags.push(0);
        file_users.push("root".to_owned());
        file_groups.push("root".to_owned());
    }

    let total_size_i32 = i32::try_from(total_size)
        .map_err(|_| "RPM total size exceeds 32-bit header limit.".to_owned())?;

    let mut hdr = HeaderBuilder::new();
    hdr.insert(RPMTAG_NAME, HeaderVal::String("sharbh".to_owned()));
    hdr.insert(RPMTAG_VERSION, HeaderVal::String(rpm_ver.clone()));
    hdr.insert(RPMTAG_RELEASE, HeaderVal::String(rpm_rel.clone()));
    hdr.insert(
        RPMTAG_SUMMARY,
        HeaderVal::I18nString("Modular pure-Rust Agentic Development Environment".to_owned()),
    );
    hdr.insert(
        RPMTAG_DESCRIPTION,
        HeaderVal::I18nString(
            "Pure-Rust daemon, sandbox, PTY, CLI, TUI, and agent workspace binaries.".to_owned(),
        ),
    );
    hdr.insert(RPMTAG_SIZE, HeaderVal::Int32(total_size_i32));
    hdr.insert(RPMTAG_LICENSE, HeaderVal::String("Apache-2.0".to_owned()));
    hdr.insert(
        RPMTAG_GROUP,
        HeaderVal::I18nString("Development/Tools".to_owned()),
    );
    hdr.insert(
        RPMTAG_URL,
        HeaderVal::String("https://sharbh.dev".to_owned()),
    );
    hdr.insert(RPMTAG_OS, HeaderVal::String("linux".to_owned()));
    hdr.insert(RPMTAG_ARCH, HeaderVal::String(rpm_arch.to_owned()));
    hdr.insert(RPMTAG_FILESIZES, HeaderVal::Int32Array(file_sizes));
    hdr.insert(RPMTAG_FILEMODES, HeaderVal::Int16Array(file_modes));
    hdr.insert(RPMTAG_FILEDIGESTS, HeaderVal::StringArray(file_digests));
    hdr.insert(RPMTAG_FILEFLAGS, HeaderVal::Int32Array(file_flags));
    hdr.insert(RPMTAG_FILEUSERNAME, HeaderVal::StringArray(file_users));
    hdr.insert(RPMTAG_FILEGROUPNAME, HeaderVal::StringArray(file_groups));
    hdr.insert(RPMTAG_DIRINDEXES, HeaderVal::Int32Array(dir_indexes));
    hdr.insert(RPMTAG_BASENAMES, HeaderVal::StringArray(base_names));
    hdr.insert(RPMTAG_DIRNAMES, HeaderVal::StringArray(dir_names));
    hdr.insert(RPMTAG_PAYLOADFORMAT, HeaderVal::String("cpio".to_owned()));
    hdr.insert(
        RPMTAG_PAYLOADCOMPRESSOR,
        HeaderVal::String("gzip".to_owned()),
    );
    hdr.insert(RPMTAG_PAYLOADFLAGS, HeaderVal::String("9".to_owned()));
    hdr.insert(RPMTAG_FILEDIGESTALGO, HeaderVal::Int32(PGPHASHALGO_SHA256));
    let header_bytes = hdr.encode()?;

    let header_sha256 = sha256_hex(&header_bytes);
    let combined_len = header_bytes
        .len()
        .checked_add(payload_gz.len())
        .ok_or_else(|| "RPM combined size overflows usize.".to_owned())?;
    let combined_size = i32::try_from(combined_len)
        .map_err(|_| "RPM combined size exceeds 32-bit header limit.".to_owned())?;
    let payload_size = i32::try_from(cpio_raw.len())
        .map_err(|_| "RPM payload size exceeds 32-bit header limit.".to_owned())?;

    let mut sig = HeaderBuilder::new();
    sig.insert(RPMSIGTAG_SHA256, HeaderVal::String(header_sha256));
    sig.insert(RPMSIGTAG_SIZE, HeaderVal::Int32(combined_size));
    sig.insert(RPMSIGTAG_PAYLOADSIZE, HeaderVal::Int32(payload_size));
    let mut sig_bytes = sig.encode()?;
    pad_to_align(&mut sig_bytes, 8);

    let nevra = format!("sharbh-{rpm_ver}-{rpm_rel}.{rpm_arch}");
    let lead = encode_lead(&nevra, rpm_arch);

    if let Some(parent) = out_rpm.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let mut rpm_bytes =
        Vec::with_capacity(lead.len() + sig_bytes.len() + header_bytes.len() + payload_gz.len());
    rpm_bytes.extend_from_slice(&lead);
    rpm_bytes.extend_from_slice(&sig_bytes);
    rpm_bytes.extend_from_slice(&header_bytes);
    rpm_bytes.extend_from_slice(&payload_gz);
    write_atomic_nofollow(out_rpm, &rpm_bytes)
        .map_err(|e| format!("Cannot write {}: {e}", out_rpm.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"rpm"), 3);
        assert_eq!(exact, b"rpm");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"rpm-overflow"), 3);
        assert_eq!(capped, b"rpm");
        assert!(trunc_over);
    }

    #[cfg(unix)]
    #[test]
    fn build_rpm_pure_rust_rejects_symlink_stage_dir() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-rpm-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap_or_else(|e| panic!("mkdir real: {e}"));
        let link = base.join("stage-link");
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let err = build_rpm_pure_rust(&link, &base.join("out.rpm"), "0.0.1", "x86_64")
            .err()
            .unwrap_or_else(|| panic!("expected symlink stage rejection"));
        assert!(err.contains("non-symlink directory"));
        let _ = fs::remove_dir_all(&base);
    }
}
