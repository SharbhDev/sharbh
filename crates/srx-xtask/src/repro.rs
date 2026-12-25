use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

const MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const MACHO_64_LE_MAGIC: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE];
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const PE32_PLUS_MAGIC: u16 = 0x020B;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf,
    MachO64Le,
    Pe32Plus,
}

impl BinaryFormat {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::MachO64Le => "macho64",
            Self::Pe32Plus => "pe32plus",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedBinary {
    pub format: BinaryFormat,
    pub pre_strip_sha256: String,
    pub post_strip_sha256: String,
    pub stripped_range: Option<(u64, u64)>,
    pub normalized: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproDiffReport {
    pub format: BinaryFormat,
    pub matched: bool,
    pub left_pre_strip_sha256: String,
    pub left_post_strip_sha256: String,
    pub left_stripped_range: Option<(u64, u64)>,
    pub right_pre_strip_sha256: String,
    pub right_post_strip_sha256: String,
    pub right_stripped_range: Option<(u64, u64)>,
}

impl ReproDiffReport {
    pub fn to_json(&self) -> String {
        let left_range = format_range_json(self.left_stripped_range);
        let right_range = format_range_json(self.right_stripped_range);
        format!(
            "{{\"format\":\"{}\",\"matched\":{},\"left_pre_strip_sha256\":\"{}\",\"left_post_strip_sha256\":\"{}\",\"left_stripped_range\":{},\"right_pre_strip_sha256\":\"{}\",\"right_post_strip_sha256\":\"{}\",\"right_stripped_range\":{}}}",
            self.format.as_str(),
            self.matched,
            self.left_pre_strip_sha256,
            self.left_post_strip_sha256,
            left_range,
            self.right_pre_strip_sha256,
            self.right_post_strip_sha256,
            right_range
        )
    }
}

fn format_range_json(range: Option<(u64, u64)>) -> String {
    match range {
        Some((start, end)) => format!("[{start},{end}]"),
        None => "null".to_owned(),
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "offset overflow reading u16".to_owned())?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| format!("truncated binary reading u16 at offset {off}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "offset overflow reading u32".to_owned())?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| format!("truncated binary reading u32 at offset {off}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "offset overflow reading u64".to_owned())?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| format!("truncated binary reading u64 at offset {off}"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn write_u32_le(bytes: &mut [u8], off: usize, val: u32) -> Result<(), String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "offset overflow writing u32".to_owned())?;
    let slice = bytes
        .get_mut(off..end)
        .ok_or_else(|| format!("truncated binary writing u32 at offset {off}"))?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn write_u64_le(bytes: &mut [u8], off: usize, val: u64) -> Result<(), String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "offset overflow writing u64".to_owned())?;
    let slice = bytes
        .get_mut(off..end)
        .ok_or_else(|| format!("truncated binary writing u64 at offset {off}"))?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn compute_pe_checksum(bytes: &[u8], checksum_off: usize) -> Result<u32, String> {
    let checksum_end = checksum_off
        .checked_add(4)
        .ok_or_else(|| "PE checksum offset overflow".to_owned())?;
    let mut sum: u64 = 0;
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let lo = if idx >= checksum_off && idx < checksum_end {
            0u16
        } else {
            u16::from(bytes[idx])
        };
        let hi = if idx + 1 >= bytes.len() || (idx + 1 >= checksum_off && idx + 1 < checksum_end) {
            0u16
        } else {
            u16::from(bytes[idx + 1])
        };
        sum += u64::from(lo | (hi << 8));
        sum = (sum & 0xFFFF) + (sum >> 16);
        idx += 2;
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    let len_u32 =
        u32::try_from(bytes.len()).map_err(|_| "PE binary exceeds u32 length limit".to_owned())?;
    let folded = (sum & 0xFFFF) as u32;
    Ok(folded.wrapping_add(len_u32))
}

fn normalize_elf(bytes: &[u8], pre_strip_sha256: String) -> Result<NormalizedBinary, String> {
    if bytes.len() < 52 {
        return Err("ELF header truncated (< 52 bytes)".to_owned());
    }
    if bytes[4] == 2 && bytes.len() < 64 {
        return Err("ELF64 header truncated (< 64 bytes)".to_owned());
    }
    Ok(NormalizedBinary {
        format: BinaryFormat::Elf,
        post_strip_sha256: pre_strip_sha256.clone(),
        pre_strip_sha256,
        stripped_range: None,
        normalized: bytes.to_vec(),
    })
}

fn normalize_macho64_le(
    bytes: &[u8],
    pre_strip_sha256: String,
) -> Result<NormalizedBinary, String> {
    if bytes.len() < 32 {
        return Err("Mach-O 64-bit header truncated (< 32 bytes)".to_owned());
    }
    let cputype = read_u32_le(bytes, 4)?;
    let ncmds = read_u32_le(bytes, 16)?;
    let sizeofcmds = usize::try_from(read_u32_le(bytes, 20)?)
        .map_err(|_| "Mach-O sizeofcmds exceeds usize".to_owned())?;
    let cmds_end = 32usize
        .checked_add(sizeofcmds)
        .ok_or_else(|| "Mach-O load commands end overflow".to_owned())?;
    if cmds_end > bytes.len() {
        return Err("Mach-O load commands exceed file length".to_owned());
    }

    let mut off = 32usize;
    let mut linkedit: Option<(usize, u64, u64)> = None;
    let mut code_sig: Option<(usize, usize, usize, usize)> = None;

    for _ in 0..ncmds {
        if off.checked_add(8).is_none_or(|e| e > cmds_end) {
            return Err("Mach-O load command header exceeds sizeofcmds".to_owned());
        }
        let cmd = read_u32_le(bytes, off)?;
        let cmdsize = usize::try_from(read_u32_le(bytes, off + 4)?)
            .map_err(|_| "Mach-O cmdsize exceeds usize".to_owned())?;
        if cmdsize < 8 {
            return Err(format!("Mach-O load command {cmd:#x} has cmdsize < 8"));
        }
        let next = off
            .checked_add(cmdsize)
            .ok_or_else(|| "Mach-O load command offset overflow".to_owned())?;
        if next > cmds_end {
            return Err(format!(
                "Mach-O load command {cmd:#x} extends past sizeofcmds"
            ));
        }

        if cmd == LC_SEGMENT_64 {
            if cmdsize < 72 {
                return Err("Mach-O LC_SEGMENT_64 cmdsize < 72".to_owned());
            }
            let segname = bytes
                .get(off + 8..off + 24)
                .ok_or_else(|| "Mach-O LC_SEGMENT_64 segname truncated".to_owned())?;
            if segname.starts_with(b"__LINKEDIT\0") {
                let fileoff = read_u64_le(bytes, off + 40)?;
                let filesize = read_u64_le(bytes, off + 48)?;
                linkedit = Some((off, fileoff, filesize));
            }
        } else if cmd == LC_CODE_SIGNATURE {
            if cmdsize != 16 {
                return Err(format!(
                    "Mach-O LC_CODE_SIGNATURE has unexpected cmdsize {cmdsize} (expected 16)"
                ));
            }
            if code_sig.is_some() {
                return Err("Mach-O contains multiple LC_CODE_SIGNATURE commands".to_owned());
            }
            let dataoff = usize::try_from(read_u32_le(bytes, off + 8)?)
                .map_err(|_| "Mach-O LC_CODE_SIGNATURE dataoff exceeds usize".to_owned())?;
            let datasize = usize::try_from(read_u32_le(bytes, off + 12)?)
                .map_err(|_| "Mach-O LC_CODE_SIGNATURE datasize exceeds usize".to_owned())?;
            code_sig = Some((off, cmdsize, dataoff, datasize));
        }
        off = next;
    }

    if off != cmds_end {
        return Err("Mach-O load commands do not sum to sizeofcmds".to_owned());
    }

    let Some((sig_cmd_off, sig_cmdsize, dataoff, datasize)) = code_sig else {
        return Ok(NormalizedBinary {
            format: BinaryFormat::MachO64Le,
            post_strip_sha256: pre_strip_sha256.clone(),
            pre_strip_sha256,
            stripped_range: None,
            normalized: bytes.to_vec(),
        });
    };

    let sig_end = dataoff
        .checked_add(datasize)
        .ok_or_else(|| "Mach-O LC_CODE_SIGNATURE range overflow".to_owned())?;
    if sig_end != bytes.len() {
        return Err(format!(
            "Mach-O LC_CODE_SIGNATURE ends at {sig_end} but file length is {} (residual trailing bytes or out-of-bounds)",
            bytes.len()
        ));
    }
    if dataoff < cmds_end {
        return Err("Mach-O LC_CODE_SIGNATURE overlaps load commands".to_owned());
    }

    let (linkedit_off, linkedit_fileoff, linkedit_filesize) = linkedit
        .ok_or_else(|| "Mach-O missing __LINKEDIT segment for LC_CODE_SIGNATURE".to_owned())?;
    let dataoff_u64 = dataoff as u64;
    let file_len_u64 = bytes.len() as u64;
    let linkedit_end = linkedit_fileoff
        .checked_add(linkedit_filesize)
        .ok_or_else(|| "Mach-O __LINKEDIT range overflow".to_owned())?;
    if linkedit_fileoff > dataoff_u64 || linkedit_end != file_len_u64 {
        return Err("Mach-O __LINKEDIT does not match LC_CODE_SIGNATURE tail".to_owned());
    }

    let mut normalized = bytes[..dataoff].to_vec();
    let after_sig = sig_cmd_off + sig_cmdsize;
    normalized.copy_within(after_sig..cmds_end, sig_cmd_off);
    let zero_start = cmds_end - sig_cmdsize;
    for byte in &mut normalized[zero_start..cmds_end] {
        *byte = 0;
    }

    let new_ncmds = ncmds
        .checked_sub(1)
        .ok_or_else(|| "Mach-O ncmds underflow".to_owned())?;
    let new_sizeofcmds = u32::try_from(sizeofcmds - sig_cmdsize)
        .map_err(|_| "Mach-O updated sizeofcmds overflow".to_owned())?;
    write_u32_le(&mut normalized, 16, new_ncmds)?;
    write_u32_le(&mut normalized, 20, new_sizeofcmds)?;

    let adjusted_linkedit_off = if linkedit_off > sig_cmd_off {
        linkedit_off - sig_cmdsize
    } else {
        linkedit_off
    };
    let new_filesize = dataoff_u64 - linkedit_fileoff;
    let page_size: u64 = if cputype == CPU_TYPE_ARM64 {
        0x4000
    } else {
        0x1000
    };
    let new_vmsize = if new_filesize == 0 {
        0
    } else {
        new_filesize
            .div_ceil(page_size)
            .checked_mul(page_size)
            .ok_or_else(|| "Mach-O updated __LINKEDIT vmsize overflow".to_owned())?
    };
    write_u64_le(&mut normalized, adjusted_linkedit_off + 32, new_vmsize)?;
    write_u64_le(&mut normalized, adjusted_linkedit_off + 48, new_filesize)?;

    let post_strip_sha256 = crate::sha256::sha256_hex(&normalized);
    Ok(NormalizedBinary {
        format: BinaryFormat::MachO64Le,
        pre_strip_sha256,
        post_strip_sha256,
        stripped_range: Some((dataoff_u64, sig_end as u64)),
        normalized,
    })
}

fn normalize_pe32_plus(bytes: &[u8], pre_strip_sha256: String) -> Result<NormalizedBinary, String> {
    if bytes.len() < 0x40 {
        return Err("PE header truncated (< 0x40 bytes)".to_owned());
    }
    let pe_off = usize::try_from(read_u32_le(bytes, 0x3C)?)
        .map_err(|_| "PE offset exceeds usize".to_owned())?;
    let opt_off = pe_off
        .checked_add(24)
        .ok_or_else(|| "PE optional header offset overflow".to_owned())?;
    let min_opt_end = opt_off
        .checked_add(112)
        .ok_or_else(|| "PE optional header end overflow".to_owned())?;
    if min_opt_end > bytes.len() {
        return Err("PE headers exceed file length".to_owned());
    }
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("invalid PE signature (expected PE\\0\\0)".to_owned());
    }
    let opt_magic = read_u16_le(bytes, opt_off)?;
    if opt_magic != PE32_PLUS_MAGIC {
        return Err(format!(
            "unsupported PE optional header magic {opt_magic:#06x} (expected PE32+ 0x020b)"
        ));
    }
    let size_of_opt = usize::from(read_u16_le(bytes, pe_off + 20)?);
    if size_of_opt != 0 && size_of_opt < 112 {
        return Err(format!(
            "PE SizeOfOptionalHeader ({size_of_opt}) is smaller than PE32+ base header (112)"
        ));
    }
    let num_rva_and_sizes = read_u32_le(bytes, opt_off + 108)?;
    let sec_dir_off = opt_off
        .checked_add(144)
        .ok_or_else(|| "PE security directory offset overflow".to_owned())?;

    let (mut normalized, stripped_range) = if num_rva_and_sizes > 4 {
        if size_of_opt != 0 && size_of_opt < 152 {
            return Err(format!(
                "PE SizeOfOptionalHeader ({size_of_opt}) cannot cover IMAGE_DIRECTORY_ENTRY_SECURITY"
            ));
        }
        if sec_dir_off
            .checked_add(8)
            .is_none_or(|end| end > bytes.len())
        {
            return Err("PE IMAGE_DIRECTORY_ENTRY_SECURITY extends past end of file".to_owned());
        }
        let cert_off = usize::try_from(read_u32_le(bytes, sec_dir_off)?)
            .map_err(|_| "PE security directory offset exceeds usize".to_owned())?;
        let cert_size = usize::try_from(read_u32_le(bytes, sec_dir_off + 4)?)
            .map_err(|_| "PE security directory size exceeds usize".to_owned())?;
        if cert_off != 0 || cert_size != 0 {
            if cert_off == 0 || cert_size == 0 {
                return Err("PE IMAGE_DIRECTORY_ENTRY_SECURITY has partial zero entry".to_owned());
            }
            let cert_end = cert_off
                .checked_add(cert_size)
                .ok_or_else(|| "PE certificate table range overflow".to_owned())?;
            if cert_end != bytes.len() {
                return Err(format!(
                    "PE certificate table ends at {cert_end} but file length is {} (residual trailing bytes or out-of-bounds)",
                    bytes.len()
                ));
            }
            let min_cert_off = opt_off
                .checked_add(size_of_opt.max(152))
                .ok_or_else(|| "PE optional header end overflow".to_owned())?;
            if cert_off < min_cert_off {
                return Err("PE certificate table overlaps headers".to_owned());
            }
            let mut out = bytes[..cert_off].to_vec();
            write_u32_le(&mut out, sec_dir_off, 0)?;
            write_u32_le(&mut out, sec_dir_off + 4, 0)?;
            (out, Some((cert_off as u64, cert_end as u64)))
        } else {
            (bytes.to_vec(), None)
        }
    } else {
        (bytes.to_vec(), None)
    };

    let checksum_off = opt_off + 64;
    let checksum = compute_pe_checksum(&normalized, checksum_off)?;
    write_u32_le(&mut normalized, checksum_off, checksum)?;
    let post_strip_sha256 = crate::sha256::sha256_hex(&normalized);
    Ok(NormalizedBinary {
        format: BinaryFormat::Pe32Plus,
        pre_strip_sha256,
        post_strip_sha256,
        stripped_range,
        normalized,
    })
}

pub fn normalize_binary_bytes(bytes: &[u8]) -> Result<NormalizedBinary, String> {
    let pre_strip_sha256 = crate::sha256::sha256_hex(bytes);
    if bytes.starts_with(&ELF_MAGIC) {
        normalize_elf(bytes, pre_strip_sha256)
    } else if bytes.starts_with(&MACHO_64_LE_MAGIC) {
        normalize_macho64_le(bytes, pre_strip_sha256)
    } else if bytes.starts_with(b"MZ") {
        normalize_pe32_plus(bytes, pre_strip_sha256)
    } else {
        Err("unsupported binary format (expected ELF, Mach-O 64-bit LE, or PE32+)".to_owned())
    }
}

fn read_regular_binary_capped(path: &Path) -> Result<Vec<u8>, String> {
    read_regular_binary_capped_with_limit(path, MAX_BINARY_BYTES)
}

fn read_regular_binary_capped_with_limit(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to inspect '{}': {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("opened '{}' is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "'{}' changed between stat and open",
                path.display()
            ));
        }
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "'{}' exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(bytes)
}

pub fn compare_binaries(left: &Path, right: &Path) -> Result<ReproDiffReport, String> {
    let left_bytes = read_regular_binary_capped(left)?;
    let right_bytes = read_regular_binary_capped(right)?;
    let norm_left = normalize_binary_bytes(&left_bytes)?;
    let norm_right = normalize_binary_bytes(&right_bytes)?;
    if norm_left.format != norm_right.format {
        return Err(format!(
            "binary format mismatch: left is {}, right is {}",
            norm_left.format.as_str(),
            norm_right.format.as_str()
        ));
    }
    let matched = norm_left.post_strip_sha256 == norm_right.post_strip_sha256
        && norm_left.normalized == norm_right.normalized;
    Ok(ReproDiffReport {
        format: norm_left.format,
        matched,
        left_pre_strip_sha256: norm_left.pre_strip_sha256,
        left_post_strip_sha256: norm_left.post_strip_sha256,
        left_stripped_range: norm_left.stripped_range,
        right_pre_strip_sha256: norm_right.pre_strip_sha256,
        right_post_strip_sha256: norm_right.post_strip_sha256,
        right_stripped_range: norm_right.stripped_range,
    })
}

pub fn run_verify_repro(args: &[String]) -> Result<(), String> {
    let mut left: Option<String> = None;
    let mut right: Option<String> = None;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--left" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --left.".to_owned())?;
                left = Some(val.clone());
                i += 2;
            }
            "--right" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Missing path after --right.".to_owned())?;
                right = Some(val.clone());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => return Err(format!("Unknown verify-repro argument '{other}'.")),
        }
    }
    let left_path = left.ok_or_else(|| "Missing required --left <path>.".to_owned())?;
    let right_path = right.ok_or_else(|| "Missing required --right <path>.".to_owned())?;
    let report = compare_binaries(Path::new(&left_path), Path::new(&right_path))?;
    if json {
        println!("{}", report.to_json());
    } else {
        println!(
            "verify-repro: format={} matched={} left_post={} right_post={}",
            report.format.as_str(),
            report.matched,
            report.left_post_strip_sha256,
            report.right_post_strip_sha256
        );
    }
    if !report.matched {
        return Err(format!(
            "Reproducible-build mismatch for {} ({} != {}).",
            report.format.as_str(),
            report.left_post_strip_sha256,
            report.right_post_strip_sha256
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> Result<std::path::PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-repro-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    fn build_elf64_fixture(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out[..4].copy_from_slice(&ELF_MAGIC);
        out[4] = 2; // ELF64
        out.extend_from_slice(payload);
        out
    }

    fn build_macho64_fixture(unsigned_tail: &[u8], sig_blob: Option<&[u8]>) -> Vec<u8> {
        let linkedit_cmdsize: u32 = 72;
        let sig_cmdsize: u32 = if sig_blob.is_some() { 16 } else { 0 };
        let ncmds: u32 = if sig_blob.is_some() { 2 } else { 1 };
        let sizeofcmds: u32 = linkedit_cmdsize + sig_cmdsize;
        let header_and_cmds_padded = 32usize + 72 + 16; // fixed padded slot
        let dataoff = header_and_cmds_padded + unsigned_tail.len();
        let datasize = sig_blob.map_or(0, |b| b.len());
        let total_linkedit_filesize = (unsigned_tail.len() + datasize) as u64;
        let page_size: u64 = 0x4000;
        let total_linkedit_vmsize = if total_linkedit_filesize == 0 {
            0
        } else {
            total_linkedit_filesize.div_ceil(page_size) * page_size
        };

        let mut out = vec![0u8; header_and_cmds_padded];
        out[..4].copy_from_slice(&MACHO_64_LE_MAGIC);
        out[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        out[16..20].copy_from_slice(&ncmds.to_le_bytes());
        out[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

        // LC_SEGMENT_64 __LINKEDIT at offset 32.
        out[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        out[36..40].copy_from_slice(&linkedit_cmdsize.to_le_bytes());
        let segname = b"__LINKEDIT\0";
        out[40..40 + segname.len()].copy_from_slice(segname);
        out[64..72].copy_from_slice(&total_linkedit_vmsize.to_le_bytes());
        out[72..80].copy_from_slice(&(header_and_cmds_padded as u64).to_le_bytes());
        out[80..88].copy_from_slice(&total_linkedit_filesize.to_le_bytes());

        // Optional LC_CODE_SIGNATURE at offset 104.
        if sig_blob.is_some() {
            out[104..108].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
            out[108..112].copy_from_slice(&16u32.to_le_bytes());
            out[112..116].copy_from_slice(&(dataoff as u32).to_le_bytes());
            out[116..120].copy_from_slice(&(datasize as u32).to_le_bytes());
        }

        out.extend_from_slice(unsigned_tail);
        if let Some(blob) = sig_blob {
            out.extend_from_slice(blob);
        }
        out
    }

    fn build_pe32_plus_fixture(body: &[u8], cert_blob: Option<&[u8]>) -> Vec<u8> {
        let pe_off: usize = 0x80;
        let opt_off = pe_off + 24;
        let sec_dir_off = opt_off + 144;
        let headers_end = opt_off + 240;
        let cert_off = headers_end + body.len();

        let mut out = vec![0u8; headers_end];
        out[..2].copy_from_slice(b"MZ");
        out[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        out[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        out[opt_off..opt_off + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        out[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes());
        if let Some(blob) = cert_blob {
            out[sec_dir_off..sec_dir_off + 4].copy_from_slice(&(cert_off as u32).to_le_bytes());
            out[sec_dir_off + 4..sec_dir_off + 8]
                .copy_from_slice(&(blob.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(body);
        if let Some(blob) = cert_blob {
            out.extend_from_slice(blob);
        }
        let checksum = compute_pe_checksum(&out, opt_off + 64).unwrap_or_default();
        out[opt_off + 64..opt_off + 68].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    #[test]
    fn elf_identical_matches_and_modified_fails() -> Result<(), String> {
        let a = build_elf64_fixture(b"srx-elf-body-v1");
        let b = build_elf64_fixture(b"srx-elf-body-v1");
        let c = build_elf64_fixture(b"srx-elf-body-v2");
        let na = normalize_binary_bytes(&a)?;
        let nb = normalize_binary_bytes(&b)?;
        let nc = normalize_binary_bytes(&c)?;
        assert_eq!(na.format, BinaryFormat::Elf);
        assert_eq!(na.stripped_range, None);
        assert_eq!(na.post_strip_sha256, nb.post_strip_sha256);
        assert_ne!(na.post_strip_sha256, nc.post_strip_sha256);
        Ok(())
    }

    #[test]
    fn macho_signed_vs_unsigned_matches_and_rejects_trailing_bytes() -> Result<(), String> {
        let unsigned = build_macho64_fixture(b"macho-linkedit-symbols", None);
        let signed = build_macho64_fixture(b"macho-linkedit-symbols", Some(b"SIGNATURE_BLOB"));
        let norm_u = normalize_binary_bytes(&unsigned)?;
        let norm_s = normalize_binary_bytes(&signed)?;
        assert_eq!(norm_s.format, BinaryFormat::MachO64Le);
        assert!(norm_s.stripped_range.is_some());
        assert_eq!(norm_u.post_strip_sha256, norm_s.post_strip_sha256);
        assert_eq!(norm_u.normalized, norm_s.normalized);

        let mut trailing = signed;
        trailing.extend_from_slice(b"EXTRA");
        assert!(normalize_binary_bytes(&trailing).is_err());
        Ok(())
    }

    #[test]
    fn pe32plus_authenticode_signed_vs_unsigned_matches_and_rejects_trailing_bytes()
    -> Result<(), String> {
        let unsigned = build_pe32_plus_fixture(b"pe-section-bytes", None);
        let signed = build_pe32_plus_fixture(b"pe-section-bytes", Some(b"AUTHENTICODE_CERT"));
        let norm_u = normalize_binary_bytes(&unsigned)?;
        let norm_s = normalize_binary_bytes(&signed)?;
        assert_eq!(norm_s.format, BinaryFormat::Pe32Plus);
        assert!(norm_s.stripped_range.is_some());
        assert_eq!(norm_u.post_strip_sha256, norm_s.post_strip_sha256);
        assert_eq!(norm_u.normalized, norm_s.normalized);

        let mut trailing = signed;
        trailing.extend_from_slice(b"EXTRA");
        assert!(normalize_binary_bytes(&trailing).is_err());
        Ok(())
    }

    #[test]
    fn compare_binaries_rejects_symlinks_and_emits_deterministic_json() -> Result<(), String> {
        let dir = unique_temp_dir("cmp")?;
        let left = dir.join("left.bin");
        let right = dir.join("right.bin");
        fs::write(&left, build_pe32_plus_fixture(b"pe-payload", None))
            .map_err(|e| e.to_string())?;
        fs::write(
            &right,
            build_pe32_plus_fixture(b"pe-payload", Some(b"SIG_DATA")),
        )
        .map_err(|e| e.to_string())?;

        let report = compare_binaries(&left, &right)?;
        assert!(report.matched);
        let json = report.to_json();
        assert!(json.contains("\"format\":\"pe32plus\""));
        assert!(json.contains("\"matched\":true"));
        assert!(json.contains("\"left_stripped_range\":null"));

        #[cfg(unix)]
        {
            let link = dir.join("link.bin");
            std::os::unix::fs::symlink(&left, &link).map_err(|e| e.to_string())?;
            assert!(compare_binaries(&link, &right).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn read_regular_binary_enforces_cap_and_rejects_directories() -> Result<(), String> {
        let dir = unique_temp_dir("cap")?;
        let bin = dir.join("sample.bin");
        fs::write(&bin, b"0123456789abcdef").map_err(|e| e.to_string())?;
        assert_eq!(
            read_regular_binary_capped_with_limit(&bin, 16)?,
            b"0123456789abcdef"
        );
        assert!(read_regular_binary_capped_with_limit(&bin, 8).is_err());
        assert!(read_regular_binary_capped_with_limit(&dir, 64).is_err());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pe32plus_rejects_truncated_optional_header_and_security_directory() {
        let pe_off: usize = 0x80;
        let opt_off = pe_off + 24;

        let mut short_opt = build_pe32_plus_fixture(b"payload", None);
        short_opt[pe_off + 20..pe_off + 22].copy_from_slice(&120u16.to_le_bytes());
        assert!(normalize_binary_bytes(&short_opt).is_err());

        let mut trunc_sec = vec![0u8; opt_off + 148];
        trunc_sec[..2].copy_from_slice(b"MZ");
        trunc_sec[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        trunc_sec[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        trunc_sec[opt_off..opt_off + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        trunc_sec[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes());
        assert!(normalize_binary_bytes(&trunc_sec).is_err());
    }
}
