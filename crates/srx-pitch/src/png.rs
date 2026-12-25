//! Deterministic minimal pure-Rust RGBA PNG encoder (zero external image crates).

use crate::error::PitchError;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Crc};
use std::io::Write;

const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

/// Encodes an `RGBA` buffer (`width * height * 4` bytes) into a deterministic PNG byte stream.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, PitchError> {
    encode_rgba_png_with_dpi(width, height, rgba, None)
}

/// Encodes an `RGBA` buffer with an optional PNG `pHYs` DPI chunk (`dpi = Some(300)` -> `11811 px/m`).
pub fn encode_rgba_png_with_dpi(
    width: u32,
    height: u32,
    rgba: &[u8],
    dpi: Option<u32>,
) -> Result<Vec<u8>, PitchError> {
    const PNG_MAX_DIM: u32 = 0x7FFF_FFFF;
    if width == 0 || height == 0 || width > PNG_MAX_DIM || height > PNG_MAX_DIM {
        return Err(PitchError::InvalidSpec(format!(
            "PNG dimensions {width}x{height} must be in 1..={PNG_MAX_DIM}."
        )));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| PitchError::InvalidSpec("PNG dimensions overflow.".to_owned()))?;
    if rgba.len() != expected {
        return Err(PitchError::InvalidSpec(format!(
            "PNG buffer length {} does not match {width}x{height} RGBA ({expected}).",
            rgba.len()
        )));
    }
    let ppm = match dpi {
        Some(0) => {
            return Err(PitchError::InvalidSpec(
                "PNG DPI must be greater than zero.".to_owned(),
            ));
        }
        Some(d) => {
            let val = (u64::from(d) * 10_000 + 127) / 254;
            let val_u32 = u32::try_from(val)
                .map_err(|_| PitchError::InvalidSpec("PNG DPI overflows pHYs u32.".to_owned()))?;
            Some(val_u32)
        }
        None => None,
    };

    let stride = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| PitchError::InvalidSpec("PNG stride overflow.".to_owned()))?;
    let raw_cap = stride
        .checked_add(1)
        .and_then(|row| row.checked_mul(height as usize))
        .ok_or_else(|| PitchError::InvalidSpec("PNG raw scanline buffer overflow.".to_owned()))?;
    let mut raw = Vec::with_capacity(raw_cap);
    for y in 0..height as usize {
        raw.push(0); // filter type 0 (None)
        let row_start = y * stride;
        raw.extend_from_slice(&rgba[row_start..row_start + stride]);
    }

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(&raw)?;
    let idat = enc.finish()?;

    let mut out = Vec::with_capacity(85 + idat.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    write_chunk(&mut out, b"IHDR", &ihdr)?;
    if let Some(ppm_val) = ppm {
        let mut phys = [0u8; 9];
        phys[0..4].copy_from_slice(&ppm_val.to_be_bytes());
        phys[4..8].copy_from_slice(&ppm_val.to_be_bytes());
        phys[8] = 1; // meters
        write_chunk(&mut out, b"pHYs", &phys)?;
    }
    write_chunk(&mut out, b"IDAT", &idat)?;
    write_chunk(&mut out, b"IEND", &[])?;
    Ok(out)
}

/// Converts an `RGBA` buffer into tightly packed `RGB` bytes for PDF `FlateDecode` image XObjects.
#[must_use]
pub fn rgba_to_rgb(rgba: &[u8]) -> Vec<u8> {
    let mut rgb = Vec::with_capacity((rgba.len() / 4) * 3);
    let (chunks, _) = rgba.as_chunks::<4>();
    for &[r, g, b, _a] in chunks {
        rgb.push(r);
        rgb.push(g);
        rgb.push(b);
    }
    rgb
}

fn write_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) -> Result<(), PitchError> {
    let len = u32::try_from(data.len())
        .ok()
        .filter(|&n| n <= 0x7FFF_FFFF)
        .ok_or_else(|| {
            PitchError::BudgetExceeded("PNG chunk exceeds 31-bit specification limit.".to_owned())
        })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = Crc::new();
    crc.update(chunk_type);
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_chunk<'a>(png: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
        let mut pos = 8usize;
        while pos + 12 <= png.len() {
            let len = u32::from_be_bytes(png[pos..pos + 4].try_into().ok()?) as usize;
            let chunk_tag = &png[pos + 4..pos + 8];
            let data_start = pos + 8;
            let data_end = data_start.checked_add(len)?;
            if data_end + 4 > png.len() {
                return None;
            }
            if chunk_tag == tag {
                return Some(&png[data_start..data_end]);
            }
            pos = data_end + 4;
        }
        None
    }

    #[test]
    fn encode_rgba_png_omits_phys_by_default() -> Result<(), PitchError> {
        let px = [255u8, 0, 0, 255];
        let png = encode_rgba_png(1, 1, &px)?;
        assert!(find_chunk(&png, b"pHYs").is_none());
        Ok(())
    }

    #[test]
    fn encode_rgba_png_with_dpi_writes_valid_phys_chunk() -> Result<(), PitchError> {
        let px = [0u8, 255, 0, 255];
        let png = encode_rgba_png_with_dpi(1, 1, &px, Some(300))?;
        let phys = find_chunk(&png, b"pHYs");
        assert!(phys.is_some());
        if let Some(bytes) = phys {
            assert_eq!(bytes.len(), 9);
            assert_eq!(&bytes[0..4], &11811u32.to_be_bytes());
            assert_eq!(&bytes[4..8], &11811u32.to_be_bytes());
            assert_eq!(bytes[8], 1);
        }
        Ok(())
    }

    #[test]
    fn encode_rgba_png_with_zero_dpi_fails() {
        let px = [0u8, 0, 255, 255];
        assert!(encode_rgba_png_with_dpi(1, 1, &px, Some(0)).is_err());
    }

    #[test]
    fn encode_rgba_png_rejects_zero_and_over_31bit_dimensions() {
        assert!(encode_rgba_png(0, 1, &[]).is_err());
        assert!(encode_rgba_png(1, 0, &[]).is_err());
        assert!(encode_rgba_png(0, 0, &[]).is_err());
        assert!(encode_rgba_png(0x8000_0000, 1, &[]).is_err());
    }
}
