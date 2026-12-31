//! PNG encode/decode (8-bit RGB, non-interlaced) and the TIKTIKPX carrier.

use crate::deflate::{
    gzip_compress, gzip_decompress_with_limit, zlib_compress, zlib_decompress_with_limit,
    CodecError,
};

pub const CARRIER_MAGIC: &[u8; 8] = b"TIKTIKPX";
const PNG_SIGNATURE: &[u8; 8] = &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/// Default safety limits for untrusted PNG carriers (64 MiB).
pub const MAX_DECODED_IMAGE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CARRIER_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SEGMENT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    pub max_image_bytes: usize,
    pub max_payload_bytes: usize,
    pub max_segment_bytes: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_image_bytes: MAX_DECODED_IMAGE_BYTES,
            max_payload_bytes: MAX_CARRIER_PAYLOAD_BYTES,
            max_segment_bytes: MAX_SEGMENT_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PngError {
    BadSignature,
    Truncated,
    BadChunk,
    InvalidDimensions,
    SizeOverflow,
    LimitExceeded {
        actual: usize,
        limit: usize,
    },
    Unsupported {
        bit_depth: u8,
        color_type: u8,
        compression: u8,
        filter: u8,
        interlace: u8,
    },
    Inflate(CodecError),
    BadFilter(u8),
    CarrierMagic,
    CarrierTruncated,
}

impl core::fmt::Display for PngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PngError::BadSignature => write!(f, "bad PNG signature"),
            PngError::Truncated => write!(f, "truncated PNG"),
            PngError::BadChunk => write!(f, "bad PNG chunk"),
            PngError::InvalidDimensions => write!(f, "PNG width and height must be positive"),
            PngError::SizeOverflow => write!(f, "PNG header size calculation overflowed"),
            PngError::LimitExceeded { actual, limit } => {
                write!(f, "size {actual} exceeds limit ({limit} bytes)")
            }
            PngError::Unsupported {
                bit_depth,
                color_type,
                compression,
                filter,
                interlace,
            } => write!(
                f,
                "unsupported PNG (bit_depth={bit_depth}, color_type={color_type}, compression={compression}, filter={filter}, interlace={interlace})"
            ),
            PngError::Inflate(e) => write!(f, "PNG inflate: {e}"),
            PngError::BadFilter(t) => write!(f, "bad PNG filter type {t}"),
            PngError::CarrierMagic => write!(f, "missing TIKTIKPX carrier magic"),
            PngError::CarrierTruncated => write!(f, "carrier payload truncated"),
        }
    }
}

impl From<CodecError> for PngError {
    fn from(value: CodecError) -> Self {
        PngError::Inflate(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbImage {
    pub width: u32,
    pub height: u32,
    /// Tight RGB8 pixels, row-major, `width * height * 3` bytes.
    pub pixels: Vec<u8>,
}

fn read_u32_be(data: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(0..4)?.try_into().ok()?))
}

fn chunk_crc(ty: &[u8; 4], data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    c = crate::crc32::crc32_update(c, ty);
    c = crate::crc32::crc32_update(c, data);
    c ^ 0xffff_ffff
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let a = i16::from(a);
    let b = i16::from(b);
    let c = i16::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Unfilter reconstructed RGB8 scanlines (filter types 0–4).
pub fn unfilter_scanlines(
    width: usize,
    height: usize,
    bpp: usize,
    filtered: &[u8],
) -> Result<Vec<u8>, PngError> {
    if width == 0 || height == 0 {
        return Err(PngError::InvalidDimensions);
    }
    let row_stride = width.checked_mul(bpp).ok_or(PngError::SizeOverflow)?;
    let scanline_len = row_stride.checked_add(1).ok_or(PngError::SizeOverflow)?;
    let expected = height
        .checked_mul(scanline_len)
        .ok_or(PngError::SizeOverflow)?;
    let pixel_bytes = height
        .checked_mul(row_stride)
        .ok_or(PngError::SizeOverflow)?;
    if filtered.len() != expected {
        return Err(PngError::Truncated);
    }
    let mut out = vec![0u8; pixel_bytes];
    for y in 0..height {
        let src_row = &filtered[y * scanline_len..(y + 1) * scanline_len];
        let filter = src_row[0];
        let src = &src_row[1..];
        let dest_start = y * row_stride;
        for x in 0..row_stride {
            let raw = src[x];
            let a = if x >= bpp {
                out[dest_start + x - bpp]
            } else {
                0
            };
            let b = if y > 0 {
                out[dest_start + x - row_stride]
            } else {
                0
            };
            let c = if y > 0 && x >= bpp {
                out[dest_start + x - row_stride - bpp]
            } else {
                0
            };
            let val = match filter {
                0 => raw,
                1 => raw.wrapping_add(a),
                2 => raw.wrapping_add(b),
                3 => raw.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => raw.wrapping_add(paeth(a, b, c)),
                other => return Err(PngError::BadFilter(other)),
            };
            out[dest_start + x] = val;
        }
    }
    Ok(out)
}

fn filter_none(width: usize, height: usize, pixels: &[u8]) -> Vec<u8> {
    let row = width * 3;
    let mut out = Vec::with_capacity(height * (1 + row));
    for y in 0..height {
        out.push(0); // None
        out.extend_from_slice(&pixels[y * row..(y + 1) * row]);
    }
    out
}

fn write_chunk(out: &mut Vec<u8>, ty: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(data);
    out.extend_from_slice(&chunk_crc(ty, data).to_be_bytes());
}

/// Encode an 8-bit RGB non-interlaced PNG (filter type 0, stored zlib).
pub fn encode_png_rgb(img: &RgbImage) -> Result<Vec<u8>, PngError> {
    let w = usize::try_from(img.width).map_err(|_| PngError::SizeOverflow)?;
    let h = usize::try_from(img.height).map_err(|_| PngError::SizeOverflow)?;
    if w == 0 || h == 0 {
        return Err(PngError::InvalidDimensions);
    }
    let expected = w
        .checked_mul(h)
        .and_then(|v| v.checked_mul(3))
        .ok_or(PngError::SizeOverflow)?;
    if img.pixels.len() != expected {
        return Err(PngError::BadChunk);
    }
    let filtered = filter_none(w, h, &img.pixels);
    let compressed = zlib_compress(&filtered);

    let mut out = Vec::with_capacity(compressed.len() + 128);
    out.extend_from_slice(PNG_SIGNATURE);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&img.width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&img.height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // color type RGB
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    write_chunk(&mut out, b"IHDR", &ihdr);
    write_chunk(&mut out, b"IDAT", &compressed);
    write_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

/// Decode an 8-bit RGB non-interlaced PNG using the default safety limits.
pub fn decode_png_rgb(data: &[u8]) -> Result<RgbImage, PngError> {
    decode_png_rgb_with_limit(data, MAX_DECODED_IMAGE_BYTES)
}

/// Decode an 8-bit RGB non-interlaced PNG with an explicit inflated-size cap.
pub fn decode_png_rgb_with_limit(
    data: &[u8],
    max_image_bytes: usize,
) -> Result<RgbImage, PngError> {
    if data.len() < 8 || &data[0..8] != PNG_SIGNATURE {
        return Err(PngError::BadSignature);
    }
    let mut i = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut compression = 0u8;
    let mut filter = 0u8;
    let mut interlace = 0u8;
    let mut saw_ihdr = false;
    let mut idat = Vec::new();

    while i + 12 <= data.len() {
        let len = read_u32_be(&data[i..]).ok_or(PngError::Truncated)? as usize;
        let data_start = i.checked_add(8).ok_or(PngError::SizeOverflow)?;
        let data_end = data_start.checked_add(len).ok_or(PngError::SizeOverflow)?;
        let crc_end = data_end.checked_add(4).ok_or(PngError::SizeOverflow)?;
        let ty = data.get(i + 4..data_start).ok_or(PngError::Truncated)?;
        let chunk_data = data.get(data_start..data_end).ok_or(PngError::Truncated)?;
        let crc_bytes = data.get(data_end..crc_end).ok_or(PngError::Truncated)?;
        let expect = u32::from_be_bytes(crc_bytes.try_into().unwrap());
        let mut ty_arr = [0u8; 4];
        ty_arr.copy_from_slice(ty);
        if chunk_crc(&ty_arr, chunk_data) != expect {
            return Err(PngError::BadChunk);
        }
        match ty {
            b"IHDR" => {
                if len != 13 {
                    return Err(PngError::BadChunk);
                }
                width = read_u32_be(&chunk_data[0..4]).unwrap();
                height = read_u32_be(&chunk_data[4..8]).unwrap();
                bit_depth = chunk_data[8];
                color_type = chunk_data[9];
                compression = chunk_data[10];
                filter = chunk_data[11];
                interlace = chunk_data[12];
                saw_ihdr = true;
            }
            b"IDAT" => idat.extend_from_slice(chunk_data),
            b"IEND" => break,
            _ => {}
        }
        i = crc_end;
    }

    if !saw_ihdr {
        return Err(PngError::Truncated);
    }
    if width == 0 || height == 0 {
        return Err(PngError::InvalidDimensions);
    }
    if bit_depth != 8 || color_type != 2 || compression != 0 || filter != 0 || interlace != 0 {
        return Err(PngError::Unsupported {
            bit_depth,
            color_type,
            compression,
            filter,
            interlace,
        });
    }
    if idat.is_empty() {
        return Err(PngError::Truncated);
    }

    let w = usize::try_from(width).map_err(|_| PngError::SizeOverflow)?;
    let h = usize::try_from(height).map_err(|_| PngError::SizeOverflow)?;
    let row_stride = w.checked_mul(3).ok_or(PngError::SizeOverflow)?;
    let scanline_len = row_stride.checked_add(1).ok_or(PngError::SizeOverflow)?;
    let expected = h.checked_mul(scanline_len).ok_or(PngError::SizeOverflow)?;
    if expected > max_image_bytes {
        return Err(PngError::LimitExceeded {
            actual: expected,
            limit: max_image_bytes,
        });
    }

    let inflated = zlib_decompress_with_limit(&idat, expected)?;
    let pixels = unfilter_scanlines(w, h, 3, &inflated)?;
    Ok(RgbImage {
        width,
        height,
        pixels,
    })
}

fn carrier_dims(payload_bytes: usize, width: u32) -> Result<(u32, u32), PngError> {
    let width = width.max(1);
    let row = usize::try_from(width)
        .ok()
        .and_then(|w| w.checked_mul(3))
        .ok_or(PngError::SizeOverflow)?;
    let rows = payload_bytes.div_ceil(row).max(1);
    let h = u32::try_from(rows).map_err(|_| PngError::SizeOverflow)?;
    Ok((width, h))
}

/// Pack an MPEG-TS (or any) byte blob into a PNG carrier frame.
pub fn pack_carrier(ts: &[u8], width: u32) -> Result<Vec<u8>, PngError> {
    let gz = gzip_compress(ts);
    let gz_len = u32::try_from(gz.len()).map_err(|_| PngError::SizeOverflow)?;
    let total = 12usize.checked_add(gz.len()).ok_or(PngError::SizeOverflow)?;
    let (w, h) = carrier_dims(total, width)?;
    let cap = (w as usize)
        .checked_mul(h as usize)
        .and_then(|v| v.checked_mul(3))
        .ok_or(PngError::SizeOverflow)?;
    let mut pixels = vec![0u8; cap];
    pixels[0..8].copy_from_slice(CARRIER_MAGIC);
    pixels[8..12].copy_from_slice(&gz_len.to_be_bytes());
    pixels[12..12 + gz.len()].copy_from_slice(&gz);
    encode_png_rgb(&RgbImage {
        width: w,
        height: h,
        pixels,
    })
}

/// Unpack MPEG-TS bytes from a PNG carrier frame using default safety limits.
pub fn unpack_carrier(png: &[u8]) -> Result<Vec<u8>, PngError> {
    unpack_carrier_with_limits(png, DecodeLimits::default())
}

/// Unpack MPEG-TS bytes from a PNG carrier frame with explicit size bounds.
pub fn unpack_carrier_with_limits(png: &[u8], limits: DecodeLimits) -> Result<Vec<u8>, PngError> {
    let img = decode_png_rgb_with_limit(png, limits.max_image_bytes)?;
    if img.pixels.len() < 12 || &img.pixels[0..8] != CARRIER_MAGIC {
        return Err(PngError::CarrierMagic);
    }
    let len = read_u32_be(&img.pixels[8..12]).unwrap() as usize;
    if len > limits.max_payload_bytes {
        return Err(PngError::LimitExceeded {
            actual: len,
            limit: limits.max_payload_bytes,
        });
    }
    let end = 12usize.checked_add(len).ok_or(PngError::SizeOverflow)?;
    if img.pixels.len() < end {
        return Err(PngError::CarrierTruncated);
    }
    Ok(gzip_decompress_with_limit(
        &img.pixels[12..end],
        limits.max_segment_bytes,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_roundtrip_pixels() {
        let img = RgbImage {
            width: 4,
            height: 2,
            pixels: vec![
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                24,
            ],
        };
        let png = encode_png_rgb(&img).unwrap();
        assert!(png.starts_with(PNG_SIGNATURE));
        let dec = decode_png_rgb(&png).unwrap();
        assert_eq!(dec, img);
    }

    #[test]
    fn unfilter_types() {
        // Build a 2x1 RGB image with filter type 1 (Sub) manually and decode path via unfilter.
        let width = 2usize;
        let height = 1usize;
        // filter=1, then bytes relative to left
        let filtered = vec![
            1, // Sub
            10, 20, 30, // first pixel absolute (left=0)
            1, 2, 3, // second = prev + these
        ];
        let pixels = unfilter_scanlines(width, height, 3, &filtered).unwrap();
        assert_eq!(pixels, vec![10, 20, 30, 11, 22, 33]);
    }

    #[test]
    fn carrier_roundtrip() {
        let ts: Vec<u8> = (0..188 * 3).map(|i| (i % 256) as u8).collect();
        let png = pack_carrier(&ts, 64).unwrap();
        let out = unpack_carrier(&png).unwrap();
        assert_eq!(out, ts);
        // measure output
        assert!(png.len() > 100);
        assert_eq!(out.len(), ts.len());
    }

    #[test]
    fn png_crc_uses_type_and_data() {
        let img = RgbImage {
            width: 1,
            height: 1,
            pixels: vec![255, 0, 0],
        };
        let png = encode_png_rgb(&img).unwrap();
        // IHDR: sig8 + len4 + type4 + data13 + crc4 → crc at offset 8+4+4+13 = 29
        let mut bad = png.clone();
        bad[29] ^= 0xff;
        assert!(decode_png_rgb(&bad).is_err());
    }

    fn raw_png_with_ihdr(ihdr: [u8; 13], idat: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PNG_SIGNATURE);
        write_chunk(&mut out, b"IHDR", &ihdr);
        write_chunk(&mut out, b"IDAT", idat);
        write_chunk(&mut out, b"IEND", &[]);
        out
    }

    #[test]
    fn rejects_invalid_compression_and_filter_bytes_in_ihdr() {
        let idat = zlib_compress(&[0, 1, 2, 3]);
        // Non-zero compression byte (index 10)
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&1u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&1u32.to_be_bytes());
        ihdr[8] = 8;
        ihdr[9] = 2;
        ihdr[10] = 1;
        let bad_comp = raw_png_with_ihdr(ihdr, &idat);
        assert!(matches!(
            decode_png_rgb(&bad_comp),
            Err(PngError::Unsupported { compression: 1, .. })
        ));

        // Non-zero filter method byte (index 11)
        ihdr[10] = 0;
        ihdr[11] = 2;
        let bad_filt = raw_png_with_ihdr(ihdr, &idat);
        assert!(matches!(
            decode_png_rgb(&bad_filt),
            Err(PngError::Unsupported { filter: 2, .. })
        ));
    }

    #[test]
    fn rejects_overflow_and_zero_dimensions_without_panicking() {
        let idat = zlib_compress(&[0, 1, 2, 3]);
        // Zero width
        let mut zero_w = [0u8; 13];
        zero_w[4..8].copy_from_slice(&4u32.to_be_bytes());
        zero_w[8] = 8;
        zero_w[9] = 2;
        assert_eq!(
            decode_png_rgb(&raw_png_with_ihdr(zero_w, &idat)),
            Err(PngError::InvalidDimensions)
        );

        // Huge dimensions that would overflow or exceed cap
        let mut huge = [0u8; 13];
        huge[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        huge[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        huge[8] = 8;
        huge[9] = 2;
        let err = decode_png_rgb(&raw_png_with_ihdr(huge, &idat)).unwrap_err();
        assert!(matches!(
            err,
            PngError::SizeOverflow | PngError::LimitExceeded { .. }
        ));
    }

    #[test]
    fn unpack_carrier_enforces_limits() {
        let ts = vec![0x47u8; 16 * 1024];
        let png = pack_carrier(&ts, 64).unwrap();

        let err_seg = unpack_carrier_with_limits(
            &png,
            DecodeLimits {
                max_segment_bytes: 1024,
                ..DecodeLimits::default()
            },
        )
        .unwrap_err();
        assert_eq!(err_seg, PngError::Inflate(CodecError::OutputLimit));

        let err_payload = unpack_carrier_with_limits(
            &png,
            DecodeLimits {
                max_payload_bytes: 16,
                ..DecodeLimits::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err_payload, PngError::LimitExceeded { .. }));

        let err_img = unpack_carrier_with_limits(
            &png,
            DecodeLimits {
                max_image_bytes: 32,
                ..DecodeLimits::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err_img, PngError::LimitExceeded { .. }));
    }
}
