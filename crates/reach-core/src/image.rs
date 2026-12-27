use crate::error::{Failure, Result};
use base64::Engine;
use image::{
    DynamicImage, GenericImageView, ImageDecoder, ImageFormat, Limits, codecs::jpeg::JpegEncoder,
    imageops::FilterType, metadata::Orientation,
};
use serde::{Deserialize, Serialize};
use std::{io::Cursor, path::PathBuf};

pub const DEFAULT_MAX_DIM: u32 = 1568;
const MAX_WIRE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const TRANSCODE_THRESHOLD_BYTES: usize = 512 * 1024;
const MAX_IMAGE_DIM: u32 = 16384;
const MAX_IMAGE_PIXELS: u64 = 64_000_000;
const MAX_DECODE_ALLOC: u64 = 128 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub struct Image {
    pub path: PathBuf,
    pub mime_type: String,
    pub bytes: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing)]
    pub original_width: Option<u32>,
    #[serde(default, skip_serializing)]
    pub original_height: Option<u32>,
    #[serde(default, skip_serializing)]
    pub resized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_path: Option<String>,
    #[serde(skip)]
    pub data: String,
}

impl std::fmt::Debug for Image {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Image")
            .field("path", &self.path)
            .field("mime_type", &self.mime_type)
            .field("bytes", &self.bytes)
            .field("sha256", &self.sha256)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("original_width", &self.original_width)
            .field("original_height", &self.original_height)
            .field("resized", &self.resized)
            .field("download_path", &self.download_path)
            .field("data", &format!("<{} b64 bytes>", self.data.len()))
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub max_dim: u32,
    pub original: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            max_dim: DEFAULT_MAX_DIM,
            original: false,
        }
    }
}
impl Options {
    pub(crate) fn read_cap(self) -> usize {
        if self.original {
            MAX_WIRE_BYTES
        } else {
            MAX_SOURCE_BYTES
        }
    }
}

fn is_animated_png(bytes: &[u8]) -> bool {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 8 || &bytes[..8] != PNG_SIG {
        return false;
    }
    let mut offset = 8usize;
    let mut chunks = 0usize;
    let mut seen_ihdr = false;
    while offset + 8 <= bytes.len() && chunks < 256 {
        chunks += 1;
        let len = u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        let chunk_type = &bytes[offset + 4..offset + 8];
        if chunk_type == b"IHDR" {
            seen_ihdr = true;
        } else if chunk_type == b"acTL" {
            if !seen_ihdr || len != 8 {
                return false;
            }
            let Some(data) = offset
                .checked_add(16)
                .and_then(|end| bytes.get(offset + 8..end))
            else {
                return false;
            };
            let num_frames = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            return num_frames > 1;
        } else if chunk_type == b"IDAT" || chunk_type == b"IEND" {
            return false;
        }
        let Some(next) = offset.checked_add(12).and_then(|n| n.checked_add(len)) else {
            return false;
        };
        offset = next;
    }
    false
}

fn is_animated_webp(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || !bytes.starts_with(b"RIFF") || &bytes[8..12] != b"WEBP" {
        return false;
    }
    let mut pos = 12usize;
    while let Some(header) = bytes.get(pos..pos + 8) {
        let fourcc = &header[0..4];
        let chunk_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let payload_start = pos + 8;
        if fourcc == b"ANIM" {
            return true;
        }
        if fourcc == b"VP8X"
            && let Some(&flags) = bytes.get(payload_start)
            && (flags & 0x02) != 0
        {
            return true;
        }
        let padded = chunk_len.saturating_add(chunk_len & 1);
        match payload_start.checked_add(padded) {
            Some(next) if next > pos => pos = next,
            _ => break,
        }
    }
    false
}

fn decode_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    limits
}

// Fast header-only dimension probe: reject invalid/zero headers and decompression bombs pre-decode.
fn probe_dimensions(bytes: &[u8]) -> Result<(u32, u32)> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| {
            Failure::invalid("Invalid or corrupted image header (missing or zero dimensions)")
        })?;
    reader.limits(decode_limits());
    let (ow, oh) = match reader.into_dimensions() {
        Ok((w, h)) if w > 0 && h > 0 => (w, h),
        Err(image::ImageError::Limits(e)) => {
            return Err(Failure::invalid(format!(
                "Image dimensions exceed maximum allowed ({MAX_IMAGE_DIM}px per side, {MAX_IMAGE_PIXELS} pixels): {e}"
            )));
        }
        _ => {
            return Err(Failure::invalid(
                "Invalid or corrupted image header (missing or zero dimensions)",
            ));
        }
    };
    if ow > MAX_IMAGE_DIM || oh > MAX_IMAGE_DIM || (ow as u64) * (oh as u64) > MAX_IMAGE_PIXELS {
        return Err(Failure::invalid(format!(
            "Image dimensions {ow}x{oh} exceed maximum allowed ({MAX_IMAGE_DIM}px per side, {MAX_IMAGE_PIXELS} pixels)"
        )));
    }
    Ok((ow, oh))
}

fn decode_and_resize(
    bytes: &[u8],
    opts: Options,
) -> std::result::Result<(DynamicImage, bool, bool), String> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| format!("Failed to read image format: {e}"))?;
    reader.limits(decode_limits());
    let mut decoder = reader
        .into_decoder()
        .map_err(|e| format!("Failed to initialize image decoder: {e}"))?;
    let total_bytes = decoder.total_bytes();
    if total_bytes > MAX_DECODE_ALLOC {
        return Err(format!(
            "Decoded image buffer ({total_bytes} bytes) exceeds maximum allowed ({MAX_DECODE_ALLOC} bytes)"
        ));
    }
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let decoded =
        DynamicImage::from_decoder(decoder).map_err(|e| format!("Failed to decode image: {e}"))?;
    let (dw, dh) = decoded.dimensions();
    let did_resize = !opts.original && (dw > opts.max_dim || dh > opts.max_dim);
    // Resize before applying EXIF orientation so 90/270-degree rotation operates on the
    // smaller resized buffer instead of duplicating a full-size decoded image.
    let mut processed = if did_resize {
        decoded.resize(opts.max_dim, opts.max_dim, FilterType::Triangle)
    } else {
        decoded
    };
    processed.apply_orientation(orientation);
    Ok((processed, did_resize, swaps_dimensions(orientation)))
}

fn reencode_image(processed: DynamicImage) -> std::result::Result<(Vec<u8>, &'static str), String> {
    let has_alpha = processed.color().has_alpha()
        && match processed.as_rgba8() {
            Some(rgba) => rgba.pixels().any(|p| p[3] < 255),
            None => processed.to_rgba8().pixels().any(|p| p[3] < 255),
        };
    let mut encoded = Vec::new();
    let mime = if has_alpha {
        processed
            .write_to(&mut Cursor::new(&mut encoded), ImageFormat::Png)
            .map_err(|e| format!("PNG encode error: {e}"))?;
        "image/png"
    } else {
        let rgb = processed.into_rgb8();
        let mut enc = JpegEncoder::new_with_quality(&mut encoded, 88);
        enc.encode_image(&rgb)
            .map_err(|e| format!("JPEG encode error: {e}"))?;
        "image/jpeg"
    };
    Ok((encoded, mime))
}

#[cfg(test)]
use std::io::Read;
#[cfg(test)]
pub fn load_open_with_options(path: PathBuf, file: std::fs::File, opts: Options) -> Result<Image> {
    let read_cap = opts.read_cap();
    let cap = file
        .metadata()
        .ok()
        .map_or(0, |m| (m.len() as usize).min(read_cap + 1));
    let mut raw = Vec::with_capacity(cap);
    file.take(read_cap as u64 + 1).read_to_end(&mut raw)?;
    load_bytes_with_options(path, raw, opts)
}

fn run_decoder_guarded<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(Failure::invalid(
            "Image decoder rejected malformed image data",
        )),
    }
}

fn swaps_dimensions(orientation: Orientation) -> bool {
    matches!(
        orientation,
        Orientation::Rotate90
            | Orientation::Rotate270
            | Orientation::Rotate90FlipH
            | Orientation::Rotate270FlipH
    )
}

fn probe_orientation(bytes: &[u8]) -> Orientation {
    let Ok(mut reader) = image::ImageReader::new(Cursor::new(bytes)).with_guessed_format() else {
        return Orientation::NoTransforms;
    };
    reader.limits(decode_limits());
    let Ok(mut decoder) = reader.into_decoder() else {
        return Orientation::NoTransforms;
    };
    decoder.orientation().unwrap_or(Orientation::NoTransforms)
}

pub fn load_bytes_with_options(path: PathBuf, raw: Vec<u8>, opts: Options) -> Result<Image> {
    if raw.len() > opts.read_cap() {
        return Err(Failure::invalid(if opts.original {
            "Image exceeds 8 MiB (omit `original_image` to auto-resize)"
        } else {
            "Image exceeds 32 MiB"
        }));
    }
    let orig_mime = detect_mime(&raw).ok_or_else(|| {
        Failure::invalid("Unsupported image signature; use PNG, JPEG, GIF or WebP")
    })?;
    let sha256 = crate::util::hash(&raw);

    let mut out_bytes = raw;
    let mut out_mime = orig_mime.to_owned();

    let (ow, oh) = run_decoder_guarded(|| probe_dimensions(&out_bytes))?;

    let mut width = Some(ow);
    let mut height = Some(oh);
    let mut original_width = None;
    let mut original_height = None;
    let mut resized = false;
    let mut reencoded = false;

    let is_animated = orig_mime == "image/gif"
        || (orig_mime == "image/webp" && is_animated_webp(&out_bytes))
        || (orig_mime == "image/png" && is_animated_png(&out_bytes));
    let need_resize = !opts.original && (ow > opts.max_dim || oh > opts.max_dim);
    let must_reencode = need_resize || out_bytes.len() > MAX_WIRE_BYTES;
    let skip_reencode_animated = is_animated && !need_resize && out_bytes.len() <= MAX_WIRE_BYTES;
    let need_shrink =
        !opts.original && !skip_reencode_animated && out_bytes.len() > TRANSCODE_THRESHOLD_BYTES;

    if must_reencode || need_shrink {
        let (processed, did_resize, swapped) =
            run_decoder_guarded(|| decode_and_resize(&out_bytes, opts).map_err(Failure::invalid))?;
        let (nw, nh) = processed.dimensions();
        let (encoded, cmime) =
            run_decoder_guarded(|| reencode_image(processed).map_err(Failure::invalid))?;
        if need_resize
            || did_resize
            || out_bytes.len() > MAX_WIRE_BYTES
            || encoded.len() < out_bytes.len()
        {
            if did_resize {
                let (orig_w, orig_h) = if swapped { (oh, ow) } else { (ow, oh) };
                original_width = Some(orig_w);
                original_height = Some(orig_h);
                resized = true;
            }
            width = Some(nw);
            height = Some(nh);
            out_bytes = encoded;
            out_mime = cmime.to_owned();
            reencoded = true;
        }
    }

    if !reencoded {
        let orient = run_decoder_guarded(|| Ok(probe_orientation(&out_bytes)))
            .unwrap_or(Orientation::NoTransforms);
        if swaps_dimensions(orient) {
            std::mem::swap(&mut width, &mut height);
        }
    }

    if out_bytes.len() > MAX_WIRE_BYTES {
        return Err(Failure::invalid("Image exceeds 8 MiB after resizing"));
    }

    Ok(Image {
        path: crate::util::clean_path(&path),
        mime_type: out_mime,
        bytes: out_bytes.len(),
        sha256,
        width,
        height,
        original_width,
        original_height,
        resized,
        download_path: None,
        data: base64::engine::general_purpose::STANDARD.encode(out_bytes),
    })
}

pub fn detect_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() > 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;

    #[test]
    fn auto_resizes_large_images_and_honors_original_opt_out() {
        let d = tempfile::tempdir().unwrap();
        let img_path = d.path().join("render_4k.png");
        let mut buf = image::RgbImage::new(2400, 1600);
        for (x, y, p) in buf.enumerate_pixels_mut() {
            *p = image::Rgb([(x % 256) as u8, (y % 256) as u8, ((x + y) % 256) as u8]);
        }
        buf.save_with_format(&img_path, ImageFormat::Png).unwrap();
        let orig_bytes = std::fs::metadata(&img_path).unwrap().len() as usize;

        let resized = load_open_with_options(
            img_path.clone(),
            std::fs::File::open(&img_path).unwrap(),
            Options::default(),
        )
        .unwrap();
        assert!(resized.resized);
        assert_eq!(resized.mime_type, "image/jpeg");
        assert_eq!(resized.original_width, Some(2400));
        assert_eq!(resized.original_height, Some(1600));
        assert_eq!(resized.width, Some(DEFAULT_MAX_DIM));
        assert!(
            resized.bytes < orig_bytes,
            "resized {} should be smaller than original {}",
            resized.bytes,
            orig_bytes
        );

        let full = load_open_with_options(
            img_path.clone(),
            std::fs::File::open(&img_path).unwrap(),
            Options {
                max_dim: DEFAULT_MAX_DIM,
                original: true,
            },
        )
        .unwrap();
        assert!(!full.resized);
        assert_eq!(full.mime_type, "image/png");
        assert_eq!(full.bytes, orig_bytes);
        assert_eq!(full.sha256, resized.sha256);
    }

    #[test]
    fn rejects_forged_png_bomb_and_truncated_jpeg() {
        // Forged 30000x30000 PNG IHDR header
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&30_000u32.to_be_bytes());
        png.extend_from_slice(&30_000u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]); // bit depth, color type, compression, filter, interlace
        png.extend_from_slice(&0u32.to_be_bytes()); // dummy CRC (dimensions probe reads IHDR width/height)
        let err = load_bytes_with_options(PathBuf::from("bomb.png"), png, Options::default())
            .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);

        // Truncated JPEG
        let err = load_bytes_with_options(
            PathBuf::from("trunc.jpg"),
            b"\xff\xd8\xff".to_vec(),
            Options::default(),
        )
        .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
    }

    #[test]
    fn rejects_rgba16_png_exceeding_max_decode_alloc() {
        // Construct a valid-header 8000x8000 16-bit RGBA PNG (64M pixels <= MAX_IMAGE_PIXELS,
        // but 8000 * 8000 * 8 = 512 MiB > MAX_DECODE_ALLOC = 128 MiB).
        fn crc32(data: &[u8]) -> u32 {
            let mut crc: u32 = 0xffff_ffff;
            for &b in data {
                crc ^= b as u32;
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xedb8_8320 & mask);
                }
            }
            !crc
        }
        fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(payload);
            let mut crc_input = Vec::with_capacity(4 + payload.len());
            crc_input.extend_from_slice(kind);
            crc_input.extend_from_slice(payload);
            out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
        }
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&8000u32.to_be_bytes());
        ihdr.extend_from_slice(&8000u32.to_be_bytes());
        ihdr.extend_from_slice(&[16, 6, 0, 0, 0]); // 16-bit RGBA
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(
            &mut png,
            b"IDAT",
            &[
                0x78, 0x01, 0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
            ],
        );
        push_chunk(&mut png, b"IEND", &[]);

        let err =
            load_bytes_with_options(PathBuf::from("rgba16_512m.png"), png, Options::default())
                .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert!(
            err.message.contains("exceeds maximum allowed"),
            "unexpected error: {}",
            err.message
        );
    }

    #[test]
    fn resizes_before_applying_exif_orientation() {
        // Create a 2000x1000 JPEG and inject an APP1 EXIF segment with Orientation = 6 (Rotate90).
        let buf = image::RgbImage::from_fn(2000, 1000, |x, y| {
            image::Rgb([(x % 256) as u8, (y % 256) as u8, 128])
        });
        let mut jpeg = Vec::new();
        let mut enc = JpegEncoder::new_with_quality(&mut jpeg, 80);
        enc.encode_image(&buf).unwrap();
        assert_eq!(&jpeg[0..2], b"\xff\xd8");
        // Build minimal big-endian TIFF EXIF APP1 payload with Orientation tag (0x0112) = 6.
        let exif_body: Vec<u8> = vec![
            b'E', b'x', b'i', b'f', 0, 0, // Exif\0\0
            b'M', b'M', 0x00, 0x2a, // Big-endian TIFF header
            0x00, 0x00, 0x00, 0x08, // IFD0 offset = 8
            0x00, 0x01, // 1 entry
            0x01, 0x12, // Tag: Orientation
            0x00, 0x03, // Type: SHORT
            0x00, 0x00, 0x00, 0x01, // Count: 1
            0x00, 0x06, 0x00, 0x00, // Value: 6 (Rotate90)
            0x00, 0x00, 0x00, 0x00, // Next IFD = 0
        ];
        let mut with_exif = Vec::with_capacity(jpeg.len() + exif_body.len() + 4);
        with_exif.extend_from_slice(&jpeg[0..2]);
        with_exif.extend_from_slice(b"\xff\xe1");
        with_exif.extend_from_slice(&((exif_body.len() + 2) as u16).to_be_bytes());
        with_exif.extend_from_slice(&exif_body);
        with_exif.extend_from_slice(&jpeg[2..]);

        let img = load_bytes_with_options(
            PathBuf::from("oriented.jpg"),
            with_exif,
            Options {
                max_dim: 400,
                original: false,
            },
        )
        .unwrap();
        assert!(img.resized);
        assert_eq!(img.width, Some(200));
        assert_eq!(img.height, Some(400));
        assert_eq!(img.original_width, Some(1000));
        assert_eq!(img.original_height, Some(2000));
    }

    #[test]
    fn image_debug_redacts_base64_data() {
        let img = Image {
            path: PathBuf::from("secret.png"),
            mime_type: "image/png".to_owned(),
            bytes: 12,
            sha256: "abc".to_owned(),
            width: Some(10),
            height: Some(20),
            original_width: None,
            original_height: None,
            resized: false,
            download_path: None,
            data: "SUPER_SECRET_BASE64".to_owned(),
        };
        let dbg = format!("{img:?}");
        assert!(dbg.contains("<19 b64 bytes>"), "got: {dbg}");
        assert!(!dbg.contains("SUPER_SECRET_BASE64"), "leaked data: {dbg}");
    }

    #[test]
    fn run_decoder_guarded_catches_panic() {
        let err = run_decoder_guarded::<()>(|| panic!("boom")).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert_eq!(err.message, "Image decoder rejected malformed image data");
    }

    #[test]
    fn passthrough_swaps_dimensions_for_exif_orientation_6() {
        let buf = image::RgbImage::from_fn(200, 100, |x, y| {
            image::Rgb([(x % 256) as u8, (y % 256) as u8, 64])
        });
        let mut jpeg = Vec::new();
        let mut enc = JpegEncoder::new_with_quality(&mut jpeg, 80);
        enc.encode_image(&buf).unwrap();
        let exif_body: Vec<u8> = vec![
            b'E', b'x', b'i', b'f', 0, 0, b'M', b'M', 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08, 0x00,
            0x01, 0x01, 0x12, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00,
        ];
        let mut with_exif = Vec::with_capacity(jpeg.len() + exif_body.len() + 4);
        with_exif.extend_from_slice(&jpeg[0..2]);
        with_exif.extend_from_slice(b"\xff\xe1");
        with_exif.extend_from_slice(&((exif_body.len() + 2) as u16).to_be_bytes());
        with_exif.extend_from_slice(&exif_body);
        with_exif.extend_from_slice(&jpeg[2..]);

        let img = load_bytes_with_options(
            PathBuf::from("passthrough_exif6.jpg"),
            with_exif,
            Options {
                max_dim: DEFAULT_MAX_DIM,
                original: true,
            },
        )
        .unwrap();
        assert!(!img.resized);
        assert_eq!(img.width, Some(100));
        assert_eq!(img.height, Some(200));
    }

    #[test]
    fn detects_and_preserves_apng_without_flattening_to_static() {
        // Minimal valid 2x2 PNG with an `acTL` chunk inserted before `IDAT`, padded past TRANSCODE_THRESHOLD_BYTES.
        let mut base = Vec::new();
        let dyn_img = DynamicImage::new_rgba8(2, 2);
        dyn_img
            .write_to(&mut Cursor::new(&mut base), ImageFormat::Png)
            .unwrap();
        let idat_pos = base.windows(4).position(|w| w == b"IDAT").unwrap() - 4;
        let mut apng = Vec::with_capacity(base.len() + TRANSCODE_THRESHOLD_BYTES + 128);
        apng.extend_from_slice(&base[..idat_pos]);
        // Inject acTL chunk (8 bytes data: num_frames=2, num_plays=0)
        apng.extend_from_slice(&8u32.to_be_bytes());
        apng.extend_from_slice(b"acTL");
        apng.extend_from_slice(&2u32.to_be_bytes());
        apng.extend_from_slice(&0u32.to_be_bytes());
        apng.extend_from_slice(&0u32.to_be_bytes()); // CRC (not checked by is_animated_png)
        // Inject large tEXt ancillary chunk before IDAT so size > TRANSCODE_THRESHOLD_BYTES
        let pad = vec![b'a'; TRANSCODE_THRESHOLD_BYTES + 1024];
        apng.extend_from_slice(&(pad.len() as u32).to_be_bytes());
        apng.extend_from_slice(b"tEXt");
        apng.extend_from_slice(&pad);
        apng.extend_from_slice(&0u32.to_be_bytes());
        apng.extend_from_slice(&base[idat_pos..]);

        assert!(is_animated_png(&apng));
        let img =
            load_bytes_with_options(PathBuf::from("anim.png"), apng.clone(), Options::default())
                .unwrap();
        assert_eq!(img.mime_type, "image/png");
        assert_eq!(img.bytes, apng.len());
        assert!(!img.resized);
    }
}
