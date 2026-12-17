use crate::{
    error::{Failure, Result},
    operation::ImageArgs,
    policy::Policy,
};
use base64::Engine;
use image::{
    DynamicImage, GenericImageView, ImageDecoder, ImageFormat, Limits, codecs::jpeg::JpegEncoder,
    imageops::FilterType, metadata::Orientation,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

pub const DEFAULT_MAX_DIM: u32 = 1568;
const MAX_WIRE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const TRANSCODE_THRESHOLD_BYTES: usize = 512 * 1024;
const MAX_IMAGE_DIM: u32 = 16384;
const MAX_IMAGE_PIXELS: u64 = 64_000_000;
const MAX_DECODE_ALLOC: u64 = 128 * 1024 * 1024;

use crate::util::is_false;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Image {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub mime_type: String,
    pub bytes: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_height: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub resized: bool,
    #[serde(skip)]
    pub data: String,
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

pub fn load_open(path: PathBuf, file: std::fs::File) -> Result<Image> {
    load_open_with_options(path, file, Options::default())
}

pub fn load_open_with_options(path: PathBuf, file: std::fs::File, opts: Options) -> Result<Image> {
    let read_cap = if opts.original {
        MAX_WIRE_BYTES
    } else {
        MAX_SOURCE_BYTES
    };
    let cap = file
        .metadata()
        .ok()
        .map_or(0, |m| (m.len() as usize).min(read_cap + 1));
    let mut raw = Vec::with_capacity(cap);
    file.take(read_cap as u64 + 1).read_to_end(&mut raw)?;
    load_bytes_with_options(path, raw, opts)
}

pub fn load_bytes_with_options(path: PathBuf, raw: Vec<u8>, opts: Options) -> Result<Image> {
    let read_cap = if opts.original {
        MAX_WIRE_BYTES
    } else {
        MAX_SOURCE_BYTES
    };
    if raw.len() > read_cap {
        return Err(Failure::invalid(if opts.original {
            "Image exceeds 8 MiB (omit `original_image` to auto-resize)"
        } else {
            "Image exceeds 32 MiB"
        }));
    }
    let orig_mime = detect_mime(&raw).ok_or_else(|| {
        Failure::invalid("Unsupported image signature; use PNG, JPEG, GIF or WebP")
    })?;
    let sha256 = crate::files::hash(&raw);

    let mut out_bytes = raw;
    let mut out_mime = orig_mime.to_owned();

    // Fast header-only dimension probe: reject invalid/zero headers and decompression bombs pre-decode.
    let header_dims = image::ImageReader::new(Cursor::new(&out_bytes))
        .with_guessed_format()
        .ok()
        .and_then(|r| r.into_dimensions().ok());
    let (ow, oh) = match header_dims {
        Some((w, h)) if w > 0 && h > 0 => (w, h),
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

    let mut width = Some(ow);
    let mut height = Some(oh);
    let mut original_width = None;
    let mut original_height = None;
    let mut resized = false;

    let is_animated =
        orig_mime == "image/gif" || (orig_mime == "image/webp" && is_animated_webp(&out_bytes));
    let need_resize = !opts.original && (ow > opts.max_dim || oh > opts.max_dim);
    let must_reencode = need_resize || out_bytes.len() > MAX_WIRE_BYTES;
    let skip_reencode_animated = is_animated && !need_resize && out_bytes.len() <= MAX_WIRE_BYTES;
    let need_shrink =
        !opts.original && !skip_reencode_animated && out_bytes.len() > TRANSCODE_THRESHOLD_BYTES;

    if must_reencode || need_shrink {
        let decode_res = (|| -> std::result::Result<DynamicImage, String> {
            let mut reader = image::ImageReader::new(Cursor::new(&out_bytes))
                .with_guessed_format()
                .map_err(|e| format!("Failed to read image format: {e}"))?;
            let mut limits = Limits::default();
            limits.max_image_width = Some(MAX_IMAGE_DIM);
            limits.max_image_height = Some(MAX_IMAGE_DIM);
            limits.max_alloc = Some(MAX_DECODE_ALLOC);
            reader.limits(limits);
            let mut decoder = reader
                .into_decoder()
                .map_err(|e| format!("Failed to initialize image decoder: {e}"))?;
            let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
            let mut decoded = DynamicImage::from_decoder(decoder)
                .map_err(|e| format!("Failed to decode image: {e}"))?;
            decoded.apply_orientation(orientation);
            Ok(decoded)
        })();
        match decode_res {
            Ok(decoded) => {
                let (dw, dh) = decoded.dimensions();
                let need_resize_after_orient =
                    !opts.original && (dw > opts.max_dim || dh > opts.max_dim);
                let processed = if need_resize_after_orient {
                    decoded.resize(opts.max_dim, opts.max_dim, FilterType::Triangle)
                } else {
                    decoded
                };
                let (nw, nh) = processed.dimensions();
                let has_alpha = processed.color().has_alpha()
                    && match processed.as_rgba8() {
                        Some(rgba) => rgba.pixels().any(|p| p[3] < 255),
                        None => processed.to_rgba8().pixels().any(|p| p[3] < 255),
                    };
                let mut encoded = Vec::new();
                let candidate_mime = if has_alpha {
                    if processed
                        .write_to(&mut Cursor::new(&mut encoded), ImageFormat::Png)
                        .is_ok()
                    {
                        Some("image/png")
                    } else {
                        None
                    }
                } else {
                    let rgb = processed.into_rgb8();
                    let mut enc = JpegEncoder::new_with_quality(&mut encoded, 88);
                    if enc.encode_image(&rgb).is_ok() {
                        Some("image/jpeg")
                    } else {
                        None
                    }
                };
                match candidate_mime {
                    Some(cmime)
                        if need_resize
                            || need_resize_after_orient
                            || out_bytes.len() > MAX_WIRE_BYTES
                            || encoded.len() < out_bytes.len() =>
                    {
                        let dims_changed = (nw, nh) != (ow, oh);
                        if dims_changed {
                            original_width = Some(ow);
                            original_height = Some(oh);
                            resized = true;
                        }
                        width = Some(nw);
                        height = Some(nh);
                        out_bytes = encoded;
                        out_mime = cmime.to_owned();
                    }
                    None if must_reencode => {
                        return Err(Failure::invalid("Failed to re-encode resized image"));
                    }
                    _ => {}
                }
            }
            Err(msg) => {
                if must_reencode {
                    return Err(Failure::invalid(msg));
                }
            }
        }
    }

    if out_bytes.len() > MAX_WIRE_BYTES {
        return Err(Failure::invalid("Image exceeds 8 MiB after resizing"));
    }

    Ok(Image {
        path: crate::policy::clean_path(&path),
        rel_path: None,
        mime_type: out_mime,
        bytes: out_bytes.len(),
        sha256,
        width,
        height,
        original_width,
        original_height,
        resized,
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

pub fn load(cwd: &Path, args: &ImageArgs, policy: &Policy) -> Result<Image> {
    let path = crate::files::resolve(cwd, &args.path);
    let path = policy.check_canonical(&path)?;
    let file = std::fs::File::open(&path).map_err(|e| {
        if crate::changes::exclusive(&e) {
            crate::changes::exclusively_held()
        } else {
            e.into()
        }
    })?;
    let opts = Options {
        max_dim: args
            .max_image_dim
            .map(|n| n.get() as u32)
            .unwrap_or(DEFAULT_MAX_DIM),
        original: args.original_image,
    };
    load_open_with_options(path, file, opts)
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
}
