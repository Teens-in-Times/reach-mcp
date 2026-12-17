use crate::{
    error::{Failure, Result},
    operation::ImageArgs,
    policy::Policy,
};
use base64::Engine;
use image::{GenericImageView, ImageFormat, codecs::jpeg::JpegEncoder, imageops::FilterType};
use serde::{Deserialize, Serialize};
use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

pub const DEFAULT_MAX_DIM: u32 = 1568;
const MAX_WIRE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 32 * 1024 * 1024;
const TRANSCODE_THRESHOLD_BYTES: usize = 512 * 1024;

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
    let mut width = None;
    let mut height = None;
    let mut original_width = None;
    let mut original_height = None;
    let mut resized = false;

    // Fast header-only dimension probe: skips full pixel decode whenever no resize/transcode is needed.
    let header_dims = image::ImageReader::new(Cursor::new(&out_bytes))
        .with_guessed_format()
        .ok()
        .and_then(|r| r.into_dimensions().ok());
    if let Some((ow, oh)) = header_dims {
        width = Some(ow);
        height = Some(oh);
        let need_resize = !opts.original && (ow > opts.max_dim || oh > opts.max_dim);
        let need_shrink = !opts.original && out_bytes.len() > TRANSCODE_THRESHOLD_BYTES;
        if (need_resize || need_shrink)
            && let Ok(decoded) = image::load_from_memory(&out_bytes)
        {
            let processed = if need_resize {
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
            if let Some(cmime) = candidate_mime
                && (need_resize || encoded.len() < out_bytes.len())
            {
                original_width = Some(ow);
                original_height = Some(oh);
                width = Some(nw);
                height = Some(nh);
                out_bytes = encoded;
                out_mime = cmime.to_owned();
                resized = true;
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
    policy.check(&path)?;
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
}
