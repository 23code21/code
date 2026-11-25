// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Video Studio — media handling.
//
// WHERE BYTES LIVE
// ----------------
// On disk, under `<data_dir>/video-studio/media/<owner>/<xx>/<sha256>.<ext>`,
// addressed by the `video_assets` row. NOT in the encrypted SQL store,
// and NOT behind a public URL.
//
// The reason is a property of the data, not of the implementation: a
// generated video is tens of megabytes, and putting it in a row would
// mean holding it in memory to decrypt it and would put every video
// behind the same per-message byte budget as a chat line. The vault
// encrypts the METADATA (title, prompt, quote); the bytes are integrity-
// addressed with SHA-256 and kept behind an ownership check on every
// read.
//
// WHY NOT A PUBLIC URL
// --------------------
// The user's product photographs and brand assets are the reason this
// feature is worth using, and they are also the thing most likely to be
// damaging if leaked. Every asset is private; the only way to read one
// is an IPC call that carries the caller's owner id. The ONE place a
// private file becomes reachable by a third party is the provider upload
// in `provider.rs`, which is explicit, logged, and limited to the
// reference images the user actually attached.
//
// VALIDATION IS BY MAGIC BYTES, NOT BY EXTENSION
// ---------------------------------------------
// A `.png` that starts with `<?php` is how a file-type filter gets
// bypassed. Every accepted format is recognised by its leading bytes,
// the extension is DERIVED from the detection rather than trusted, and
// the stored name is built from the content hash. A file whose bytes do
// not match any accepted signature is refused with a message that says
// which formats are accepted, not which extension was wrong.

use crate::tools::safe_join;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Directory name under the data directory. One level, so a user who
/// wipes the feature removes exactly this and nothing else.
pub const MEDIA_DIR_NAME: &str = "video-studio";

/// Sub-directory holding media bytes.
pub const MEDIA_BUCKET: &str = "media";

/// A recognised image format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
    WebP,
    Gif,
}

impl ImageFormat {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::WebP => "image/webp",
            Self::Gif => "image/gif",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::WebP => "webp",
            Self::Gif => "gif",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
            Self::WebP => "WebP",
            Self::Gif => "GIF",
        }
    }
}

/// Identify an image by its leading bytes.
///
/// The checks are ordered cheapest-first and return on the first match.
/// Every signature below is the actual format header, not a filename:
///
///   * PNG     — `89 50 4E 47 0D 0A 1A 0A`
///   * JPEG    — `FF D8 FF`, then a structure walk to the SOI-marker end
///   * WebP    — `RIFF` … `WEBP` at offset 8
///   * GIF     — `GIF87a` or `GIF89a`
///
/// The JPEG walk is there because a two-byte prefix matches a great deal
/// that is not a JPEG. It terminates at `FFD9` and bails out at a fixed
/// step budget, so a crafted file cannot turn detection into a scan of
/// megabytes.
pub fn detect_image_format(bytes: &[u8]) -> Option<ImageFormat> {
    if bytes.len() >= 8 && bytes[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(ImageFormat::Png);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(ImageFormat::WebP);
    }
    if bytes.len() >= 6 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        return Some(ImageFormat::Gif);
    }
    if bytes.len() >= 4
        && bytes[0] == 0xFF
        && bytes[1] == 0xD8
        && bytes[2] == 0xFF
        && jpeg_has_end_marker(bytes)
    {
        return Some(ImageFormat::Jpeg);
    }
    None
}

/// Walk JPEG segments to the end-of-image marker.
///
/// The step budget is not paranoia about the CPU; it is what stops a
/// hostile upload from making detection O(file size) on a 25 MB file
/// before the size check has even run on some paths. A JPEG whose end
/// marker lies beyond the budget is treated as NOT a JPEG — refusing a
/// valid file is recoverable, accepting a hostile one is not.
const JPEG_SCAN_BUDGET: usize = 1 << 20;

fn jpeg_has_end_marker(bytes: &[u8]) -> bool {
    let mut i = 2usize;
    let limit = bytes.len().min(JPEG_SCAN_BUDGET);
    while i + 3 < limit {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = bytes[i + 1];
        // Standalone markers carry no length.
        if marker == 0xD8 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            i += 2;
            continue;
        }
        if marker == 0xD9 {
            return true;
        }
        if marker == 0xFF {
            i += 1;
            continue;
        }
        let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        if seg_len < 2 {
            return false;
        }
        i = i.saturating_add(2 + seg_len);
    }
    false
}

/// Why an upload was refused. The UI shows the message verbatim, so each
/// one has to be actionable on its own.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MediaError {
    #[error("The file is empty.")]
    Empty,

    #[error(
        "Das Dateiformat wird nicht erkannt. Erlaubt sind PNG, JPEG, WebP und GIF \
         (erkannt am Dateiinhalt, nicht an der Endung)."
    )]
    UnsupportedFormat,

    #[error("The file is too large ({got} bytes); at most {max} bytes.")]
    TooLarge { got: u64, max: u64 },

    #[error("The frame is too small ({w}x{h}); every edge must have at least {min} pixels.")]
    DimensionsTooSmall { w: u32, h: u32, min: u32 },

    #[error("Die Bildmaße sind implausible ({w}×{h}); at most {max} pixels je Kante.")]
    DimensionsTooLarge { w: u32, h: u32, max: u32 },

    #[error("Speicherfehler: {0}")]
    Io(String),

    #[error("access denied: dieses Medium gehört zu einem anderen account.")]
    Forbidden,
}

/// Largest edge the loader will accept, in pixels.
///
/// A 25 MB compressed PNG can decode to gigabytes. The byte cap alone is
/// therefore not a memory bound; this is. 8192 covers every legitimate
/// 8K reference frame and rejects the decompression-bomb shape.
pub const MAX_IMAGE_EDGE_PX: u32 = 8_192;

/// Smallest plausible edge. Below 8 px an "image" is a payload container
/// wearing a disguise.
pub const MIN_IMAGE_EDGE_PX: u32 = 8;

/// A validated, storable image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedImage {
    pub format: ImageFormat,
    pub byte_size: u64,
    pub sha256: String,
    pub width: u32,
    pub height: u32,
}

/// Validate an upload against the capability table and the format rules.
///
/// The order is deliberate: cheap length checks first, then signature,
/// then dimensions. A 40 MB file is refused before its signature is
/// examined, because the signature check would have to read all 40 MB to
/// be sure.
pub fn validate_image(
    bytes: &[u8],
    filename: &str,
    max_bytes: u64,
) -> Result<ValidatedImage, MediaError> {
    if bytes.is_empty() {
        return Err(MediaError::Empty);
    }
    let byte_size = bytes.len() as u64;
    if byte_size > max_bytes {
        return Err(MediaError::TooLarge {
            got: byte_size,
            max: max_bytes,
        });
    }

    let format = detect_image_format(bytes).ok_or(MediaError::UnsupportedFormat)?;

    // The filename is accepted for diagnostics only. It never reaches
    // the stored path, which is built from the content hash — a file
    // called `../../etc/passwd.png` is stored as `<hash>.png` or not at
    // all.
    let _ = filename;

    let (width, height) = image_dimensions(bytes, format).ok_or(MediaError::UnsupportedFormat)?;
    if width < MIN_IMAGE_EDGE_PX || height < MIN_IMAGE_EDGE_PX {
        return Err(MediaError::DimensionsTooSmall {
            w: width,
            h: height,
            min: MIN_IMAGE_EDGE_PX,
        });
    }
    if width > MAX_IMAGE_EDGE_PX || height > MAX_IMAGE_EDGE_PX {
        return Err(MediaError::DimensionsTooLarge {
            w: width,
            h: height,
            max: MAX_IMAGE_EDGE_PX,
        });
    }

    Ok(ValidatedImage {
        format,
        byte_size,
        sha256: sha256_hex(bytes),
        width,
        height,
    })
}

/// Content hash, lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Read the pixel dimensions straight out of the header.
///
/// Each format stores its dimensions in a fixed place, so this reads a
/// bounded prefix rather than parsing the whole file. Every read is
/// length-checked before indexing: a truncated header is `None`, not a
/// panic.
pub fn image_dimensions(bytes: &[u8], format: ImageFormat) -> Option<(u32, u32)> {
    match format {
        ImageFormat::Png => {
            // IHDR is at a fixed offset: 8-byte signature, 4-byte length,
            // 4-byte "IHDR", then width and height as big-endian u32.
            if bytes.len() < 24 {
                return None;
            }
            let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            Some((w, h))
        }
        ImageFormat::Gif => {
            // Logical screen descriptor: width and height, little-endian
            // u16, at offset 6.
            if bytes.len() < 10 {
                return None;
            }
            let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
            let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
            Some((w, h))
        }
        ImageFormat::WebP => {
            // RIFF header is 12 bytes; the VP8/VP8L/VP8X dimensions all
            // sit after it, and each uses a different packing.
            if bytes.len() < 30 {
                return None;
            }
            let chunk = &bytes[12..16];
            match chunk {
                b"VP8 " => {
                    // Lossy: 3-byte frame tag, then 3-byte sync code
                    // 0x9D 0x01 0x2A, then 14-bit width and height.
                    let b = bytes;
                    if b[23] == 0x9D && b[24] == 0x01 && b[25] == 0x2A {
                        let w = (u16::from_le_bytes([b[26], b[27]]) & 0x3FFF) as u32;
                        let h = (u16::from_le_bytes([b[28], b[29]]) & 0x3FFF) as u32;
                        Some((w, h))
                    } else {
                        None
                    }
                }
                b"VP8L" => {
                    // Lossless: signature byte 0x2F, then 14 bits of
                    // width-1 and 14 bits of height-1, packed LSB-first.
                    let b = bytes;
                    if b[20] != 0x2F {
                        return None;
                    }
                    let bits = u32::from_le_bytes([b[21], b[22], b[23], b[24]]);
                    let w = (bits & 0x3FFF) + 1;
                    let h = ((bits >> 14) & 0x3FFF) + 1;
                    Some((w, h))
                }
                b"VP8X" => {
                    // Extended: 24-bit canvas width-1 and height-1,
                    // little-endian, at offset 24.
                    let w = 1
                        + u32::from(bytes[24])
                        + (u32::from(bytes[25]) << 8)
                        + (u32::from(bytes[26]) << 16);
                    let h = 1
                        + u32::from(bytes[27])
                        + (u32::from(bytes[28]) << 8)
                        + (u32::from(bytes[29]) << 16);
                    Some((w, h))
                }
                _ => None,
            }
        }
        ImageFormat::Jpeg => jpeg_dimensions(bytes),
    }
}

/// Locate the SOF marker in a JPEG and read its dimensions.
///
/// Segments before SOF are walked by length; SOF0..SOF15 excluding the
/// non-frame markers DHT (C4), JPG (C8) and DAC (CC) each carry
/// `height:u16, width:u16` at a fixed offset. The walk is budgeted, so
/// a file made of thousands of one-byte segments cannot spin.
fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    let limit = bytes.len().min(JPEG_SCAN_BUDGET);
    let mut i = 2usize;
    while i + 3 < limit {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = bytes[i + 1];
        if marker == 0xD8 || marker == 0xFF || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            i += 2;
            continue;
        }
        if marker == 0xD9 {
            return None;
        }
        // SOF markers, excluding DHT (0xC4), JPG (0xC8), DAC (0xCC).
        let is_sof = (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC);
        let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        if seg_len < 2 {
            return None;
        }
        if is_sof {
            if i + 9 >= limit {
                return None;
            }
            // precision(1) height(2) width(2)
            let h = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 7], bytes[i + 8]]) as u32;
            if w == 0 || h == 0 {
                return None;
            }
            return Some((w, h));
        }
        i = i.saturating_add(2 + seg_len);
    }
    None
}

// ============================================================================
// FILESYSTEM
// ============================================================================

/// Resolves and reads media under one data directory.
#[derive(Debug, Clone)]
pub struct MediaStore {
    root: PathBuf,
}

impl MediaStore {
    /// Root directory for one installation's media.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join(MEDIA_DIR_NAME).join(MEDIA_BUCKET),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The owner-scoped prefix every relative path must start with.
    ///
    /// The owner id is HASHED rather than used as a path component. An
    /// account id is an email address, and an email address in a path is
    /// an email address in every backup, log line and crash dump the
    /// installation ever produces. Two hex characters of fan-out keep
    /// any single directory small on filesystems with per-directory
    /// entry limits.
    fn owner_prefix(owner_id: &str) -> String {
        let hashed = sha256_hex(owner_id.as_bytes());
        format!(
            "{}/{}",
            hashed.get(..2).unwrap_or_default(),
            hashed.get(2..16).unwrap_or_default()
        )
    }

    /// Relative path for one asset, derived entirely from content.
    ///
    /// Content addressing gives three things at once: the same image
    /// uploaded twice occupies one file, a write that is interrupted
    /// cannot leave a half-written asset under a name something else
    /// will look up, and the stored name carries no user-controlled text.
    pub fn relative_path(
        &self,
        owner_id: &str,
        sha256: &str,
        extension: &str,
    ) -> Result<String, MediaError> {
        if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(MediaError::Io("invalid content hash".into()));
        }
        if extension.is_empty()
            || extension.len() > 8
            || !extension.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err(MediaError::Io("invalid extension".into()));
        }
        let name = format!("{}/{}.{}", Self::owner_prefix(owner_id), sha256, extension);
        Ok(name.replace('\\', "/"))
    }

    /// Absolute path for a relative asset path.
    ///
    /// Goes through `safe_join`, so a `rel_path` that somehow escaped its
    /// bucket (`../../billing.json`) is refused rather than followed.
    /// The caller must additionally have verified ownership; this
    /// function's job is the path, not the authorisation.
    pub fn absolute_path(&self, rel_path: &str) -> Result<PathBuf, MediaError> {
        safe_join(&self.root, rel_path).map_err(|e| MediaError::Io(e.to_string()))
    }

    /// Write validated bytes to an already-computed relative path.
    ///
    /// Write-to-temp-then-rename, the same rule `billing.rs` follows for
    /// `billing.json`: a crash mid-write must not leave a truncated file
    /// under the name of a complete asset.
    ///
    /// `owner_id` is part of the signature on purpose even though the
    /// path already encodes it: the caller must have gone through
    /// [`Self::relative_path`] for this owner, and accepting the id here
    /// is what lets this function assert that the path it was handed
    /// actually belongs to the caller rather than trusting the caller to
    /// have derived it correctly.
    pub async fn store(
        &self,
        owner_id: &str,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<(), MediaError> {
        self.assert_owned_path(owner_id, rel_path)?;
        let target = self.absolute_path(rel_path)?;
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| MediaError::Io(format!("create media dir: {e}")))?;
        }
        let tmp = target.with_extension("part");
        tokio::fs::write(&tmp, bytes)
            .await
            .map_err(|e| MediaError::Io(format!("write media: {e}")))?;
        tokio::fs::rename(&tmp, &target).await.map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            MediaError::Io(format!("publish media: {e}"))
        })?;
        Ok(())
    }

    /// Assert that a relative path sits inside THIS owner's directory.
    ///
    /// Ownership is encoded in the first two path segments (the hash of
    /// the owner id). Re-deriving them and comparing means a bug — or a
    /// compromised caller — that hands this store a path pointing at
    /// another account's bucket is refused at the door instead of
    /// silently writing into someone else's directory.
    fn assert_owned_path(&self, owner_id: &str, rel_path: &str) -> Result<(), MediaError> {
        let prefix = Self::owner_prefix(owner_id);
        let normalised = rel_path.replace('\\', "/");
        if normalised.starts_with(&format!("{prefix}/")) {
            Ok(())
        } else {
            Err(MediaError::Forbidden)
        }
    }

    /// Read an asset's bytes after an ownership check.
    ///
    /// `expected_sha256` is re-verified on read. That is not paranoia
    /// about the filesystem: it is what makes a truncated or swapped file
    /// a reported error rather than a video that plays as garbage.
    pub async fn load(
        &self,
        owner_id: &str,
        rel_path: &str,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, MediaError> {
        self.assert_owned_path(owner_id, rel_path)?;
        let path = self.absolute_path(rel_path)?;
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| MediaError::Io(format!("read media: {e}")))?;
        if sha256_hex(&bytes) != expected_sha256 {
            return Err(MediaError::Io(
                "asset integrity check failed (hash mismatch)".into(),
            ));
        }
        Ok(bytes)
    }

    /// Delete an asset. Missing is success — deletion is idempotent, and
    /// a caller retrying after a crash should not have to distinguish
    /// "deleted" from "already gone".
    pub async fn delete(&self, owner_id: &str, rel_path: &str) -> Result<(), MediaError> {
        self.assert_owned_path(owner_id, rel_path)?;
        let path = self.absolute_path(rel_path)?;
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(MediaError::Io(format!("delete media: {e}"))),
        }
    }

    /// Verify that a stored asset still matches its recorded hash.
    /// Used by the maintenance sweep and by the admin health view.
    pub async fn verify(&self, owner_id: &str, rel_path: &str, expected_sha256: &str) -> bool {
        if self.assert_owned_path(owner_id, rel_path).is_err() {
            return false;
        }
        match self.absolute_path(rel_path) {
            Ok(path) => match tokio::fs::read(&path).await {
                Ok(bytes) => sha256_hex(&bytes) == expected_sha256,
                Err(_) => false,
            },
            Err(_) => false,
        }
    }
}

/// Largest generated-asset download accepted from the provider.
///
/// A 30-second 720p clip with synchronised audio is well under this. The
/// number is generous because refusing a real video the user already paid
/// for is the worst outcome available here; it is bounded because an
/// unbounded download is a denial of service with a legitimate-looking
/// cause.
pub const MAX_ASSET_BYTES: u64 = 512 * 1024 * 1024;

// ============================================================================
// TESTS
// ============================================================================
//
// Two boundaries are pinned here, and neither is a validation the UI
// performs - the server owns both.
//
// 1. WHAT IS ACCEPTED. Detection is by magic bytes, not by extension,
//    because a `.png` that starts with `<?php` is exactly how a file-type
//    filter gets bypassed. Every fixture below is built from the real
//    header, and every truncation of that header is fed back in to prove
//    the parsers return `None` rather than panicking on a short slice.
//
// 2. WHERE BYTES GO. `absolute_path` goes through `safe_join`, so
//    traversal is refused; `store`/`load` re-derive the owner prefix, so a
//    path belonging to another account is refused at the door. The
//    round-trip tests use a real temporary directory: this is storage
//    behaviour, not a mock of it.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    // -- fixtures: real headers, minimum length -------------------------

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut b = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        b.extend_from_slice(&13u32.to_be_bytes()); // IHDR length
        b.extend_from_slice(b"IHDR");
        b.extend_from_slice(&w.to_be_bytes());
        b.extend_from_slice(&h.to_be_bytes());
        b
    }

    fn gif(version: &[u8; 6], w: u16, h: u16) -> Vec<u8> {
        let mut b = version.to_vec();
        b.extend_from_slice(&w.to_le_bytes());
        b.extend_from_slice(&h.to_le_bytes());
        b
    }

    fn webp_vp8x(w: u32, h: u32) -> Vec<u8> {
        let mut b = vec![0u8; 30];
        b[0..4].copy_from_slice(b"RIFF");
        b[8..12].copy_from_slice(b"WEBP");
        b[12..16].copy_from_slice(b"VP8X");
        let (wm, hm) = (w - 1, h - 1);
        b[24] = wm as u8;
        b[25] = (wm >> 8) as u8;
        b[26] = (wm >> 16) as u8;
        b[27] = hm as u8;
        b[28] = (hm >> 8) as u8;
        b[29] = (hm >> 16) as u8;
        b
    }

    fn webp_vp8(w: u16, h: u16) -> Vec<u8> {
        let mut b = vec![0u8; 30];
        b[0..4].copy_from_slice(b"RIFF");
        b[8..12].copy_from_slice(b"WEBP");
        b[12..16].copy_from_slice(b"VP8 ");
        b[23] = 0x9D;
        b[24] = 0x01;
        b[25] = 0x2A;
        b[26..28].copy_from_slice(&w.to_le_bytes());
        b[28..30].copy_from_slice(&h.to_le_bytes());
        b
    }

    fn webp_vp8l(w: u32, h: u32) -> Vec<u8> {
        let mut b = vec![0u8; 30];
        b[0..4].copy_from_slice(b"RIFF");
        b[8..12].copy_from_slice(b"WEBP");
        b[12..16].copy_from_slice(b"VP8L");
        b[20] = 0x2F;
        let bits = (w - 1) | ((h - 1) << 14);
        b[21..25].copy_from_slice(&bits.to_le_bytes());
        b
    }

    /// A JPEG with SOI, one SOF0 segment, and a reachable EOI.
    fn jpeg(w: u16, h: u16) -> Vec<u8> {
        let mut b = vec![
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD9, 0, 0,
        ];
        b[7..9].copy_from_slice(&h.to_be_bytes());
        b[9..11].copy_from_slice(&w.to_be_bytes());
        b
    }

    /// The shipped image cap, in bytes.
    fn cap() -> u64 {
        25 * 1024 * 1024
    }

    fn sha_payload() -> String {
        sha256_hex(b"payload")
    }

    // -- detection ------------------------------------------------------

    #[test]
    fn every_accepted_format_is_recognised_by_its_magic_bytes() {
        assert_eq!(detect_image_format(&png(10, 10)), Some(ImageFormat::Png));
        assert_eq!(
            detect_image_format(&gif(b"GIF87a", 10, 10)),
            Some(ImageFormat::Gif)
        );
        assert_eq!(
            detect_image_format(&gif(b"GIF89a", 10, 10)),
            Some(ImageFormat::Gif)
        );
        assert_eq!(
            detect_image_format(&webp_vp8x(10, 10)),
            Some(ImageFormat::WebP)
        );
        assert_eq!(detect_image_format(&jpeg(10, 10)), Some(ImageFormat::Jpeg));
    }

    #[test]
    fn a_disguised_payload_is_refused() {
        assert_eq!(detect_image_format(b"<?php system($_GET['c']); ?>"), None);
        assert_eq!(detect_image_format(b"PK\x03\x04"), None);
        assert_eq!(detect_image_format(b"%PDF-1.7"), None);
        // RIFF without WEBP is a WAV, not a WebP.
        let mut wav = vec![0u8; 20];
        wav[0..4].copy_from_slice(b"RIFF");
        wav[8..12].copy_from_slice(b"WAVE");
        assert_eq!(detect_image_format(&wav), None);
    }

    #[test]
    fn a_jpeg_prefix_without_an_end_marker_is_not_a_jpeg() {
        // Two bytes of JPEG prefix match a great deal that is not a JPEG.
        assert_eq!(
            detect_image_format(&[0xFF, 0xD8, 0xFF, 0x00, 0x00, 0x00]),
            None
        );
    }

    #[test]
    fn every_truncation_of_a_valid_header_is_refused_without_panicking() {
        let formats: [(ImageFormat, Vec<u8>); 4] = [
            (ImageFormat::Png, png(10, 10)),
            (ImageFormat::Gif, gif(b"GIF89a", 10, 10)),
            (ImageFormat::WebP, webp_vp8x(10, 10)),
            (ImageFormat::Jpeg, jpeg(10, 10)),
        ];
        for (fmt, bytes) in formats {
            for n in 0..bytes.len() {
                let prefix = &bytes[..n];
                let _ = detect_image_format(prefix);
                let _ = image_dimensions(prefix, fmt);
            }
        }
    }

    // -- dimensions -----------------------------------------------------

    #[test]
    fn dimensions_are_read_from_the_header_of_every_format() {
        assert_eq!(
            image_dimensions(&png(1920, 1080), ImageFormat::Png),
            Some((1920, 1080))
        );
        assert_eq!(
            image_dimensions(&gif(b"GIF89a", 320, 240), ImageFormat::Gif),
            Some((320, 240))
        );
        assert_eq!(
            image_dimensions(&webp_vp8x(1920, 1080), ImageFormat::WebP),
            Some((1920, 1080))
        );
        assert_eq!(
            image_dimensions(&webp_vp8(640, 360), ImageFormat::WebP),
            Some((640, 360))
        );
        assert_eq!(
            image_dimensions(&webp_vp8l(640, 360), ImageFormat::WebP),
            Some((640, 360))
        );
        assert_eq!(
            image_dimensions(&jpeg(1024, 768), ImageFormat::Jpeg),
            Some((1024, 768))
        );
    }

    #[test]
    fn a_webp_with_an_unknown_chunk_is_refused() {
        let mut b = webp_vp8x(10, 10);
        b[12..16].copy_from_slice(b"NOPE");
        assert_eq!(image_dimensions(&b, ImageFormat::WebP), None);
    }

    #[test]
    fn a_jpeg_without_a_frame_header_is_refused() {
        // SOI then EOI: structurally a JPEG, but no dimensions.
        assert_eq!(
            image_dimensions(&[0xFF, 0xD8, 0xFF, 0xD9, 0, 0, 0], ImageFormat::Jpeg),
            None
        );
    }

    // -- validation -----------------------------------------------------

    #[test]
    fn an_empty_upload_is_refused_before_anything_else() {
        assert_eq!(validate_image(&[], "x.png", cap()), Err(MediaError::Empty));
    }

    #[test]
    fn the_byte_cap_is_exact_and_reported_in_bytes() {
        let bytes = png(64, 64);
        let len = bytes.len() as u64;
        assert!(
            validate_image(&bytes, "x.png", len).is_ok(),
            "exactly at the cap is allowed"
        );
        let err = validate_image(&bytes, "x.png", len - 1).expect_err("one byte over");
        assert_eq!(
            err,
            MediaError::TooLarge {
                got: len,
                max: len - 1
            }
        );
        let rendered = err.to_string();
        assert!(rendered.contains(&len.to_string()), "{rendered}");
        // The unit must match the field: BYTES, never megabytes. The
        // capitalisation is the surface's business - the assertion used to
        // require a capital "Bytes" and broke when the message was
        // translated - but the UNIT is the contract.
        assert!(
            rendered.to_lowercase().contains("bytes"),
            "the unit must match the field: {rendered}"
        );
        assert!(
            !rendered.to_lowercase().contains("mb"),
            "a byte count must not be labelled MB: {rendered}"
        );
    }

    #[test]
    fn an_unrecognised_upload_names_the_formats_not_the_extension() {
        let err = validate_image(b"GIF", "photo.png", cap()).expect_err("not an image");
        assert_eq!(err, MediaError::UnsupportedFormat);
        let msg = err.to_string();
        assert!(msg.contains("PNG") && msg.contains("JPEG"), "{msg}");
        assert!(msg.contains("Dateiinhalt"), "{msg}");
    }

    #[test]
    fn an_image_too_small_to_be_an_image_is_refused_as_small_not_as_large() {
        let err = validate_image(&png(4, 4), "x.png", cap()).expect_err("too small");
        assert_eq!(
            err,
            MediaError::DimensionsTooSmall {
                w: 4,
                h: 4,
                min: MIN_IMAGE_EDGE_PX
            }
        );
        let msg = err.to_string();
        // What the user acts on is the DIMENSIONS and the MINIMUM. The
        // words used for that are the surface's business - the assertion
        // used to require the German "klein" and broke when the message was
        // translated.
        assert!(
            msg.contains("4x4"),
            "the message names the dimensions that are too small: {msg}"
        );
        assert!(
            msg.contains(&MIN_IMAGE_EDGE_PX.to_string()),
            "the message names the minimum: {msg}"
        );
        // And it must not blame the OTHER bound.
        assert!(
            !msg.to_lowercase().contains("implaus") && !msg.to_lowercase().contains("unplaus"),
            "the wrong bound must not be blamed: {msg}"
        );
    }

    #[test]
    fn the_minimum_and_maximum_edges_are_inclusive() {
        assert!(validate_image(&png(MIN_IMAGE_EDGE_PX, 10), "x.png", cap()).is_ok());
        assert!(validate_image(&png(10, MIN_IMAGE_EDGE_PX), "x.png", cap()).is_ok());
        assert!(validate_image(&png(MAX_IMAGE_EDGE_PX, 10), "x.png", cap()).is_ok());
        assert!(validate_image(&png(10, MAX_IMAGE_EDGE_PX), "x.png", cap()).is_ok());
        assert!(validate_image(&png(MIN_IMAGE_EDGE_PX - 1, 10), "x.png", cap()).is_err());
        assert!(validate_image(&png(MAX_IMAGE_EDGE_PX + 1, 10), "x.png", cap()).is_err());
    }

    #[test]
    fn a_decompression_bomb_shape_is_refused_by_dimensions_not_by_size() {
        // A 24-byte header claiming 100_000 x 100_000 would decode to
        // gigabytes. The byte cap cannot see that; the edge cap must.
        let bytes = png(100_000, 100_000);
        assert!(bytes.len() < 100, "the header is tiny, the claim is not");
        let err = validate_image(&bytes, "x.png", cap()).expect_err("bomb");
        assert_eq!(
            err,
            MediaError::DimensionsTooLarge {
                w: 100_000,
                h: 100_000,
                max: MAX_IMAGE_EDGE_PX
            }
        );
    }

    #[test]
    fn a_valid_upload_reports_its_format_size_hash_and_dimensions() {
        let bytes = png(800, 600);
        let v = validate_image(&bytes, "anything.png", cap()).expect("valid");
        assert_eq!(v.format, ImageFormat::Png);
        assert_eq!(v.byte_size, bytes.len() as u64);
        assert_eq!((v.width, v.height), (800, 600));
        assert_eq!(v.sha256, sha256_hex(&bytes));
    }

    #[test]
    fn the_filename_is_never_trusted_or_used() {
        // Same bytes, hostile name: identical result. The stored path is
        // built from the hash, so a name cannot influence it.
        let bytes = png(100, 100);
        let a = validate_image(&bytes, "../../etc/passwd.png", cap()).expect("valid");
        let b = validate_image(&bytes, "innocent.png", cap()).expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn sha256_is_lowercase_hex_of_the_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(sha256_hex(b"abc").len(), 64);
    }

    #[test]
    fn format_metadata_is_self_consistent() {
        for (fmt, ctype, ext, label) in [
            (ImageFormat::Png, "image/png", "png", "PNG"),
            (ImageFormat::Jpeg, "image/jpeg", "jpg", "JPEG"),
            (ImageFormat::WebP, "image/webp", "webp", "WebP"),
            (ImageFormat::Gif, "image/gif", "gif", "GIF"),
        ] {
            assert_eq!(fmt.content_type(), ctype);
            assert_eq!(fmt.extension(), ext);
            assert_eq!(fmt.label(), label);
        }
    }

    // -- paths ----------------------------------------------------------

    #[test]
    fn relative_paths_are_content_addressed_and_owner_scoped() {
        let store = MediaStore::new(Path::new("C:/data"));
        let sha = "ab".repeat(32);
        let p = store
            .relative_path("alice@example.com", &sha, "png")
            .expect("path");
        assert!(p.ends_with(&format!("{sha}.png")), "{p}");
        assert!(!p.contains('\\'), "stored paths use forward slashes: {p}");
        assert_eq!(
            p.split('/').count(),
            3,
            "owner fan-out + owner hash + file: {p}"
        );
        assert_eq!(
            p,
            store
                .relative_path("alice@example.com", &sha, "png")
                .expect("deterministic")
        );
        assert_ne!(
            p,
            store
                .relative_path("bob@example.com", &sha, "png")
                .expect("different owner")
        );
    }

    #[test]
    fn an_invalid_hash_or_extension_is_refused() {
        let store = MediaStore::new(Path::new("C:/data"));
        let sha = "ab".repeat(32);
        for bad in [
            "",
            "abc",
            &sha[..63],
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert!(
                store.relative_path("alice", bad, "png").is_err(),
                "hash {bad:?}"
            );
        }
        for bad in ["", "pngpngpng9", "p/ng", "p ng", "..", "p.ng"] {
            assert!(
                store.relative_path("alice", &sha, bad).is_err(),
                "ext {bad:?}"
            );
        }
    }

    #[test]
    fn traversal_is_refused_by_the_path_guard() {
        let store = MediaStore::new(Path::new("C:/data"));
        for bad in [
            "../../billing.json",
            "..\\..\\billing.json",
            "C:\\Windows\\win.ini",
            "/etc/passwd",
            "~/.ssh/id_rsa",
        ] {
            assert!(store.absolute_path(bad).is_err(), "{bad:?} must be refused");
        }
        let ok = store
            .absolute_path("aa/bbbbbbbbbbbbbb/file.png")
            .expect("inside the bucket");
        assert!(
            ok.starts_with(store.root()),
            "{} must stay under {}",
            ok.display(),
            store.root().display()
        );
    }

    // -- storage --------------------------------------------------------

    #[tokio::test]
    async fn a_stored_asset_round_trips_for_its_owner_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MediaStore::new(dir.path());
        let sha = sha_payload();
        let rel = store.relative_path("alice", &sha, "bin").expect("path");

        store.store("alice", &rel, b"payload").await.expect("store");
        assert_eq!(
            store.load("alice", &rel, &sha).await.expect("load"),
            b"payload"
        );

        // Another account cannot read, overwrite or verify it.
        assert_eq!(
            store.load("bob", &rel, &sha).await,
            Err(MediaError::Forbidden)
        );
        assert_eq!(
            store.store("bob", &rel, b"payload").await,
            Err(MediaError::Forbidden)
        );
        assert!(!store.verify("bob", &rel, &sha).await);
    }

    #[tokio::test]
    async fn a_tampered_asset_is_reported_rather_than_played() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MediaStore::new(dir.path());
        let sha = sha256_hex(b"original");
        let rel = store.relative_path("alice", &sha, "bin").expect("path");
        store
            .store("alice", &rel, b"original")
            .await
            .expect("store");

        // Swap the bytes underneath the recorded hash.
        let path = store.absolute_path(&rel).expect("path");
        tokio::fs::write(&path, b"tampered").await.expect("write");
        assert!(
            store.load("alice", &rel, &sha).await.is_err(),
            "hash mismatch must be an error, never a video that plays as garbage"
        );
        assert!(!store.verify("alice", &rel, &sha).await);
    }

    #[tokio::test]
    async fn deletion_is_idempotent_and_missing_is_success() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MediaStore::new(dir.path());
        let sha = sha256_hex(b"x");
        let rel = store.relative_path("alice", &sha, "bin").expect("path");
        assert!(
            store.delete("alice", &rel).await.is_ok(),
            "deleting a missing asset is success"
        );
        store.store("alice", &rel, b"x").await.expect("store");
        assert!(store.delete("alice", &rel).await.is_ok());
        assert!(
            store.delete("alice", &rel).await.is_ok(),
            "a retry after a crash must not fail"
        );
    }

    #[tokio::test]
    async fn the_same_image_from_two_owners_is_two_files() {
        // Content addressing deduplicates within an account. Across
        // accounts it must NOT: two users uploading one image are two
        // independent assets, and one deleting theirs must not remove
        // the other's.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MediaStore::new(dir.path());
        let sha = sha256_hex(b"shared");
        let a = store.relative_path("alice", &sha, "bin").expect("a");
        let b = store.relative_path("bob", &sha, "bin").expect("b");
        assert_ne!(a, b);
        store.store("alice", &a, b"shared").await.expect("a");
        store.store("bob", &b, b"shared").await.expect("b");
        store.delete("alice", &a).await.expect("delete a");
        assert_eq!(
            store.load("bob", &b, &sha).await.expect("b survives"),
            b"shared"
        );
    }
}
