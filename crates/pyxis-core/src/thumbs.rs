//! Checks for video thumbnails before they are sealed into a container.
//!
//! A video's preview frame is made in the app (desktop: the system `ffmpeg`
//! reading the decrypted stream over the loopback HTTP server; Android: a
//! hidden `<video>` + canvas; nothing plaintext is written to disk). The
//! container stores it encrypted in its own thumbnail pages.

use std::fmt;

/// Largest image accepted as a thumbnail, in bytes.
pub const THUMB_MAX_IMAGE: usize = 64 * 1024 - 1;

/// A submitted thumbnail that is not a small JPEG/WebP we accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThumbRejected(pub &'static str);

impl fmt::Display for ThumbRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "thumbnail refused ({})", self.0)
    }
}

impl std::error::Error for ThumbRejected {}

/// Looks at the first bytes of a submitted image. Returns the MIME type
/// only for a small JPEG or WebP; anything else is refused before the
/// vault key is touched.
pub fn classify_image(bytes: &[u8]) -> Result<&'static str, ThumbRejected> {
    if bytes.is_empty() {
        return Err(ThumbRejected("empty image"));
    }
    if bytes.len() > THUMB_MAX_IMAGE {
        return Err(ThumbRejected("image too large"));
    }
    // JPEG: SOI marker FF D8, then almost always another FF (APP0/APP1/...).
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Ok("image/jpeg");
    }
    // WebP: "RIFF" .... "WEBP"
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Ok("image/webp");
    }
    Err(ThumbRejected("not a JPEG or WebP"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_small_jpeg_and_webp_pass() {
        assert_eq!(classify_image(&[0xFF, 0xD8, 0xFF, 0]), Ok("image/jpeg"));
        assert_eq!(classify_image(b"RIFF\0\0\0\0WEBPVP8 "), Ok("image/webp"));
        let mut exact_max = vec![0xFF, 0xD8, 0xFF];
        exact_max.resize(THUMB_MAX_IMAGE, 0);
        assert_eq!(classify_image(&exact_max), Ok("image/jpeg"));
        assert!(classify_image(b"").is_err());
        assert!(classify_image(&[0xFF, 0xD8]).is_err());
        assert!(classify_image(b"RIFF\0\0\0\0WEB").is_err());
        assert!(classify_image(b"RIFF\0\0\0\0AVI LIST").is_err());
        assert!(classify_image(b"GIF89a").is_err());
        let mut big = vec![0xFF, 0xD8, 0xFF];
        big.resize(THUMB_MAX_IMAGE + 1, 0);
        assert!(classify_image(&big).is_err());
    }
}
