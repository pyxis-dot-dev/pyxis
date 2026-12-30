//! Pyxis: limits on what one stream may unpack to. Not in upstream.
//!
//! A few hundred bytes can stand for gigabytes, also with several filters on
//! top of each other, and every filter runs in `Stream::decoded_image`. The
//! numbers leave room for a page scanned in colour at 600 dpi.

/// The most bytes that one filter may put out.
pub(crate) const MAX_DECODED_BYTES: usize = if cfg!(target_pointer_width = "32") {
    64 << 20
} else if cfg!(target_os = "android") {
    128 << 20
} else {
    256 << 20
};

/// The most pixels that a picture may have. When it is drawn, a pixel takes
/// several bytes, whatever it took in the file.
pub(crate) const MAX_IMAGE_PIXELS: u64 = if cfg!(target_pointer_width = "32") {
    36_000_000
} else if cfg!(target_os = "android") {
    72_000_000
} else {
    144_000_000
};

/// Whether a picture of this size may be decoded.
pub(crate) fn image_fits(width: u32, height: u32) -> bool {
    u64::from(width) * u64::from(height) <= MAX_IMAGE_PIXELS
}
