//! `pyxis-ffi`: `flutter_rust_bridge` v2 adapter over `pyxis-service`.

#[cfg(target_os = "android")]
pub mod android_jni;
pub mod api;
pub mod dto;
mod frb_generated;
mod mpv_stream;
mod providers;
