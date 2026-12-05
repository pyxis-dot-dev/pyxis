//! Tauri Android quick-unlock glue (delegates all policy/state/flow logic to `pyxis-service`).

#[cfg(target_os = "android")]
pub(crate) mod android;
#[cfg(target_os = "android")]
pub(crate) mod cmds;
