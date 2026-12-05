//! Quick unlock with biometrics (Android only). See docs/BIOMETRIC.md.
//!
//! * `pyxis_core::quick`: the `quick.gvq` file (master key wrapped under a
//!   random quick-unlock key, which the Keystore wraps in turn).
//! * `policy`: WHEN quick unlock is allowed (pure functions, unit-tested).
//! * `state`: `quick.gvs`, the authenticated rules and counters.
//! * `keystore`: the Keystore as a trait (Kotlin on a phone, a fake in tests).
//! * `flow`: switching on/off, unlocking, recording events (uses the above;
//!   unit-tested with the fake Keystore).
//! * `clock`, `android`, `cmds`: the phone-only glue (Tauri commands).
//!
//! Desktop builds compile the pure parts (for the tests) but register no
//! command and show nothing; the CLI is unchanged.

// The pure parts are only CALLED on Android; tests use them everywhere.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]

#[cfg(target_os = "android")]
mod android;
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
pub(crate) mod clock;
#[cfg(target_os = "android")]
pub(crate) mod cmds;
pub(crate) mod flow;
pub(crate) mod keystore;
pub(crate) mod policy;
pub(crate) mod state;

/// Lowercase hex.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    pyxis_core::store::to_hex(bytes)
}

/// Strict lowercase-hex parser (even length, 0-9 a-f only).
pub(crate) fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() > 4096 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks(2)
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn hex_round_trip_and_strictness() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(super::from_hex(&super::to_hex(&bytes)).unwrap(), bytes);
        for bad in ["a", "AB", "0g", "zz", "0 "] {
            assert!(super::from_hex(bad).is_none(), "{bad}");
        }
        assert_eq!(super::from_hex("").unwrap(), Vec::<u8>::new());
    }
}
