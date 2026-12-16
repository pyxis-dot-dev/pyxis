//! `quick.gvs`: the quick-unlock rules and counters, authenticated.
//!
//! Changes while the vault is LOCKED (failed tries, the count, last use),
//! so it can't be encrypted with the master key. Instead it is
//! authenticated with HMAC-SHA256 under a separate Android Keystore key
//! (non-exportable, no fingerprint needed), so editing the file (to reset
//! the failure count or the time of the last password) makes it fail the
//! check, and a failed check turns quick unlock OFF (fail closed). Not
//! secret: it only holds times, counters and the rules.
//!
//! ```text
//!  0  4  magic "GVQS"
//!  4  1  version = 1
//!  5  2  JSON length L (u16 LE, at most 4096)
//!  7  L  JSON (UTF-8, strict: unknown fields refused)
//! 7+L 32 HMAC-SHA256(Keystore state key, "pyxis/v1/quick-state" ‖ bytes 0..7+L)
//! ```
//!
//! What it can't stop (docs/BIOMETRIC.md): putting back an OLDER genuine
//! copy of the file (a rollback) by someone who can write the app's private
//! storage, i.e. root.

use super::keystore::{Keystore, KsError};
use super::policy::{Marks, Policy};
use super::{from_hex, to_hex};
use pyxis_core::quick::ENROLLMENT_LEN;
use serde::{Deserialize, Serialize};

const MAGIC: &[u8; 4] = b"GVQS";
const VERSION: u8 = 1;
const MAX_JSON: usize = 4096;
/// Maximum valid size of `quick.gvs`: 4-byte magic + 1-byte version +
/// 2-byte length + `MAX_JSON` + 32-byte HMAC-SHA256 tag.
pub(super) const MAX_STATE_LEN: usize = 7 + MAX_JSON + 32;
const MAC_LABEL: &[u8] = b"pyxis/v1/quick-state";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickState {
    /// Must equal the enrollment id in quick.gvq.
    pub enrollment: [u8; ENROLLMENT_LEN],
    pub policy: Policy,
    /// Show the fingerprint prompt as soon as the unlock screen opens.
    pub auto_prompt: bool,
    pub marks: Marks,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Json {
    enrollment: String,
    policy: Policy,
    auto_prompt: bool,
    marks: Marks,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StateError {
    /// Wrong magic/version/length, bad JSON, bad values, or a failed MAC.
    Damaged,
    /// The Keystore couldn't compute the MAC.
    Keystore(KsError),
}

fn mac_input(body: &[u8]) -> Vec<u8> {
    let mut input = MAC_LABEL.to_vec();
    input.extend_from_slice(body);
    input
}

pub fn encode(state: &QuickState, ks: &dyn Keystore) -> Result<Vec<u8>, StateError> {
    let json = serde_json::to_vec(&Json {
        enrollment: to_hex(&state.enrollment),
        policy: state.policy,
        auto_prompt: state.auto_prompt,
        marks: state.marks.clone(),
    })
    .map_err(|_| StateError::Damaged)?;
    if json.len() > MAX_JSON || !state.policy.is_valid() {
        return Err(StateError::Damaged);
    }
    let mut out = MAGIC.to_vec();
    out.push(VERSION);
    out.extend_from_slice(&(json.len() as u16).to_le_bytes());
    out.extend_from_slice(&json);
    let tag = ks.mac(&mac_input(&out)).map_err(StateError::Keystore)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Checks the MAC FIRST, then parses strictly. Any problem = `Damaged`.
pub fn decode(bytes: &[u8], ks: &dyn Keystore) -> Result<QuickState, StateError> {
    use subtle::ConstantTimeEq;
    if bytes.len() < 7 + 32 || &bytes[0..4] != MAGIC || bytes[4] != VERSION {
        return Err(StateError::Damaged);
    }
    let len = usize::from(u16::from_le_bytes([bytes[5], bytes[6]]));
    if len > MAX_JSON || bytes.len() != 7 + len + 32 {
        return Err(StateError::Damaged);
    }
    let (body, tag) = bytes.split_at(7 + len);
    let expected = ks.mac(&mac_input(body)).map_err(StateError::Keystore)?;
    if !bool::from(expected.ct_eq(tag)) {
        return Err(StateError::Damaged);
    }
    let json: Json = serde_json::from_slice(&body[7..]).map_err(|_| StateError::Damaged)?;
    let enrollment: [u8; ENROLLMENT_LEN] = from_hex(&json.enrollment)
        .and_then(|v| v.try_into().ok())
        .ok_or(StateError::Damaged)?;
    if !json.policy.is_valid() {
        return Err(StateError::Damaged);
    }
    Ok(QuickState {
        enrollment,
        policy: json.policy,
        auto_prompt: json.auto_prompt,
        marks: json.marks,
    })
}

#[cfg(test)]
mod tests {
    use super::super::keystore::fake::FakeKeystore;
    use super::super::policy::{Boot, Now, Stamp, Sticky};
    use super::*;

    fn sample() -> QuickState {
        let now = Now {
            at: Stamp {
                mono_ms: 5,
                wall_s: 6,
            },
            boot: Boot {
                boot_id: Some("abc".into()),
                boot_count: Some(3),
            },
        };
        QuickState {
            enrollment: [9; 16],
            policy: Policy::STRICT,
            auto_prompt: true,
            marks: Marks::after_password(&now),
        }
    }

    #[test]
    fn round_trip() {
        let ks = FakeKeystore::new();
        let mut s = sample();
        s.marks.sticky = Some(Sticky::Lockout);
        s.marks.failures = 2;
        let bytes = encode(&s, &ks).unwrap();
        assert_eq!(decode(&bytes, &ks).unwrap(), s);
    }

    #[test]
    fn any_flipped_bit_fails_closed() {
        let ks = FakeKeystore::new();
        let bytes = encode(&sample(), &ks).unwrap();
        for i in 0..bytes.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = bytes.clone();
                bad[i] ^= bit;
                assert_eq!(decode(&bad, &ks), Err(StateError::Damaged), "byte {i}");
            }
        }
        // Truncated, extended, empty.
        assert!(decode(&bytes[..bytes.len() - 1], &ks).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode(&longer, &ks).is_err());
        assert!(decode(b"", &ks).is_err());
    }

    #[test]
    fn an_edited_counter_with_a_recomputed_length_still_fails_the_mac() {
        let ks = FakeKeystore::new();
        let mut s = sample();
        s.marks.failures = 3;
        let bytes = encode(&s, &ks).unwrap();
        let text = String::from_utf8_lossy(&bytes[7..bytes.len() - 32])
            .replace("\"failures\":3", "\"failures\":0");
        let mut forged = bytes[..5].to_vec();
        forged.extend_from_slice(&(text.len() as u16).to_le_bytes());
        forged.extend_from_slice(text.as_bytes());
        forged.extend_from_slice(&bytes[bytes.len() - 32..]);
        assert_eq!(decode(&forged, &ks), Err(StateError::Damaged));
    }

    #[test]
    fn a_new_keystore_mac_key_makes_old_files_invalid() {
        let ks = FakeKeystore::new();
        let bytes = encode(&sample(), &ks).unwrap();
        *ks.mac_key.borrow_mut() = 1;
        assert_eq!(decode(&bytes, &ks), Err(StateError::Damaged));
    }

    #[test]
    fn valid_mac_but_bad_content_is_still_refused() {
        let ks = FakeKeystore::new();
        // Build files with a correct MAC around bad JSON.
        let wrap = |json: &str| {
            let mut out = MAGIC.to_vec();
            out.push(VERSION);
            out.extend_from_slice(&(json.len() as u16).to_le_bytes());
            out.extend_from_slice(json.as_bytes());
            let tag = ks.mac(&mac_input(&out)).unwrap();
            out.extend_from_slice(&tag);
            out
        };
        for json in [
            "{}",
            "not json",
            r#"{"enrollment":"zz","policy":{"passwordEveryMins":60,"idleMins":15,"maxFailures":3,"quickUnlocks":5,"passwordAfterAppRestart":true},"autoPrompt":false,"marks":{"passwordAt":{"monoMs":1,"wallS":1},"lastUsed":{"monoMs":1,"wallS":1},"boot":{"bootId":null,"bootCount":1},"quickCount":0,"failures":0,"sticky":null}}"#,
            // "never" (0 minutes) smuggled in:
            r#"{"enrollment":"09090909090909090909090909090909","policy":{"passwordEveryMins":0,"idleMins":15,"maxFailures":3,"quickUnlocks":5,"passwordAfterAppRestart":true},"autoPrompt":false,"marks":{"passwordAt":{"monoMs":1,"wallS":1},"lastUsed":{"monoMs":1,"wallS":1},"boot":{"bootId":null,"bootCount":1},"quickCount":0,"failures":0,"sticky":null}}"#,
            // An unknown field:
            r#"{"enrollment":"09090909090909090909090909090909","policy":{"passwordEveryMins":60,"idleMins":15,"maxFailures":3,"quickUnlocks":5,"passwordAfterAppRestart":true},"autoPrompt":false,"marks":{"passwordAt":{"monoMs":1,"wallS":1},"lastUsed":{"monoMs":1,"wallS":1},"boot":{"bootId":null,"bootCount":1},"quickCount":0,"failures":0,"sticky":null},"extra":1}"#,
        ] {
            assert_eq!(decode(&wrap(json), &ks), Err(StateError::Damaged), "{json}");
        }
        // The same structure with valid values is accepted (the test above
        // isn't failing for an unrelated reason).
        let ok = r#"{"enrollment":"09090909090909090909090909090909","policy":{"passwordEveryMins":60,"idleMins":15,"maxFailures":3,"quickUnlocks":5,"passwordAfterAppRestart":true},"autoPrompt":false,"marks":{"passwordAt":{"monoMs":1,"wallS":1},"lastUsed":{"monoMs":1,"wallS":1},"boot":{"bootId":null,"bootCount":1},"quickCount":0,"failures":0,"sticky":null}}"#;
        assert!(decode(&wrap(ok), &ks).is_ok());
    }

    #[test]
    fn oversized_json_is_refused_on_encode_and_decode() {
        let ks = FakeKeystore::new();
        let mut s = sample();
        s.marks.boot.boot_id = Some("x".repeat(MAX_JSON + 1));
        assert_eq!(encode(&s, &ks), Err(StateError::Damaged));

        let big = vec![b' '; MAX_JSON + 1];
        let mut raw = MAGIC.to_vec();
        raw.push(VERSION);
        raw.extend_from_slice(&(big.len() as u16).to_le_bytes());
        raw.extend_from_slice(&big);
        let tag = ks.mac(&mac_input(&raw)).unwrap();
        raw.extend_from_slice(&tag);
        assert_eq!(decode(&raw, &ks), Err(StateError::Damaged));
    }
}
