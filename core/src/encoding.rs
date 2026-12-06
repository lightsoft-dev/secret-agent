//! Wire encodings: base64url without padding, and canonical JSON.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Serialize;

use crate::{Error, Result};

pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64u(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Malformed("base64url"))
}

/// Canonical JSON: object keys sorted, no whitespace. This is what gets
/// signed and bound into AAD, so every implementation must produce the same
/// bytes. (`serde_json::Value` keeps object keys in a sorted map.)
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String> {
    let v = serde_json::to_value(value).map_err(|_| Error::Malformed("json"))?;
    serde_json::to_string(&v).map_err(|_| Error::Malformed("json"))
}

/// A random 96-bit identifier, hex.
pub fn random_id() -> String {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; 12];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_keys() {
        #[derive(Serialize)]
        struct S {
            zeta: u8,
            alpha: &'static str,
        }
        assert_eq!(canonical_json(&S { zeta: 1, alpha: "a" }).unwrap(), r#"{"alpha":"a","zeta":1}"#);
    }

    #[test]
    fn b64u_round_trip() {
        assert_eq!(unb64u(&b64u(&[0xfb, 0xff, 0x00])).unwrap(), vec![0xfb, 0xff, 0x00]);
        assert!(unb64u("not base64!").is_err());
    }
}

/// Where a computer waits for the phone that scanned its pairing code. The
/// hub sees only this hash, never the code itself.
pub fn pair_rendezvous(code: &str) -> String {
    use sha2::{Digest, Sha256};
    b64u(&Sha256::digest(format!("secret-agent/pair/v1\n{code}").as_bytes()))
}

#[cfg(test)]
mod pair_tests {
    #[test]
    fn rendezvous_vector() {
        // The phone apps compute the same value: see pwa/phone.js and Phone.swift.
        assert_eq!(super::pair_rendezvous("AAAAAAAAAAAAAAAAAAAAAA"), "XVaQ_DJ9Eeg7hQyVyWByDBP1_FurMJ7IfImo7uADVMA");
    }
}
