//! The recovery code: 32 random bytes shown once as RFC 4648 base32 in
//! dash-separated groups of four (52 characters). It is entered only in a
//! phone app, to enroll a new phone.

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const KEK_INFO: &[u8] = b"secret-agent/kek/recovery/v1";

pub struct RecoveryCode(Zeroizing<[u8; 32]>);

impl RecoveryCode {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// `XXXX-XXXX-…`: what the user writes down.
    pub fn to_text(&self) -> String {
        let (mut acc, mut bits, mut out) = (0u32, 0u32, String::new());
        for &b in self.0.iter() {
            acc = (acc << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                out.push(ALPHABET[((acc >> (bits - 5)) & 31) as usize] as char);
                bits -= 5;
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
        }
        out.as_bytes().chunks(4).map(|c| core::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
    }

    /// Accepts any case and any separators.
    pub fn parse(text: &str) -> Result<Self> {
        let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::with_capacity(32));
        for c in text.chars().filter(|c| c.is_ascii_alphanumeric()) {
            let v = ALPHABET.iter().position(|&a| a == c.to_ascii_uppercase() as u8).ok_or(Error::Malformed("recovery code"))?;
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                out.push(((acc >> (bits - 8)) & 255) as u8);
                bits -= 8;
            }
            acc &= (1 << bits) - 1;
        }
        let bytes: [u8; 32] = out.try_into().map_err(|_| Error::Malformed("recovery code"))?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// The key that wraps the user master key. The code has 256 bits of
    /// entropy, so HKDF is enough: there is nothing to stretch.
    pub fn kek(&self) -> Zeroizing<[u8; 32]> {
        let mut kek = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, &*self.0).expand(KEK_INFO, &mut *kek).expect("32 bytes is a valid HKDF length");
        kek
    }
}

impl RecoveryCode {
    /// What a new phone shows a hub to take over the vault. A hub stores only
    /// SHA-256 of it. It is derived separately from the KEK, so seeing it
    /// does not help open anything.
    pub fn auth_token(&self) -> Zeroizing<[u8; 32]> {
        let mut token = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, &*self.0).expand(b"secret-agent/recovery-auth/v1", &mut *token).expect("32 bytes is a valid HKDF length");
        token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip() {
        let code = RecoveryCode::generate();
        let text = code.to_text();
        assert_eq!(text.replace('-', "").len(), 52);
        assert_eq!(text.split('-').count(), 13);
        let again = RecoveryCode::parse(&text.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(*again.kek(), *code.kek());
    }

    #[test]
    fn known_vector() {
        // 32 zero bytes: base32 of zeros is all 'A'.
        let code = RecoveryCode::from_bytes([0u8; 32]);
        assert_eq!(code.to_text(), "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA");
    }

    #[test]
    fn rejects_bad_codes() {
        assert!(RecoveryCode::parse("AAAA-AAAA").is_err());
        assert!(RecoveryCode::parse(&"1".repeat(52)).is_err());
    }
}
