//! The two sealing primitives.
//!
//! * `hpke_*`: seal to a public key. HPKE base mode (RFC 9180) with
//!   DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
//!   The experimental delivery uses the same suite in PSK mode.
//! * `aead_*`: seal under a 32-byte symmetric key. AES-256-GCM, random
//!   96-bit nonce.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hpke::{aead::AesGcm256, kdf::HkdfSha256, kem::DhP256HkdfSha256, Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    encoding::{b64u, unb64u},
    keys::{EncKeyPair, EncPublicKey},
    Error, Result,
};

/// A value sealed to a public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    /// HPKE encapsulated key, base64url.
    pub enc: String,
    /// Ciphertext and tag, base64url.
    pub ct: String,
}

/// A value sealed under a symmetric key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boxed {
    pub nonce: String,
    pub ct: String,
}

pub fn hpke_seal(to: &EncPublicKey, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    seal_with_mode(OpModeS::Base, to, info, aad, plaintext)
}

pub(crate) fn seal_with_mode(mode: OpModeS<DhP256HkdfSha256>, to: &EncPublicKey, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    let pk = to.decode()?;
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, DhP256HkdfSha256, _>(
        &mode,
        &pk,
        info,
        plaintext,
        aad,
        &mut OsRng,
    )
    .map_err(|_| Error::Malformed("hpke seal"))?;
    Ok(Sealed { enc: b64u(&enc.to_bytes()), ct: b64u(&ct) })
}

pub fn hpke_open(key: &EncKeyPair, info: &[u8], aad: &[u8], sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
    open_with_mode(OpModeR::Base, key, info, aad, sealed)
}

pub(crate) fn open_with_mode(mode: OpModeR<DhP256HkdfSha256>, key: &EncKeyPair, info: &[u8], aad: &[u8], sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
    let enc = <DhP256HkdfSha256 as Kem>::EncappedKey::from_bytes(&unb64u(&sealed.enc)?).map_err(|_| Error::Open)?;
    let ct = unb64u(&sealed.ct)?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(&mode, key.private(), &enc, info, &ct, aad)
        .map(Zeroizing::new)
        .map_err(|_| Error::Open)
}

pub fn aead_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Boxed {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    aead_seal_with_nonce(key, &nonce, aad, plaintext)
}

/// Exposed for test vectors only: a nonce must never repeat under one key.
pub fn aead_seal_with_nonce(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Boxed {
    let ct = Aes256Gcm::new(key.into())
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .expect("AES-GCM encryption does not fail for in-memory inputs");
    Boxed { nonce: b64u(nonce), ct: b64u(&ct) }
}

pub fn aead_open(key: &[u8; 32], aad: &[u8], boxed: &Boxed) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = unb64u(&boxed.nonce)?;
    if nonce.len() != 12 {
        return Err(Error::Malformed("nonce"));
    }
    let ct = unb64u(&boxed.ct)?;
    Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_round_trip_and_binding() {
        let key = EncKeyPair::generate();
        let sealed = hpke_seal(&key.public(), b"info", b"aad", b"value").unwrap();
        assert_eq!(&**hpke_open(&key, b"info", b"aad", &sealed).unwrap(), b"value");
        assert_eq!(hpke_open(&key, b"other", b"aad", &sealed).unwrap_err(), Error::Open);
        assert_eq!(hpke_open(&key, b"info", b"other", &sealed).unwrap_err(), Error::Open);
        assert_eq!(hpke_open(&EncKeyPair::generate(), b"info", b"aad", &sealed).unwrap_err(), Error::Open);
    }

    #[test]
    fn aead_round_trip_and_binding() {
        let key = [7u8; 32];
        let boxed = aead_seal(&key, b"aad", b"value");
        assert_eq!(&**aead_open(&key, b"aad", &boxed).unwrap(), b"value");
        assert_eq!(aead_open(&key, b"other", &boxed).unwrap_err(), Error::Open);
        assert_eq!(aead_open(&[8u8; 32], b"aad", &boxed).unwrap_err(), Error::Open);
    }
}
