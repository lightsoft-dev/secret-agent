//! Key pairs. All are P-256 so they can live in a phone's Secure Enclave or
//! StrongBox and in a computer's Secure Enclave or TPM.
//!
//! The software keys here are what tests, the hub-less demo and computers
//! without a hardware store use. A phone app implements the same operations
//! against its hardware key and never exports the private half.

use hpke::{kem::DhP256HkdfSha256, Deserializable, Kem, Serializable};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

use crate::{
    encoding::{b64u, unb64u},
    Error, Result,
};

type KemPub = <DhP256HkdfSha256 as Kem>::PublicKey;
type KemPriv = <DhP256HkdfSha256 as Kem>::PrivateKey;

/// Public encryption key: an uncompressed SEC1 point, base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EncPublicKey(pub String);

/// Public signing key: an uncompressed SEC1 point, base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SignPublicKey(pub String);

/// A key others seal to (HPKE recipient).
pub struct EncKeyPair {
    private: KemPriv,
    public: KemPub,
}

impl EncKeyPair {
    pub fn generate() -> Self {
        let (private, public) = DhP256HkdfSha256::gen_keypair(&mut OsRng);
        Self { private, public }
    }

    pub fn public(&self) -> EncPublicKey {
        EncPublicKey(b64u(&self.public.to_bytes()))
    }

    pub(crate) fn private(&self) -> &KemPriv {
        &self.private
    }

    /// For software keys kept in a file. A hardware key has no such export.
    pub fn to_private_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(self.private.to_bytes().to_vec())
    }

    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        let private = KemPriv::from_bytes(bytes).map_err(|_| Error::Malformed("encryption private key"))?;
        let public = DhP256HkdfSha256::sk_to_pk(&private);
        Ok(Self { private, public })
    }
}

impl EncPublicKey {
    pub(crate) fn decode(&self) -> Result<KemPub> {
        KemPub::from_bytes(&unb64u(&self.0)?).map_err(|_| Error::Malformed("encryption public key"))
    }
}

/// A key that signs approvals, deliveries and membership changes.
pub struct SignKeyPair(SigningKey);

impl SignKeyPair {
    pub fn generate() -> Self {
        Self(SigningKey::random(&mut OsRng))
    }

    pub fn public(&self) -> SignPublicKey {
        SignPublicKey(b64u(self.0.verifying_key().to_encoded_point(false).as_bytes()))
    }

    pub fn to_private_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(self.0.to_bytes().to_vec())
    }

    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        SigningKey::from_slice(bytes).map(Self).map_err(|_| Error::Malformed("signing private key"))
    }

    /// ECDSA P-256 over SHA-256; the signature is r||s, base64url.
    pub fn sign(&self, message: &[u8]) -> String {
        let sig: Signature = self.0.sign(message);
        b64u(&sig.to_bytes())
    }
}

impl SignPublicKey {
    pub fn verify(&self, message: &[u8], signature: &str) -> Result<()> {
        let key = VerifyingKey::from_sec1_bytes(&unb64u(&self.0)?).map_err(|_| Error::Malformed("signing public key"))?;
        let sig = Signature::from_slice(&unb64u(signature)?).map_err(|_| Error::Signature)?;
        key.verify(message, &sig).map_err(|_| Error::Signature)
    }
}

/// What two people compare when pairing a device: the first 8 bytes of
/// SHA-256 over both public keys, as four groups of hex.
pub fn fingerprint(sign: &SignPublicKey, enc: &EncPublicKey) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(format!("{}.{}", sign.0, enc.0).as_bytes());
    d[..8].chunks(2).map(|c| format!("{:02X}{:02X}", c[0], c[1])).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let key = SignKeyPair::generate();
        let sig = key.sign(b"hello");
        assert!(key.public().verify(b"hello", &sig).is_ok());
        assert_eq!(key.public().verify(b"hullo", &sig), Err(Error::Signature));
        assert_eq!(SignKeyPair::generate().public().verify(b"hello", &sig), Err(Error::Signature));
    }
}
