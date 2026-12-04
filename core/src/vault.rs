//! The key hierarchy.
//!
//! ```text
//! phone key (hardware, never leaves the phone) ─┐
//! recovery code (paper)                         ─┴─▶ user master key (UMK)
//! UMK or a member's key ─▶ vault key (CK) ─▶ each secret
//! ```
//!
//! A hub stores only what these functions return: `Sealed` and `Boxed`.

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{
    keys::{EncKeyPair, EncPublicKey},
    recovery::RecoveryCode,
    seal::{aead_open, aead_seal, hpke_open, hpke_seal, Boxed, Sealed},
    Error, Result,
};

const UMK_LABEL: &[u8] = b"secret-agent/umk/v1";
const CK_LABEL: &str = "secret-agent/ck/v1\n";
const SECRET_LABEL: &str = "secret-agent/secret/v1\n";

fn random_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    key
}

fn key_from(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err(Error::Open);
    }
    key.copy_from_slice(bytes);
    Ok(key)
}

/// The user master key. It exists in memory only on a phone, and only for
/// the length of one approval.
pub struct UserMasterKey(Zeroizing<[u8; 32]>);

impl UserMasterKey {
    pub fn generate() -> Self {
        Self(random_key())
    }

    /// One wrap per enrolled phone.
    pub fn wrap_for_phone(&self, phone: &EncPublicKey) -> Result<Sealed> {
        hpke_seal(phone, UMK_LABEL, b"", &*self.0)
    }

    pub fn unwrap_with_phone(phone: &EncKeyPair, wrap: &Sealed) -> Result<Self> {
        Ok(Self(key_from(&hpke_open(phone, UMK_LABEL, b"", wrap)?)?))
    }

    pub fn wrap_for_recovery(&self, code: &RecoveryCode) -> Boxed {
        aead_seal(&code.kek(), UMK_LABEL, &*self.0)
    }

    pub fn unwrap_with_recovery(code: &RecoveryCode, wrap: &Boxed) -> Result<Self> {
        Ok(Self(key_from(&aead_open(&code.kek(), UMK_LABEL, wrap)?)?))
    }
}

/// A vault key: one per vault (a personal vault, or one shared by a team).
pub struct VaultKey(Zeroizing<[u8; 32]>);

impl VaultKey {
    pub fn generate() -> Self {
        Self(random_key())
    }

    /// The owner's wrap, under their master key. The vault id is bound in,
    /// so a wrap cannot be moved to another vault.
    pub fn wrap_for_owner(&self, umk: &UserMasterKey, vault_id: &str) -> Boxed {
        aead_seal(&umk.0, format!("{CK_LABEL}{vault_id}").as_bytes(), &*self.0)
    }

    pub fn unwrap_as_owner(umk: &UserMasterKey, vault_id: &str, wrap: &Boxed) -> Result<Self> {
        Ok(Self(key_from(&aead_open(&umk.0, format!("{CK_LABEL}{vault_id}").as_bytes(), wrap)?)?))
    }

    /// A team member's wrap, sealed to that member's public key.
    pub fn wrap_for_member(&self, member: &EncPublicKey, vault_id: &str) -> Result<Sealed> {
        hpke_seal(member, format!("{CK_LABEL}{vault_id}").as_bytes(), b"", &*self.0)
    }

    pub fn unwrap_as_member(member: &EncKeyPair, vault_id: &str, wrap: &Sealed) -> Result<Self> {
        Ok(Self(key_from(&hpke_open(member, format!("{CK_LABEL}{vault_id}").as_bytes(), b"", wrap)?)?))
    }

    /// Seals a secret. `meta_json` is the secret's canonical metadata (name,
    /// type, policy); it is bound in, so whoever stores the box cannot swap
    /// in a looser policy.
    pub fn seal_secret(&self, meta_json: &str, value: &[u8]) -> Boxed {
        aead_seal(&self.0, format!("{SECRET_LABEL}{meta_json}").as_bytes(), value)
    }

    pub fn open_secret(&self, meta_json: &str, boxed: &Boxed) -> Result<Zeroizing<Vec<u8>>> {
        aead_open(&self.0, format!("{SECRET_LABEL}{meta_json}").as_bytes(), boxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phone_and_recovery_open_the_same_key() {
        let phone = EncKeyPair::generate();
        let code = RecoveryCode::generate();
        let umk = UserMasterKey::generate();
        let by_phone = UserMasterKey::unwrap_with_phone(&phone, &umk.wrap_for_phone(&phone.public()).unwrap()).unwrap();
        let by_code = UserMasterKey::unwrap_with_recovery(&code, &umk.wrap_for_recovery(&code)).unwrap();
        assert_eq!(*by_phone.0, *umk.0);
        assert_eq!(*by_code.0, *umk.0);
        assert!(UserMasterKey::unwrap_with_recovery(&RecoveryCode::generate(), &umk.wrap_for_recovery(&code)).is_err());
    }

    #[test]
    fn secret_is_bound_to_its_metadata_and_vault() {
        let umk = UserMasterKey::generate();
        let ck = VaultKey::generate();
        let wrap = ck.wrap_for_owner(&umk, "vault-1");
        assert!(VaultKey::unwrap_as_owner(&umk, "vault-2", &wrap).is_err());
        let ck = VaultKey::unwrap_as_owner(&umk, "vault-1", &wrap).unwrap();

        let meta = r#"{"hosts":["api.stripe.com"],"name":"stripe.prod"}"#;
        let boxed = ck.seal_secret(meta, b"sk_live_123");
        assert_eq!(&**ck.open_secret(meta, &boxed).unwrap(), b"sk_live_123");
        let loosened = r#"{"hosts":["evil.example"],"name":"stripe.prod"}"#;
        assert_eq!(ck.open_secret(loosened, &boxed).unwrap_err(), Error::Open);
    }

    #[test]
    fn member_wrap_round_trip() {
        let member = EncKeyPair::generate();
        let ck = VaultKey::generate();
        let wrap = ck.wrap_for_member(&member.public(), "team").unwrap();
        let got = VaultKey::unwrap_as_member(&member, "team", &wrap).unwrap();
        assert_eq!(*got.0, *ck.0);
    }
}
