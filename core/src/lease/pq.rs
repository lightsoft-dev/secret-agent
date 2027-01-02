//! Experimental, request-scoped ML-KEM-768 + P-256 delivery. See spec/PQ-DELIVERY.md.
//! The phone must verify the offer against the enrolled computer, independently
//! of the HTTP signature that terminates at the hub.

use hpke::{OpModeR, OpModeS, PskBundle};
use ml_kem::{
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{ActiveLease, Lease};
use crate::{
    encoding::{b64u, canonical_json, unb64u},
    keys::{EncKeyPair, EncPublicKey, SignKeyPair, SignPublicKey},
    seal::{open_with_mode, seal_with_mode, Sealed},
    Error, Result,
};

const SUITE: &str = "mlkem768-hpke-psk-p256-sha256-aes256gcm";
const OFFER_LABEL: &str = "secret-agent/offer/pq1\n";
const DELIVERY_LABEL: &str = "secret-agent/delivery/pq1\n";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    suite: String,
    ek: String,
    expires_at: u64,
    signature: String,
}

/// Held only while the daemon waits. Dropping it also drops the private key.
pub struct Pending {
    dk: DecapsulationKey,
    id: String,
    expires_at: u64,
}

/// A verified offer, ready for a phone approval.
pub struct Recipient {
    ek: EncapsulationKey,
    id: String,
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    suite: String,
    lease: Lease,
    kem_ct: String,
    sealed: Sealed,
    signature: String,
}

// Project exactly the client fields. The hub adds its own id, timestamps and status.
fn offer_message(computer: &str, request: &Value, ek: &str, expires_at: u64) -> Result<String> {
    let fields = json!({
        "suite": SUITE, "ek": ek, "expires_at": expires_at, "computer": computer,
        "secret_id": request["secret_id"], "mode": request["mode"], "target": request["target"],
        "reason": request["reason"], "session": request["session"], "secs": request["secs"],
        "once": request["once"],
    });
    Ok(format!("{OFFER_LABEL}{}", canonical_json(&fields)?))
}

fn info(id: &str, kem_ct: &str, lease: &Lease) -> Result<String> {
    Ok(format!("{DELIVERY_LABEL}{}", canonical_json(&(SUITE, id, kem_ct, lease))?))
}

fn signed_message(info: &str, sealed: &Sealed) -> Result<String> {
    Ok(format!("{info}\n{}", canonical_json(sealed)?))
}

impl Pending {
    pub fn start(sign: &SignKeyPair, computer: &str, request: &Value, expires_at: u64) -> Result<(Self, Offer)> {
        let (dk, ek) = MlKem768::generate_keypair();
        let ek = b64u(&ek.to_bytes());
        let message = offer_message(computer, request, &ek, expires_at)?;
        let id = b64u(&Sha256::digest(message.as_bytes()));
        let signature = sign.sign(message.as_bytes());
        Ok((Self { dk, id, expires_at }, Offer { suite: SUITE.into(), ek, expires_at, signature }))
    }

    /// Use the locally retained offer id, never one supplied by the hub.
    pub fn open(
        self,
        delivery: Delivery,
        device: &EncKeyPair,
        computer: &str,
        approver: &SignPublicKey,
        now: u64,
    ) -> Result<ActiveLease> {
        if delivery.suite != SUITE {
            return Err(Error::Malformed("delivery suite"));
        }
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        let info = info(&self.id, &delivery.kem_ct, &delivery.lease)?;
        approver.verify(signed_message(&info, &delivery.sealed)?.as_bytes(), &delivery.signature)?;
        delivery.lease.check(computer, now)?;
        let ct = Ciphertext::try_from(unb64u(&delivery.kem_ct)?.as_slice()).map_err(|_| Error::Open)?;
        let shared = Zeroizing::new(self.dk.decapsulate(&ct));
        let psk = PskBundle { psk: shared.as_slice(), psk_id: delivery.kem_ct.as_bytes() };
        let value = open_with_mode(OpModeR::Psk(psk), device, info.as_bytes(), b"", &delivery.sealed)?;
        Ok(ActiveLease { lease: delivery.lease, value: Some(value), uses: 0 })
    }
}

impl Offer {
    pub fn verify(self, pinned: &SignPublicKey, computer: &str, request: &Value, now: u64) -> Result<Recipient> {
        if self.suite != SUITE {
            return Err(Error::Malformed("offer suite"));
        }
        let message = offer_message(computer, request, &self.ek, self.expires_at)?;
        pinned.verify(message.as_bytes(), &self.signature)?;
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        // Checked import performs the length and modulus checks of FIPS 203 §7.2.
        let ek = EncapsulationKey::new_from_slice(&unb64u(&self.ek)?).map_err(|_| Error::Malformed("ML-KEM key"))?;
        Ok(Recipient { ek, id: b64u(&Sha256::digest(message.as_bytes())), expires_at: self.expires_at })
    }
}

impl Recipient {
    pub fn grant(self, approver: &SignKeyPair, device: &EncPublicKey, lease: Lease, value: &[u8]) -> Result<Delivery> {
        if lease.issued_at >= self.expires_at || lease.expires_at <= lease.issued_at {
            return Err(Error::Expired);
        }
        let (ct, shared) = self.ek.encapsulate();
        let shared = Zeroizing::new(shared);
        let kem_ct = b64u(&ct);
        let info = info(&self.id, &kem_ct, &lease)?;
        let psk = PskBundle { psk: shared.as_slice(), psk_id: kem_ct.as_bytes() };
        let sealed = seal_with_mode(OpModeS::Psk(psk), device, info.as_bytes(), b"", value)?;
        let signature = approver.sign(signed_message(&info, &sealed)?.as_bytes());
        Ok(Delivery { suite: SUITE.into(), lease, kem_ct, sealed, signature })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::Mode;

    const NOW: u64 = 1_800_000_000;
    const COMPUTER: &str = "test";

    fn request() -> Value {
        json!({"computer": COMPUTER, "secret_id": "sample", "mode": "http", "target": "localhost",
               "session": "test-session", "reason": "check", "once": true, "secs": 0})
    }

    fn approved(device: &EncKeyPair, phone: &SignKeyPair) -> (Pending, Delivery) {
        let sign = SignKeyPair::generate();
        let (pending, offer) = Pending::start(&sign, COMPUTER, &request(), NOW + 300).unwrap();
        assert_eq!(unb64u(&offer.ek).unwrap().len(), 1184);
        let recipient = offer.verify(&sign.public(), COMPUTER, &request(), NOW).unwrap();
        let lease = Lease {
            lease_id: "test-lease".into(),
            vault_id: "test-vault".into(),
            secret_id: "sample".into(),
            computer_id: COMPUTER.into(),
            session_id: "test-session".into(),
            mode: Mode::Http,
            target: "localhost".into(),
            issued_at: NOW,
            expires_at: NOW + 60,
            max_uses: Some(1),
            header: None,
            item: None,
            ahead: false,
            hosts: None,
        };
        let delivery = recipient.grant(phone, &device.public(), lease, b"synthetic").unwrap();
        assert_eq!(unb64u(&delivery.kem_ct).unwrap().len(), 1088);
        (pending, delivery)
    }

    #[test]
    fn approval_expires_at_the_boundary_before_or_after_open() {
        let (device, phone) = (EncKeyPair::generate(), SignKeyPair::generate());
        let open = |now| {
            let (pending, delivery) = approved(&device, &phone);
            pending.open(delivery, &device, COMPUTER, &phone.public(), now)
        };
        assert_eq!(open(NOW + 60).err(), Some(Error::Expired));
        let mut active = open(NOW).unwrap();
        assert_eq!(active.use_for(Mode::Http, "localhost", NOW + 60), Err(Error::Expired));
        assert!(!active.is_live(NOW));
        let mut active = open(NOW + 59).unwrap();
        assert_eq!(active.use_for(Mode::Http, "other", NOW + 59), Err(Error::NotAllowed));
        assert_eq!(active.use_for(Mode::Http, "localhost", NOW + 59).unwrap(), b"synthetic");
        assert_eq!(active.use_for(Mode::Http, "localhost", NOW + 59), Err(Error::NoUsesLeft));
    }

    #[test]
    fn require_the_pinned_signer_and_an_unmodified_live_offer() {
        let sign = SignKeyPair::generate();
        let offer = || Pending::start(&sign, COMPUTER, &request(), NOW + 300).unwrap().1;
        let verify = |o: Offer| o.verify(&sign.public(), COMPUTER, &request(), NOW).err();
        assert_eq!(offer().verify(&sign.public(), COMPUTER, &request(), NOW + 300).err(), Some(Error::Expired));
        assert_eq!(offer().verify(&SignKeyPair::generate().public(), COMPUTER, &request(), NOW).err(), Some(Error::Signature));
        let mut changed = request();
        changed["target"] = json!("elsewhere");
        assert_eq!(offer().verify(&sign.public(), COMPUTER, &changed, NOW).err(), Some(Error::Signature));
        let mut swapped = offer();
        swapped.ek = offer().ek;
        assert_eq!(verify(swapped), Some(Error::Signature));
        let mut unknown = offer();
        unknown.suite = "unknown".into();
        assert_eq!(verify(unknown), Some(Error::Malformed("offer suite")));

        // A valid device signature does not excuse a malformed encapsulation key.
        for bytes in [vec![0; 1183], vec![0xff; 1184]] {
            let mut invalid = offer();
            invalid.ek = b64u(&bytes);
            invalid.signature = sign.sign(offer_message(COMPUTER, &request(), &invalid.ek, invalid.expires_at).unwrap().as_bytes());
            assert_eq!(verify(invalid), Some(Error::Malformed("ML-KEM key")));
        }
    }

    #[test]
    fn both_keys_and_the_original_signed_transcript_are_required() {
        let (device, phone) = (EncKeyPair::generate(), SignKeyPair::generate());
        let pair = || approved(&device, &phone);
        let open = |p: Pending, d| p.open(d, &device, COMPUTER, &phone.public(), NOW).err();
        let (mut pending, delivery) = pair();
        pending.dk = MlKem768::generate_keypair().0;
        assert_eq!(open(pending, delivery), Some(Error::Open));
        let (pending, delivery) = pair();
        assert_eq!(pending.open(delivery, &EncKeyPair::generate(), COMPUTER, &phone.public(), NOW).err(), Some(Error::Open));
        let (pending, delivery) = pair();
        assert_eq!(pending.open(delivery, &device, COMPUTER, &SignKeyPair::generate().public(), NOW).err(), Some(Error::Signature));
        assert_eq!(open(pair().0, pair().1), Some(Error::Signature)); // replay into another request
        let (pending, mut delivery) = pair();
        delivery.kem_ct = pair().1.kem_ct;
        assert_eq!(open(pending, delivery), Some(Error::Signature));
        let (pending, mut delivery) = pair();
        delivery.lease.expires_at += 1;
        assert_eq!(open(pending, delivery), Some(Error::Signature));
        let (pending, mut delivery) = pair();
        delivery.sealed.ct.clear();
        assert_eq!(open(pending, delivery), Some(Error::Signature));
        let (pending, mut delivery) = pair();
        delivery.suite = "v1".into();
        assert_eq!(open(pending, delivery), Some(Error::Malformed("delivery suite")));
    }
}
