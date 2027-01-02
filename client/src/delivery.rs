//! Select the protocol from local enrollment state, never from a hub response.
use secret_agent_core::{
    keys::{EncKeyPair, EncPublicKey, SignKeyPair, SignPublicKey},
    lease::{ActiveLease, Delivery, Lease},
    Error, Result,
};
use serde_json::{json, Value};

#[cfg(feature = "pq-delivery")]
use secret_agent_core::lease::pq;

#[derive(Clone, Copy)]
pub enum Profile {
    V1,
    #[cfg(feature = "pq-delivery")]
    LocalPq,
}

pub enum Pending {
    V1,
    #[cfg(feature = "pq-delivery")]
    LocalPq(pq::Pending),
}

pub enum Recipient {
    V1,
    #[cfg(feature = "pq-delivery")]
    LocalPq(pq::Recipient),
}

impl Profile {
    pub fn parse(prefix: &str, hub: &str) -> Result<Self> {
        match prefix {
            "sa1" => Ok(Self::V1),
            "sa-pq1" => {
                let port = hub.strip_prefix("http://127.0.0.1:").and_then(|p| p.parse::<u16>().ok());
                if !matches!(port, Some(1..)) {
                    return Err(Error::Malformed("PQ prototype hub (use http://127.0.0.1:PORT)"));
                }
                #[cfg(feature = "pq-delivery")]
                return Ok(Self::LocalPq);
                #[cfg(not(feature = "pq-delivery"))]
                return Err(Error::Malformed("delivery profile (build with pq-delivery)"));
            }
            _ => Err(Error::Malformed("delivery profile")),
        }
    }

    pub fn load(state: &Value) -> Result<Self> {
        match state.get("delivery_profile") {
            None => Ok(Self::V1),
            Some(tag) => Self::parse(tag.as_str().unwrap_or_default(), state["hub"].as_str().unwrap_or_default()),
        }
    }

    pub fn prefix(self) -> &'static str {
        match self {
            Self::V1 => "sa1",
            #[cfg(feature = "pq-delivery")]
            Self::LocalPq => "sa-pq1",
        }
    }

    pub fn store(self, state: &mut Value) {
        if !matches!(self, Self::V1) {
            state["delivery_profile"] = json!(self.prefix());
        }
    }

    #[cfg_attr(not(feature = "pq-delivery"), allow(unused_variables))]
    pub fn start(self, sign: &SignKeyPair, computer: &str, request: &mut Value, deadline: u64) -> Result<Pending> {
        match self {
            Self::V1 => Ok(Pending::V1),
            #[cfg(feature = "pq-delivery")]
            Self::LocalPq => {
                let (pending, offer) = pq::Pending::start(sign, computer, request, deadline)?;
                request["pq"] = json!(offer);
                Ok(Pending::LocalPq(pending))
            }
        }
    }

    #[cfg_attr(not(feature = "pq-delivery"), allow(unused_variables))]
    pub fn verify(self, pinned: &Value, request: &Value, now: u64) -> Result<Recipient> {
        match self {
            Self::V1 if request.get("pq").is_some() => Err(Error::Malformed("unexpected PQ offer")),
            Self::V1 => Ok(Recipient::V1),
            #[cfg(feature = "pq-delivery")]
            Self::LocalPq => {
                let sign = serde_json::from_value(pinned["sign_pub"].clone()).map_err(|_| Error::Malformed("pinned signing key"))?;
                let offer: pq::Offer =
                    serde_json::from_value(request["pq"].clone()).map_err(|_| Error::Malformed("required PQ offer"))?;
                let computer = request["computer"].as_str().ok_or(Error::WrongComputer)?;
                offer.verify(&sign, computer, request, now).map(Recipient::LocalPq)
            }
        }
    }
}

impl Recipient {
    pub fn grant(self, phone: &SignKeyPair, device: &EncPublicKey, lease: Lease, value: &[u8]) -> Result<Value> {
        match self {
            Self::V1 => Ok(json!(Delivery::grant(phone, device, lease, value)?)),
            #[cfg(feature = "pq-delivery")]
            Self::LocalPq(recipient) => Ok(json!(recipient.grant(phone, device, lease, value)?)),
        }
    }
}

impl Pending {
    pub fn open(self, wire: Value, device: &EncKeyPair, computer: &str, approver: &SignPublicKey, now: u64) -> Result<ActiveLease> {
        match self {
            Self::V1 => {
                if wire.get("suite").is_some() || wire.get("kem_ct").is_some() {
                    return Err(Error::Malformed("unexpected delivery suite"));
                }
                let delivery: Delivery = serde_json::from_value(wire).map_err(|_| Error::Malformed("delivery"))?;
                delivery.open(device, computer, approver, now)
            }
            #[cfg(feature = "pq-delivery")]
            Self::LocalPq(pending) => {
                let delivery = serde_json::from_value(wire).map_err(|_| Error::Malformed("required PQ delivery"))?;
                pending.open(delivery, device, computer, approver, now)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_explicit_local_and_fail_closed() {
        let local = "http://127.0.0.1:8787";
        assert!(matches!(Profile::load(&json!({})), Ok(Profile::V1)));
        assert!(Profile::load(&json!({"delivery_profile": null})).is_err());
        assert!(Profile::parse("unknown", local).is_err());
        for hub in ["https://hub.example", "http://127.0.0.1:80@example.org", "http://127.0.0.1:0"] {
            assert!(Profile::parse("sa-pq1", hub).is_err());
        }
        let state = json!({"hub": local, "delivery_profile": "sa-pq1"});
        assert_eq!(Profile::load(&state).is_ok(), cfg!(feature = "pq-delivery"));
        assert!(Profile::V1.verify(&Value::Null, &json!({"pq": null}), 0).is_err());
    }

    #[cfg(feature = "pq-delivery")]
    #[test]
    fn a_valid_v1_approval_cannot_answer_a_pq_request() {
        let sign = SignKeyPair::generate();
        let device = EncKeyPair::generate();
        let phone = SignKeyPair::generate();
        let mut request = json!({"computer": "device", "secret_id": "sample", "mode": "run",
            "target": "test", "session": "test", "reason": "check", "secs": 0, "once": true});
        let pending = Profile::LocalPq.start(&sign, "device", &mut request, 300).unwrap();
        let pinned = json!({"sign_pub": sign.public()});
        request.as_object_mut().unwrap().remove("pq");
        assert!(Profile::LocalPq.verify(&pinned, &request, 1).is_err());
        let lease = Lease {
            lease_id: "id".into(),
            vault_id: "vault".into(),
            secret_id: "sample".into(),
            computer_id: "device".into(),
            session_id: "test".into(),
            mode: secret_agent_core::lease::Mode::Run,
            target: "test".into(),
            issued_at: 1,
            expires_at: 60,
            max_uses: Some(1),
            header: None,
            item: None,
            ahead: false,
            hosts: None,
        };
        let legacy = Recipient::V1.grant(&phone, &device.public(), lease, b"synthetic").unwrap();
        assert!(Pending::V1.open(legacy.clone(), &device, "device", &phone.public(), 2).is_ok());
        assert_eq!(pending.open(legacy, &device, "device", &phone.public(), 2).err(), Some(Error::Malformed("required PQ delivery")));
    }
}
