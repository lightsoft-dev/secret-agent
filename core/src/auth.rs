//! Request authentication: every call to a hub is signed by a device key.
//! There are no passwords and no bearer tokens to steal.

use sha2::{Digest, Sha256};

use crate::{
    encoding::b64u,
    keys::{SignKeyPair, SignPublicKey},
    Error, Result,
};

/// How far a request's timestamp may be from the hub's clock.
pub const MAX_AGE_SECS: u64 = 120;

fn message(method: &str, path: &str, time: u64, body: &[u8]) -> Vec<u8> {
    format!("secret-agent/request/v1\n{method}\n{path}\n{time}\n{}", b64u(&Sha256::digest(body))).into_bytes()
}

/// `path` includes the query string.
pub fn sign_request(key: &SignKeyPair, method: &str, path: &str, time: u64, body: &[u8]) -> String {
    key.sign(&message(method, path, time, body))
}

pub fn verify_request(key: &SignPublicKey, method: &str, path: &str, time: u64, body: &[u8], signature: &str, now: u64) -> Result<()> {
    if time.abs_diff(now) > MAX_AGE_SECS {
        return Err(Error::Stale);
    }
    key.verify(&message(method, path, time, body), signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_request_verifies_only_as_sent() {
        let key = SignKeyPair::generate();
        let sig = sign_request(&key, "POST", "/v1/requests", 1000, b"{}");
        assert!(verify_request(&key.public(), "POST", "/v1/requests", 1000, b"{}", &sig, 1010).is_ok());
        assert_eq!(verify_request(&key.public(), "POST", "/v1/requests", 1000, b"{}", &sig, 2000), Err(Error::Stale));
        assert_eq!(verify_request(&key.public(), "POST", "/v1/other", 1000, b"{}", &sig, 1010), Err(Error::Signature));
        assert_eq!(verify_request(&key.public(), "POST", "/v1/requests", 1000, b"{ }", &sig, 1010), Err(Error::Signature));
    }
}
