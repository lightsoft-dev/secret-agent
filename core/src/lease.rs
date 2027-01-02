//! Time-boxed leases: the only way a computer ever gets to use a secret.
//!
//! A phone creates a lease, seals the secret's value to the requesting
//! computer's device key with the lease bound in, and signs the result. The
//! computer's daemon verifies the signature against the approver key it
//! pinned at enrollment, opens the value, and enforces the lease itself: a
//! hub can relay a delivery but cannot forge, widen or redirect one.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    encoding::canonical_json,
    keys::{EncKeyPair, EncPublicKey, SignKeyPair, SignPublicKey},
    seal::{hpke_open, hpke_seal, Sealed},
    Error, Result,
};

const DELIVERY_LABEL: &str = "secret-agent/delivery/v1\n";

#[cfg(feature = "pq-delivery")]
pub mod pq;

/// How far a computer's clock may run ahead of the phone's.
pub const CLOCK_SKEW_SECS: u64 = 60;

/// How the secret may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The daemon makes the HTTP request; the agent never sees the value.
    Http,
    /// The daemon signs through an SSH agent socket that one command gets.
    Ssh,
    /// The browser extension fills a password field.
    Fill,
    /// The value is handed to a command's environment.
    Run,
    /// The daemon makes a one-time password and hands a command the code.
    Otp,
}

/// What a phone approved. Times are Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub lease_id: String,
    pub vault_id: String,
    pub secret_id: String,
    /// The one computer this lease is for.
    pub computer_id: String,
    /// The agent session it is bound to; the daemon ends the lease with it.
    pub session_id: String,
    pub mode: Mode,
    /// What the mode acts on: an HTTP host, a site origin, or (ssh, run
    /// and otp) a command line.
    pub target: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// `None` means any number of uses until the lease ends.
    pub max_uses: Option<u32>,
    /// HTTP mode: the header the value goes in, `{}` marking its place
    /// (for example `Authorization: Bearer {}`). Signed with the rest, so a
    /// hub cannot redirect the value into another header.
    #[serde(default)]
    pub header: Option<String>,
    /// A typed item's `{"type", "fields"}`, copied by the phone from the
    /// metadata bound to the secret. Absent for a plain value, so those leases
    /// keep the bytes they always had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<serde_json::Value>,
    /// Opened on the phone ahead of any request: every agent session on the
    /// computer may use it, for anything the secret's policy allows. `target`
    /// and `session_id` are then empty. Absent from other leases, which keep
    /// their bytes; a daemon that does not know it rejects the signature.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ahead: bool,
    /// Only with `ahead`, in HTTP mode: the policy's hosts. An empty list is a
    /// key with no destination limit; a missing one allows no host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
}

/// What travels phone → hub → computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    pub lease: Lease,
    pub sealed: Sealed,
    pub signature: String,
}

fn hpke_info(lease: &Lease) -> Result<Vec<u8>> {
    Ok(format!("{DELIVERY_LABEL}{}", canonical_json(lease)?).into_bytes())
}

fn signed_message(lease: &Lease, sealed: &Sealed) -> Result<Vec<u8>> {
    let mut message = hpke_info(lease)?;
    message.push(b'\n');
    message.extend_from_slice(&Sha256::digest(format!("{}.{}", sealed.enc, sealed.ct).as_bytes()));
    Ok(message)
}

impl Delivery {
    /// Phone side: seal `value` for `device` under `lease` and sign it.
    pub fn grant(approver: &SignKeyPair, device: &EncPublicKey, lease: Lease, value: &[u8]) -> Result<Self> {
        if lease.expires_at <= lease.issued_at {
            return Err(Error::Expired);
        }
        let sealed = hpke_seal(device, &hpke_info(&lease)?, b"", value)?;
        let signature = approver.sign(&signed_message(&lease, &sealed)?);
        Ok(Self { lease, sealed, signature })
    }

    /// Computer side: verify, open, and start enforcing.
    pub fn open(&self, device: &EncKeyPair, computer_id: &str, approver: &SignPublicKey, now: u64) -> Result<ActiveLease> {
        approver.verify(&signed_message(&self.lease, &self.sealed)?, &self.signature)?;
        self.lease.check(computer_id, now)?;
        let value = hpke_open(device, &hpke_info(&self.lease)?, b"", &self.sealed)?;
        Ok(ActiveLease { lease: self.lease.clone(), value: Some(value), uses: 0 })
    }
}

impl Lease {
    /// Whether this lease allows a use, leaving time and count aside.
    pub fn covers(&self, mode: Mode, target: &str, session: &str) -> bool {
        mode == self.mode && self.allows(target) && (self.ahead || self.session_id == session)
    }

    fn allows(&self, target: &str) -> bool {
        match self.mode {
            _ if !self.ahead => target == self.target,
            Mode::Run | Mode::Ssh | Mode::Otp => true,
            Mode::Http | Mode::Fill => self.hosts.as_ref().is_some_and(|h| h.is_empty() || h.iter().any(|h| h == target)),
        }
    }

    fn check(&self, computer_id: &str, now: u64) -> Result<()> {
        if self.computer_id != computer_id {
            return Err(Error::WrongComputer);
        }
        if self.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(Error::NotYetValid);
        }
        if now >= self.expires_at || self.expires_at <= self.issued_at {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// A lease a daemon holds in memory. The value is wiped as soon as the lease
/// ends, whatever the hub says.
pub struct ActiveLease {
    lease: Lease,
    value: Option<Zeroizing<Vec<u8>>>,
    uses: u32,
}

impl ActiveLease {
    pub fn lease(&self) -> &Lease {
        &self.lease
    }

    pub fn uses(&self) -> u32 {
        self.uses
    }

    pub fn is_live(&self, now: u64) -> bool {
        self.value.is_some() && now < self.lease.expires_at && self.lease.max_uses.map_or(true, |max| self.uses < max)
    }

    /// Returns the value for one use, or says why not. Counts the use.
    pub fn use_for(&mut self, mode: Mode, target: &str, now: u64) -> Result<&[u8]> {
        if now >= self.lease.expires_at {
            self.end();
            return Err(Error::Expired);
        }
        if self.value.is_none() {
            return Err(Error::Expired);
        }
        if self.lease.max_uses.is_some_and(|max| self.uses >= max) {
            self.end();
            return Err(Error::NoUsesLeft);
        }
        if mode != self.lease.mode || !self.lease.allows(target) {
            return Err(Error::NotAllowed);
        }
        self.uses += 1;
        Ok(self.value.as_deref().expect("checked above"))
    }

    /// Revocation, session end, expiry: drop the value now.
    pub fn end(&mut self) {
        self.value = None;
    }
}
