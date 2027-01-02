//! secret-agent core: the crypto and protocol types every component shares.
//!
//! The formats here are specified in `spec/PROTOCOL.md`; keep both in step.
//! Nothing in this crate reads a clock or the network: callers pass `now`.

pub mod auth;
pub mod encoding;
pub mod item;
pub mod keys;
pub mod lease;
pub mod otp;
pub mod recovery;
pub mod seal;
pub mod vault;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("cannot open: wrong key or tampered data")]
    Open,
    #[error("bad signature")]
    Signature,
    #[error("lease is for another computer")]
    WrongComputer,
    #[error("lease is not valid yet")]
    NotYetValid,
    #[error("lease has expired")]
    Expired,
    #[error("lease has no uses left")]
    NoUsesLeft,
    #[error("request timestamp is too old or too new")]
    Stale,
    #[error("lease does not allow this use")]
    NotAllowed,
}

pub type Result<T> = core::result::Result<T, Error>;
