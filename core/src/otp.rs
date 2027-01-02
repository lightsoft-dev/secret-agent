//! One-time passwords (RFC 6238): the codes an authenticator app shows.
//!
//! The stored value is what a site hands out when two-step sign-in is set up:
//! the `otpauth://totp/` address behind its QR code, or the setup key alone.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{Error, Result};

const BAD: Error = Error::Malformed("one-time password setup (the setup key, or an otpauth://totp/ address)");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Otp {
    key: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    pub digits: u32,
    /// Seconds each code lasts.
    pub period: u64,
    /// The account named in the address, if there is one.
    pub account: Option<String>,
}

fn percent_decode(text: &str) -> Result<Zeroizing<String>> {
    let (bytes, mut out, mut at) = (text.as_bytes(), Zeroizing::new(Vec::with_capacity(text.len())), 0);
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let hex = text.get(at + 1..at + 3).filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit())).ok_or(BAD)?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| BAD)?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    std::str::from_utf8(&out).map(|s| Zeroizing::new(s.to_string())).map_err(|_| BAD)
}

/// A setup key as sites print it: base32 in any case, often in groups.
fn base32(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Zeroizing::new(Vec::with_capacity(64)));
    for b in text.trim_end_matches('=').bytes().filter(|b| !matches!(b, b' ' | b'-')) {
        let v = match b.to_ascii_uppercase() {
            b @ b'A'..=b'Z' => b - b'A',
            b @ b'2'..=b'7' => b - b'2' + 26,
            _ => return Err(BAD),
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Shorter than any real key: most likely a code, not the key that makes codes.
    if !(8..=128).contains(&out.len()) {
        return Err(BAD);
    }
    Ok(out)
}

impl Otp {
    pub fn parse(value: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(value).map_err(|_| BAD)?.trim();
        let mut otp = Self { key: Zeroizing::default(), algorithm: Algorithm::Sha1, digits: 6, period: 30, account: None };
        if !text.contains(':') {
            otp.key = base32(text)?;
            return Ok(otp);
        }
        const START: &str = "otpauth://totp/";
        let rest = text.get(..START.len()).filter(|s| s.eq_ignore_ascii_case(START)).map(|_| &text[START.len()..]).ok_or(BAD)?;
        let (label, query) = rest.split_once('?').ok_or(BAD)?;
        let label = percent_decode(label)?;
        // "Issuer:account", or the account alone.
        let account = label.split_once(':').map_or(label.as_str(), |(_, account)| account).trim();
        otp.account = (!account.is_empty()).then(|| account.to_string());
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(value)?;
            match name {
                "secret" => otp.key = base32(&value)?,
                "algorithm" => {
                    otp.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(BAD),
                    }
                }
                "digits" => {
                    otp.digits = match value.as_str() {
                        "6" => 6,
                        "7" => 7,
                        "8" => 8,
                        _ => return Err(BAD),
                    }
                }
                "period" => {
                    let plain = (1..=3).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
                    otp.period = value.parse().ok().filter(|p| plain && (10..=300).contains(p)).ok_or(BAD)?;
                }
                _ => {}
            }
        }
        if otp.key.is_empty() {
            return Err(BAD);
        }
        Ok(otp)
    }

    /// The code at this time (Unix seconds).
    pub fn code(&self, now: u64) -> String {
        let step = (now / self.period).to_be_bytes();
        macro_rules! mac {
            ($hash:ty) => {{
                let mut mac = Hmac::<$hash>::new_from_slice(&self.key).expect("HMAC takes a key of any length");
                mac.update(&step);
                mac.finalize().into_bytes().to_vec()
            }};
        }
        let digest = match self.algorithm {
            Algorithm::Sha1 => mac!(Sha1),
            Algorithm::Sha256 => mac!(Sha256),
            Algorithm::Sha512 => mac!(Sha512),
        };
        let at = (digest[digest.len() - 1] & 15) as usize;
        let number = u32::from_be_bytes(digest[at..at + 4].try_into().expect("four bytes")) & 0x7fff_ffff;
        format!("{:0width$}", number % 10u32.pow(self.digits), width = self.digits as usize)
    }

    /// How many seconds the code at this time still has.
    pub fn seconds_left(&self, now: u64) -> u64 {
        self.period - now % self.period
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The test vectors of RFC 6238, appendix B.
    #[test]
    fn codes_match_the_rfc() {
        let keys = [
            ("SHA1", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("SHA256", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA===="),
            ("SHA512", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA="),
        ];
        let expected = [
            (59, ["94287082", "46119246", "90693936"]),
            (1111111109, ["07081804", "68084774", "25091201"]),
            (20000000000, ["65353130", "77737706", "47863826"]),
        ];
        for (i, (algorithm, key)) in keys.iter().enumerate() {
            let otp = Otp::parse(format!("otpauth://totp/x?secret={key}&algorithm={algorithm}&digits=8").as_bytes()).unwrap();
            for (time, codes) in expected {
                assert_eq!(otp.code(time), codes[i], "{algorithm} at {time}");
            }
        }
    }

    /// The iPhone app and the web app read the same file in their tests.
    #[test]
    fn reads_what_sites_hand_out() {
        let cases: serde_json::Value = serde_json::from_str(include_str!("../tests/data/otp.json")).unwrap();
        for case in cases["good"].as_array().unwrap() {
            let otp = Otp::parse(case["value"].as_str().unwrap().as_bytes()).unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(otp.account.as_deref().unwrap_or(""), case["account"], "{case}");
            assert_eq!((json!(otp.digits), json!(otp.period)), (case["digits"].clone(), case["period"].clone()), "{case}");
            assert_eq!(otp.code(59), case["code_at_59"], "{case}");
        }
        for bad in cases["bad"].as_array().unwrap() {
            assert!(Otp::parse(bad.as_str().unwrap().as_bytes()).is_err(), "{bad}");
        }
        let otp = Otp::parse(b"GEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!((otp.seconds_left(59), otp.seconds_left(60)), (1, 30));
    }
}
