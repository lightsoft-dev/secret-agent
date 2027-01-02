//! Typed items: a login, a one-time password, an SSH key or a file, next to
//! the plain single value.
//!
//! A typed item's metadata carries `type` and `fields`. The fields are the
//! visible part (a site, a user, a file name); the value is the hidden part.
//! Both are bound into the ciphertext with the rest of the metadata, and the
//! phone copies them into the signed lease, so a computer never has to take
//! them from the hub.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{lease::Mode, otp::Otp, Error, Result};

/// The largest value a typed item holds. Sealed and encoded it stays well
/// under the hosted hub's request limit.
pub const MAX_ITEM_BYTES: usize = 64 * 1024;

const PEM_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END: &str = "-----END OPENSSH PRIVATE KEY-----";

/// The one mode a type allows. An SSH key only signs, and a one-time password
/// only makes codes; a login or a file is only handed to a command.
pub fn mode_of(kind: &str) -> Result<Mode> {
    match kind {
        "ssh" => Ok(Mode::Ssh),
        "totp" => Ok(Mode::Otp),
        "login" | "file" => Ok(Mode::Run),
        _ => Err(Error::Malformed("item type (login, totp, ssh or file)")),
    }
}

fn take<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_at_checked(4)?;
    let (item, tail) = tail.split_at_checked(u32::from_be_bytes(len.try_into().ok()?) as usize)?;
    *rest = tail;
    Some(item)
}

/// The public key inside an OpenSSH private key file, as `type base64`.
/// Refuses a key that needs a passphrase: nobody could type it at use.
pub fn ssh_public_key(value: &[u8]) -> Result<String> {
    const BAD: Error = Error::Malformed("SSH key (an OpenSSH private key file is needed)");
    let text = std::str::from_utf8(value).map_err(|_| BAD)?.trim();
    let body: Zeroizing<String> = Zeroizing::new(
        text.strip_prefix(PEM_BEGIN).and_then(|t| t.strip_suffix(PEM_END)).ok_or(BAD)?.split_ascii_whitespace().collect(),
    );
    let blob = Zeroizing::new(STANDARD.decode(body.as_bytes()).map_err(|_| BAD)?);
    let mut rest = blob.strip_prefix(b"openssh-key-v1\0").ok_or(BAD)?;
    if take(&mut rest).ok_or(BAD)? != b"none" {
        return Err(Error::Malformed("SSH key (it has a passphrase; remove it first)"));
    }
    take(&mut rest).ok_or(BAD)?; // kdf name
    take(&mut rest).ok_or(BAD)?; // kdf options
    let (count, mut rest) = rest.split_at_checked(4).ok_or(BAD)?;
    if count != [0, 0, 0, 1] {
        return Err(BAD);
    }
    let public = take(&mut rest).ok_or(BAD)?;
    let kind = take(&mut &*public).and_then(|k| std::str::from_utf8(k).ok()).ok_or(BAD)?;
    if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b"-@.".contains(&b)) {
        return Err(BAD);
    }
    Ok(format!("{kind} {}", STANDARD.encode(public)))
}

fn text<'a>(fields: &'a Value, name: &str) -> &'a str {
    fields[name].as_str().unwrap_or_default().trim()
}

/// A field ends up in a command's environment, so nothing in it may read as
/// an option or as shell syntax.
fn plain(value: &str, max: usize, extra: &[u8]) -> bool {
    value.len() <= max && !value.starts_with('-') && value.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

const USERNAME: &[u8] = b"@._+-";

/// Checks the visible fields and completes them from the value. The public
/// key always comes from the key itself, never from what was suggested.
pub fn fields(kind: &str, given: &Value, value: &[u8]) -> Result<Value> {
    mode_of(kind)?;
    if value.is_empty() || value.len() > MAX_ITEM_BYTES {
        return Err(Error::Malformed("item size (1 byte to 64 KiB)"));
    }
    if kind == "file" {
        let filename = text(given, "filename");
        if filename.is_empty() || filename == "." || filename == ".." || !plain(filename, 128, b"._- ") {
            return Err(Error::Malformed("file name (letters, digits, spaces, dots, dashes and underscores)"));
        }
        return Ok(json!({ "filename": filename }));
    }
    if kind == "login" {
        if !std::str::from_utf8(value).is_ok_and(|v| !v.chars().any(char::is_control)) {
            return Err(Error::Malformed("password (one line of text)"));
        }
        // What follows the path can carry a session or a token, and the hub sees this field.
        let (username, url) = (text(given, "username"), text(given, "url"));
        let url = url.split(['?', '#']).next().unwrap_or_default();
        if username.is_empty() || !plain(username, 254, USERNAME) {
            return Err(Error::Malformed("user name (letters, digits and @ . _ + -)"));
        }
        if !plain(url, 512, b".:/_~%-") {
            return Err(Error::Malformed("website"));
        }
        let mut out = json!({ "username": username });
        if !url.is_empty() {
            out["url"] = json!(url);
        }
        return Ok(out);
    }
    if kind == "totp" {
        let (otp, username) = (Otp::parse(value)?, text(given, "username"));
        if !plain(username, 254, USERNAME) {
            return Err(Error::Malformed("user name (letters, digits and @ . _ + -)"));
        }
        // The name inside the setup address is a help, so one that does not fit is left out.
        let account = otp.account.as_deref().filter(|a| plain(a, 254, USERNAME)).unwrap_or_default();
        let username = if username.is_empty() { account } else { username };
        return Ok(if username.is_empty() { json!({}) } else { json!({ "username": username }) });
    }
    let mut out = json!({ "public_key": ssh_public_key(value)? });
    let (host, port, username) = (text(given, "host"), text(given, "port"), text(given, "username"));
    if !plain(host, 253, b".-:[]") {
        return Err(Error::Malformed("host"));
    }
    if !port.is_empty() && (!port.bytes().all(|b| b.is_ascii_digit()) || !port.parse::<u16>().is_ok_and(|p| p > 0)) {
        return Err(Error::Malformed("port"));
    }
    if !plain(username, 64, b"._-") {
        return Err(Error::Malformed("user name"));
    }
    for (name, value) in [("host", host), ("port", port), ("username", username)] {
        if !value.is_empty() {
            out[name] = json!(value);
        }
    }
    Ok(out)
}

/// What a person compares on both screens before storing an item. Never the
/// value: an SSH key's fingerprint as `ssh-keygen -l` prints it, a file's size
/// and the start of its SHA-256, or the length of a password. A digest of a
/// password would let someone test guesses against it.
pub fn hint(kind: &str, value: &[u8]) -> Result<String> {
    if kind == "ssh" {
        let public = ssh_public_key(value)?;
        let (name, blob) = public.split_once(' ').ok_or(Error::Malformed("SSH key"))?;
        let digest = Sha256::digest(STANDARD.decode(blob).map_err(|_| Error::Malformed("SSH key"))?);
        return Ok(format!("{name} SHA256:{}", STANDARD.encode(digest).trim_end_matches('=')));
    }
    if kind == "login" {
        let n = std::str::from_utf8(value).map_err(|_| Error::Malformed("password"))?.chars().count();
        return Ok(format!("{n} characters"));
    }
    if kind == "totp" {
        let otp = Otp::parse(value)?;
        return Ok(format!("{} digits, new every {} s", otp.digits, otp.period));
    }
    let digest: String = Sha256::digest(value).iter().take(8).map(|b| format!("{b:02x}")).collect();
    Ok(format!("{} bytes, SHA-256 {digest}", value.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made for this test with `ssh-keygen -t ed25519`; used nowhere.
    const KEY: &str = include_str!("../tests/data/ed25519");
    const LOCKED: &str = include_str!("../tests/data/ed25519_passphrase");

    #[test]
    fn the_public_key_comes_from_the_key() {
        let expected = include_str!("../tests/data/ed25519.pub").trim();
        assert_eq!(ssh_public_key(KEY.as_bytes()).unwrap(), expected);
        let given = json!({ "host": "example.com", "port": "2222", "username": "git", "public_key": "ssh-ed25519 AAAA" });
        let got = fields("ssh", &given, KEY.as_bytes()).unwrap();
        assert_eq!(got, json!({ "host": "example.com", "port": "2222", "username": "git", "public_key": expected }));
        assert_eq!(hint("ssh", KEY.as_bytes()).unwrap(), include_str!("../tests/data/ed25519.fingerprint").trim());
        assert!(ssh_public_key(LOCKED.as_bytes()).is_err());
        assert!(ssh_public_key(b"not a key").is_err());
    }

    #[test]
    fn fields_cannot_smuggle_options_or_paths() {
        for bad in [json!({"host": "-oProxyCommand=x"}), json!({"host": "a b"}), json!({"host": "a;b"}), json!({"port": "0"}), json!({"port": "+22"}), json!({"port": "70000"}), json!({"username": "a@b"}), json!({"username": "-l"})] {
            assert!(fields("ssh", &bad, KEY.as_bytes()).is_err(), "{bad}");
        }
        for bad in ["", ".", "..", "../x", "a/b", "-rf", "a\nb", "$HOME"] {
            assert!(fields("file", &json!({ "filename": bad }), b"x").is_err(), "{bad:?}");
        }
        assert!(fields("file", &json!({ "filename": ".env" }), b"x").is_ok());
        assert!(fields("file", &json!({ "filename": "a" }), &vec![0; MAX_ITEM_BYTES + 1]).is_err());
        assert!(fields("note", &json!({}), b"x").is_err());
        for bad in [json!({}), json!({"username": "-u"}), json!({"username": "a b"}), json!({"username": "$(x)"}), json!({"username": "me", "url": "https://me:pw@example.com"}), json!({"username": "me", "url": "a b"})] {
            assert!(fields("login", &bad, b"x").is_err(), "{bad}");
        }
        assert!(fields("login", &json!({ "username": "me" }), b"two\nlines").is_err());
    }

    #[test]
    fn a_login_and_a_one_time_password() {
        let given = json!({ "username": " me+x@example.com ", "url": "https://example.com/login?next=token#x" });
        assert_eq!(fields("login", &given, "pässword".as_bytes()).unwrap(), json!({ "username": "me+x@example.com", "url": "https://example.com/login" }));
        assert_eq!(hint("login", "pässword".as_bytes()).unwrap(), "8 characters");

        let uri = b"otpauth://totp/Shop:me@example.com?secret=GEZDGNBVGY3TQOJQ";
        assert_eq!(fields("totp", &json!({}), uri).unwrap(), json!({ "username": "me@example.com" }));
        assert_eq!(fields("totp", &json!({ "username": "other" }), uri).unwrap(), json!({ "username": "other" }));
        assert_eq!(fields("totp", &json!({}), b"otpauth://totp/Shop:%24(x)?secret=GEZDGNBVGY3TQOJQ").unwrap(), json!({}));
        assert_eq!(hint("totp", uri).unwrap(), "6 digits, new every 30 s");
        assert!(fields("totp", &json!({}), b"123456").is_err());
    }
}
