//! The SSH side of the daemon: a small ssh-agent that signs in with vault
//! keys for the length of one command.
//!
//! The key stays in the daemon. The command gets a socket (`SSH_AUTH_SOCK`)
//! that can sign an SSH sign-in and nothing else, and that closes when the
//! command ends, when the lease ends, or when the lease is revoked.

use std::{
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use rsa::{
    pkcs1::DecodeRsaPrivateKey,
    pkcs8::DecodePrivateKey,
    signature::{RandomizedSigner, SignatureEncoding, Signer},
};
use secret_agent_client::now;
use secret_agent_core::{encoding::random_id, lease::Lease};
use ssh_key::{private::KeypairData, LineEnding, PrivateKey};
use zeroize::Zeroizing;

const MAX_MESSAGE: usize = 256 * 1024;
const FAILURE: &[u8] = &[5];

/// Turns a key file into the one format the vault stores: an OpenSSH private
/// key without a comment (a comment often names a person and their computer).
pub fn normalize(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let text = std::str::from_utf8(text).map_err(|_| "that is not an SSH private key file")?.trim();
    let mut key = if text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        PrivateKey::from_openssh(text).map_err(|e| format!("the SSH key does not read: {e}"))?
    } else {
        // The PEM files cloud consoles hand out.
        let rsa = rsa::RsaPrivateKey::from_pkcs1_pem(text)
            .or_else(|_| rsa::RsaPrivateKey::from_pkcs8_pem(text))
            .map_err(|_| "this key format is not supported, or the key has a passphrase. On a copy of the file, `ssh-keygen -p -N \"\" -f COPY` rewrites it as an OpenSSH key without one")?;
        let pair = ssh_key::private::RsaKeypair::try_from(rsa).map_err(|e| format!("the RSA key does not convert: {e}"))?;
        PrivateKey::new(KeypairData::Rsa(pair), "").map_err(|e| e.to_string())?
    };
    if key.is_encrypted() {
        return Err("this key has a passphrase, and nobody could type it at use. Remove it from a copy first: `ssh-keygen -p -N \"\" -f COPY`".into());
    }
    check(&key)?;
    key.set_comment("");
    let out = key.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(out.as_bytes().to_vec()))
}

fn check(key: &PrivateKey) -> Result<(), String> {
    use ssh_key::{Algorithm, EcdsaCurve};
    match key.algorithm() {
        Algorithm::Ed25519 | Algorithm::Rsa { .. } | Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384 } => Ok(()),
        other => Err(format!("{other} keys are not supported; use ed25519, RSA, or ECDSA P-256 or P-384")),
    }
}

pub struct Key {
    pub lease: Lease,
    /// The public key as SSH encodes it on the wire.
    public: Vec<u8>,
    private: PrivateKey,
}

impl Key {
    pub fn new(lease: Lease, value: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(value).map_err(|_| "the stored SSH key is not text")?;
        let private = PrivateKey::from_openssh(text).map_err(|e| format!("the stored SSH key does not read: {e}"))?;
        check(&private)?;
        let public = private.public_key().to_bytes().map_err(|e| e.to_string())?;
        Ok(Self { lease, public, private })
    }

    /// An SSH signature blob, or `None` for an algorithm that is refused.
    fn sign(&self, data: &[u8], flags: u32) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let (name, bytes): (&str, Vec<u8>) = match self.private.key_data() {
            KeypairData::Rsa(pair) => {
                // Built here: ssh-key 0.6's own conversion passes the prime p twice.
                let number = |m: &ssh_key::Mpint| Some(rsa::BigUint::from_bytes_be(m.as_positive_bytes()?));
                let (public, private) = (&pair.public, &pair.private);
                let primes = vec![number(&private.p)?, number(&private.q)?];
                let key = rsa::RsaPrivateKey::from_components(number(&public.n)?, number(&public.e)?, number(&private.d)?, primes).ok()?;
                // The random number blinds the private-key step against timing.
                // 4 asks for SHA-512 and 2 for SHA-256. Neither means SHA-1, which is refused.
                if flags & 4 != 0 {
                    ("rsa-sha2-512", rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(key).try_sign_with_rng(&mut rand_core::OsRng, data).ok()?.to_vec())
                } else if flags & 2 != 0 {
                    ("rsa-sha2-256", rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key).try_sign_with_rng(&mut rand_core::OsRng, data).ok()?.to_vec())
                } else {
                    return None;
                }
            }
            _ => {
                let signature: ssh_key::Signature = self.private.try_sign(data).ok()?;
                put(&mut out, signature.algorithm().as_str().as_bytes());
                put(&mut out, signature.as_bytes());
                return Some(out);
            }
        };
        put(&mut out, name.as_bytes());
        put(&mut out, &bytes);
        Some(out)
    }
}

fn put(out: &mut Vec<u8>, item: &[u8]) {
    out.extend_from_slice(&(item.len() as u32).to_be_bytes());
    out.extend_from_slice(item);
}

fn take<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_at_checked(4)?;
    let (item, tail) = tail.split_at_checked(u32::from_be_bytes(len.try_into().ok()?) as usize)?;
    *rest = tail;
    Some(item)
}

/// Whether this is the data of an SSH sign-in with this key (RFC 4252,
/// section 7). Nothing else is ever signed: not a file, a git commit or a
/// certificate.
fn is_sign_in(data: &[u8], public: &[u8]) -> bool {
    parse_sign_in(data, public).is_some()
}

fn parse_sign_in(data: &[u8], public: &[u8]) -> Option<()> {
    let mut rest = data;
    let session = take(&mut rest)?;
    if !(20..=64).contains(&session.len()) || *rest.first()? != 50 {
        return None;
    }
    rest = &rest[1..];
    take(&mut rest)?; // the user name
    if take(&mut rest)? != b"ssh-connection" {
        return None;
    }
    let bound = match take(&mut rest)? {
        b"publickey" => false,
        // OpenSSH's form, with the server's host key added at the end.
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return None,
    };
    if *rest.first()? != 1 {
        return None;
    }
    rest = &rest[1..];
    take(&mut rest)?; // the signature algorithm
    if take(&mut rest)? != public {
        return None;
    }
    if bound {
        take(&mut rest)?;
    }
    rest.is_empty().then_some(())
}

pub struct Agent {
    pub path: PathBuf,
    keys: Mutex<Vec<Key>>,
    closed: AtomicBool,
}

impl Agent {
    /// Starts an agent with no keys yet. It runs until `close`.
    pub fn start(dir: PathBuf) -> std::io::Result<Arc<Self>> {
        // Short, so that it fits in a socket address.
        let path = dir.join(format!("s{}", &random_id()[..12]));
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(crate::service::socket_mode()))?;
        let agent = Arc::new(Self { path, keys: Mutex::new(Vec::new()), closed: AtomicBool::new(false) });
        let serving = agent.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if serving.closed.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                if !crate::service::answers(&stream) {
                    continue;
                }
                let agent = serving.clone();
                std::thread::spawn(move || agent.serve(stream));
            }
        });
        Ok(agent)
    }

    pub fn add(&self, key: Key) {
        self.keys.lock().unwrap().push(key);
    }

    /// Drops the keys whose lease the filter names.
    pub fn revoke(&self, filter: &dyn Fn(&Lease) -> bool) -> usize {
        let mut keys = self.keys.lock().unwrap();
        let before = keys.len();
        keys.retain(|k| !filter(&k.lease));
        before - keys.len()
    }

    pub fn close(&self) {
        self.keys.lock().unwrap().clear();
        self.closed.store(true, Ordering::SeqCst);
        // Wake the listener so that its thread ends.
        let _ = UnixStream::connect(&self.path);
        let _ = std::fs::remove_file(&self.path);
    }

    fn serve(&self, mut stream: UnixStream) {
        loop {
            let mut len = [0u8; 4];
            if stream.read_exact(&mut len).is_err() {
                return;
            }
            let len = u32::from_be_bytes(len) as usize;
            if len == 0 || len > MAX_MESSAGE {
                return;
            }
            let mut message = vec![0u8; len];
            if stream.read_exact(&mut message).is_err() {
                return;
            }
            let answer = self.answer(&message);
            let mut out = Vec::new();
            put(&mut out, &answer);
            if stream.write_all(&out).is_err() {
                return;
            }
        }
    }

    fn answer(&self, message: &[u8]) -> Vec<u8> {
        match message[0] {
            // The list of public keys.
            11 => {
                let mut keys = self.keys.lock().unwrap();
                keys.retain(|k| now() < k.lease.expires_at);
                let mut out = vec![12];
                out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
                for key in keys.iter() {
                    put(&mut out, &key.public);
                    put(&mut out, key.lease.secret_id.as_bytes());
                }
                out
            }
            13 => self.sign(&message[1..]).unwrap_or_else(|| FAILURE.to_vec()),
            // Adding, removing and locking keys, and extensions.
            _ => FAILURE.to_vec(),
        }
    }

    fn sign(&self, mut rest: &[u8]) -> Option<Vec<u8>> {
        let (public, data) = (take(&mut rest)?, take(&mut rest)?);
        let flags = u32::from_be_bytes(rest.try_into().ok()?);
        if !is_sign_in(data, public) {
            return None;
        }
        let mut keys = self.keys.lock().unwrap();
        keys.retain(|k| now() < k.lease.expires_at);
        let signature = keys.iter().find(|k| k.public == public)?.sign(data, flags)?;
        let mut out = vec![14];
        put(&mut out, &signature);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_sign_in_with_this_key_is_signed() {
        let sign_in = |session: &[u8], method: &[u8], key: &[u8], tail: &[u8]| {
            let mut d = Vec::new();
            put(&mut d, session);
            d.push(50);
            for part in [b"git".as_slice(), b"ssh-connection", method] {
                put(&mut d, part);
            }
            d.push(1);
            put(&mut d, b"ssh-ed25519");
            put(&mut d, key);
            d.extend_from_slice(tail);
            d
        };
        let host = [&[0, 0, 0, 2][..], b"hk"].concat();
        assert!(is_sign_in(&sign_in(&[7; 32], b"publickey", b"key", b""), b"key"));
        assert!(is_sign_in(&sign_in(&[7; 32], b"publickey-hostbound-v00@openssh.com", b"key", &host), b"key"));
        assert!(!is_sign_in(&sign_in(&[7; 32], b"publickey", b"other", b""), b"key"));
        assert!(!is_sign_in(&sign_in(&[7; 32], b"publickey", b"key", b"more"), b"key"));
        assert!(!is_sign_in(&sign_in(&[7; 4], b"publickey", b"key", b""), b"key"));
        assert!(!is_sign_in(b"SSHSIG\0\0\0\x03git\0\0\0\0", b"key"));
    }
}
