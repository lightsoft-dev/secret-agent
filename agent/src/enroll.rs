//! Enrolling this computer: makes its keys and learns the phone's. It runs in
//! whichever process keeps the keys: the CLI, or the daemon when that has an
//! account of its own. The keys never leave that process except into its
//! state directory.

use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    time::{Duration, Instant},
};

use secret_agent_client::{delivery::Profile, Hub};
use secret_agent_core::{
    encoding::{b64u, pair_rendezvous, unb64u},
    keys::{fingerprint, EncKeyPair, SignKeyPair},
    seal::{hpke_open, Sealed},
};
use serde_json::{json, Value};

use crate::home;

type Failure = (i32, String);

/// How long a pairing code works.
const PAIR_SECS: u64 = 600;

fn fail<T>(code: i32, message: &str) -> Result<T, Failure> {
    Err((code, message.into()))
}

fn free() -> Result<(), Failure> {
    if !home().join("device.json").exists() {
        return Ok(());
    }
    Err((73, if crate::service::is_daemon() {
        "this computer is already enrolled. To enroll it again, run `sudo secret-agent service uninstall` and then `sudo secret-agent service install`.".into()
    } else {
        format!("this computer is already enrolled ({}). Remove that file to enroll again.", home().join("device.json").display())
    }))
}

fn save(state: &Value) -> Result<(), Failure> {
    let failed = |e: std::io::Error| (74, format!("cannot keep the enrollment: {e}"));
    fs::create_dir_all(home()).map_err(failed)?;
    fs::set_permissions(home(), fs::Permissions::from_mode(0o700)).map_err(failed)?;
    free()?;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(home().join("device.json")).map_err(failed)?;
    f.write_all(serde_json::to_string_pretty(state).unwrap().as_bytes()).map_err(failed)
}

/// Joins with an invite from the phone. Returns the fingerprint to compare.
pub fn join(invite: &str, name: &str) -> Result<String, Failure> {
    let bad = || (65, "that is not an invite".to_string());
    let (prefix, body) = invite.split_once('.').ok_or_else(bad)?;
    let decoded = unb64u(body).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).ok_or_else(bad)?;
    let hub_url = decoded["hub"].as_str().unwrap_or_default();
    let profile = Profile::parse(prefix, hub_url).map_err(|e| (65, e.to_string()))?;
    free()?;
    let (sign, enc) = (SignKeyPair::generate(), EncKeyPair::generate());
    let hub = Hub::new(hub_url, "self", SignKeyPair::from_private_bytes(&sign.to_private_bytes()).unwrap());
    let made = hub
        .post("/v1/join", &json!({ "vault_id": decoded["vault_id"], "name": name, "sign_pub": sign.public(), "enc_pub": enc.public() }))
        .map_err(|e| (69, e.to_string()))?;
    let mut state = json!({
        "hub": hub_url, "device_id": made["device_id"], "name": name,
        "sign_priv": b64u(&sign.to_private_bytes()), "enc_priv": b64u(&enc.to_private_bytes()),
        // Pinned from the invite, which came from the phone and not from the hub.
        "phone_sign_pub": decoded["phone_sign_pub"], "phone_enc_pub": decoded["phone_enc_pub"],
    });
    profile.store(&mut state);
    save(&state)?;
    Ok(fingerprint(&sign.public(), &enc.public()))
}

/// Pairing by scan: this computer shows a code, the phone app scans it. The
/// code carries this computer's public keys, so the phone needs no
/// fingerprint comparison; what the phone sends back is sealed to those keys.
pub struct Pairing {
    hub: String,
    name: String,
    sign: SignKeyPair,
    enc: EncKeyPair,
    secret: String,
}

impl Pairing {
    pub fn start(hub: &str, name: &str) -> Result<Self, Failure> {
        free()?;
        let mut random = [0u8; 16];
        fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut random)).map_err(|e| (74, e.to_string()))?;
        Ok(Self { hub: hub.trim_end_matches('/').into(), name: name.into(), sign: SignKeyPair::generate(), enc: EncKeyPair::generate(), secret: b64u(&random) })
    }

    pub fn code(&self) -> String {
        let code = json!({ "hub": self.hub, "name": self.name, "sign_pub": self.sign.public(), "enc_pub": self.enc.public(), "code": self.secret });
        format!("sa2.{}", b64u(code.to_string().as_bytes()))
    }

    /// Waits for the phone and keeps what it sends. `pause` waits a moment
    /// between two looks, and says whether anyone still wants the answer.
    /// Returns the phone's name.
    pub fn finish(self, mut pause: impl FnMut() -> bool) -> Result<String, Failure> {
        let url = format!("{}/v1/pair/{}", self.hub, pair_rendezvous(&self.secret));
        let started = Instant::now();
        let reply = loop {
            if started.elapsed().as_secs() > PAIR_SECS {
                return fail(75, "no phone scanned the code in 10 minutes");
            }
            match ureq::get(&url).timeout(Duration::from_secs(15)).call().ok().and_then(|r| r.into_string().ok()).and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                Some(v) if v["sealed"].is_object() => break v["sealed"].clone(),
                _ if !pause() => return fail(75, "pairing was cancelled"),
                _ => {}
            }
        };
        let sealed: Sealed = serde_json::from_value(reply).map_err(|_| (65, "the hub sent something that is not a pairing reply".to_string()))?;
        let opened = hpke_open(&self.enc, b"secret-agent/pair/v1", b"", &sealed).map_err(|_| (65, "the pairing reply was not sealed for this computer".to_string()))?;
        let inner: Value = serde_json::from_slice(&opened).map_err(|_| (65, "the pairing reply is damaged".to_string()))?;
        // Only someone who saw this screen knows the code.
        if inner["code"] != self.secret.as_str() || !inner["device_id"].is_string() || !inner["phone_sign_pub"].is_string() || !inner["phone_enc_pub"].is_string() {
            return fail(65, "the pairing reply does not match the code shown here");
        }
        save(&json!({
            "hub": self.hub, "device_id": inner["device_id"], "name": self.name,
            "sign_priv": b64u(&self.sign.to_private_bytes()), "enc_priv": b64u(&self.enc.to_private_bytes()),
            // Pinned from the reply, which only the phone that scanned this screen could seal.
            "phone_sign_pub": inner["phone_sign_pub"], "phone_enc_pub": inner["phone_enc_pub"],
        }))?;
        Ok(inner["phone_name"].as_str().unwrap_or("the phone").into())
    }
}
