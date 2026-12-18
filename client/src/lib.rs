//! A hub client: every request is signed with the device's key.

pub mod delivery;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use secret_agent_core::{auth::sign_request, keys::SignKeyPair};
use serde_json::Value;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Debug)]
pub enum HubError {
    /// The hub could not be reached.
    Unreachable(String),
    /// The hub answered with an error.
    Refused { status: u16, message: String },
}

impl std::fmt::Display for HubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HubError::Unreachable(e) => write!(f, "cannot reach the hub: {e}"),
            HubError::Refused { status, message } => write!(f, "the hub refused ({status}): {message}"),
        }
    }
}

pub struct Hub {
    base: String,
    device_id: String,
    key: SignKeyPair,
    agent: ureq::Agent,
}

impl Hub {
    /// `device_id` is `self` for the two calls a device makes before it has
    /// an id (creating a vault, asking to join one).
    pub fn new(base: &str, device_id: &str, key: SignKeyPair) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            device_id: device_id.to_string(),
            key,
            // Long polls hold a request open for up to 25 seconds.
            agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(40)).build(),
        }
    }

    pub fn key(&self) -> &SignKeyPair {
        &self.key
    }

    pub fn get(&self, path: &str) -> Result<Value, HubError> {
        self.call("GET", path, None)
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value, HubError> {
        self.call("POST", path, Some(body))
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, HubError> {
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let time = now();
        let req = self
            .agent
            .request(method, &format!("{}{}", self.base, path))
            .set("x-sa-device", &self.device_id)
            .set("x-sa-time", &time.to_string())
            .set("x-sa-sig", &sign_request(&self.key, method, path, time, body.as_bytes()))
            .set("content-type", "application/json");
        let resp = if method == "GET" { req.call() } else { req.send_string(&body) };
        match resp {
            Ok(r) => {
                let text = r.into_string().map_err(|e| HubError::Unreachable(e.to_string()))?;
                serde_json::from_str(&text).map_err(|e| HubError::Unreachable(format!("bad answer: {e}")))
            }
            Err(ureq::Error::Status(status, r)) => {
                let text = r.into_string().unwrap_or_default();
                let message = serde_json::from_str::<Value>(&text).ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or(text);
                Err(HubError::Refused { status, message })
            }
            Err(e) => Err(HubError::Unreachable(e.to_string())),
        }
    }
}
