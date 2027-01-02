//! The self-hosted hub.
//!
//! It stores ciphertext and relays requests. It never holds a key that opens
//! a secret: values travel sealed from a phone to one computer's device key,
//! signed by the phone, and the computer checks both itself.
//!
//! Every request is signed by a device key the vault's phone has approved.

use std::{
    collections::HashMap,
    io::Read,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{params, Connection, OptionalExtension};
use secret_agent_core::{auth::verify_request, encoding::random_id, keys::SignPublicKey};
use serde_json::{json, Value};

type Reply = (u16, Value);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).to_vec()
}

/// How long a scanned pairing waits for its computer to collect it.
const PAIR_SECS: u64 = 600;

fn valid_rendezvous(id: &str) -> bool {
    (20..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn err(status: u16, message: &str) -> Reply {
    (status, json!({ "error": message }))
}

fn ok(value: Value) -> Reply {
    (200, value)
}

struct Hub {
    db: Mutex<Connection>,
    /// Bumped on every event; long polls sleep on it.
    tick: Mutex<u64>,
    mutations: Mutex<()>,
    changed: Condvar,
    /// With `--admit`, a computer the phone approved stays shut out until
    /// someone on this host runs `secret-agent-hub admit`.
    admit: bool,
}

struct Caller {
    id: String,
    vault: String,
    phone: bool,
    mac_signer: Option<String>,
    active: bool,
    /// False while the phone has approved it but this host has not admitted it.
    admitted: bool,
}

impl Hub {
    fn open(path: &str, admit: bool) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        // The admin commands open the same file while the server runs.
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS docs (kind TEXT NOT NULL, id TEXT NOT NULL, vault TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (kind, id));
             CREATE INDEX IF NOT EXISTS docs_by_vault ON docs (vault, kind);
             CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, vault TEXT NOT NULL, body TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS events_by_vault ON events (vault, seq);",
        )?;
        Ok(Self { db: Mutex::new(db), tick: Mutex::new(0), mutations: Mutex::new(()), changed: Condvar::new(), admit })
    }

    // ---------------------------------------------------------------- storage

    fn get(&self, kind: &str, id: &str) -> Option<Value> {
        let db = self.db.lock().unwrap();
        let body: Option<String> =
            db.query_row("SELECT body FROM docs WHERE kind = ?1 AND id = ?2", params![kind, id], |r| r.get(0)).optional().ok()?;
        serde_json::from_str(&body?).ok()
    }

    fn put(&self, kind: &str, id: &str, vault: &str, body: &Value) {
        let db = self.db.lock().unwrap();
        db.execute("INSERT OR REPLACE INTO docs (kind, id, vault, body) VALUES (?1, ?2, ?3, ?4)", params![kind, id, vault, body.to_string()])
            .expect("write to the hub database");
    }

    fn delete(&self, kind: &str, id: &str) {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM docs WHERE kind = ?1 AND id = ?2", params![kind, id]).expect("write to the hub database");
    }

    fn list(&self, kind: &str, vault: &str) -> Vec<Value> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare("SELECT body FROM docs WHERE kind = ?1 AND vault = ?2 ORDER BY rowid").unwrap();
        let rows = stmt.query_map(params![kind, vault], |r| r.get::<_, String>(0)).unwrap();
        rows.filter_map(|r| r.ok()).filter_map(|s| serde_json::from_str(&s).ok()).collect()
    }

    /// Records an event (the audit log) and wakes long polls.
    fn emit(&self, vault: &str, kind: &str, by: &str, mut data: Value) {
        data["type"] = json!(kind);
        data["at"] = json!(now());
        data["by"] = json!(by);
        {
            let db = self.db.lock().unwrap();
            db.execute("INSERT INTO events (vault, body) VALUES (?1, ?2)", params![vault, data.to_string()]).expect("write to the hub database");
        }
        *self.tick.lock().unwrap() += 1;
        self.changed.notify_all();
    }

    fn events_after(&self, vault: &str, after: i64) -> Vec<Value> {
        let db = self.db.lock().unwrap();
        let mut stmt = db.prepare("SELECT seq, body FROM events WHERE vault = ?1 AND seq > ?2 ORDER BY seq LIMIT 500").unwrap();
        let rows = stmt.query_map(params![vault, after], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))).unwrap();
        rows.filter_map(|r| r.ok())
            .filter_map(|(seq, body)| {
                let mut v: Value = serde_json::from_str(&body).ok()?;
                v["seq"] = json!(seq);
                Some(v)
            })
            .collect()
    }

    /// Sleeps until something changes or `until` passes. False on timeout.
    fn wait_for_change(&self, until: Instant) -> bool {
        let tick = self.tick.lock().unwrap();
        let before = *tick;
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let (tick, _) = self.changed.wait_timeout_while(tick, left, |t| *t == before).unwrap();
        *tick != before
    }

    // ------------------------------------------------------------------- auth

    fn authenticate(&self, method: &str, path: &str, headers: &HashMap<String, String>, body: &[u8]) -> Result<Caller, Reply> {
        let device = headers.get("x-sa-device").ok_or_else(|| err(401, "unsigned request"))?;
        let time: u64 = headers.get("x-sa-time").and_then(|t| t.parse().ok()).ok_or_else(|| err(401, "unsigned request"))?;
        let sig = headers.get("x-sa-sig").ok_or_else(|| err(401, "unsigned request"))?;

        // The two calls a device makes before it has an id carry their own key.
        let (key, caller) = if device == "self" {
            if !(method == "POST" && (path == "/v1/vaults" || path == "/v1/join" || path == "/v1/recover")) {
                return Err(err(401, "this call needs an enrolled device"));
            }
            let parsed: Value = serde_json::from_slice(body).map_err(|_| err(400, "bad json"))?;
            let key = parsed["sign_pub"].as_str().ok_or_else(|| err(400, "sign_pub is missing"))?.to_string();
            (key, Caller { id: "self".into(), vault: String::new(), phone: false, mac_signer: None, active: false, admitted: true })
        } else {
            let doc = self.get("device", device).ok_or_else(|| err(401, "unknown device"))?;
            // Only this exact route accepts the separate Mac approval key.
            // The daemon's ordinary device signature cannot approve a request.
            let mac = method == "POST" && path.strip_prefix("/v1/requests/")
                .and_then(|p| p.strip_suffix("/mac-decision"))
                .is_some_and(|id| id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit()));
            let signer = if mac { &doc["mac_approval"]["grant"]["sign_pub"] } else { &doc["sign_pub"] };
            (
                signer.as_str().unwrap_or_default().to_string(),
                Caller {
                    id: device.clone(),
                    vault: doc["vault"].as_str().unwrap_or_default().to_string(),
                    mac_signer: if mac { signer.as_str().map(String::from) } else { None },
                    phone: doc["kind"] == "phone",
                    active: doc["status"] == "active" && doc["admitted"] != false,
                    admitted: doc["admitted"] != false,
                },
            )
        };
        verify_request(&SignPublicKey(key), method, path, time, body, sig, now()).map_err(|e| err(401, &e.to_string()))?;
        Ok(caller)
    }

    // ----------------------------------------------------------------- routes

    fn handle(&self, method: &str, full_path: &str, headers: &HashMap<String, String>, raw: &[u8]) -> Reply {
        // A computer showing a pairing code has no identity here yet. It asks
        // by the hash of its code, and what it gets is sealed to its own key.
        if let Some(rid) = full_path.split('?').next().and_then(|p| p.strip_prefix("/v1/pair/")).filter(|_| method == "GET") {
            if !valid_rendezvous(rid) {
                return err(400, "bad pairing id");
            }
            let found = self.get("pair", rid).filter(|d| d["created"].as_u64().is_some_and(|c| now() <= c + PAIR_SECS));
            if found.is_some() {
                self.delete("pair", rid);
            }
            return ok(json!({ "sealed": found.map(|d| d["sealed"].clone()) }));
        }
        // A decision must not race a concurrent revocation, deletion or another
        // decision between authentication and committing the updated document.
        let _mutation = (method == "POST").then(|| self.mutations.lock().unwrap());
        let caller = match self.authenticate(method, full_path, headers, raw) {
            Ok(c) => c,
            Err(reply) => return reply,
        };
        let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));
        let query: HashMap<&str, &str> = query.split('&').filter_map(|kv| kv.split_once('=')).collect();
        let body: Value = if raw.is_empty() { json!({}) } else { serde_json::from_slice(raw).unwrap_or(Value::Null) };
        if body.is_null() {
            return err(400, "bad json");
        }
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();

        match (method, parts.as_slice()) {
            ("POST", ["v1", "vaults"]) => return self.create_vault(&body),
            ("POST", ["v1", "join"]) => return self.join(&body),
            ("POST", ["v1", "recover"]) => return self.recover(&body),
            ("GET", ["v1", "me"]) => {
                let Some(mut device) = self.get("device", &caller.id) else { return err(401, "unknown device") };
                device["mac_supported"] = json!(true);
                return ok(device);
            }
            _ => {}
        }
        if !caller.active {
            if !caller.admitted {
                return err(403, "this device is waiting to be admitted on the hub's host");
            }
            return err(403, "this device is waiting for approval on the phone");
        }
        let phone_only = || if caller.phone { None } else { Some(err(403, "only the phone can do this")) };
        let computer_only = || if caller.phone { Some(err(403, "only a computer can do this")) } else { None };

        match (method, parts.as_slice()) {
            ("GET", ["v1", "state"]) => self.state(&caller),
            ("GET", ["v1", "events"]) => {
                let after = query.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
                let wait = query.get("wait").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0).min(25);
                let until = Instant::now() + Duration::from_secs(wait);
                loop {
                    let events = self.events_after(&caller.vault, after);
                    if !events.is_empty() || !self.wait_for_change(until) {
                        return ok(json!({ "events": events }));
                    }
                    // Removed, or its vault deleted, while it waited.
                    if self.get("device", &caller.id).is_none() {
                        return err(401, "unknown device");
                    }
                }
            }
            // The phone scanned a computer's pairing code: the keys came from
            // that computer's screen, so it is approved in the same step.
            ("POST", ["v1", "devices"]) => phone_only().unwrap_or_else(|| {
                if !body["sign_pub"].is_string() || !body["enc_pub"].is_string() || !body["name"].is_string() {
                    return err(400, "name, sign_pub and enc_pub are required");
                }
                let device = random_id();
                let mut doc = json!({ "id": device, "vault": caller.vault, "kind": "computer", "name": body["name"], "sign_pub": body["sign_pub"], "enc_pub": body["enc_pub"], "status": "active", "created": now() });
                if self.admit {
                    doc["admitted"] = json!(false);
                }
                self.put("device", &device, &caller.vault, &doc);
                self.emit(&caller.vault, "device_approved", &caller.id, json!({ "device": device, "name": body["name"], "scanned": true }));
                ok(json!({ "device_id": device }))
            }),
            ("POST", ["v1", "pair", rid]) => phone_only().unwrap_or_else(|| {
                if !valid_rendezvous(rid) || !body["sealed"].is_object() {
                    return err(400, "a pairing id and a sealed reply are required");
                }
                self.put("pair", rid, &caller.vault, &json!({ "sealed": body["sealed"], "created": now() }));
                ok(json!({}))
            }),
            ("POST", ["v1", "devices", id, "approve"]) => phone_only().unwrap_or_else(|| {
                let Some(mut doc) = self.get("device", id).filter(|d| d["vault"] == caller.vault.as_str()) else { return err(404, "no such device") };
                doc["status"] = json!("active");
                self.put("device", id, &caller.vault, &doc);
                self.emit(&caller.vault, "device_approved", &caller.id, json!({ "device": id, "name": doc["name"] }));
                ok(json!({}))
            }),
            ("POST", ["v1", "devices", id, "mac-approval"]) => phone_only().unwrap_or_else(|| {
                let Some(mut doc) = self.get("device", id).filter(|d| d["vault"] == caller.vault && d["kind"] == "computer" && d["status"] == "active" && d["admitted"] != false) else {
                    return err(404, "no such active computer");
                };
                let Some(cert) = body.get("certificate") else { return err(400, "missing certificate") };
                // A signed enable captured before revocation cannot turn approval back on.
                if !cert.is_null() && (doc["mac_approval"].is_object() || body["previous"] != doc["mac_version"]) {
                    return err(409, "refresh the device roster before enabling Mac approval");
                }
                let grant = &cert["grant"];
                if !cert.is_null() && (grant["computer"] != *id || grant["recipient"] != doc["enc_pub"]
                    || !grant["sign_pub"].is_string() || !grant["sealed"].is_object() || !cert["signature"].is_string()) {
                    return err(400, "invalid Mac certificate");
                }
                doc["mac_version"] = json!(random_id());
                doc["mac_approval"] = cert.clone();
                self.put("device", id, &caller.vault, &doc);
                self.emit(&caller.vault, "mac_approval_changed", &caller.id, json!({"device": id, "enabled": !cert.is_null()}));
                ok(json!({}))
            }),
            ("POST", ["v1", "devices", id, "remove"]) => {
                if !caller.phone && *id != caller.id {
                    return err(403, "only the phone can remove another device");
                }
                let Some(doc) = self.get("device", id).filter(|d| d["vault"] == caller.vault.as_str()) else { return err(404, "no such device") };
                if doc["kind"] == "phone" {
                    return err(409, "the vault's phone cannot be removed here");
                }
                self.delete("device", id);
                self.close_access(&caller.vault, |l| l["computer_id"] == *id);
                self.emit(&caller.vault, "device_removed", &caller.id, json!({ "device": id, "name": doc["name"] }));
                ok(json!({}))
            }
            // The phone deletes its vault. The body names the vault, so a call meant
            // for another cannot erase this one.
            ("POST", ["v1", "vault", "delete"]) => phone_only().unwrap_or_else(|| {
                if body["vault_id"] != caller.vault.as_str() {
                    return err(400, "vault_id must name this vault");
                }
                self.delete_vault(&caller.vault);
                ok(json!({}))
            }),
            ("POST", ["v1", "wrap"]) => phone_only().unwrap_or_else(|| {
                let Some(mut vault) = self.get("vault", &caller.vault) else { return err(404, "no such vault") };
                vault["umk_wraps"] = json!({ caller.id.clone(): body["umk_wrap"] });
                self.put("vault", &caller.vault, &caller.vault, &vault);
                ok(json!({}))
            }),
            ("POST", ["v1", "secrets"]) => phone_only().unwrap_or_else(|| {
                let (Some(id), Some(_), true) = (body["id"].as_str(), body["meta"].as_str(), body["box"].is_object()) else {
                    return err(400, "id, meta and box are required");
                };
                self.put("secret", &format!("{}/{}", caller.vault, id), &caller.vault, &body);
                self.emit(&caller.vault, "secret_saved", &caller.id, json!({ "secret_id": id }));
                ok(json!({}))
            }),
            ("POST", ["v1", "secrets", id, "delete"]) => phone_only().unwrap_or_else(|| {
                self.delete("secret", &format!("{}/{}", caller.vault, id));
                self.close_access(&caller.vault, |l| l["secret_id"] == *id);
                self.emit(&caller.vault, "secret_deleted", &caller.id, json!({ "secret_id": id }));
                ok(json!({}))
            }),
            ("POST", ["v1", "deposits"]) => computer_only().unwrap_or_else(|| {
                let id = random_id();
                let mut doc = body.clone();
                doc["id"] = json!(id);
                doc["computer"] = json!(caller.id);
                doc["created"] = json!(now());
                self.put("deposit", &id, &caller.vault, &doc);
                self.emit(&caller.vault, "deposit_created", &caller.id, json!({ "deposit": id, "name": doc["name"] }));
                ok(json!({ "id": id }))
            }),
            ("POST", ["v1", "deposits", id, "done"]) => phone_only().unwrap_or_else(|| {
                if self.same_vault("deposit", id, &caller.vault) {
                    self.delete("deposit", id);
                }
                ok(json!({}))
            }),
            ("POST", ["v1", "requests"]) => computer_only().unwrap_or_else(|| {
                let Some(secret_id) = body["secret_id"].as_str() else { return err(400, "secret_id is required") };
                // A computer may ask for a key it has just sent: the phone can then save it and allow the use together.
                if self.get("secret", &format!("{}/{}", caller.vault, secret_id)).is_none()
                    && !self.list("deposit", &caller.vault).iter().any(|d| d["name"] == secret_id && d["computer"] == caller.id.as_str())
                {
                    return err(404, "no such secret");
                }
                let id = random_id();
                let mut doc = body.clone();
                doc["id"] = json!(id);
                doc["computer"] = json!(caller.id);
                doc["status"] = json!("pending");
                doc["vault"] = json!(caller.vault);
                doc["created"] = json!(now());
                self.put("request", &id, &caller.vault, &doc);
                self.emit(
                    &caller.vault,
                    "request_created",
                    &caller.id,
                    json!({ "request": id, "secret_id": secret_id, "mode": doc["mode"], "target": doc["target"], "session": doc["session"], "reason": doc["reason"], "batch": doc["batch"] }),
                );
                ok(json!({ "id": id }))
            }),
            ("GET", ["v1", "requests", id]) => {
                let wait = query.get("wait").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0).min(25);
                let until = Instant::now() + Duration::from_secs(wait);
                loop {
                    let Some(doc) = self.get("request", id).filter(|_| self.same_vault("request", id, &caller.vault)) else {
                        return err(404, "no such request");
                    };
                    if doc["status"] != "pending" || !self.wait_for_change(until) {
                        return ok(doc);
                    }
                }
            }
            ("GET", ["v1", "requests", id, "mac-key"]) => computer_only().unwrap_or_else(|| {
                let Some(me) = self.get("device", &caller.id).filter(|d| d["mac_approval"].is_object()) else {
                    return err(403, "Mac approval is off");
                };
                let Some(req) = self.get("request", id).filter(|r| r["computer"] == caller.id && r["status"] == "pending" && !self.expire_if_stale(r)) else {
                    return err(404, "no pending request");
                };
                let name = req["secret_id"].as_str().unwrap_or_default();
                let Some(secret) = self.get("secret", &format!("{}/{name}", caller.vault)) else { return err(404, "key removed") };
                ok(json!({"certificate": me["mac_approval"], "secret": secret}))
            }),
            ("POST", ["v1", "requests", id, "mac-decision"]) => {
                let Some(signer) = &caller.mac_signer else { return err(403, "Mac approval signature required") };
                if !self.get("device", &caller.id).is_some_and(|d| d["mac_approval"]["grant"]["sign_pub"] == *signer) {
                    return err(403, "Mac approval is off");
                }
                self.decide(&caller, id, &body)
            }
            ("POST", ["v1", "requests", id, "decide"]) => phone_only().unwrap_or_else(|| self.decide(&caller, id, &body)),
            ("POST", ["v1", "requests", id, "cancel"]) => {
                let Some(mut doc) = self.get("request", id).filter(|d| d["computer"] == caller.id.as_str()) else { return err(404, "no such request") };
                if doc["status"] == "pending" {
                    doc["status"] = json!("cancelled");
                    self.put("request", id, &caller.vault, &doc);
                    self.emit(&caller.vault, "request_cancelled", &caller.id, json!({ "request": id, "secret_id": doc["secret_id"] }));
                }
                ok(json!({}))
            }
            // The phone opens a key to a computer before any request. The
            // delivery is sealed and signed like any other, and waits here so
            // that the computer also finds it after a restart.
            ("POST", ["v1", "access"]) => phone_only().unwrap_or_else(|| {
                let lease = &body["delivery"]["lease"];
                let (Some(id), Some(secret_id), Some(computer), true) = (lease["lease_id"].as_str(), lease["secret_id"].as_str(), lease["computer_id"].as_str(), lease["ahead"] == true) else {
                    return err(400, "a delivery opened ahead is required");
                };
                if !lease["expires_at"].as_u64().is_some_and(|t| t > now()) {
                    return err(400, "that access has already ended");
                }
                if !self.get("device", computer).is_some_and(|d| d["vault"] == caller.vault.as_str() && d["kind"] == "computer" && d["status"] == "active") {
                    return err(404, "no such active computer");
                }
                if self.get("secret", &format!("{}/{secret_id}", caller.vault)).is_none() {
                    return err(404, "no such secret");
                }
                self.close_access(&caller.vault, |l| l["expires_at"].as_u64().map_or(true, |t| t <= now()));
                self.put("access", &format!("{}/{id}", caller.vault), &caller.vault, &body["delivery"]);
                self.emit(&caller.vault, "access_opened", &caller.id, json!({ "secret_id": secret_id, "computer": computer, "lease_id": id, "expires_at": lease["expires_at"], "max_uses": lease["max_uses"], "mode": lease["mode"], "hosts": lease["hosts"] }));
                ok(json!({}))
            }),
            ("GET", ["v1", "access"]) => computer_only().unwrap_or_else(|| {
                let mine: Vec<Value> = self.list("access", &caller.vault).into_iter()
                    .filter(|d| d["lease"]["computer_id"] == caller.id.as_str() && d["lease"]["expires_at"].as_u64().is_some_and(|t| t > now())).collect();
                ok(json!({ "deliveries": mine }))
            }),
            // Anyone enrolled may revoke: it only ever reduces access.
            ("POST", ["v1", "revoke"]) => {
                // Before the event, so that a computer that hears it cannot fetch the access again.
                self.close_access(&caller.vault, |l| {
                    body["all"] == true || (body["secret_id"].is_string() && body["secret_id"] == l["secret_id"])
                        || body["lease_id"].as_str().is_some_and(|id| !id.is_empty() && l["lease_id"].as_str().is_some_and(|l| l.starts_with(id)))
                });
                self.emit(&caller.vault, "lease_revoked", &caller.id, json!({ "lease_id": body["lease_id"], "secret_id": body["secret_id"], "all": body["all"] }));
                ok(json!({}))
            }
            ("POST", ["v1", "report"]) => computer_only().unwrap_or_else(|| {
                let kind = if body["what"] == "ended" { "lease_ended" } else { "lease_used" };
                self.emit(&caller.vault, kind, &caller.id, json!({ "lease_id": body["lease_id"], "secret_id": body["secret_id"], "detail": body["detail"] }));
                ok(json!({}))
            }),
            _ => err(404, "no such endpoint"),
        }
    }

    /// A computer waits five minutes for an answer. A request older than
    /// that is over, even if the computer never came back to cancel it.
    fn expire_if_stale(&self, request: &Value) -> bool {
        let stale = request["status"] == "pending" && request["created"].as_u64().is_some_and(|c| now() > c + 330);
        if stale {
            let mut doc = request.clone();
            doc["status"] = json!("cancelled");
            let (id, vault) = (doc["id"].as_str().unwrap_or_default().to_string(), doc["vault"].as_str().unwrap_or_default().to_string());
            self.put("request", &id, &vault, &doc);
            self.emit(&vault, "request_cancelled", "hub", json!({ "request": id, "secret_id": doc["secret_id"] }));
        }
        stale
    }

    /// Forgets access opened ahead whose lease the filter names.
    fn close_access(&self, vault: &str, ends: impl Fn(&Value) -> bool) {
        for d in self.list("access", vault).iter().filter(|d| ends(&d["lease"])) {
            self.delete("access", &format!("{vault}/{}", d["lease"]["lease_id"].as_str().unwrap_or_default()));
        }
    }

    /// Erases a vault: every key, device, request, pairing reply and event.
    /// Computers following the events hear the revocation first; the rest find
    /// themselves unknown to the hub, and a daemon ends every lease when that happens.
    fn delete_vault(&self, vault: &str) {
        self.emit(vault, "lease_revoked", "hub", json!({ "all": true }));
        {
            let db = self.db.lock().unwrap();
            db.execute("DELETE FROM docs WHERE vault = ?1", params![vault]).expect("write to the hub database");
            db.execute("DELETE FROM events WHERE vault = ?1", params![vault]).expect("write to the hub database");
        }
        *self.tick.lock().unwrap() += 1;
        self.changed.notify_all();
    }

    fn same_vault(&self, kind: &str, id: &str, vault: &str) -> bool {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT vault FROM docs WHERE kind = ?1 AND id = ?2", params![kind, id], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
            .is_some_and(|v| v == vault)
    }

    fn create_vault(&self, body: &Value) -> Reply {
        for field in ["sign_pub", "enc_pub", "name"] {
            if !body[field].is_string() {
                return err(400, "name, sign_pub and enc_pub are required");
            }
        }
        let (vault, device) = (random_id(), random_id());
        self.put(
            "device",
            &device,
            &vault,
            &json!({ "id": device, "vault": vault, "kind": "phone", "name": body["name"], "sign_pub": body["sign_pub"], "enc_pub": body["enc_pub"], "status": "active", "created": now() }),
        );
        self.put(
            "vault",
            &vault,
            &vault,
            &json!({ "id": vault, "owner": device, "umk_wraps": { device.clone(): body["umk_wrap"] }, "ck_wrap": body["ck_wrap"], "recovery_wrap": body["recovery_wrap"], "label": body["label"], "recovery_verifier": body["recovery_verifier"], "created": now() }),
        );
        self.emit(&vault, "vault_created", &device, json!({}));
        ok(json!({ "vault_id": vault, "device_id": device }))
    }

    /// A new phone takes over a vault with the recovery code. The hub checks
    /// a token derived from the code; only the code itself opens the keys.
    /// Every computer is removed: each pinned the old phone, so each joins
    /// again with an invite from the new one.
    fn recover(&self, body: &Value) -> Reply {
        use secret_agent_core::encoding::{b64u, unb64u};
        let Some(token) = body["token"].as_str().and_then(|t| unb64u(t).ok()) else { return err(400, "token is required") };
        if !body["enc_pub"].is_string() || !body["name"].is_string() {
            return err(400, "name, sign_pub and enc_pub are required");
        }
        let verifier = b64u(&sha256(&token));
        let found = {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT body FROM docs WHERE kind = 'vault'").unwrap();
            let rows = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
            let all: Vec<Value> = rows.filter_map(|r| r.ok()).filter_map(|s| serde_json::from_str::<Value>(&s).ok()).collect();
            all.into_iter().find(|v| v["recovery_verifier"] == verifier.as_str())
        };
        let Some(mut vault) = found else { return err(404, "that recovery code does not match a vault here") };
        let vault_id = vault["id"].as_str().unwrap_or_default().to_string();
        for d in self.list("device", &vault_id) {
            self.delete("device", d["id"].as_str().unwrap_or_default());
        }
        self.close_access(&vault_id, |_| true);
        let device = random_id();
        self.put(
            "device",
            &device,
            &vault_id,
            &json!({ "id": device, "vault": vault_id, "kind": "phone", "name": body["name"], "sign_pub": body["sign_pub"], "enc_pub": body["enc_pub"], "status": "active", "created": now() }),
        );
        vault["owner"] = json!(device);
        vault["umk_wraps"] = json!({});
        self.put("vault", &vault_id, &vault_id, &vault);
        self.emit(&vault_id, "lease_revoked", &device, json!({ "all": true }));
        self.emit(&vault_id, "vault_recovered", &device, json!({ "name": body["name"] }));
        ok(json!({ "vault_id": vault_id, "device_id": device, "label": vault["label"], "ck_wrap": vault["ck_wrap"], "recovery_wrap": vault["recovery_wrap"] }))
    }

    fn join(&self, body: &Value) -> Reply {
        let Some(vault) = body["vault_id"].as_str().filter(|v| self.get("vault", v).is_some()) else { return err(404, "no such vault") };
        if !body["enc_pub"].is_string() || !body["name"].is_string() {
            return err(400, "name, sign_pub and enc_pub are required");
        }
        if self.list("device", vault).iter().filter(|d| d["status"] == "pending").count() >= 5 {
            return err(429, "too many computers are waiting for approval; decide them on the phone first");
        }
        let device = random_id();
        let mut doc = json!({ "id": device, "vault": vault, "kind": "computer", "name": body["name"], "sign_pub": body["sign_pub"], "enc_pub": body["enc_pub"], "status": "pending", "created": now() });
        if self.admit {
            doc["admitted"] = json!(false);
        }
        self.put("device", &device, vault, &doc);
        self.emit(vault, "device_pending", &device, json!({ "device": device, "name": body["name"] }));
        ok(json!({ "device_id": device }))
    }

    fn state(&self, caller: &Caller) -> Reply {
        let mut devices = self.list("device", &caller.vault);
        for device in &mut devices {
            device["mac_approval"] = json!(device["mac_approval"].is_object());
        }
        let secrets = self.list("secret", &caller.vault);
        if caller.phone {
            let pending: Vec<Value> = self.list("request", &caller.vault).into_iter().filter(|r| r["status"] == "pending" && !self.expire_if_stale(r)).collect();
            ok(json!({
                "vault": self.get("vault", &caller.vault),
                "devices": devices,
                "secrets": secrets,
                "requests": pending,
                "deposits": self.list("deposit", &caller.vault),
            }))
        } else {
            // A computer sees names and policy, never the sealed values.
            let listed: Vec<Value> = secrets.iter().map(|s| json!({ "id": s["id"], "meta": s["meta"] })).collect();
            ok(json!({ "devices": devices, "secrets": listed }))
        }
    }

    fn decide(&self, caller: &Caller, id: &str, body: &Value) -> Reply {
        let Some(mut doc) = self.get("request", id).filter(|_| self.same_vault("request", id, &caller.vault)) else { return err(404, "no such request") };
        if !caller.phone && (caller.mac_signer.is_none() || doc["computer"] != caller.id || !doc["mac_nonce"].is_string() || doc.get("pq").is_some()) {
            return err(403, "this request cannot be decided here");
        }
        if doc["status"] != "pending" || self.expire_if_stale(&doc) {
            return err(409, "this request was already decided, cancelled or timed out");
        }
        let approved = body["approve"] == true;
        if approved && !body["delivery"].is_object() {
            return err(400, "an approval carries a delivery");
        }
        doc["status"] = json!(if approved { "approved" } else { "denied" });
        doc["mac_decision"] = json!(!caller.phone);
        doc["delivery"] = body["delivery"].clone();
        doc["note"] = body["note"].clone();
        self.put("request", id, &caller.vault, &doc);
        let lease = &body["delivery"]["lease"];
        self.emit(
            &caller.vault,
            if approved { "request_approved" } else { "request_denied" },
            &caller.id,
            json!({ "request": id, "secret_id": doc["secret_id"], "computer": doc["computer"], "lease_id": lease["lease_id"], "expires_at": lease["expires_at"], "max_uses": lease["max_uses"], "mode": doc["mode"], "target": doc["target"], "session": doc["session"] }),
        );
        ok(json!({}))
    }
}

fn serve_static(dir: Option<&str>, path: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let not_found = || tiny_http::Response::from_string("not found").with_status_code(404);
    let Some(dir) = dir else { return not_found() };
    if path == "/" || path == "/app" {
        return tiny_http::Response::from_data(Vec::new()).with_status_code(302).with_header(tiny_http::Header::from_bytes("Location", "/app/").unwrap());
    }
    let Some(rel) = path.split('?').next().and_then(|p| p.strip_prefix("/app/")) else { return not_found() };
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if rel.split('/').any(|part| part.is_empty() || part.starts_with('.')) {
        return not_found();
    }
    let Ok(data) = std::fs::read(std::path::Path::new(dir).join(rel)) else { return not_found() };
    let kind = match rel.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("webmanifest") | Some("json") => "application/manifest+json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        _ => "application/octet-stream",
    };
    tiny_http::Response::from_data(data)
        .with_header(tiny_http::Header::from_bytes("Content-Type", kind).unwrap())
        .with_header(tiny_http::Header::from_bytes("Cache-Control", "no-cache").unwrap())
        .with_header(tiny_http::Header::from_bytes("Content-Security-Policy", "default-src 'self'; connect-src *; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'").unwrap())
}

const USAGE: &str = "usage: secret-agent-hub [--listen 127.0.0.1:8787] [--db secret-agent-hub.db] [--pwa DIR] [--admit]
       secret-agent-hub devices [--db FILE]     computers and phones, with fingerprints
       secret-agent-hub admit ID [--db FILE]    let a computer in (needed with --admit)
       secret-agent-hub refuse ID [--db FILE]   remove a computer

--admit: a computer the phone approved cannot use the vault until someone on
this host admits it. Whoever can write the database file is the admin.";

/// The admin commands. They work on the database file, so being able to run
/// them is the same as being on the hub's host with access to that file.
fn admin(command: &str, id: Option<&str>, db: &str) -> ! {
    use secret_agent_core::keys::{fingerprint, EncPublicKey};
    let fail = |code: i32, message: String| -> ! {
        eprintln!("secret-agent-hub: {message}");
        std::process::exit(code)
    };
    if !std::path::Path::new(db).exists() {
        fail(66, format!("no database at {db}"));
    }
    let hub = Hub::open(db, false).unwrap_or_else(|e| fail(74, format!("cannot open {db}: {e}")));
    let print = |d: &Value| fingerprint(&SignPublicKey(d["sign_pub"].as_str().unwrap_or_default().into()), &EncPublicKey(d["enc_pub"].as_str().unwrap_or_default().into()));
    if command == "devices" {
        let rows: Vec<Value> = {
            let conn = hub.db.lock().unwrap();
            let mut stmt = conn.prepare("SELECT body FROM docs WHERE kind = 'device' ORDER BY vault").unwrap();
            let rows = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
            rows.filter_map(|r| r.ok()).filter_map(|s| serde_json::from_str(&s).ok()).collect()
        };
        for d in &rows {
            let state = if d["admitted"] == false {
                if d["status"] == "active" { "phone approved, NOT ADMITTED" } else { "waiting for the phone, NOT ADMITTED" }
            } else if d["status"] == "active" {
                "active"
            } else {
                "waiting for the phone"
            };
            println!("{}  {:<8}  {}  {:<24}  {}", d["id"].as_str().unwrap_or(""), d["kind"].as_str().unwrap_or(""), print(d), d["name"].as_str().unwrap_or(""), state);
        }
        if rows.is_empty() {
            println!("no devices");
        }
        std::process::exit(0);
    }
    let Some(id) = id else { fail(64, format!("{command} needs a device id (see: secret-agent-hub devices)")) };
    let Some(mut doc) = hub.get("device", id) else { fail(66, format!("no device {id}")) };
    let vault = doc["vault"].as_str().unwrap_or_default().to_string();
    if doc["kind"] == "phone" {
        fail(65, "that is a vault's phone; this command is for computers".into());
    }
    if command == "admit" {
        doc["admitted"] = json!(true);
        hub.put("device", id, &vault, &doc);
        hub.emit(&vault, "device_admitted", "hub", json!({ "device": id, "name": doc["name"] }));
        println!("admitted {} ({})  {}", doc["name"].as_str().unwrap_or(""), id, print(&doc));
        if doc["status"] != "active" {
            println!("it still needs approval on the phone");
        }
    } else {
        hub.delete("device", id);
        hub.close_access(&vault, |_| true);
        hub.emit(&vault, "lease_revoked", "hub", json!({ "all": true }));
        hub.emit(&vault, "device_removed", "hub", json!({ "device": id, "name": doc["name"] }));
        println!("removed {} ({})", doc["name"].as_str().unwrap_or(""), id);
    }
    std::process::exit(0)
}

fn main() {
    let mut listen = "127.0.0.1:8787".to_string();
    let mut db = "secret-agent-hub.db".to_string();
    let mut pwa: Option<String> = None;
    let mut admit = false;
    let mut command: Option<String> = None;
    let mut target: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => listen = args.next().unwrap_or(listen),
            "--db" => db = args.next().unwrap_or(db),
            "--pwa" => pwa = args.next(),
            "--admit" => admit = true,
            "devices" | "admit" | "refuse" if command.is_none() => command = Some(arg),
            id if command.is_some() && target.is_none() && !id.starts_with('-') => target = Some(id.to_string()),
            _ => {
                eprintln!("{USAGE}");
                std::process::exit(64);
            }
        }
    }
    if let Some(command) = command {
        admin(&command, target.as_deref(), &db);
    }
    let hub = Arc::new(Hub::open(&db, admit).unwrap_or_else(|e| {
        eprintln!("secret-agent-hub: cannot open {db}: {e}");
        std::process::exit(74);
    }));
    let server = tiny_http::Server::http(&listen).unwrap_or_else(|e| {
        eprintln!("secret-agent-hub: cannot listen on {listen}: {e}");
        std::process::exit(74);
    });
    eprintln!("secret-agent-hub: listening on http://{listen}, database {db}");
    eprintln!("secret-agent-hub: put this behind HTTPS before using it across a network");
    if admit {
        eprintln!("secret-agent-hub: new computers also need `secret-agent-hub admit ID --db {db}` on this host");
    }
    if let Some(dir) = &pwa {
        eprintln!("secret-agent-hub: serving the phone app from {dir} at /app/");
        eprintln!("secret-agent-hub: a hub that serves the phone app can change its code. Host the app elsewhere for secrets that matter.");
    }
    let pwa = Arc::new(pwa);

    for mut request in server.incoming_requests() {
        let hub = hub.clone();
        let pwa = pwa.clone();
        // A thread per request: long polls hold theirs for up to 25 seconds.
        std::thread::spawn(move || {
            let method = request.method().as_str().to_string();
            let path = request.url().to_string();
            let headers: HashMap<String, String> =
                request.headers().iter().map(|h| (h.field.as_str().as_str().to_ascii_lowercase(), h.value.as_str().to_string())).collect();
            // Requests are authenticated by signature, not by cookie, so any
            // origin may call: the phone app is usually hosted elsewhere.
            let cors = |r: tiny_http::Response<std::io::Cursor<Vec<u8>>>| {
                r.with_header(tiny_http::Header::from_bytes("Access-Control-Allow-Origin", "*").unwrap())
                    .with_header(tiny_http::Header::from_bytes("Access-Control-Allow-Headers", "content-type, x-sa-device, x-sa-time, x-sa-sig").unwrap())
                    .with_header(tiny_http::Header::from_bytes("Access-Control-Max-Age", "86400").unwrap())
            };
            if method == "OPTIONS" {
                let _ = request.respond(cors(tiny_http::Response::from_data(Vec::new()).with_status_code(204)));
                return;
            }
            if method == "GET" && !path.starts_with("/v1/") {
                let _ = request.respond(serve_static(pwa.as_deref(), &path));
                return;
            }
            let mut body = Vec::new();
            let (status, value) = if request.as_reader().take(1 << 20).read_to_end(&mut body).is_err() {
                err(400, "cannot read the request")
            } else {
                hub.handle(&method, &path, &headers, &body)
            };
            let response = cors(
                tiny_http::Response::from_string(value.to_string())
                    .with_status_code(status)
                    .with_header(tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap()),
            );
            let _ = request.respond(response);
        });
    }
}
