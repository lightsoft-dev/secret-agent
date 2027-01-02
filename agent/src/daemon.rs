//! The daemon: holds this computer's device key and its live leases, makes
//! HTTP calls on an agent's behalf, and enforces every lease itself.
//!
//! The CLI and the MCP server talk to it over a Unix socket, one JSON line
//! each way.

use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use secret_agent_client::{delivery::Pending, now, Hub, HubError};
use secret_agent_core::{
    encoding::{b64u, canonical_json, random_id, unb64u},
    item,
    keys::{EncKeyPair, EncPublicKey, SignKeyPair, SignPublicKey},
    lease::{ActiveLease, Delivery, Lease, Mode},
    otp::Otp,
    seal::hpke_seal,
};
use serde_json::{json, Value};

use crate::{enroll, service, ssh, Config};

/// How long a request waits for the phone.
const APPROVAL_WAIT_SECS: u64 = 300;
/// A one-time password with less time left than this waits for the next one.
const MIN_CODE_SECS: u64 = 5;

/// (exit code, message). The codes are the CLI's exit codes.
type Failure = (i32, String);

fn fail<T>(code: i32, message: impl Into<String>) -> Result<T, Failure> {
    Err((code, message.into()))
}

fn hub_failure(e: HubError) -> Failure {
    match e {
        HubError::Unreachable(_) => (69, e.to_string()),
        HubError::Refused { status: 404, message } => (66, message),
        HubError::Refused { status: 403, message } => (77, message),
        HubError::Refused { .. } => (69, e.to_string()),
    }
}

/// What a command or a call wants to do with its secrets.
struct Use<'a> {
    target: &'a str,
    session: &'a str,
    reason: &'a str,
    secs: Option<u64>,
}

/// A request on the phone. However the wait for it ends, it leaves the waiting
/// list, and one that nobody decided is taken back.
struct Asked<'a> {
    daemon: &'a Daemon,
    id: String,
    secret: String,
    mode: Mode,
    request: Value,
    pending: Option<Pending>,
    deadline: u64,
    decided: bool,
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        self.daemon.waiting.lock().unwrap().retain(|w| w["id"] != self.id.as_str());
        if !self.decided {
            let _ = self.daemon.hub.post(&format!("/v1/requests/{}/cancel", self.id), &json!({}));
        }
    }
}

struct Held {
    active: ActiveLease,
    /// The agent process the lease is bound to, when the session names one.
    pid: Option<i32>,
}

struct Daemon {
    config: Config,
    hub: Hub,
    enc: EncKeyPair,
    phone_sign: SignPublicKey,
    phone_enc: EncPublicKey,
    leases: Mutex<Vec<Held>>,
    /// Requests waiting for an answer on the phone, for `status` to show.
    waiting: Mutex<Vec<Value>>,
    /// The settings suggested with each key sent from here, by name. They stand
    /// in for the stored policy while the key still waits on the phone.
    sent: Mutex<HashMap<String, Value>>,
    /// SSH agents that a running command is using.
    agents: Mutex<Vec<Arc<ssh::Agent>>>,
    /// Counts revocations, so that access fetched before one is not added after it.
    revocations: AtomicU64,
    /// Access opened ahead on the phone that was ended from this computer.
    closed: Mutex<HashSet<String>>,
}

/// Keeps a command's SSH agent up. Dropped when the command's connection to
/// the daemon ends, however it ends.
struct Serving {
    daemon: Arc<Daemon>,
    agent: Arc<ssh::Agent>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.daemon.agents.lock().unwrap().retain(|a| !Arc::ptr_eq(a, &self.agent));
        self.agent.close();
    }
}

fn session_pid(session: &str) -> Option<i32> {
    session.rsplit_once(':').and_then(|(_, pid)| pid.parse().ok())
}

fn alive(pid: i32) -> bool {
    // Signal 0 only checks that the process exists.
    (unsafe { libc::kill(pid, 0) } == 0) || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

impl Daemon {
    fn report(&self, lease: &Lease, what: &str, detail: &str) {
        let _ = self.hub.post("/v1/report", &json!({ "lease_id": lease.lease_id, "secret_id": lease.secret_id, "what": what, "detail": detail }));
    }

    /// Access opened ahead is not tied to a session, so its record names the one that used it.
    fn report_use(&self, lease: &Lease, session: &str, detail: &str) {
        let who = if lease.ahead { format!("{} · ", session.chars().take(40).collect::<String>()) } else { String::new() };
        self.report(lease, "used", &format!("{who}{detail}"));
    }

    /// Drops leases that are over: out of time, out of uses, or whose agent
    /// session has exited. Nothing has to tell the daemon to do this.
    fn sweep(&self) {
        let ended: Vec<(Lease, &str)> = {
            let mut leases = self.leases.lock().unwrap();
            let t = now();
            let mut ended = Vec::new();
            leases.retain_mut(|held| {
                let why = if !held.active.is_live(t) {
                    Some("the lease ended")
                } else if held.pid.is_some_and(|pid| !alive(pid)) {
                    Some("the agent session exited")
                } else {
                    None
                };
                if let Some(why) = why {
                    held.active.end();
                    ended.push((held.active.lease().clone(), why));
                }
                why.is_none()
            });
            ended
        };
        for (lease, why) in ended {
            self.report(&lease, "ended", why);
        }
    }

    fn revoke(&self, filter: impl Fn(&Lease) -> bool) -> usize {
        // A single-use lease is spent once its command has the agent, so an
        // agent's keys are dropped here as well.
        let running: usize = self.agents.lock().unwrap().iter().map(|a| a.revoke(&filter)).sum();
        let mut leases = self.leases.lock().unwrap();
        self.revocations.fetch_add(1, Ordering::SeqCst);
        let before = leases.len();
        leases.retain_mut(|held| {
            let hit = filter(held.active.lease());
            if hit {
                held.active.end();
            }
            !hit
        });
        (before - leases.len()).max(running)
    }

    /// Takes up the access the phone opened ahead for this computer. The hub
    /// keeps it until it ends, so it also survives a restart of this daemon.
    fn sync_access(&self) {
        if self.config.profile.prefix() != "sa1" {
            return;
        }
        for _ in 0..3 {
            let before = self.revocations.load(Ordering::SeqCst);
            let Ok(got) = self.hub.get("/v1/access") else { return };
            let known = |id: &str| self.leases.lock().unwrap().iter().any(|h| h.active.lease().lease_id == id) || self.closed.lock().unwrap().contains(id);
            let opened: Vec<ActiveLease> = got["deliveries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|d| serde_json::from_value::<Delivery>(d.clone()).ok())
                // An ordinary delivery sent again by this way is not accepted.
                .filter(|d| d.lease.ahead && !known(&d.lease.lease_id))
                .filter_map(|d| d.open(&self.enc, &self.config.device_id, &self.phone_sign, now()).ok())
                .collect();
            let mut leases = self.leases.lock().unwrap();
            if self.revocations.load(Ordering::SeqCst) != before {
                continue;
            }
            for active in opened {
                if !leases.iter().any(|h| h.active.lease().lease_id == active.lease().lease_id) {
                    leases.push(Held { active, pid: None });
                }
            }
            return;
        }
    }

    /// A secret's policy as the hub lists it. For a key that was sent from here
    /// and is not stored yet, what was suggested with it.
    fn meta_of(&self, state: &Value, name: &str) -> Option<Value> {
        match state["secrets"].as_array().and_then(|s| s.iter().find(|s| s["id"] == name)) {
            Some(doc) => Some(serde_json::from_str(doc["meta"].as_str().unwrap_or("{}")).unwrap_or_default()),
            None => self.sent.lock().unwrap().get(name).cloned(),
        }
    }

    /// Takes one use of a lease that covers this, if there is one.
    fn take(&self, secret: &str, mode: Mode, target: &str, session: &str) -> Option<(Vec<u8>, Lease)> {
        let (mut leases, t) = (self.leases.lock().unwrap(), now());
        let held = leases.iter_mut().find(|h| {
            let l = h.active.lease();
            l.secret_id == secret && l.covers(mode, target, session) && h.active.is_live(t)
        })?;
        let value = held.active.use_for(mode, target, t).ok()?.to_vec();
        Some((value, held.active.lease().clone()))
    }

    /// Returns the secret's value for one use under a lease, asking the phone
    /// for a new lease when none covers this use.
    fn acquire(&self, secret: &str, mode: Mode, target: &str, session: &str, reason: &str, secs: Option<u64>) -> Result<(Vec<u8>, Lease), Failure> {
        self.acquire_all(&[(secret, mode)], &Use { target, session, reason, secs })?.pop().ok_or((70, "nothing was asked for".to_string()))
    }

    /// The same for several secrets, in their order. What no lease covers is
    /// asked for together, so that the phone can answer it in one step.
    fn acquire_all(&self, wanted: &[(&str, Mode)], what: &Use) -> Result<Vec<(Vec<u8>, Lease)>, Failure> {
        self.sweep();
        let take = |&(secret, mode): &(&str, Mode)| self.take(secret, mode, what.target, what.session);
        let mut found: Vec<Option<(Vec<u8>, Lease)>> = wanted.iter().map(take).collect();
        if found.iter().any(Option::is_none) {
            // The phone may have opened these a moment ago.
            self.sync_access();
            for (slot, want) in found.iter_mut().zip(wanted) {
                if slot.is_none() {
                    *slot = take(want);
                }
            }
        }
        let missing: Vec<usize> = (0..wanted.len()).filter(|i| found[*i].is_none()).collect();
        if !missing.is_empty() {
            let state = self.hub.get("/v1/state").map_err(hub_failure)?;
            for &i in &missing {
                self.allowed(&state, wanted[i].0, wanted[i].1, what.target)?;
            }
            let batch = (missing.len() > 1).then(random_id);
            let mut asked = Vec::new();
            for &i in &missing {
                // One that cannot be asked for takes the others back: dropping them cancels them.
                asked.push((i, self.ask(wanted[i].0, wanted[i].1, what, batch.as_deref())?));
            }
            // Each answer is taken up as it comes. Until all are there the leases
            // stay in the list, where a revocation finds them.
            let first_failure: Mutex<Option<Failure>> = Mutex::new(None);
            let (ids, first) = (asked.iter().map(|(_, a)| a.id.clone()).collect::<Vec<_>>(), &first_failure);
            let direct: Vec<(usize, Option<(Vec<u8>, Lease)>)> = std::thread::scope(|scope| {
                let waits: Vec<_> = asked
                    .into_iter()
                    .map(|(i, asked)| {
                        let ids = &ids;
                        scope.spawn(move || match self.settle(asked, what) {
                            Ok(value) => (i, value),
                            Err(e) => {
                                let mut first = first.lock().unwrap();
                                if first.is_none() {
                                    *first = Some(e);
                                    drop(first);
                                    // The command will not run, so nobody has to answer the rest.
                                    for id in ids {
                                        let _ = self.hub.post(&format!("/v1/requests/{id}/cancel"), &json!({}));
                                    }
                                }
                                (i, None)
                            }
                        })
                    })
                    .collect();
                waits.into_iter().filter_map(|w| w.join().ok()).collect()
            });
            if let Some(e) = first_failure.into_inner().unwrap() {
                return Err(e);
            }
            for (i, value) in direct {
                found[i] = value;
            }
            for &i in &missing {
                if found[i].is_none() {
                    found[i] = take(&wanted[i]);
                }
            }
        }
        found.into_iter().zip(wanted).map(|(f, (secret, _))| f.ok_or_else(|| (70, format!("the access to {secret} ended before it could be used")))).collect()
    }

    /// What the stored policy plainly forbids fails here, without ringing the
    /// phone. (The phone checks again: it does not trust this copy.)
    fn allowed(&self, state: &Value, secret: &str, mode: Mode, target: &str) -> Result<(), Failure> {
        let Some(meta) = self.meta_of(state, secret) else { return fail(66, format!("no secret named {secret}")) };
        let mode_name = serde_json::to_value(mode).unwrap_or_default();
        if !meta["modes"].as_array().is_some_and(|m| m.contains(&mode_name)) {
            return fail(77, format!("{secret}'s policy does not allow {}", mode_name.as_str().unwrap_or("this use")));
        }
        // An empty host list is a key with no destination limit.
        if !matches!(mode, Mode::Run | Mode::Ssh | Mode::Otp) && meta["hosts"].as_array().is_some_and(|h| !h.is_empty() && !h.iter().any(|h| h == target)) {
            return fail(77, format!("{secret}'s policy does not allow {target}"));
        }
        Ok(())
    }

    /// Puts a request on the phone. `batch` is shared by the requests of one command.
    fn ask(&self, secret: &str, mode: Mode, what: &Use, batch: Option<&str>) -> Result<Asked<'_>, Failure> {
        let &Use { target, session, reason, secs } = what;
        let deadline = now() + APPROVAL_WAIT_SECS;
        let mut request = json!({
            "secret_id": secret, "mode": mode, "target": target, "reason": reason, "session": session,
            "secs": secs.unwrap_or(0), "once": secs.is_none(),
        });
        if let Some(batch) = batch {
            request["batch"] = json!(batch);
        }
        // A delegated Mac can issue one use only, for this exact local request.
        if self.config.profile.prefix() == "sa1" {
            request["mac_nonce"] = json!(random_id());
        }
        let pending = self.config.profile
            .start(self.hub.key(), &self.config.device_id, &mut request, deadline)
            .map_err(|e| (70, e.to_string()))?;
        let made = self.hub.post("/v1/requests", &request).map_err(hub_failure)?;
        let id = made["id"].as_str().unwrap_or_default().to_string();
        self.waiting.lock().unwrap().push(json!({ "id": id, "reason": reason, "mac_nonce": request["mac_nonce"], "secret": secret, "mode": mode, "target": target, "session": session, "since": now(), "once": secs.is_none(), "secs": secs }));
        Ok(Asked { daemon: self, id, secret: secret.into(), mode, request, pending: Some(pending), deadline, decided: false })
    }

    /// Waits for the answer to a request. An approved lease goes on the list; only
    /// a single approval from this Mac comes back directly, with its value.
    fn settle(&self, mut asked: Asked, what: &Use) -> Result<Option<(Vec<u8>, Lease)>, Failure> {
        let &Use { target, session, .. } = what;
        let (id, secret, mode) = (asked.id.clone(), asked.secret.clone(), asked.mode);
        let decided = loop {
            let doc = self.hub.get(&format!("/v1/requests/{id}?wait=25")).map_err(hub_failure)?;
            if doc["status"] != "pending" {
                asked.decided = true;
                break doc;
            }
            if now() >= asked.deadline {
                return fail(75, "nobody answered on the phone within 5 minutes");
            }
        };
        match decided["status"].as_str() {
            Some("approved") => {}
            Some("denied") if decided["mac_decision"] == true => return fail(77, "denied on this Mac"),
            Some("denied") => {
                return fail(77, match decided["note"].as_str() {
                    Some(note) => format!("denied on the phone: {note}"),
                    None => "denied on the phone".to_string(),
                })
            }
            _ => return fail(75, "the request was cancelled"),
        }

        // Reject an unrelated lease before decrypting. open authenticates these fields.
        let l = &decided["delivery"]["lease"];
        if l["secret_id"] != secret.as_str() || l["mode"] != asked.request["mode"] || l["target"] != target || l["session_id"] != session {
            return fail(70, "the delivery is for something other than what was asked");
        }
        let approver = if decided["mac_decision"] == true {
            // Ask for the current grant, never accept a signer from the delivery.
            let me = self.hub.get("/v1/me").map_err(hub_failure)?;
            let grant = &me["mac_approval"]["grant"];
            if me["status"] != "active" || me["admitted"] == false || !asked.request["mac_nonce"].is_string()
                || l["lease_id"] != asked.request["mac_nonce"] || l["vault_id"] != grant["vault"] || l["max_uses"] != 1
                || !matches!((l["issued_at"].as_u64(), l["expires_at"].as_u64()), (Some(start), Some(end)) if end <= start.saturating_add(60)) {
                return fail(77, "not a one-use approval for this Mac request");
            }
            self.mac_signer(&me["mac_approval"])?
        } else {
            self.phone_sign.clone()
        };
        let pending = asked.pending.take().ok_or((70, "this request was already answered".to_string()))?;
        let mut active = pending
            .open(decided["delivery"].clone(), &self.enc, &self.config.device_id, &approver, now())
            .map_err(|e| (70, format!("the delivery was rejected: {e}")))?;
        if decided["mac_decision"] == true {
            // Never let a concurrent matching call take this single approval.
            let value = active.use_for(mode, target, now()).map_err(|_| (77, "Mac approval expired".to_string()))?.to_vec();
            return Ok(Some((value, active.lease().clone())));
        }
        self.leases.lock().unwrap().push(Held { active, pid: session_pid(session) });
        Ok(None)
    }

    // ------------------------------------------------------------ operations

    fn op_http(&self, req: &Value) -> Result<Value, Failure> {
        let url = req["url"].as_str().unwrap_or_default();
        let (scheme, rest) = url.split_once("://").ok_or((64, "the URL needs a scheme".to_string()))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default().to_ascii_lowercase();
        if authority.is_empty() || authority.contains('@') {
            return fail(64, "the URL needs a plain host");
        }
        let host = authority.split(':').next().unwrap_or_default();
        let loopback = host == "localhost" || host == "127.0.0.1";
        if scheme != "https" && !(scheme == "http" && loopback) {
            return fail(64, "a secret is only sent over https");
        }
        let secret = req["secret"].as_str().unwrap_or_default();
        let session = req["session"].as_str().unwrap_or("unknown");
        let (value, lease) = self.acquire(secret, Mode::Http, &authority, session, req["reason"].as_str().unwrap_or(""), req["secs"].as_u64())?;
        let value = String::from_utf8(value).map_err(|_| (65, "this secret is not text and cannot go in a header".to_string()))?;

        let template = lease.header.clone().unwrap_or_else(|| "Authorization: Bearer {}".into());
        let (header_name, header_value) = template.split_once(':').ok_or((70, "the lease's header is malformed".to_string()))?;
        let header_name = header_name.trim();
        let method = req["method"].as_str().unwrap_or("GET").to_ascii_uppercase();

        // Redirects are not followed: the secret goes to the approved host only.
        let agent = ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(60)).build();
        let mut call = agent.request(&method, url).set(header_name, &header_value.trim().replace("{}", &value));
        for pair in req["headers"].as_array().into_iter().flatten() {
            let (k, v) = (pair[0].as_str().unwrap_or_default(), pair[1].as_str().unwrap_or_default());
            if k.eq_ignore_ascii_case(header_name) {
                return fail(64, format!("{header_name} is set by the vault"));
            }
            call = call.set(k, v);
        }
        let sent = match req["body"].as_str() {
            Some(body) => call.send_string(body),
            None => call.call(),
        };
        let response = match sent {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(e) => {
                self.report_use(&lease, session, &format!("{method} {authority} failed to connect"));
                return fail(69, format!("the request failed: {e}").replace(&value, "[redacted]"));
            }
        };
        let status = response.status();
        let content_type = response.header("content-type").unwrap_or("").to_string();
        let location = response.header("location").map(String::from);
        let body = response.into_string().unwrap_or_default().replace(&value, "[redacted]");
        let path = rest.find('/').map(|i| rest[i..].split(['?', '#']).next().unwrap_or("/")).unwrap_or("/");
        self.report_use(&lease, session, &format!("{method} {authority}{path} → {status}"));
        Ok(json!({ "status": status, "content_type": content_type, "location": location, "body": body, "lease": lease_summary(&lease, None) }))
    }

    /// Everything one command needs: values for plain secrets, logins and
    /// files, a fresh code for a one-time password, and an SSH agent for SSH
    /// keys. An SSH key or what makes the codes is never part of the answer.
    fn op_acquire(self: &Arc<Self>, req: &Value) -> Result<(Value, Option<Serving>), Failure> {
        let command = req["command"].as_str().unwrap_or_default();
        let session = req["session"].as_str().unwrap_or("unknown");
        let names: Vec<&str> = req["secrets"].as_array().into_iter().flatten().filter_map(|n| n.as_str()).collect();
        // The hub's copy only picks which mode to ask for. The phone checks it
        // against the policy, and what is used below comes from the signed lease.
        // A live lease already says, so using one never needs the hub.
        let mut state = Value::Null;
        let mut mode_of = |name: &str| -> Result<Mode, Failure> {
            let t = now();
            let live = self.leases.lock().unwrap().iter().find_map(|h| {
                let l = h.active.lease();
                (l.secret_id == name && [Mode::Run, Mode::Ssh, Mode::Otp].contains(&l.mode) && l.covers(l.mode, command, session) && h.active.is_live(t)).then_some(l.mode)
            });
            if let Some(mode) = live {
                return Ok(mode);
            }
            if state.is_null() {
                state = self.hub.get("/v1/state").map_err(hub_failure)?;
            }
            let meta = self.meta_of(&state, name).unwrap_or_default();
            match meta["type"].as_str() {
                Some(kind) => item::mode_of(kind).map_err(|_| (65, format!("{name} is of a type this version of secret-agent does not know; update it"))),
                None => Ok(Mode::Run),
            }
        };
        let mut items = serde_json::Map::new();
        let mut codes: Vec<(&str, Otp)> = Vec::new();
        let mut serving: Option<Serving> = None;
        let wanted = names.into_iter().map(|name| Ok((name, mode_of(name)?))).collect::<Result<Vec<_>, Failure>>()?;
        let what = Use { target: command, session, reason: req["reason"].as_str().unwrap_or(""), secs: req["secs"].as_u64() };
        let values = self.acquire_all(&wanted, &what)?;
        for ((name, mode), (value, lease)) in wanted.into_iter().zip(values) {
            let value = zeroize::Zeroizing::new(value);
            let signed = lease.item.as_ref().and_then(|i| i["type"].as_str()).map_or(Ok(Mode::Run), item::mode_of);
            if signed != Ok(mode) {
                return fail(70, format!("the phone approved {name} as something else"));
            }
            self.report_use(&lease, session, &format!("{}: {}", serde_json::to_value(mode).unwrap_or_default().as_str().unwrap_or("run"), command.chars().take(80).collect::<String>()));
            let mut item = lease.item.clone().unwrap_or_else(|| json!({}));
            if mode == Mode::Ssh {
                let key = ssh::Key::new(lease, &value).map_err(|e| (65, e))?;
                // Listed at once, so that a revocation from now on counts here.
                if serving.is_none() {
                    let dir = crate::socket_path().parent().map(|p| p.to_path_buf()).unwrap_or_default();
                    let agent = ssh::Agent::start(dir).map_err(|e| (74, format!("cannot start the SSH agent: {e}")))?;
                    self.agents.lock().unwrap().push(agent.clone());
                    serving = Some(Serving { daemon: self.clone(), agent });
                }
                serving.as_ref().expect("made above").agent.add(key);
            } else if mode == Mode::Otp {
                codes.push((name, Otp::parse(&value).map_err(|e| (65, format!("{name}: {e}")))?));
            } else {
                item["value"] = json!(b64u(&value));
            }
            items.insert(name.to_string(), item);
        }
        // Made last: the phone may have taken minutes to decide about another
        // secret. A code that is about to end is not worth starting with.
        if let Some(wait) = codes.iter().map(|(_, otp)| otp.seconds_left(now())).filter(|left| *left < MIN_CODE_SECS).max() {
            std::thread::sleep(Duration::from_secs(wait));
        }
        for (name, otp) in &codes {
            items[*name]["value"] = json!(b64u(otp.code(now()).as_bytes()));
        }
        let mut reply = json!({ "items": items });
        if let Some(s) = &serving {
            reply["ssh_auth_sock"] = json!(s.agent.path);
        }
        Ok((reply, serving))
    }

    fn op_ls(&self) -> Result<Value, Failure> {
        let state = self.hub.get("/v1/state").map_err(hub_failure)?;
        let secrets: Vec<Value> = state["secrets"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| {
                let meta: Value = serde_json::from_str(s["meta"].as_str().unwrap_or("{}")).unwrap_or_default();
                let mut row = json!({ "name": s["id"], "modes": meta["modes"], "hosts": meta["hosts"], "max_lease_secs": meta["max_lease_secs"] });
                if meta["type"].is_string() {
                    row["type"] = meta["type"].clone();
                    row["fields"] = meta["fields"].clone();
                }
                row
            })
            .collect();
        Ok(json!({ "secrets": secrets }))
    }

    fn mac_signer(&self, cert: &Value) -> Result<SignPublicKey, Failure> {
        let grant = &cert["grant"];
        if self.config.profile.prefix() != "sa1" || grant["computer"] != self.config.device_id
            || grant["recipient"] != self.enc.public().0 || !grant["vault"].is_string() {
            return fail(77, "this Mac has no matching grant");
        }
        let payload = canonical_json(grant).map_err(|_| (77, "bad Mac grant".to_string()))?;
        let message = format!("secret-agent/mac-grant/v1\n{payload}");
        self.phone_sign.verify(message.as_bytes(), cert["signature"].as_str().unwrap_or_default())
            .map_err(|_| (77, "the paired phone did not sign this Mac grant".to_string()))?;
        serde_json::from_value(grant["sign_pub"].clone()).map_err(|_| (77, "bad Mac signer".to_string()))
    }

    // Only encrypted material goes to the Mac app. No RPC can approve a request.
    fn op_mac_key(&self, req: &Value) -> Result<Value, Failure> {
        let id = req["id"].as_str().unwrap_or_default();
        if id.len() != 24 || !id.bytes().all(|c| c.is_ascii_hexdigit())
            || !self.waiting.lock().unwrap().iter().any(|w| w["id"] == id && w["mac_nonce"] == req["mac_nonce"]) {
            return fail(77, "this request is no longer waiting here");
        }
        let packet = self.hub.get(&format!("/v1/requests/{id}/mac-key")).map_err(hub_failure)?;
        self.mac_signer(&packet["certificate"])?;
        Ok(json!({"grant": packet["certificate"]["grant"], "secret": packet["secret"]}))
    }

    fn op_status(&self) -> Result<Value, Failure> {
        self.sweep();
        let me = self.hub.get("/v1/me");
        let t = now();
        let leases: Vec<Value> = self.leases.lock().unwrap().iter().map(|h| lease_summary(h.active.lease(), Some((h.active.uses(), t)))).collect();
        Ok(json!({
            "computer": self.config.name,
            "device_id": self.config.device_id,
            "hub": self.config.hub,
            "fingerprint": secret_agent_core::keys::fingerprint(&self.hub.key().public(), &self.enc.public()),
            "separate_account": service::is_daemon(),
            "mac_supported": self.config.profile.prefix() == "sa1" && me.as_ref().is_ok_and(|d| d["mac_supported"] == true),
            "mac_signer": me.as_ref().ok().and_then(|doc| self.mac_signer(&doc["mac_approval"]).ok()),
            "enrollment": match &me { Ok(doc) if doc["status"] == "active" && doc["admitted"] == false => json!("waiting for the hub's host"), Ok(doc) => doc["status"].clone(), Err(HubError::Unreachable(_)) => json!("hub unreachable"), Err(_) => json!("not enrolled") },
            "leases": leases,
            "waiting": self.waiting.lock().unwrap().clone(),
        }))
    }

    fn op_revoke(&self, req: &Value) -> Result<Value, Failure> {
        let secret = req["secret"].as_str().map(String::from);
        // Ended here even if the hub cannot be told, and would hand it out again.
        let ahead: Vec<String> = self.leases.lock().unwrap().iter().map(|h| h.active.lease())
            .filter(|l| l.ahead && secret.as_ref().map_or(true, |s| &l.secret_id == s)).map(|l| l.lease_id.clone()).collect();
        self.closed.lock().unwrap().extend(ahead);
        let ended = self.revoke(|l| secret.as_ref().map_or(true, |s| &l.secret_id == s));
        // Tell the hub too, so the phone's record shows it.
        let body = match &secret {
            Some(s) => json!({ "secret_id": s }),
            None => json!({ "all": true }),
        };
        let _ = self.hub.post("/v1/revoke", &body);
        Ok(json!({ "ended": ended }))
    }

    fn op_deposit(&self, req: &Value) -> Result<Value, Failure> {
        let name = req["name"].as_str().unwrap_or_default();
        let value = unb64u(req["value"].as_str().unwrap_or_default()).map_err(|_| (64, "bad value".to_string()))?;
        // Sealed here for the phone key pinned at enrollment: neither the hub
        // nor this computer can read it back.
        let sealed = hpke_seal(&self.phone_enc, format!("secret-agent/deposit/v1\n{name}").as_bytes(), b"", &value).map_err(|e| (70, e.to_string()))?;
        let made = self.hub.post("/v1/deposits", &json!({ "name": name, "sealed": sealed, "suggested": req["suggested"] })).map_err(hub_failure)?;
        let mut meta = req["suggested"].clone();
        if !meta["modes"].as_array().is_some_and(|m| !m.is_empty()) {
            meta["modes"] = json!(["http"]); // what the phone starts from
        }
        self.sent.lock().unwrap().insert(name.to_string(), meta);
        Ok(json!({ "id": made["id"] }))
    }

    fn handle(&self, req: &Value) -> Result<Value, Failure> {
        match req["op"].as_str() {
            Some("http") => self.op_http(req),
            Some("ls") => self.op_ls(),
            Some("mac-key") => self.op_mac_key(req),
            Some("status") => self.op_status(),
            Some("revoke") => self.op_revoke(req),
            Some("deposit") => self.op_deposit(req),
            Some("ping") => Ok(json!({})),
            _ => fail(64, "unknown operation"),
        }
    }

    /// Follows the hub's events so a revocation on the phone ends a lease here.
    fn follow_events(&self) {
        let last = |v: &Value| v["events"].as_array().and_then(|e| e.last()).and_then(|e| e["seq"].as_i64());
        let mut after = loop {
            match self.hub.get("/v1/events?after=0") {
                Ok(v) if v["events"].as_array().is_some_and(|e| e.len() >= 500) => {
                    // Skip to the end of a long history.
                    let mut a = last(&v).unwrap_or(0);
                    while let Ok(more) = self.hub.get(&format!("/v1/events?after={a}")) {
                        match last(&more) {
                            Some(n) => a = n,
                            None => break,
                        }
                    }
                    break a;
                }
                Ok(v) => break last(&v).unwrap_or(0),
                Err(_) => std::thread::sleep(Duration::from_secs(5)),
            }
        };
        self.sync_access();
        loop {
            match self.hub.get(&format!("/v1/events?after={after}&wait=25")) {
                Ok(v) => {
                    for e in v["events"].as_array().into_iter().flatten() {
                        after = e["seq"].as_i64().unwrap_or(after);
                        match e["type"].as_str() {
                            Some("lease_revoked") => {
                                let (all, secret, lease) = (e["all"] == true, e["secret_id"].as_str(), e["lease_id"].as_str());
                                self.revoke(|l| all || secret == Some(l.secret_id.as_str()) || lease.is_some_and(|id| l.lease_id.starts_with(id)));
                            }
                            Some("access_opened") if e["computer"] == self.config.device_id.as_str() => self.sync_access(),
                            Some("device_removed") if e["device"] == self.config.device_id.as_str() => {
                                self.revoke(|_| true);
                            }
                            Some("secret_deleted") => {
                                let secret = e["secret_id"].as_str();
                                self.revoke(|l| secret == Some(l.secret_id.as_str()));
                            }
                            _ => {}
                        }
                    }
                }
                // The hub refuses this computer: it was removed, its vault was recovered on
                // a new phone or deleted (or the clock is off). Every lease ends here; that
                // only ever reduces access.
                Err(HubError::Refused { status: 401, .. }) => {
                    self.revoke(|_| true);
                    std::thread::sleep(Duration::from_secs(5));
                }
                Err(_) => std::thread::sleep(Duration::from_secs(5)),
            }
        }
    }
}

fn lease_summary(lease: &Lease, live: Option<(u32, u64)>) -> Value {
    let mut v = json!({
        "lease_id": lease.lease_id, "secret": lease.secret_id, "mode": lease.mode, "target": lease.target,
        "session": lease.session_id, "issued_at": lease.issued_at, "expires_at": lease.expires_at, "max_uses": lease.max_uses,
    });
    if lease.ahead {
        v["ahead"] = json!(true);
        v["hosts"] = json!(lease.hosts);
    }
    if let Some((uses, t)) = live {
        v["uses"] = json!(uses);
        v["seconds_left"] = json!(lease.expires_at.saturating_sub(t));
    }
    v
}

/// Enrolls this computer from inside the daemon, so that its key is never in
/// a process of the user's. Pairing answers twice: the code, then the result.
fn enroll(slot: &Slot, stream: &UnixStream, req: &Value) -> Result<Value, Failure> {
    let text = |k: &str| req[k].as_str().unwrap_or_default();
    let reply = if req["op"] == "join" {
        json!({ "fingerprint": enroll::join(text("invite"), text("name"))? })
    } else {
        let pairing = enroll::Pairing::start(text("hub"), text("name"))?;
        let _ = (&*stream).write_all(format!("{}\n", json!({ "ok": true, "code": pairing.code() })).as_bytes());
        // The caller hangs up to cancel.
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
        let phone = pairing.finish(|| !matches!((&*stream).read(&mut [0u8; 1]), Ok(0)))?;
        json!({ "phone_name": phone })
    };
    let daemon = Daemon::start(crate::read_config()?)?;
    let _ = slot.set(daemon);
    Ok(reply)
}

/// The daemon, once this computer is enrolled.
type Slot = Arc<OnceLock<Arc<Daemon>>>;

fn serve(slot: &Slot, stream: UnixStream) {
    let mut line = String::new();
    if BufReader::new(&stream).read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut serving = None;
    let mut answer = |req: &Value| match (slot.get(), req["op"].as_str()) {
        (_, Some("pair" | "join")) if service::is_daemon() => enroll(slot, &stream, req),
        (None, _) => fail(78, "this computer is not enrolled: run `secret-agent pair`"),
        (Some(daemon), Some("acquire")) => daemon.op_acquire(req).map(|(v, s)| {
            serving = s;
            v
        }),
        (Some(daemon), _) => daemon.handle(req),
    };
    let reply = match serde_json::from_str::<Value>(&line) {
        Ok(req) => match answer(&req) {
            Ok(mut v) => {
                v["ok"] = json!(true);
                v
            }
            Err((code, error)) => json!({ "ok": false, "code": code, "error": error }),
        },
        Err(_) => json!({ "ok": false, "code": 64, "error": "bad request" }),
    };
    let _ = (&stream).write_all(format!("{reply}\n").as_bytes());
    if serving.is_some() {
        // The caller keeps this connection open while its command runs. The
        // system closes it if the caller dies, so an agent never outlives it.
        let mut end = [0u8; 1];
        let _ = (&stream).read(&mut end);
    }
}

impl Daemon {
    fn start(config: Config) -> Result<Arc<Self>, Failure> {
        let key = |b: &str| unb64u(b).unwrap_or_default();
        let (Ok(sign), Ok(enc)) = (SignKeyPair::from_private_bytes(&key(&config.sign_priv)), EncKeyPair::from_private_bytes(&key(&config.enc_priv))) else {
            return fail(78, "device.json is damaged");
        };
        let daemon = Arc::new(Self {
            hub: Hub::new(&config.hub, &config.device_id, sign),
            enc,
            phone_sign: SignPublicKey(config.phone_sign_pub.clone()),
            phone_enc: EncPublicKey(config.phone_enc_pub.clone()),
            leases: Mutex::new(Vec::new()),
            waiting: Mutex::new(Vec::new()),
            sent: Mutex::new(HashMap::new()),
            agents: Mutex::new(Vec::new()),
            revocations: AtomicU64::new(0),
            closed: Mutex::new(HashSet::new()),
            config,
        });
        eprintln!("secret-agent: daemon for {} is running", daemon.config.name);
        let follower = daemon.clone();
        std::thread::spawn(move || follower.follow_events());
        let sweeper = daemon.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            sweeper.sweep();
        });
        Ok(daemon)
    }
}

/// Only the daemon with an account of its own runs before this computer is enrolled.
pub fn run() -> ! {
    let slot: Slot = Arc::new(OnceLock::new());
    let socket = crate::socket_path();
    if UnixStream::connect(&socket).is_ok() {
        crate::die(73, "a daemon is already running");
    }
    if !service::is_daemon() || crate::home().join("device.json").exists() {
        let daemon = crate::read_config().and_then(Daemon::start).unwrap_or_else(|(code, e)| crate::die(code, e));
        let _ = slot.set(daemon);
    }
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap_or_else(|e| crate::die(74, format!("cannot listen on {}: {e}", socket.display())));
    let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(service::socket_mode()));
    for stream in listener.incoming().flatten().filter(service::answers) {
        let slot = slot.clone();
        std::thread::spawn(move || serve(&slot, stream));
    }
    std::process::exit(0)
}
