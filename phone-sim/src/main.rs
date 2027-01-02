//! secret-agent-phone: the phone's role, in a terminal.
//!
//! It speaks the same protocol a phone app does, so it is the reference
//! client and what the tests drive. Its keys are in a file, not in a phone's
//! Secure Enclave: use it to try the system and to develop against, and use a
//! phone app for secrets that matter.

use std::{
    collections::HashSet,
    fs,
    io::{self, BufRead, Read, Write},
    path::PathBuf,
    process::exit,
};

use secret_agent_client::{delivery::Profile, now, Hub, HubError};
use secret_agent_core::{
    encoding::{b64u, canonical_json, random_id, unb64u},
    item,
    keys::{fingerprint, EncKeyPair, EncPublicKey, SignKeyPair, SignPublicKey},
    lease::{Delivery, Lease, Mode},
    recovery::RecoveryCode,
    seal::{hpke_open, Sealed},
    vault::{UserMasterKey, VaultKey},
};
use serde_json::{json, Value};
use sha2::Digest;

const USAGE: &str = "secret-agent-phone: the phone's role, in a terminal

  init --hub URL [--name NAME]     create a vault; prints the recovery code and the invite
       [--pq-delivery]             experimental delivery for local tests (requires pq-delivery build)
  invite                           print the invite a computer joins with
  watch                            show requests as they arrive and decide them here
  pending                          list what is waiting for a decision
  approve ID [--secs N | --once]   approve a request (default: once)
  deny ID
  open NAME... [--secs N] [--computer ID]
                                   allow keys ahead of any request (default: 900 s, at
                                   most 8 h, on the only computer); end it with revoke
  approve-device ID                after comparing the fingerprint with the computer's
  remove-device ID
  devices
  add NAME [policy]                store a secret; the value is read from stdin
  store DEPOSIT_ID [policy]        store a secret a computer sent
  ls
  rm NAME
  revoke --all | --secret NAME | LEASE_ID
  log [--follow]
  delete-vault --yes               erase the vault on the hub, then this phone's keys

  An SSH key or a file: --type ssh [--host H --port N --username U], --type file --filename F
  (an OpenSSH private key without a passphrase; up to 64 KiB)
  policy: --modes http,run,ssh,fill  --hosts api.example.com,… (none: any host)  --header 'Authorization: Bearer {}'
          --max-secs 3600";

fn die(code: i32, message: impl AsRef<str>) -> ! {
    eprintln!("secret-agent-phone: {}", message.as_ref());
    exit(code)
}

fn hub_err(e: HubError) -> ! {
    die(69, e.to_string())
}

struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        match self.0.iter().position(|a| a == name) {
            Some(i) => {
                self.0.remove(i);
                true
            }
            None => false,
        }
    }
    fn option(&mut self, name: &str) -> Option<String> {
        let i = self.0.iter().position(|a| a == name)?;
        if i + 1 >= self.0.len() {
            die(64, format!("{name} needs a value"));
        }
        self.0.remove(i);
        Some(self.0.remove(i))
    }
    fn positional(&mut self, what: &str) -> String {
        if self.0.is_empty() {
            die(64, format!("{what} is missing\n\n{USAGE}"));
        }
        self.0.remove(0)
    }
}

// --------------------------------------------------------------------- state

struct Phone {
    profile: Profile,
    path: PathBuf,
    state: Value,
    hub: Hub,
    enc: EncKeyPair,
}

fn home() -> PathBuf {
    match std::env::var_os("SECRET_AGENT_PHONE_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".secret-agent-phone"),
    }
}

fn save(path: &PathBuf, state: &Value) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    fs::create_dir_all(path.parent().unwrap()).ok();
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).ok();
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).unwrap_or_else(|e| die(74, format!("cannot write {}: {e}", tmp.display())));
    f.write_all(serde_json::to_string_pretty(state).unwrap().as_bytes()).unwrap();
    fs::rename(&tmp, path).unwrap();
}

impl Phone {
    fn load() -> Self {
        let path = home().join("phone.json");
        let text = fs::read_to_string(&path).unwrap_or_else(|_| die(78, "no vault here yet: run `secret-agent-phone init --hub URL`"));
        let state: Value = serde_json::from_str(&text).unwrap_or_else(|_| die(78, "phone.json is damaged"));
        let key = |name: &str| unb64u(state[name].as_str().unwrap_or_default()).unwrap_or_default();
        let sign = SignKeyPair::from_private_bytes(&key("sign_priv")).unwrap_or_else(|_| die(78, "phone.json is damaged"));
        let enc = EncKeyPair::from_private_bytes(&key("enc_priv")).unwrap_or_else(|_| die(78, "phone.json is damaged"));
        let profile = Profile::load(&state).unwrap_or_else(|e| die(78, e.to_string()));
        let hub = Hub::new(state["hub"].as_str().unwrap_or_default(), state["device_id"].as_str().unwrap_or_default(), sign);
        Self { profile, path, state, hub, enc }
    }

    fn vault_id(&self) -> &str {
        self.state["vault_id"].as_str().unwrap_or_default()
    }

    fn remote(&self) -> Value {
        self.hub.get("/v1/state").unwrap_or_else(|e| hub_err(e))
    }

    /// Opens the key hierarchy. On a phone this is the Face ID moment.
    fn vault_key(&self, remote: &Value) -> VaultKey {
        let wrap: Sealed = serde_json::from_value(remote["vault"]["umk_wraps"][self.state["device_id"].as_str().unwrap_or_default()].clone())
            .unwrap_or_else(|_| die(70, "the hub has no key wrap for this phone"));
        let umk = UserMasterKey::unwrap_with_phone(&self.enc, &wrap).unwrap_or_else(|_| die(70, "this phone's key does not open the vault"));
        let ck_wrap = serde_json::from_value(remote["vault"]["ck_wrap"].clone()).unwrap_or_else(|_| die(70, "the vault key is missing"));
        VaultKey::unwrap_as_owner(&umk, self.vault_id(), &ck_wrap).unwrap_or_else(|_| die(70, "the vault key does not open"))
    }

    fn invite(&self) -> String {
        let invite = json!({
            "hub": self.state["hub"],
            "vault_id": self.state["hub_vault_id"],
            "phone_sign_pub": self.hub.key().public(),
            "phone_enc_pub": self.enc.public(),
        });
        format!("{}.{}", self.profile.prefix(), b64u(invite.to_string().as_bytes()))
    }
}

// -------------------------------------------------------------------- policy

fn list_of(value: Option<String>) -> Vec<String> {
    value.map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
}

/// The secret's metadata: bound into its ciphertext, so the hub cannot loosen it.
fn meta_from(name: &str, args: &mut Args, suggested: &Value, value: &[u8]) -> String {
    if let Some(kind) = args.option("--type").or_else(|| suggested["type"].as_str().map(String::from)) {
        // The type decides the use, and the fields are checked against the value here.
        let mode = item::mode_of(&kind).unwrap_or_else(|e| die(64, e.to_string()));
        let mut given = json!({});
        for field in ["host", "port", "username", "filename", "url"] {
            given[field] = json!(args.option(&format!("--{field}")).or_else(|| suggested["fields"][field].as_str().map(String::from)).unwrap_or_default());
        }
        let fields = item::fields(&kind, &given, value).unwrap_or_else(|e| die(65, e.to_string()));
        let max_secs: u64 = args.option("--max-secs").map(|v| v.parse().unwrap_or_else(|_| die(64, "--max-secs needs a number"))).unwrap_or(3600);
        return canonical_json(&json!({ "name": name, "type": kind, "fields": fields, "modes": [mode], "hosts": [], "header": "Authorization: Bearer {}", "max_lease_secs": max_secs })).unwrap();
    }
    let suggested_list = |key: &str| suggested[key].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default();
    let mut modes = list_of(args.option("--modes"));
    if modes.is_empty() {
        modes = suggested_list("modes");
    }
    let mut hosts = list_of(args.option("--hosts"));
    if hosts.is_empty() {
        hosts = suggested_list("hosts");
    }
    if modes.is_empty() {
        // The default keeps the value away from the agent: the daemon sends it, the agent never holds it.
        modes = vec!["http".to_string()];
    }
    for m in &modes {
        if !["http", "run", "ssh", "fill"].contains(&m.as_str()) {
            die(64, format!("unknown mode {m}"));
        }
    }
    let header = args.option("--header").or_else(|| suggested["header"].as_str().map(String::from)).unwrap_or_else(|| "Authorization: Bearer {}".to_string());
    if !header.contains("{}") || !header.contains(':') {
        die(64, "--header looks like 'Authorization: Bearer {}'");
    }
    let max_secs: u64 = args.option("--max-secs").map(|v| v.parse().unwrap_or_else(|_| die(64, "--max-secs needs a number"))).unwrap_or(3600);
    canonical_json(&json!({ "name": name, "modes": modes, "hosts": hosts, "header": header, "max_lease_secs": max_secs })).unwrap()
}

fn check_name(name: &str) {
    let ok = !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !ok {
        die(64, "a name is 1 to 64 letters, digits, dots, dashes or underscores");
    }
}

fn store_secret(phone: &Phone, name: &str, meta: &str, value: &[u8]) {
    let ck = phone.vault_key(&phone.remote());
    let boxed = ck.seal_secret(meta, value);
    phone.hub.post("/v1/secrets", &json!({ "id": name, "meta": meta, "box": boxed })).unwrap_or_else(|e| hub_err(e));
}

// ------------------------------------------------------------------ approval

fn find<'a>(items: &'a Value, id: &str) -> Option<&'a Value> {
    items.as_array()?.iter().find(|i| i["id"].as_str().is_some_and(|v| v == id || v.starts_with(id)))
}

fn device_name(phone: &Phone, id: &str) -> String {
    phone.state["computers"][id]["name"].as_str().unwrap_or("an unknown computer").to_string()
}

fn describe(phone: &Phone, request: &Value) -> String {
    let what = match request["mode"].as_str().unwrap_or_default() {
        "http" => format!("HTTP request to {}", request["target"].as_str().unwrap_or("?")),
        "ssh" => format!("sign in over SSH, for: {}", request["target"].as_str().unwrap_or("?")),
        "otp" => format!("get a one-time password, for: {}", request["target"].as_str().unwrap_or("?")),
        "fill" => format!("fill a password on {}", request["target"].as_str().unwrap_or("?")),
        _ => format!("run: {}", request["target"].as_str().unwrap_or("?")),
    };
    format!(
        "  secret    {}\n  use       {}\n  computer  {}\n  session   {}\n  asks for  {}\n  the agent says: \"{}\"",
        request["secret_id"].as_str().unwrap_or("?"),
        what,
        device_name(phone, request["computer"].as_str().unwrap_or_default()),
        request["session"].as_str().unwrap_or("?"),
        if request["once"] == true { "one use".to_string() } else { format!("{} s", request["secs"].as_u64().unwrap_or(0)) },
        request["reason"].as_str().unwrap_or("").chars().filter(|c| !c.is_control()).take(200).collect::<String>(),
    )
}

/// Builds the delivery for an approval, or says why the policy forbids it.
fn grant(phone: &Phone, remote: &Value, request: &Value, secs: Option<u64>) -> Result<Value, String> {
    let secret_id = request["secret_id"].as_str().unwrap_or_default();
    let secret = remote["secrets"].as_array().and_then(|s| s.iter().find(|s| s["id"] == secret_id)).ok_or("the secret no longer exists")?;
    let meta_json = secret["meta"].as_str().unwrap_or_default();
    let meta: Value = serde_json::from_str(meta_json).map_err(|_| "the secret's policy is unreadable")?;

    let mode_name = request["mode"].as_str().unwrap_or_default();
    let mode: Mode = serde_json::from_value(json!(mode_name)).map_err(|_| "unknown mode")?;
    if !meta["modes"].as_array().is_some_and(|m| m.iter().any(|m| m == mode_name)) {
        return Err(format!("this secret's policy does not allow {mode_name}"));
    }
    let target = request["target"].as_str().unwrap_or_default();
    // An empty host list is a key with no destination limit.
    if !matches!(mode, Mode::Run | Mode::Ssh | Mode::Otp) && meta["hosts"].as_array().is_some_and(|h| !h.is_empty() && !h.iter().any(|h| h == target)) {
        return Err(format!("this secret's policy does not allow {target}"));
    }
    // The computer's key is the one pinned when it was approved here, not
    // whatever the hub says now.
    let computer = request["computer"].as_str().unwrap_or_default();
    let pinned = &phone.state["computers"][computer];
    let device: EncPublicKey = serde_json::from_value(pinned["enc_pub"].clone()).map_err(|_| "this computer was not approved on this phone")?;
    let recipient = phone.profile.verify(pinned, request, now()).map_err(|e| e.to_string())?;

    let max = meta["max_lease_secs"].as_u64().unwrap_or(900);
    let once = secs.is_none();
    let secs = secs.unwrap_or(300).min(max).max(1);
    let issued_at = now();
    let lease = Lease {
        lease_id: random_id(),
        vault_id: phone.vault_id().to_string(),
        secret_id: secret_id.to_string(),
        computer_id: computer.to_string(),
        session_id: request["session"].as_str().unwrap_or_default().to_string(),
        mode,
        target: target.to_string(),
        issued_at,
        expires_at: issued_at + secs,
        max_uses: once.then_some(1),
        header: (mode == Mode::Http).then(|| meta["header"].as_str().unwrap_or("Authorization: Bearer {}").to_string()),
        item: meta["type"].is_string().then(|| json!({ "type": meta["type"], "fields": meta["fields"] })),
        ahead: false,
        hosts: None,
    };
    let ck = phone.vault_key(remote);
    let boxed = serde_json::from_value(secret["box"].clone()).map_err(|_| "the stored secret is unreadable")?;
    let value = ck.open_secret(meta_json, &boxed).map_err(|_| "the stored secret does not open: its policy was changed outside this phone")?;
    recipient.grant(phone.hub.key(), &device, lease, &value).map_err(|e| e.to_string())
}

/// The longest that access opened ahead lasts.
const MAX_AHEAD_SECS: u64 = 8 * 3600;

/// Opens one key to one computer before any request: a lease for each way its
/// policy allows, for every agent session there. Returns when it ends.
fn open_ahead(phone: &Phone, remote: &Value, ck: &VaultKey, name: &str, computer: &str, secs: u64) -> Result<u64, String> {
    let secret = remote["secrets"].as_array().and_then(|s| s.iter().find(|s| s["id"] == name)).ok_or_else(|| format!("no secret named {name}"))?;
    let meta_json = secret["meta"].as_str().unwrap_or_default();
    let boxed = serde_json::from_value(secret["box"].clone()).map_err(|_| "the stored secret is unreadable")?;
    // Opening it also proves the policy used below.
    let value = ck.open_secret(meta_json, &boxed).map_err(|_| "the stored secret does not open: its policy was changed outside this phone")?;
    let meta: Value = serde_json::from_str(meta_json).map_err(|_| "the secret's policy is unreadable")?;
    let device: EncPublicKey = serde_json::from_value(phone.state["computers"][computer]["enc_pub"].clone()).map_err(|_| "this computer was not approved on this phone")?;
    let issued_at = now();
    let expires_at = issued_at + secs.clamp(1, MAX_AHEAD_SECS);
    for mode in meta["modes"].as_array().into_iter().flatten() {
        let mode: Mode = serde_json::from_value(mode.clone()).map_err(|_| "unknown mode")?;
        let http = mode == Mode::Http;
        let lease = Lease {
            lease_id: random_id(),
            vault_id: phone.vault_id().to_string(),
            secret_id: name.to_string(),
            computer_id: computer.to_string(),
            session_id: String::new(),
            mode,
            target: String::new(),
            issued_at,
            expires_at,
            max_uses: None,
            header: http.then(|| meta["header"].as_str().unwrap_or("Authorization: Bearer {}").to_string()),
            item: meta["type"].is_string().then(|| json!({ "type": meta["type"], "fields": meta["fields"] })),
            ahead: true,
            hosts: http.then(|| meta["hosts"].as_array().into_iter().flatten().filter_map(|h| h.as_str().map(String::from)).collect()),
        };
        let delivery = Delivery::grant(phone.hub.key(), &device, lease, &value).map_err(|e| e.to_string())?;
        phone.hub.post("/v1/access", &json!({ "delivery": delivery })).map_err(|e| e.to_string())?;
    }
    Ok(expires_at)
}

fn decide(phone: &Phone, remote: &Value, request: &Value, approve: Option<Option<u64>>) -> Result<String, String> {
    let id = request["id"].as_str().unwrap_or_default();
    let body = match approve {
        None => json!({ "approve": false }),
        Some(secs) => match grant(phone, remote, request, secs) {
            Ok(delivery) => json!({ "approve": true, "delivery": delivery }),
            Err(why) => {
                // Policy forbids it: answer the computer now instead of leaving it waiting.
                let _ = phone.hub.post(&format!("/v1/requests/{id}/decide"), &json!({ "approve": false, "note": why }));
                return Err(why);
            }
        },
    };
    phone.hub.post(&format!("/v1/requests/{id}/decide"), &body).map_err(|e| e.to_string())?;
    Ok(match approve {
        None => "denied".to_string(),
        Some(None) => "approved for one use".to_string(),
        Some(Some(_)) => format!("approved until {}", body["delivery"]["lease"]["expires_at"].as_u64().map(clock).unwrap_or_default()),
    })
}

fn clock(t: u64) -> String {
    let s = t % 86400;
    format!("{:02}:{:02}:{:02} UTC", s / 3600, s % 3600 / 60, s % 60)
}

fn approve_device(phone: &mut Phone, remote: &Value, id: &str) -> String {
    let device = find(&remote["devices"], id).unwrap_or_else(|| die(66, "no such device")).clone();
    let id = device["id"].as_str().unwrap_or_default().to_string();
    phone.hub.post(&format!("/v1/devices/{id}/approve"), &json!({})).unwrap_or_else(|e| hub_err(e));
    phone.state["computers"][&id] = json!({ "name": device["name"], "enc_pub": device["enc_pub"], "sign_pub": device["sign_pub"] });
    save(&phone.path, &phone.state);
    device["name"].as_str().unwrap_or("computer").to_string()
}

fn device_fingerprint(device: &Value) -> String {
    fingerprint(&SignPublicKey(device["sign_pub"].as_str().unwrap_or_default().to_string()), &EncPublicKey(device["enc_pub"].as_str().unwrap_or_default().to_string()))
}

fn open_deposit(phone: &Phone, deposit: &Value) -> Vec<u8> {
    let sealed: Sealed = serde_json::from_value(deposit["sealed"].clone()).unwrap_or_else(|_| die(65, "the deposit is unreadable"));
    let info = format!("secret-agent/deposit/v1\n{}", deposit["name"].as_str().unwrap_or_default());
    hpke_open(&phone.enc, info.as_bytes(), b"", &sealed).unwrap_or_else(|_| die(65, "the deposit was not sealed for this phone")).to_vec()
}

fn value_hint(value: &[u8]) -> String {
    let text = String::from_utf8_lossy(value);
    let tail: String = text.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{} characters, ends in {}", text.chars().count(), if text.chars().count() > 8 { tail } else { "····".into() })
}

fn deposit_hint(deposit: &Value, value: &[u8]) -> String {
    match deposit["suggested"]["type"].as_str() {
        Some(kind) => item::hint(kind, value).unwrap_or_else(|e| e.to_string()),
        None => value_hint(value),
    }
}

fn ask(prompt: &str) -> String {
    print!("{prompt}");
    io::stdout().flush().ok();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).unwrap_or(0) == 0 {
        exit(0);
    }
    line.trim().to_string()
}

fn print_event(e: &Value) {
    let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
    let text = match s("type").as_str() {
        "request_created" => format!("request   {} · {} {} · {}", s("secret_id"), s("mode"), s("target"), s("session")),
        "request_approved" => format!("approved  {} · lease {}", s("secret_id"), &s("lease_id").chars().take(8).collect::<String>()),
        "access_opened" => format!("opened    {} · {} · lease {}", s("secret_id"), s("mode"), &s("lease_id").chars().take(8).collect::<String>()),
        "request_denied" => format!("denied    {}", s("secret_id")),
        "request_cancelled" => format!("cancelled {}", s("secret_id")),
        "lease_used" => format!("used      {} · {}", s("secret_id"), s("detail")),
        "lease_ended" => format!("ended     {} · {}", s("secret_id"), s("detail")),
        "lease_revoked" => format!("revoked   {}", if e["all"] == true { "every lease".into() } else { format!("{}{}", s("secret_id"), s("lease_id")) }),
        "secret_saved" => format!("saved     {}", s("secret_id")),
        "secret_deleted" => format!("deleted   {}", s("secret_id")),
        "deposit_created" => format!("deposit   {} sent from a computer", s("name")),
        "device_pending" => format!("device    {} wants to join", s("name")),
        "device_approved" => format!("device    {} approved", s("name")),
        "device_removed" => format!("device    {} removed", s("name")),
        other => other.to_string(),
    };
    println!("{}  {}", clock(e["at"].as_u64().unwrap_or(0)), text);
}

// ---------------------------------------------------------------------- main

fn main() {
    let mut args = Args(std::env::args().skip(1).collect());
    let command = if args.0.is_empty() { "help".to_string() } else { args.0.remove(0) };

    match command.as_str() {
        "init" => {
            let hub_url = args.option("--hub").unwrap_or_else(|| die(64, "init needs --hub URL"));
            let prefix = if args.flag("--pq-delivery") { "sa-pq1" } else { "sa1" };
            let profile = Profile::parse(prefix, &hub_url).unwrap_or_else(|e| die(64, e.to_string()));
            let name = args.option("--name").unwrap_or_else(|| "phone".into());
            let path = home().join("phone.json");
            if path.exists() {
                die(73, format!("{} already holds a vault", path.display()));
            }
            let (sign, enc) = (SignKeyPair::generate(), EncKeyPair::generate());
            let (umk, ck, code) = (UserMasterKey::generate(), VaultKey::generate(), RecoveryCode::generate());
            let hub = Hub::new(&hub_url, "self", SignKeyPair::from_private_bytes(&sign.to_private_bytes()).unwrap());
            // The vault id is not known until the hub answers, so the vault key
            // is wrapped under an id chosen here.
            let vault_label = random_id();
            let made = hub
                .post(
                    "/v1/vaults",
                    &json!({
                        "name": name, "sign_pub": sign.public(), "enc_pub": enc.public(),
                        "umk_wrap": umk.wrap_for_phone(&enc.public()).unwrap(),
                        "ck_wrap": ck.wrap_for_owner(&umk, &vault_label),
                        "recovery_wrap": umk.wrap_for_recovery(&code),
                        "label": vault_label,
                        "recovery_verifier": b64u(&sha2::Sha256::digest(&*code.auth_token())),
                    }),
                )
                .unwrap_or_else(|e| hub_err(e));
            let mut state = json!({
                "hub": hub_url, "name": name, "vault_id": vault_label, "hub_vault_id": made["vault_id"], "device_id": made["device_id"],
                "sign_priv": b64u(&sign.to_private_bytes()), "enc_priv": b64u(&enc.to_private_bytes()), "computers": {},
            });
            profile.store(&mut state);
            save(&path, &state);
            let phone = Phone::load();
            println!("Vault created.\n\nRecovery code (write it down; it is not shown again):\n\n  {}\n", code.to_text());
            println!("Invite for a computer:\n\n  secret-agent join {}\n", phone.invite());
        }
        "invite" => println!("{}", Phone::load().invite()),
        "pending" => {
            let phone = Phone::load();
            let remote = phone.remote();
            let mut any = false;
            for d in remote["devices"].as_array().into_iter().flatten().filter(|d| d["status"] == "pending") {
                any = true;
                println!("device   {}  {} wants to join · fingerprint {}", d["id"].as_str().unwrap_or(""), d["name"].as_str().unwrap_or(""), device_fingerprint(d));
            }
            for d in remote["deposits"].as_array().into_iter().flatten() {
                any = true;
                println!("deposit  {}  {} · {}", d["id"].as_str().unwrap_or(""), d["name"].as_str().unwrap_or(""), deposit_hint(d, &open_deposit(&phone, d)));
            }
            for r in remote["requests"].as_array().into_iter().flatten() {
                any = true;
                println!("request  {}\n{}", r["id"].as_str().unwrap_or(""), describe(&phone, r));
            }
            if !any {
                println!("Nothing is waiting.");
            }
        }
        "approve" | "deny" => {
            let phone = Phone::load();
            let id = args.positional("the request id");
            let once = args.flag("--once");
            let secs = args.option("--secs").map(|v| v.parse::<u64>().unwrap_or_else(|_| die(64, "--secs needs a number")));
            let remote = phone.remote();
            let request = find(&remote["requests"], &id).unwrap_or_else(|| die(66, "no such pending request"));
            let choice = if command == "deny" { None } else { Some(if once { None } else { secs }) };
            match decide(&phone, &remote, request, choice) {
                Ok(text) => println!("{} {text}", request["secret_id"].as_str().unwrap_or("")),
                Err(e) => die(77, e),
            }
        }
        "open" => {
            let phone = Phone::load();
            let secs = args.option("--secs").map(|v| v.parse::<u64>().unwrap_or_else(|_| die(64, "--secs needs a number"))).unwrap_or(900);
            let paired: Vec<String> = phone.state["computers"].as_object().map(|c| c.keys().cloned().collect()).unwrap_or_default();
            let computer = match (args.option("--computer"), paired.as_slice()) {
                (Some(id), _) => id,
                (None, [only]) => only.clone(),
                _ => die(64, "say which computer with --computer ID"),
            };
            if phone.profile.prefix() != "sa1" {
                die(64, "the delivery experiment answers requests only");
            }
            if args.0.is_empty() {
                die(64, "open needs the name of a key");
            }
            let remote = phone.remote();
            let ck = phone.vault_key(&remote);
            for name in &args.0 {
                let until = open_ahead(&phone, &remote, &ck, name, &computer, secs).unwrap_or_else(|e| die(77, e));
                println!("{name} is open to {} until {}.", device_name(&phone, &computer), clock(until));
            }
        }
        "approve-device" => {
            let mut phone = Phone::load();
            let id = args.positional("the device id");
            let remote = phone.remote();
            println!("{} can now ask for secrets.", approve_device(&mut phone, &remote, &id));
        }
        "remove-device" => {
            let mut phone = Phone::load();
            let id = args.positional("the device id");
            let remote = phone.remote();
            let device = find(&remote["devices"], &id).unwrap_or_else(|| die(66, "no such device")).clone();
            let id = device["id"].as_str().unwrap_or_default();
            phone.hub.post(&format!("/v1/devices/{id}/remove"), &json!({})).unwrap_or_else(|e| hub_err(e));
            if let Some(map) = phone.state["computers"].as_object_mut() {
                map.remove(id);
            }
            save(&phone.path, &phone.state);
            phone.hub.post("/v1/revoke", &json!({ "all": true })).ok();
            println!("Removed {}. Its leases are revoked.", device["name"].as_str().unwrap_or("the device"));
        }
        "devices" => {
            let phone = Phone::load();
            for d in phone.remote()["devices"].as_array().into_iter().flatten() {
                let pinned = d["kind"] == "phone" || phone.state["computers"][d["id"].as_str().unwrap_or_default()]["enc_pub"] == d["enc_pub"];
                println!(
                    "{}  {:<9} {:<8} {}  {}{}",
                    d["id"].as_str().unwrap_or(""),
                    d["kind"].as_str().unwrap_or(""),
                    d["status"].as_str().unwrap_or(""),
                    device_fingerprint(d),
                    d["name"].as_str().unwrap_or(""),
                    if d["status"] == "active" && !pinned { "  (KEY CHANGED: not the key approved here)" } else { "" }
                );
            }
        }
        "add" => {
            let phone = Phone::load();
            let name = args.positional("the secret's name");
            check_name(&name);
            let typed = args.0.iter().any(|a| a == "--type");
            let mut value = Vec::new();
            io::stdin().read_to_end(&mut value).ok();
            while !typed && value.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                value.pop();
            }
            if value.is_empty() {
                die(65, "the value on stdin is empty");
            }
            let meta = meta_from(&name, &mut args, &Value::Null, &value);
            store_secret(&phone, &name, &meta, &value);
            println!("Stored {name}.");
        }
        "store" => {
            let phone = Phone::load();
            let id = args.positional("the deposit id");
            let remote = phone.remote();
            let deposit = find(&remote["deposits"], &id).unwrap_or_else(|| die(66, "no such deposit")).clone();
            let name = deposit["name"].as_str().unwrap_or_default().to_string();
            check_name(&name);
            let value = open_deposit(&phone, &deposit);
            let meta = meta_from(&name, &mut args, &deposit["suggested"], &value);
            store_secret(&phone, &name, &meta, &value);
            phone.hub.post(&format!("/v1/deposits/{}/done", deposit["id"].as_str().unwrap_or_default()), &json!({})).ok();
            println!("Stored {name} ({}).", deposit_hint(&deposit, &value));
        }
        "ls" => {
            let phone = Phone::load();
            for s in phone.remote()["secrets"].as_array().into_iter().flatten() {
                let meta: Value = serde_json::from_str(s["meta"].as_str().unwrap_or("{}")).unwrap_or_default();
                let join = |k: &str| meta[k].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                println!("{:<28} modes={:<12} max {}s  {}", s["id"].as_str().unwrap_or(""), join("modes"), meta["max_lease_secs"], join("hosts"));
            }
        }
        "rm" => {
            let phone = Phone::load();
            let name = args.positional("the secret's name");
            phone.hub.post(&format!("/v1/secrets/{name}/delete"), &json!({})).unwrap_or_else(|e| hub_err(e));
            phone.hub.post("/v1/revoke", &json!({ "secret_id": name })).ok();
            println!("Deleted {name}.");
        }
        "delete-vault" => {
            let phone = Phone::load();
            if !args.flag("--yes") {
                die(64, "delete-vault erases every key, computer and record of this vault, on the hub and here; the recovery code stops working. Run it again with --yes");
            }
            phone.hub.post("/v1/vault/delete", &json!({ "vault_id": phone.state["hub_vault_id"] })).unwrap_or_else(|e| hub_err(e));
            fs::remove_file(&phone.path).unwrap_or_else(|e| die(74, format!("the hub deleted the vault, but {} stays: {e}", phone.path.display())));
            println!("Deleted the vault. Every computer has lost access, and the recovery code no longer works.");
        }
        "revoke" => {
            let phone = Phone::load();
            let body = if args.flag("--all") {
                json!({ "all": true })
            } else if let Some(name) = args.option("--secret") {
                json!({ "secret_id": name })
            } else {
                json!({ "lease_id": args.positional("--all, --secret NAME or a lease id") })
            };
            phone.hub.post("/v1/revoke", &body).unwrap_or_else(|e| hub_err(e));
            println!("Revoked.");
        }
        "log" => {
            let phone = Phone::load();
            let follow = args.flag("--follow");
            let mut after = 0;
            loop {
                let path = format!("/v1/events?after={after}&wait={}", if follow { 25 } else { 0 });
                let got = phone.hub.get(&path).unwrap_or_else(|e| hub_err(e));
                let events = got["events"].as_array().cloned().unwrap_or_default();
                for e in &events {
                    print_event(e);
                    after = e["seq"].as_i64().unwrap_or(after);
                }
                if !follow && events.len() < 500 {
                    break;
                }
            }
        }
        "watch" => {
            let mut phone = Phone::load();
            let mut seen: HashSet<String> = HashSet::new();
            let mut after = phone.hub.get("/v1/events?after=0").ok().and_then(|g| g["events"].as_array().and_then(|e| e.last().and_then(|e| e["seq"].as_i64()))).unwrap_or(0);
            println!("Watching for requests. Ctrl-C to stop.");
            loop {
                let remote = phone.remote();
                for d in remote["devices"].as_array().cloned().unwrap_or_default().iter().filter(|d| d["status"] == "pending") {
                    let id = d["id"].as_str().unwrap_or_default().to_string();
                    if seen.insert(id.clone()) {
                        println!("\n{} wants to join this vault.\n  fingerprint  {}\n  Compare it with the one the computer shows.", d["name"].as_str().unwrap_or("A computer"), device_fingerprint(d));
                        if ask("Allow this computer? [y/N] ").eq_ignore_ascii_case("y") {
                            println!("{} can now ask for secrets.", approve_device(&mut phone, &remote, &id));
                        } else {
                            phone.hub.post(&format!("/v1/devices/{id}/remove"), &json!({})).ok();
                            println!("Refused.");
                        }
                    }
                }
                for d in remote["deposits"].as_array().cloned().unwrap_or_default() {
                    let id = d["id"].as_str().unwrap_or_default().to_string();
                    if seen.insert(id.clone()) {
                        let value = open_deposit(&phone, &d);
                        let name = d["name"].as_str().unwrap_or_default().to_string();
                        println!("\n{} sent a new key: {name}\n  value     {}\n  suggested {}", device_name(&phone, d["computer"].as_str().unwrap_or_default()), deposit_hint(&d, &value), d["suggested"]);
                        if ask("Store it with the suggested policy? [y/N] ").eq_ignore_ascii_case("y") {
                            check_name(&name);
                            let meta = meta_from(&name, &mut Args(vec![]), &d["suggested"], &value);
                            store_secret(&phone, &name, &meta, &value);
                            println!("Stored {name}.");
                        } else {
                            println!("Not stored.");
                        }
                        phone.hub.post(&format!("/v1/deposits/{id}/done"), &json!({})).ok();
                    }
                }
                for r in remote["requests"].as_array().cloned().unwrap_or_default() {
                    let id = r["id"].as_str().unwrap_or_default().to_string();
                    if seen.insert(id) {
                        println!("\nApprove access?\n{}", describe(&phone, &r));
                        let answer = ask("[o]nce, a number of minutes, or [d]eny: ").to_ascii_lowercase();
                        let choice = if answer == "o" || answer == "once" {
                            Some(None)
                        } else if let Ok(minutes) = answer.parse::<u64>() {
                            Some(Some(minutes * 60))
                        } else {
                            None
                        };
                        // Decide against the state as it is now: the request may have been cancelled.
                        match decide(&phone, &phone.remote(), &r, choice) {
                            Ok(text) => println!("{text}"),
                            Err(e) => println!("Not approved: {e}"),
                        }
                    }
                }
                let got = phone.hub.get(&format!("/v1/events?after={after}&wait=25")).unwrap_or_else(|e| hub_err(e));
                for e in got["events"].as_array().into_iter().flatten() {
                    after = e["seq"].as_i64().unwrap_or(after);
                    if matches!(e["type"].as_str(), Some("lease_used" | "lease_ended" | "request_cancelled")) {
                        print_event(e);
                    }
                }
            }
        }
        _ => {
            println!("{USAGE}");
            if command != "help" && command != "--help" {
                exit(64);
            }
        }
    }
}
