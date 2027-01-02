//! secret-agent: the computer side.

mod daemon;
mod enroll;
mod handoff;
mod import;
mod mcp;
mod service;
mod ssh;

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{fs::OpenOptionsExt, fs::PermissionsExt, net::UnixStream},
    path::PathBuf,
    process::{exit, Command, Stdio},
    time::Duration,
};

use secret_agent_client::delivery::Profile;
use secret_agent_core::{
    encoding::{b64u, unb64u},
    item,
};
use serde_json::{json, Value};

const USAGE: &str = "secret-agent: use secrets that you approve on your phone

  secret-agent join INVITE [--name NAME]   enroll this computer (the invite comes from the phone)
  secret-agent pair [--hub URL] [--name N]  show a code for the phone app to scan (the easy way to enroll)
  secret-agent status                      enrollment and live leases
  secret-agent ls                          names, modes and hosts (never values)
  secret-agent show NAME                   one secret's policy and visible fields (never its value)

  secret-agent http --secret NAME --reason \"why\" [-X POST] [-H 'K: V'] [--data STR | --json STR |
                    --data-file PATH|-] [--minutes N] [-i] [--fail] URL
      The daemon makes the request and adds the credential itself: the value never reaches
      the caller. Only hosts in the secret's policy, if it names any; only over https.

  secret-agent run --need A[,B] --reason \"why\" [--minutes N] [--temp-files] -- command [args...]
      Runs the command with each secret in its environment as $NAME (uppercased, punctuation
      as _). The values are masked in its output.
      A login: $NAME_USERNAME, $NAME_PASSWORD, and $NAME_URL where it has one.
      A one-time password: $NAME_CODE, the code of this moment. What makes the codes stays in
      the daemon.
      An SSH key: ssh, git, scp and rsync sign in with it through SSH_AUTH_SOCK, and the key
      itself stays in the daemon. Also $NAME_IDENTITY (its public key file, for ssh -i),
      $NAME_PUBLIC_KEY, $NAME_HOST, $NAME_PORT and $NAME_USERNAME, where the item has them.
      A file: $NAME_FILE (a path that can be read once and is never on disk) and
      $NAME_FILENAME. --temp-files makes it a private file, deleted when the command ends.

  secret-agent add NAME [--hosts a.example.com] [--modes http,run] [--header 'X-Api-Key: {}']
      Reads a value from stdin, seals it for the phone on this computer and sends it. It is
      stored only when you confirm it on the phone.
  secret-agent add NAME --type login --username U [--url https://example.com]    (the password)
  secret-agent add NAME --type totp [--username U]    (the setup key or the otpauth:// address)
  secret-agent add NAME --type ssh [--host H] [--port N] [--username U] < ~/.ssh/key
  secret-agent add NAME --type file --filename sa.json < sa.json          (up to 64 KiB)

  secret-agent import assentd [NAME...] [--dry-run]
      Moves the secrets of an assentd vault here: one approval there, then you decide on each
      on the phone. --dry-run only says what would move. assentd keeps its copies.

  secret-agent revoke [NAME]               end leases now (all of them, or one secret's)
  secret-agent mcp                         MCP server on stdio, for agents
  secret-agent daemon                      run the daemon in the foreground
  sudo secret-agent service install        run the daemon as an account of its own, so that
                                           programs running as you cannot read its key
  sudo secret-agent service uninstall      remove it, its account and this computer's key

Without --minutes a request asks for a single use. A lease belongs to the agent session that
asked for it and ends with it.

Exit codes: 0 done · 77 denied on the phone · 75 nobody answered · 69 hub unreachable ·
66 no such secret · 22 HTTP error with --fail";

pub fn die(code: i32, message: impl AsRef<str>) -> ! {
    eprintln!("secret-agent: {}", message.as_ref());
    exit(code)
}

pub fn home() -> PathBuf {
    if service::is_daemon() {
        return service::state_dir();
    }
    match std::env::var_os("SECRET_AGENT_HOME") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".secret-agent"),
    }
}

/// The daemon's socket. Unix socket paths are short (104 bytes on macOS), so
/// a long home directory gets a private directory under /tmp instead.
pub fn socket_path() -> PathBuf {
    if service::in_use() {
        return service::socket();
    }
    let direct = home().join("agent.sock");
    if direct.as_os_str().len() < 100 {
        return direct;
    }
    let tag = home().to_string_lossy().bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    let dir = PathBuf::from(format!("/tmp/secret-agent-{}-{tag:016x}", unsafe { libc::getuid() }));
    fs::create_dir_all(&dir).ok();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).ok();
    dir.join("agent.sock")
}

pub struct Config {
    pub profile: Profile,
    pub hub: String,
    pub device_id: String,
    pub name: String,
    pub sign_priv: String,
    pub enc_priv: String,
    pub phone_sign_pub: String,
    pub phone_enc_pub: String,
}

pub fn read_config() -> Result<Config, (i32, String)> {
    let text = fs::read_to_string(home().join("device.json")).map_err(|_| (78, "this computer is not enrolled: run `secret-agent pair`".to_string()))?;
    let v: Value = serde_json::from_str(&text).map_err(|_| (78, "device.json is damaged".to_string()))?;
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    let profile = Profile::load(&v).map_err(|e| (78, e.to_string()))?;
    Ok(Config {
        profile, hub: s("hub"), device_id: s("device_id"), name: s("name"),
        sign_priv: s("sign_priv"), enc_priv: s("enc_priv"),
        phone_sign_pub: s("phone_sign_pub"), phone_enc_pub: s("phone_enc_pub"),
    })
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
    fn secs(&mut self) -> Option<u64> {
        self.option("--minutes").map(|m| (m.parse::<f64>().unwrap_or_else(|_| die(64, "--minutes needs a number")) * 60.0) as u64).filter(|s| *s > 0)
    }
}

/// Names the agent session a request belongs to: the nearest ancestor
/// process that is a known agent, else the invoking shell. The daemon ends a
/// session's leases when that process exits.
pub fn session() -> String {
    if let Ok(s) = std::env::var("SECRET_AGENT_SESSION") {
        return s;
    }
    let mut pid = unsafe { libc::getppid() };
    let first = pid;
    for _ in 0..12 {
        let Ok(out) = Command::new("ps").args(["-o", "ppid=,comm=", "-p", &pid.to_string()]).output() else { break };
        let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let Some((ppid, comm)) = line.split_once(char::is_whitespace) else { break };
        let name = comm.trim().rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        for agent in ["claude", "codex", "cursor", "aider", "gemini", "opencode", "goose"] {
            if name.contains(agent) {
                return format!("{agent}:{pid}");
            }
        }
        match ppid.trim().parse::<i32>() {
            Ok(next) if next > 1 => pid = next,
            _ => break,
        }
    }
    format!("shell:{first}")
}

/// Sends one request to the daemon, starting it if it is not running.
pub fn call_daemon(request: &Value) -> Result<Value, (i32, String)> {
    call_daemon_held(request).map(|(reply, _)| reply)
}

/// The same, and returns the connection: an SSH agent that the reply names
/// runs for as long as it stays open.
fn call_daemon_held(request: &Value) -> Result<(Value, UnixStream), (i32, String)> {
    let stream = connect()?;
    (&stream).write_all(format!("{request}\n").as_bytes()).map_err(|e| (69, e.to_string()))?;
    let reply = read_reply(&mut BufReader::new(&stream))?;
    Ok((reply, stream))
}

fn read_reply(from: &mut impl BufRead) -> Result<Value, (i32, String)> {
    let mut line = String::new();
    from.read_line(&mut line).map_err(|e| (69, e.to_string()))?;
    let reply: Value = serde_json::from_str(&line).map_err(|_| (69, "the daemon stopped answering".to_string()))?;
    if reply["ok"] == true {
        Ok(reply)
    } else {
        Err((reply["code"].as_i64().unwrap_or(70) as i32, reply["error"].as_str().unwrap_or("failed").to_string()))
    }
}

fn connect() -> Result<UnixStream, (i32, String)> {
    let socket = socket_path();
    if let Ok(stream) = UnixStream::connect(&socket) {
        return Ok(stream);
    }
    // The system starts the daemon that has its own account; nothing else may stand in for it.
    let separate = service::in_use();
    if !separate {
        read_config()?;
        let log = fs::OpenOptions::new().create(true).append(true).mode(0o600).open(home().join("daemon.log")).map_err(|e| (74, e.to_string()))?;
        let exe = std::env::current_exe().map_err(|e| (74, e.to_string()))?;
        Command::new(exe)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(|e| (74, e.to_string()))?)
            .stderr(log)
            .spawn()
            .map_err(|e| (74, format!("cannot start the daemon: {e}")))?;
    }
    let mut tries = 0;
    loop {
        std::thread::sleep(Duration::from_millis(100));
        match UnixStream::connect(&socket) {
            Ok(stream) => return Ok(stream),
            Err(_) if tries < 60 => tries += 1,
            Err(e) if separate => return Err((69, format!("the daemon is not running ({e}): sudo secret-agent service install"))),
            Err(e) => return Err((69, format!("the daemon did not start: {e}"))),
        }
    }
}

fn daemon_or_die(request: Value) -> Value {
    call_daemon(&request).unwrap_or_else(|(code, e)| die(code, e))
}

/// A typed item in a few words: `ssh git@example.com`, `login me https://example.com`.
fn describe(secret: &Value) -> Option<String> {
    let field = |k: &str| secret["fields"][k].as_str().unwrap_or("");
    match secret["type"].as_str()? {
        "ssh" => Some(format!("ssh {}{}{}", field("username"), if field("username").is_empty() || field("host").is_empty() { "" } else { "@" }, field("host"))),
        "file" => Some(format!("file {}", field("filename"))),
        "login" => Some(format!("login {} {}", field("username"), field("url")).trim_end().to_string()),
        "totp" => Some(format!("one-time password {}", field("username")).trim_end().to_string()),
        other => Some(other.to_string()),
    }
}

/// The settings that go with a typed item: its type decides the use.
pub fn typed(kind: &str, given: &Value, value: &[u8]) -> Result<Value, (i32, String)> {
    let mode = item::mode_of(kind).map_err(|e| (64, e.to_string()))?;
    let fields = item::fields(kind, given, value).map_err(|e| (64, e.to_string()))?;
    Ok(json!({ "type": kind, "fields": fields, "modes": [mode], "hosts": [] }))
}

pub fn env_name(secret: &str) -> String {
    secret.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect()
}

/// What to mask in a command's output. Output is masked line by line, so a
/// value of several lines is masked by its lines. Short ones are left out:
/// masking every `}` of a JSON file would only garble the output.
fn masks_of(value: &str) -> Vec<String> {
    let value = value.trim_end_matches(['\r', '\n']);
    if !value.contains('\n') {
        return if value.len() >= 4 { vec![value.to_string()] } else { vec![] };
    }
    value.lines().map(str::trim).filter(|l| l.len() >= 16).map(String::from).collect()
}

/// Runs `argv` with the secrets in its environment and their values masked
/// in its output. Output goes to this process's stdout and stderr, or all of
/// it to `capture`.
pub fn run_with_secrets(names: &[String], argv: &[String], reason: &str, secs: Option<u64>, temp_files: bool, capture: Option<&mut Vec<u8>>) -> Result<i32, (i32, String)> {
    let command_line = argv.join(" ");
    // `_agent` keeps the command's SSH agent running until this function returns.
    let (got, _agent) = call_daemon_held(&json!({ "op": "acquire", "secrets": names, "command": command_line, "reason": reason, "secs": secs, "session": session() }))?;
    let mut env: Vec<(String, String)> = Vec::new();
    let mut masks: Vec<String> = Vec::new();
    let mut files = handoff::Handoff::default();
    let failed = |e: std::io::Error| (74, format!("cannot hand over the secret: {e}"));
    for name in names {
        let (item, var) = (&got["items"][name], env_name(name));
        for (field, value) in item["fields"].as_object().into_iter().flatten() {
            env.push((format!("{var}_{}", env_name(field)), value.as_str().unwrap_or_default().to_string()));
        }
        if item["type"] == "ssh" {
            // Only the public key: it tells ssh which of the agent's keys to use.
            let public = format!("{} {name}\n", item["fields"]["public_key"].as_str().unwrap_or_default());
            env.push((format!("{var}_IDENTITY"), files.file("id.pub", public.as_bytes()).map_err(failed)?));
            continue;
        }
        let bytes = item["value"].as_str().and_then(|v| unb64u(v).ok()).ok_or((70, "bad value".to_string()))?;
        masks.extend(masks_of(&String::from_utf8_lossy(&bytes)));
        let text = || String::from_utf8_lossy(&bytes).into_owned();
        if item["type"] == "login" {
            env.push((format!("{var}_PASSWORD"), text()));
        } else if item["type"] == "totp" {
            env.push((format!("{var}_CODE"), text()));
        } else if item["type"] == "file" {
            let filename = item["fields"]["filename"].as_str().unwrap_or("file");
            let path = if temp_files { files.file(filename, &bytes) } else { files.pipe(bytes) }.map_err(failed)?;
            env.push((format!("{var}_FILE"), path));
        } else {
            env.push((var, text()));
        }
    }
    if let Some(socket) = got["ssh_auth_sock"].as_str() {
        env.push(("SSH_AUTH_SOCK".to_string(), socket.to_string()));
    }
    // Longest first, so that a short match never breaks up a longer one.
    masks.sort_by_key(|m| std::cmp::Reverse(m.len()));
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .envs(env)
        .stdin(if capture.is_some() { Stdio::null() } else { Stdio::inherit() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| (127, format!("cannot run {}: {e}", argv[0])))?;
    files.started(child.id());

    // Mask line by line, so a value split across two reads is still caught.
    let pump = |source: Box<dyn Read + Send>, masks: Vec<String>, mut sink: Box<dyn FnMut(&[u8]) + Send>| {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(source);
            let mut line = Vec::new();
            while reader.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                let mut text = String::from_utf8_lossy(&line).into_owned();
                for m in &masks {
                    text = text.replace(m.as_str(), "[redacted]");
                }
                sink(text.as_bytes());
                line.clear();
            }
        })
    };
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let status = match capture {
        Some(buffer) => {
            let shared = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let (a, b) = (shared.clone(), shared.clone());
            let t1 = pump(Box::new(out), masks.clone(), Box::new(move |d| a.lock().unwrap().extend_from_slice(d)));
            let t2 = pump(Box::new(err), masks, Box::new(move |d| b.lock().unwrap().extend_from_slice(d)));
            let status = child.wait();
            let _ = (t1.join(), t2.join());
            buffer.extend_from_slice(&shared.lock().unwrap());
            status
        }
        None => {
            let t1 = pump(Box::new(out), masks.clone(), Box::new(|d| drop(std::io::stdout().write_all(d))));
            let t2 = pump(Box::new(err), masks, Box::new(|d| drop(std::io::stderr().write_all(d))));
            let status = child.wait();
            let _ = (t1.join(), t2.join());
            status
        }
    };
    Ok(status.ok().and_then(|s| s.code()).unwrap_or(1))
}

fn computer_name(args: &mut Args) -> String {
    args.option("--name").unwrap_or_else(|| {
        let out = Command::new("hostname").arg("-s").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        out.filter(|s| !s.is_empty()).unwrap_or_else(|| "computer".into())
    })
}

fn join(mut args: Args) {
    let name = computer_name(&mut args);
    let invite = args.0.first().cloned().unwrap_or_else(|| die(64, "join needs the invite from the phone"));
    let joined = if service::in_use() {
        call_daemon(&json!({ "op": "join", "invite": invite, "name": name })).map(|r| r["fingerprint"].as_str().unwrap_or_default().to_string())
    } else {
        enroll::join(&invite, &name)
    };
    let fingerprint = joined.unwrap_or_else(|(code, e)| die(code, e));
    println!("{name} asked to join the vault.\n\n  fingerprint  {fingerprint}\n\nApprove it on the phone after checking that the phone shows the same fingerprint.");
}

fn pair(mut args: Args) {
    let name = computer_name(&mut args);
    let hub = args.option("--hub").unwrap_or_else(|| "https://secret-agent.dev".into());
    let code_only = args.flag("--code-only");
    let show = |code: &str| {
        if code_only {
            // For the desktop app, which draws the code itself.
            println!("{code}");
        } else {
            let qr = qrcode::QrCode::with_error_correction_level(code.as_bytes(), qrcode::EcLevel::L).unwrap_or_else(|e| die(70, e.to_string()));
            println!("{}", qr.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build());
            println!("Scan this with the phone app: Device roster, then Scan a computer.");
            println!("No camera? Paste this there instead:\n\n{code}\n");
            println!("Waiting for the phone (10 minutes)…");
        }
        std::io::stdout().flush().ok();
    };
    let paired = || -> Result<String, (i32, String)> {
        if !service::in_use() {
            let pairing = enroll::Pairing::start(&hub, &name)?;
            show(&pairing.code());
            return pairing.finish(|| {
                std::thread::sleep(Duration::from_millis(1500));
                true
            });
        }
        // The daemon makes the keys and waits. If this process ends, it stops.
        let stream = connect()?;
        (&stream).write_all(format!("{}\n", json!({ "op": "pair", "hub": hub, "name": name })).as_bytes()).map_err(|e| (69, e.to_string()))?;
        let mut replies = BufReader::new(&stream);
        show(read_reply(&mut replies)?["code"].as_str().unwrap_or_default());
        Ok(read_reply(&mut replies)?["phone_name"].as_str().unwrap_or("the phone").to_string())
    };
    let phone = paired().unwrap_or_else(|(code, e)| die(code, e));
    println!("{name} is paired with {phone}.");
}

fn http(mut args: Args) {
    let secret = args.option("--secret").unwrap_or_else(|| die(64, "http needs --secret NAME"));
    let reason = args.option("--reason").unwrap_or_else(|| die(64, "http needs --reason \"why\": the phone shows it"));
    let method = args.option("-X");
    let mut headers = Vec::new();
    while let Some(h) = args.option("-H") {
        let (k, v) = h.split_once(':').unwrap_or_else(|| die(64, "-H looks like 'Name: value'"));
        headers.push(json!([k.trim(), v.trim()]));
    }
    let mut body = args.option("--data");
    if let Some(j) = args.option("--json") {
        body = Some(j);
        headers.push(json!(["Content-Type", "application/json"]));
    }
    if let Some(path) = args.option("--data-file") {
        let mut text = String::new();
        let read = if path == "-" { std::io::stdin().read_to_string(&mut text) } else { fs::File::open(&path).and_then(|mut f| f.read_to_string(&mut text)) };
        read.unwrap_or_else(|e| die(66, format!("cannot read {path}: {e}")));
        body = Some(text);
    }
    let (include, fail_on_error, secs) = (args.flag("-i"), args.flag("--fail"), args.secs());
    let url = match args.0.as_slice() {
        [url] => url.clone(),
        _ => die(64, "http needs exactly one URL"),
    };
    let method = method.unwrap_or_else(|| if body.is_some() { "POST".into() } else { "GET".into() });
    eprintln!("secret-agent: waiting for approval if {secret} has no live lease…");
    let reply = daemon_or_die(json!({ "op": "http", "secret": secret, "url": url, "method": method, "headers": headers, "body": body, "reason": reason, "secs": secs, "session": session() }));
    let status = reply["status"].as_u64().unwrap_or(0);
    if include {
        println!("HTTP {status}");
        if let Some(ct) = reply["content_type"].as_str().filter(|c| !c.is_empty()) {
            println!("content-type: {ct}");
        }
        if let Some(l) = reply["location"].as_str() {
            println!("location: {l}");
        }
        println!();
    }
    print!("{}", reply["body"].as_str().unwrap_or(""));
    std::io::stdout().flush().ok();
    if fail_on_error && status >= 400 {
        eprintln!("secret-agent: HTTP {status}");
        exit(22);
    }
}

fn main() {
    let mut all: Vec<String> = std::env::args().skip(1).collect();
    let command = if all.is_empty() { "help".to_string() } else { all.remove(0) };
    // Everything after `--` is the command for `run`.
    let rest = all.iter().position(|a| a == "--").map(|i| all.split_off(i + 1));
    let mut args = Args(all);

    match command.as_str() {
        "join" => join(args),
        "pair" => pair(args),
        "daemon" => {
            if args.flag("--service") {
                service::become_daemon();
            }
            daemon::run()
        }
        "service" => match args.0.first().map(String::as_str) {
            Some("install") => service::install(),
            Some("uninstall") => service::uninstall(),
            _ => die(64, "service needs install or uninstall"),
        },
        "mcp" => mcp::serve(),
        // One JSON request on stdin, the daemon's JSON answer on stdout: for the desktop app.
        "rpc" => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).ok();
            let reply = if !service::in_use() && !home().join("device.json").exists() {
                json!({ "ok": false, "code": 78, "error": "not enrolled" })
            } else {
                match serde_json::from_str::<Value>(&text) {
                    Ok(request) => call_daemon(&request).unwrap_or_else(|(code, error)| json!({ "ok": false, "code": code, "error": error })),
                    Err(_) => json!({ "ok": false, "code": 64, "error": "bad request" }),
                }
            };
            println!("{reply}");
        }
        "http" => http(args),
        "run" => {
            // `--need A,B` and `--need A --need B` mean the same.
            let mut names: Vec<String> = Vec::new();
            while let Some(list) = args.option("--need") {
                for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                    if !names.iter().any(|n| n == name) {
                        names.push(name.to_string());
                    }
                }
            }
            if names.is_empty() {
                die(64, "run needs --need NAME[,NAME]");
            }
            let reason = args.option("--reason").unwrap_or_else(|| die(64, "run needs --reason \"why\": the phone shows it"));
            let (secs, temp_files) = (args.secs(), args.flag("--temp-files"));
            let argv = rest.filter(|r| !r.is_empty()).unwrap_or_else(|| die(64, "run needs a command after --"));
            eprintln!("secret-agent: waiting for approval if {} has no live lease…", names.join(", "));
            match run_with_secrets(&names, &argv, &reason, secs, temp_files, None) {
                Ok(code) => exit(code),
                Err((code, e)) => die(code, e),
            }
        }
        "add" => {
            let name = args.0.first().cloned().filter(|n| !n.starts_with('-')).unwrap_or_else(|| die(64, "add needs a name"));
            args.0.remove(0);
            let list = |v: Option<String>| v.map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>()).unwrap_or_default();
            let kind = args.option("--type");
            let mut suggested = json!({ "hosts": list(args.option("--hosts")), "modes": list(args.option("--modes")), "header": args.option("--header") });
            let mut value = Vec::new();
            std::io::stdin().read_to_end(&mut value).ok();
            // A file is kept byte for byte.
            while !matches!(kind.as_deref(), Some("file" | "ssh")) && value.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                value.pop();
            }
            if value.is_empty() {
                die(65, "the value on stdin is empty");
            }
            if let Some(kind) = &kind {
                if kind == "ssh" {
                    value = ssh::normalize(&value).unwrap_or_else(|e| die(65, e)).to_vec();
                }
                let mut given = json!({});
                for field in ["host", "port", "username", "filename", "url"] {
                    if let Some(v) = args.option(&format!("--{field}")) {
                        given[field] = json!(v);
                    }
                }
                suggested = typed(kind, &given, &value).unwrap_or_else(|(code, e)| die(code, e));
                println!("{}", item::hint(kind, &value).unwrap_or_default());
            }
            daemon_or_die(json!({ "op": "deposit", "name": name, "value": b64u(&value), "suggested": suggested }));
            println!("{name} is sealed and waiting on the phone. It is stored when you confirm it there.");
            println!("If you need it now, use it right away: the phone can store it and allow that use in one step.");
        }
        "import" => {
            if args.flag("--receive") {
                return import::receive();
            }
            let dry_run = args.flag("--dry-run");
            match args.0.split_first() {
                Some((from, names)) if from == "assentd" => import::assentd(names, dry_run),
                _ => die(64, "import needs to know from where: secret-agent import assentd [NAME...] [--dry-run]"),
            }
        }
        "ls" => {
            for s in daemon_or_die(json!({ "op": "ls" }))["secrets"].as_array().into_iter().flatten() {
                let join = |k: &str| s[k].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                println!("{:<28} modes={:<12} max {}s  {}", s["name"].as_str().unwrap_or(""), join("modes"), s["max_lease_secs"], describe(s).unwrap_or_else(|| join("hosts")));
            }
        }
        "show" => {
            let name = args.0.first().cloned().unwrap_or_else(|| die(64, "show needs a name"));
            let all = daemon_or_die(json!({ "op": "ls" }));
            let Some(s) = all["secrets"].as_array().and_then(|s| s.iter().find(|s| s["name"] == name.as_str())) else { die(66, format!("no secret named {name}")) };
            println!("{}", serde_json::to_string_pretty(s).unwrap());
        }
        "status" => {
            let s = daemon_or_die(json!({ "op": "status" }));
            println!("computer   {} ({})", s["computer"].as_str().unwrap_or(""), s["enrollment"].as_str().unwrap_or("?"));
            println!("hub        {}", s["hub"].as_str().unwrap_or(""));
            println!("daemon     {}", if s["separate_account"] == true { "runs as an account of its own" } else { "runs as you: a program running as you could read its key (sudo secret-agent service install)" });
            let leases = s["leases"].as_array().cloned().unwrap_or_default();
            if leases.is_empty() {
                println!("leases     none");
            }
            for l in leases {
                let left = l["seconds_left"].as_u64().unwrap_or(0);
                // Opened ahead on the phone: no single target, and no session.
                let hosts: Vec<&str> = l["hosts"].as_array().into_iter().flatten().filter_map(|h| h.as_str()).collect();
                let (target, session) = if l["ahead"] != true {
                    (l["target"].as_str().unwrap_or("").to_string(), l["session"].as_str().unwrap_or(""))
                } else if l["mode"] != "http" {
                    ("any command".into(), "any agent")
                } else {
                    (if hosts.is_empty() { "any host".into() } else { hosts.join(",") }, "any agent")
                };
                println!(
                    "lease      {:<24} {:<5} {:<28} {:>2}:{:02} left · {} use(s){} · {}",
                    l["secret"].as_str().unwrap_or(""),
                    l["mode"].as_str().unwrap_or(""),
                    target.chars().take(28).collect::<String>(),
                    left / 60,
                    left % 60,
                    l["uses"],
                    l["max_uses"].as_u64().map(|m| format!(" of {m}")).unwrap_or_default(),
                    session
                );
            }
        }
        "revoke" => {
            let secret = args.0.first().cloned();
            let reply = daemon_or_die(json!({ "op": "revoke", "secret": secret }));
            println!("Ended {} lease(s).", reply["ended"]);
        }
        _ => {
            println!("{USAGE}");
            if command != "help" && command != "--help" {
                exit(64);
            }
        }
    }
}
