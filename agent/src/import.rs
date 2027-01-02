//! `secret-agent import assentd`: moves the secrets of an assentd vault to the
//! phone. One approval there hands them to this program, which seals each one
//! for the phone at once. Nothing is written down, and assentd keeps its copy.
//!
//! assentd only gives values to a command it starts, so this program starts
//! itself through it: the parent makes the plan, the child reads the values.

use std::{
    collections::HashMap,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use secret_agent_core::encoding::b64u;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{call_daemon, die, env_name};

/// How long to wait for room when the phone has too many keys to decide.
const ROOM_SECS: u64 = 1800;

fn ask(args: &[&str]) -> String {
    let out = Command::new("assentd").args(args).stdin(Stdio::null()).output().unwrap_or_else(|e| die(69, format!("cannot run assentd: {e}")));
    if !out.status.success() {
        die(69, format!("assentd {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `assentd show` prints one `key: value` a line.
fn entry(text: &str) -> HashMap<&str, &str> {
    let mut entry = HashMap::new();
    for (key, value) in text.lines().filter_map(|l| l.split_once(':')) {
        entry.entry(key.trim()).or_insert(value.trim());
    }
    entry
}

/// "15m", "1h" or "90s".
fn secs(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    Some(number.parse::<u64>().ok()? * match unit { "s" => 1, "m" => 60, "h" => 3600, _ => return None })
}

/// What to do with one secret: where its value will be and the settings to
/// suggest, or why it stays.
fn plan(entry: &HashMap<&str, &str>) -> Result<Value, &'static str> {
    let get = |k: &str| entry.get(k).copied().unwrap_or("");
    let list = |k: &str| get(k).split(',').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>();
    let (name, modes) = (get("name"), list("modes"));
    let kind = get("type").split_whitespace().next().unwrap_or("value");
    if kind == "ssh" {
        return Err("assentd gives no command an SSH key itself: add it from its file, or make a new one");
    }
    if !modes.contains(&"command") {
        return Err("assentd gives it to no command: type it on the phone");
    }
    let mut item = json!({ "name": name, "var": env_name(name), "suggested": { "max_lease_secs": secs(get("max grant")) } });
    let fields = |names: &[&str]| names.iter().filter(|f| !get(f).is_empty()).map(|f| (f.to_string(), json!(get(f)))).collect::<serde_json::Map<_, _>>();
    match kind {
        "value" => {
            let modes: Vec<&str> = [("http", "http"), ("command", "run")].iter().filter(|(theirs, _)| modes.contains(theirs)).map(|(_, ours)| *ours).collect();
            item["suggested"]["modes"] = json!(modes);
            item["suggested"]["hosts"] = json!(list("hosts"));
            if modes.contains(&"http") && !get("http header").is_empty() {
                item["suggested"]["header"] = json!(get("http header"));
            }
        }
        "login" => {
            item["kind"] = json!("login");
            item["fields"] = fields(&["url", "username"]).into();
        }
        "file" => {
            item["kind"] = json!("file");
            item["fields"] = fields(&["filename"]).into();
        }
        _ => return Err("this type does not exist here yet"),
    }
    Ok(item)
}

pub fn assentd(names: &[String], dry_run: bool) {
    let listed = ask(&["list"]);
    let there: Vec<&str> = listed.lines().filter(|l| !l.starts_with(char::is_whitespace)).filter_map(|l| l.split_whitespace().next()).collect();
    if let Some(missing) = names.iter().find(|n| !there.contains(&n.as_str())) {
        die(66, format!("assentd has no secret named {missing}"));
    }
    let here = call_daemon(&json!({ "op": "ls" })).unwrap_or_else(|(code, e)| die(code, e));
    let stored = |name: &str| here["secrets"].as_array().is_some_and(|s| s.iter().any(|s| s["id"] == name || s["name"] == name));
    let mut items = Vec::new();
    for name in there.into_iter().filter(|n| names.is_empty() || names.iter().any(|m| m == n)) {
        let text = ask(&["show", name]);
        match if stored(name) { Err("already on the phone") } else { plan(&entry(&text)) } {
            Ok(item) => {
                println!("  move   {name}");
                items.push(item);
            }
            Err(why) => println!("  leave  {name}: {why}"),
        }
    }
    if items.is_empty() || dry_run {
        println!("\n{} to move.", items.len());
        return;
    }
    println!("\nApprove once in assentd to hand over these {}. Then decide on each in the Secret Agent app.", items.len());
    let need = items.iter().map(|i| i["name"].as_str().unwrap_or_default()).collect::<Vec<_>>().join(",");
    let me = std::env::current_exe().unwrap_or_else(|e| die(74, e.to_string()));
    let reason = format!("Move {} secrets to Secret Agent", items.len());
    let status = Command::new("assentd")
        .args(["run", "--need", &need, "--reason", &reason, "--"])
        .arg(me)
        .args(["import", "--receive"])
        // Names and settings only. The values come from assentd.
        .env("SECRET_AGENT_IMPORT", json!(items).to_string())
        .status()
        .unwrap_or_else(|e| die(69, format!("cannot run assentd: {e}")));
    if !status.success() {
        die(status.code().unwrap_or(1), "not every secret was moved. Run it again: what is stored on the phone is left out.");
    }
    println!("\nassentd still has its copies. Delete them there once the new ones work.");
}

/// The value of one planned secret, from the environment assentd made.
fn value(item: &Value) -> Result<Zeroizing<Vec<u8>>, String> {
    let var = |suffix: &str| std::env::var(format!("{}{suffix}", item["var"].as_str().unwrap_or_default())).map(Zeroizing::new).map_err(|_| "assentd did not hand it over".to_string());
    Ok(Zeroizing::new(match item["kind"].as_str() {
        Some("file") => std::fs::read(var("_FILE")?.as_str()).map_err(|e| format!("cannot read the file: {e}"))?,
        Some(_) => var("_PASSWORD")?.as_bytes().to_vec(),
        None => var("")?.trim_end_matches(['\r', '\n']).as_bytes().to_vec(),
    }))
}

/// Runs inside `assentd run`.
pub fn receive() {
    let items: Vec<Value> = std::env::var("SECRET_AGENT_IMPORT").ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| die(64, "this is for `secret-agent import assentd`"));
    let (mut failed, mut told) = (0, false);
    for item in &items {
        let name = item["name"].as_str().unwrap_or_default();
        let mut send = || -> Result<(), String> {
            let value = value(item)?;
            let mut suggested = item["suggested"].clone();
            if let Some(kind) = item["kind"].as_str() {
                let limit = suggested["max_lease_secs"].take();
                suggested = crate::typed(kind, &item["fields"], &value).map_err(|(_, e)| e)?;
                suggested["max_lease_secs"] = limit;
            }
            if value.is_empty() {
                return Err("it is empty".into());
            }
            let request = json!({ "op": "deposit", "name": name, "value": b64u(&value), "suggested": suggested });
            let started = Instant::now();
            loop {
                match call_daemon(&request) {
                    Ok(_) => return Ok(()),
                    Err((_, e)) if e.contains("too many keys are waiting") && started.elapsed().as_secs() < ROOM_SECS => {
                        if !told {
                            println!("The phone is full for now. Decide on the keys that wait there; the rest follow by themselves.");
                            told = true;
                        }
                        std::thread::sleep(Duration::from_secs(3));
                    }
                    Err((_, e)) => return Err(e),
                }
            }
        };
        match send() {
            Ok(()) => println!("  sent   {name}"),
            Err(why) => {
                failed += 1;
                println!("  failed {name}: {why}");
            }
        }
    }
    if failed > 0 {
        die(1, format!("{failed} of {} were not sent", items.len()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_from_what_assentd_shows() {
        let show = "name:        API_KEY\ntype:        value (API key or token)\ndescription: for: tests\nmodes:       http, command\nmax grant:   1h\nhosts:       api.example.com\nhttp header: X-Api-Key: {}\n";
        let item = plan(&entry(show)).unwrap();
        assert_eq!(item["suggested"], json!({ "max_lease_secs": 3600, "modes": ["http", "run"], "hosts": ["api.example.com"], "header": "X-Api-Key: {}" }));
        let login = plan(&entry("name: QA\ntype: login (login)\nmodes: command\nmax grant: 15m\nurl: http://example.com:8080/login\nusername: qa\n")).unwrap();
        assert_eq!(login["fields"], json!({ "url": "http://example.com:8080/login", "username": "qa" }));
        assert_eq!(login["suggested"]["max_lease_secs"], 900);
        assert!(plan(&entry("name: K\ntype: ssh (SSH key)\nmodes: command\n")).is_err());
        assert!(plan(&entry("name: F\ntype: value (x)\nmodes: fill\n")).is_err());
    }
}
