//! `secret-agent mcp`: the same operations as the CLI, as MCP tools over
//! stdio. A tool never returns a secret's value.

use std::io::{BufRead, Write};

use serde_json::{json, Value};

use crate::{call_daemon, run_with_secrets, session};

fn tools() -> Value {
    json!([
        {
            "name": "list_secrets",
            "description": "List the secrets in the vault: names, allowed modes and hosts, and for a login, a one-time password, an SSH key or a file its type and visible fields. Never values. Call this before asking the user for a credential.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "http_request",
            "description": "Make an HTTP request with a vault secret. The daemon adds the credential header itself, so the value never reaches you. The user approves on their phone (this can take a few minutes); a denial is final, do not look for the credential elsewhere.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret": { "type": "string", "description": "Name from list_secrets" },
                    "url": { "type": "string" },
                    "method": { "type": "string", "default": "GET" },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "body": { "type": "string" },
                    "reason": { "type": "string", "description": "One line the user reads on their phone: what you are doing and why" },
                    "lease_minutes": { "type": "number", "description": "Ask for a lease this long instead of a single use, when several calls will follow" }
                },
                "required": ["secret", "url", "reason"]
            }
        },
        {
            "name": "run_command",
            "description": "Run a shell command with vault secrets in its environment as $NAME (uppercased, punctuation as _). Their values are masked in the output. A login gives $NAME_USERNAME, $NAME_PASSWORD and, if it has one, $NAME_URL. A one-time password gives $NAME_CODE, a fresh code, so sign in at the start of the command. An SSH key signs in through SSH_AUTH_SOCK, so ssh, git, scp and rsync work as they are ($NAME_IDENTITY is its public key file for `ssh -i`, with $NAME_HOST, $NAME_PORT and $NAME_USERNAME where set). A file is at $NAME_FILE, readable once unless temp_files is true. Never give a file to a command that saves it for later. Use only when a command itself needs the value; prefer http_request for API calls.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secrets": { "type": "array", "items": { "type": "string" } },
                    "command": { "type": "string" },
                    "reason": { "type": "string" },
                    "lease_minutes": { "type": "number" },
                    "temp_files": { "type": "boolean", "description": "Hand files over as private temporary files, for a tool that reads a file more than once" }
                },
                "required": ["secrets", "command", "reason"]
            }
        },
        {
            "name": "lease_status",
            "description": "Show this computer's enrollment and the leases that are live now.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

fn call_tool(name: &str, args: &Value) -> Result<String, String> {
    let secs = args["lease_minutes"].as_f64().map(|m| (m * 60.0) as u64).filter(|s| *s > 0);
    let daemon = |req: Value| call_daemon(&req).map_err(|(_, e)| e);
    match name {
        "list_secrets" => Ok(serde_json::to_string_pretty(&daemon(json!({ "op": "ls" }))?["secrets"]).unwrap()),
        "lease_status" => {
            let mut v = daemon(json!({ "op": "status" }))?;
            v.as_object_mut().map(|o| o.remove("ok"));
            Ok(serde_json::to_string_pretty(&v).unwrap())
        }
        "http_request" => {
            let headers: Vec<Value> = args["headers"].as_object().into_iter().flatten().map(|(k, v)| json!([k, v])).collect();
            let v = daemon(json!({
                "op": "http", "secret": args["secret"], "url": args["url"], "method": args["method"].as_str().unwrap_or("GET"),
                "headers": headers, "body": args["body"], "reason": args["reason"], "secs": secs, "session": session(),
            }))?;
            Ok(format!("HTTP {}\n{}", v["status"], v["body"].as_str().unwrap_or("")))
        }
        "run_command" => {
            let names: Vec<String> = args["secrets"].as_array().into_iter().flatten().filter_map(|s| s.as_str().map(String::from)).collect();
            let command = args["command"].as_str().ok_or("command is required")?;
            let argv = vec!["sh".to_string(), "-c".to_string(), command.to_string()];
            let mut out = Vec::new();
            let code = run_with_secrets(&names, &argv, args["reason"].as_str().unwrap_or(""), secs, args["temp_files"] == true, Some(&mut out)).map_err(|(_, e)| e)?;
            Ok(format!("exit {code}\n{}", String::from_utf8_lossy(&out)))
        }
        _ => Err(format!("unknown tool {name}")),
    }
}

pub fn serve() {
    let stdin = std::io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let Ok(msg) = serde_json::from_str::<Value>(&line) else { continue };
        // Notifications carry no id and get no answer.
        let Some(id) = msg.get("id").cloned() else { continue };
        let result = match msg["method"].as_str().unwrap_or_default() {
            "initialize" => Ok(json!({
                "protocolVersion": msg["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "secret-agent", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Secrets live in a vault whose key is on the user's phone. Use these tools instead of asking the user to paste a credential or reading .env files. Each use waits for the user's approval on their phone. If a request is denied, stop and ask the user; never look for the value another way."
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tools() })),
            "tools/call" => {
                let (text, is_error) = match call_tool(msg["params"]["name"].as_str().unwrap_or_default(), &msg["params"]["arguments"]) {
                    Ok(text) => (text, false),
                    Err(text) => (text, true),
                };
                Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }))
            }
            _ => Err(json!({ "code": -32601, "message": "method not found" })),
        };
        let reply = match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
        };
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
    }
}
