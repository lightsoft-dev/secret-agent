// Moving secrets from assentd, end to end: a stand-in for assentd's command,
// a real daemon and hub, and the phone app's code. Run from the repository
// root after `cargo build`:
//   node agent/test/import.mjs
import { execFile, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";
import { Phone } from "../../pwa/phone.js";
import * as c from "../../pwa/crypto.js";

const BIN = join(process.cwd(), "target/debug");
const dir = mkdtempSync("/tmp/sam-"), HUB = "http://127.0.0.1:18871";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const memory = () => { const m = new Map(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v) }; };

// The secrets the stand-in holds, with what `assentd show` says about each.
const show = (type, modes, extra = {}) => Object.entries({ type, description: "made for: this test", modes, "max grant": "15m", ...extra }).map(([k, v]) => `${(k + ":").padEnd(13)}${v}`).join("\n");
const vault = {
  API_KEY: { show: show("value (API key or token)", "http, command", { hosts: "api.example.com", "http header": "X-Api-Key: {}" }), env: { API_KEY: "the-api-value" } },
  ONLY_COMMAND: { show: show("value (API key or token)", "command"), env: { ONLY_COMMAND: "line one\nline two" } },
  PUSH_KEY: { show: show("file (secret file)", "command", { filename: "AuthKey.p8", hidden: "content (only after you approve on the phone)" }), file: "-----BEGIN-----\nfile bytes\n" },
  SITE_LOGIN: { show: show("login (login)", "command", { url: "http://example.com:8080/login", username: "qa-agent" }), env: { SITE_LOGIN_PASSWORD: "the-password", SITE_LOGIN_USERNAME: "qa-agent" } },
  SERVER_SSH: { show: show("ssh (SSH key)", "command", { host: "example.com" }) },
  SITE_FILL: { show: show("value (API key or token)", "fill") },
};
mkdirSync(join(dir, "bin"));
writeFileSync(join(dir, "bin/assentd"), `#!${process.execPath}
const { spawnSync } = require("child_process"), fs = require("fs");
const vault = ${JSON.stringify(vault)}, [op, ...a] = process.argv.slice(2);
if (op === "list") for (const n in vault) console.log(n.padEnd(28) + " max 15m  modes=command  text");
else if (op === "show") console.log("name:        " + a[0] + "\\n" + vault[a[0]].show);
else if (op === "run") {
  const need = a[a.indexOf("--need") + 1].split(","), env = { ...process.env };
  fs.appendFileSync(${JSON.stringify(join(dir, "asked"))}, need.join(",") + "\\n");
  for (const n of need) {
    Object.assign(env, vault[n].env);
    if (vault[n].file) { env[n + "_FILE"] = ${JSON.stringify(dir)} + "/" + n; fs.writeFileSync(env[n + "_FILE"], vault[n].file); }
  }
  const [cmd, ...rest] = a.slice(a.indexOf("--") + 1);
  process.exit(spawnSync(cmd, rest, { env, stdio: "inherit" }).status);
}
`, { mode: 0o755 });

const env = { ...process.env, PATH: join(dir, "bin") + ":" + process.env.PATH, SECRET_AGENT_HOME: join(dir, "pc"), SECRET_AGENT_SESSION: `test:${process.pid}` };
const agent = (...args) => new Promise((resolve) => execFile(join(BIN, "secret-agent"), args, { env }, (e, stdout, stderr) => resolve({ code: e ? e.code : 0, stdout, stderr })).stdin.end());

const children = [];
let failed = false;
try {
  children.push(spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18871", "--db", join(dir, "hub.db")], { stdio: "ignore" }));
  for (let i = 0; i < 50 && !(await fetch(HUB + "/v1/me").then(() => true, () => false)); i++) await sleep(100);
  const { phone } = await Phone.create({ hub: HUB, name: "Test phone", store: memory(), gate: { kek: async () => new Uint8Array(32).fill(7) } });
  assert.equal((await agent("join", await phone.invite(), "--name", "atlas")).code, 0);
  await phone.approveDevice((await phone.remote()).devices.find((d) => d.status === "pending"));
  children.push(spawn(join(BIN, "secret-agent"), ["daemon"], { env, stdio: "ignore" }));
  await sleep(500);

  const dry = await agent("import", "assentd", "--dry-run");
  assert.equal(dry.code, 0, dry.stderr);
  assert.match(dry.stdout, /move   API_KEY[\s\S]*leave  SERVER_SSH: [\s\S]*leave  SITE_FILL: [\s\S]*4 to move/);
  assert.equal((await phone.remote()).deposits.length, 0);

  const moved = await agent("import", "assentd");
  assert.equal(moved.code, 0, moved.stdout + moved.stderr);
  for (const value of ["the-api-value", "the-password", "line two", "file bytes"]) assert.ok(!(moved.stdout + moved.stderr).includes(value), "no value is printed");
  const deposits = Object.fromEntries((await phone.remote()).deposits.map((d) => [d.name, d]));
  assert.deepEqual(Object.keys(deposits).sort(), ["API_KEY", "ONLY_COMMAND", "PUSH_KEY", "SITE_LOGIN"]);
  const opened = async (name) => c.text(await phone.openDeposit(deposits[name]));
  assert.equal(await opened("API_KEY"), "the-api-value");
  assert.equal(await opened("ONLY_COMMAND"), "line one\nline two");
  assert.equal(await opened("PUSH_KEY"), vault.PUSH_KEY.file, "a file moves byte for byte");
  assert.equal(await opened("SITE_LOGIN"), "the-password");
  const { API_KEY: { suggested: key }, SITE_LOGIN: { suggested: login }, PUSH_KEY: { suggested: file } } = deposits;
  assert.deepEqual([key.modes, key.hosts, key.header, key.max_lease_secs], [["http", "run"], ["api.example.com"], "X-Api-Key: {}", 900]);
  assert.deepEqual([login.type, login.fields, login.max_lease_secs], ["login", { url: "http://example.com:8080/login", username: "qa-agent" }, 900]);
  assert.deepEqual([file.type, file.fields], ["file", { filename: "AuthKey.p8" }]);

  // What is stored already stays out of the next run.
  await phone.storeDeposit(deposits.API_KEY, { modes: key.modes, hosts: key.hosts, header: key.header, maxSecs: 900 });
  const again = await agent("import", "assentd", "API_KEY", "ONLY_COMMAND", "--dry-run");
  assert.match(again.stdout, /leave  API_KEY: already on the phone[\s\S]*move   ONLY_COMMAND[\s\S]*1 to move/);
  assert.equal((await agent("import", "assentd", "NOT_THERE")).code, 66);
  console.log("import: ok");
} catch (error) {
  failed = true;
  console.error(error);
} finally {
  for (const child of children) child.kill();
  rmSync(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
