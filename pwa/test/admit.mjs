// A hub started with --admit: a computer the phone approved stays shut out
// until the hub's host admits it. Run from the repository root after `cargo build`:
//   node pwa/test/admit.mjs
import { spawn, execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { Phone } from "../phone.js";
import * as c from "../crypto.js";

const BIN = join(process.cwd(), "target/debug");
const dir = mkdtempSync(join(tmpdir(), "saa-"));
const HUB = "http://127.0.0.1:18831", ECHO = "127.0.0.1:18832", DB = join(dir, "hub.db");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const memory = () => { const m = new Map(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v) }; };
const run = (bin, args, home) => new Promise((resolve) => {
  const env = { ...process.env, SECRET_AGENT_HOME: join(dir, home || "one"), SECRET_AGENT_SESSION: `test:${process.pid}` };
  execFile(join(BIN, bin), args, { env }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr })).stdin.end();
});
const agent = (args, home) => run("secret-agent", args, home);
const admin = (...args) => run("secret-agent-hub", [...args, "--db", DB]);

const echo = http.createServer((req, res) => res.end(JSON.stringify({ path: req.url }))).listen(18832, "127.0.0.1");
const hub = spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18831", "--db", DB, "--admit"], { stdio: "ignore" });
let failed = false;
try {
  for (let i = 0; i < 50; i++) {
    if (await fetch(HUB + "/v1/me").then(() => true, () => false)) break;
    await sleep(100);
  }
  const { phone } = await Phone.create({ hub: HUB, name: "Test phone", store: memory(), gate: { kek: async () => null } });
  await phone.addSecret("test.api", { hosts: [ECHO] }, c.utf8("sk_live_ADMIT_TEST_0001"));

  // The phone approves, and that alone is not enough.
  const joined = await agent(["join", await phone.invite(), "--name", "atlas"]);
  assert.equal(joined.code, 0, joined.stderr);
  const shown = /fingerprint\s+([0-9A-F ]{19})/.exec(joined.stdout)[1];
  const pending = (await phone.remote()).devices.find((d) => d.status === "pending");
  assert.equal(pending.admitted, false);
  await phone.approveDevice(pending);
  assert.match((await agent(["status"])).stdout, /waiting for the hub's host/);
  let result = await agent(["http", "--secret", "test.api", "--reason", "too early", `http://${ECHO}/a`]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /admitted on the hub's host/);
  assert.equal((await phone.remote()).requests.length, 0, "nothing reached the phone");
  console.log("ok  approved on the phone, still shut out by the hub");

  // The host lists it with the same fingerprint the computer showed, and admits it.
  const listed = (await admin("devices")).stdout;
  assert.ok(listed.includes(shown) && /atlas\s+phone approved, NOT ADMITTED/.test(listed), listed);
  assert.equal((await admin("admit", pending.id)).code, 0);
  assert.match((await agent(["status"])).stdout, /\(active\)/);
  const call = agent(["http", "--secret", "test.api", "--reason", "now", `http://${ECHO}/b`]);
  let request;
  for (let i = 0; i < 50 && !request; i++) { await sleep(100); [request] = (await phone.remote()).requests; }
  await phone.decide(request, { once: true });
  result = await call;
  assert.equal(result.code, 0, result.stderr);
  assert.ok((await phone.events(0)).some((e) => e.type === "device_admitted"));
  console.log("ok  admitted on the hub's host, then usable");

  // The host can refuse a computer, and cannot touch a phone.
  const second = await agent(["join", await phone.invite(), "--name", "rogue"], "two");
  assert.equal(second.code, 0, second.stderr);
  const rogue = (await phone.remote()).devices.find((d) => d.name === "rogue");
  assert.equal((await admin("refuse", rogue.id)).code, 0);
  assert.ok(!(await phone.remote()).devices.some((d) => d.name === "rogue"));
  assert.equal((await admin("admit", phone.state.deviceId)).code, 65);
  console.log("ok  refused on the hub's host");
} catch (e) {
  failed = true;
  console.error("FAILED", e);
} finally {
  execFile("pkill", ["-f", `${BIN}/secret-agent daemon`]);
  hub.kill();
  echo.close();
  rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
