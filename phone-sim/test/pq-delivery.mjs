// Run after cargo build --workspace --features pq-delivery.
// For a local Worker, set HUB_URL=http://127.0.0.1:PORT.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const hub = process.env.HUB_URL || "http://127.0.0.1:18861";
assert.match(hub, /^http:\/\/127\.0\.0\.1:\d+$/);
const bin = (name) => join(process.cwd(), "target/debug", name);
const dir = mkdtempSync("/tmp/sa-pq-"); // Short enough for a Unix socket.
const services = [];
const value = randomBytes(24).toString("hex");
let calls = 0;
const endpoint = createServer((req, res) => {
  calls++;
  res.end(req.headers.authorization === `Bearer ${value}` ? "ok" : "wrong credential");
});

function start(name, args, env) {
  const child = spawn(bin(name), args, { env, stdio: "ignore" });
  services.push(child);
}
async function waitFor(probe) {
  for (let i = 0; i < 80; i++) {
    assert.ok(services.every((s) => s.exitCode === null), "local service exited early");
    const result = await probe();
    if (result) return result;
    await sleep(75);
  }
  assert.fail("local test timed out");
}

async function scenario(phonePQ, agentPQ) {
  const home = join(dir, `${phonePQ}-${agentPQ}`);
  const env = { ...process.env, SECRET_AGENT_PHONE_HOME: join(home, "phone"),
    SECRET_AGENT_HOME: join(home, "agent"), SECRET_AGENT_SESSION: `test:${process.pid}` };
  const run = (name, args, input) => new Promise((resolve) => {
    execFile(bin(name), args, { env, timeout: 15000 }, (err, stdout, stderr) =>
      resolve({ code: err ? err.code : 0, stdout, stderr })).stdin.end(input);
  });
  const phone = async (args, input, expected = 0) => {
    const result = await run("secret-agent-phone", args, input);
    assert.equal(result.code, expected, result.stderr);
    return result.stdout;
  };

  await phone(["init", "--hub", hub, ...(phonePQ ? ["--pq-delivery"] : [])]);
  const invite = (await phone(["invite"])).trim();
  const [prefix, payload] = invite.split(".");
  assert.equal(prefix, phonePQ ? "sa-pq1" : "sa1");
  // Simulate a mismatched enrollment. Neither end may silently change profile.
  const joined = await run("secret-agent", ["join", `${agentPQ ? "sa-pq1" : "sa1"}.${payload}`, "--name", "test"]);
  assert.equal(joined.code, 0, joined.stderr);
  const pending = await phone(["pending"]);
  const fingerprint = /fingerprint\s+([0-9A-F ]{19})/.exec(joined.stdout)[1];
  assert.ok(pending.includes(fingerprint));
  await phone(["approve-device", /^device\s+(\S+)/m.exec(pending)[1]]);
  const host = `127.0.0.1:${endpoint.address().port}`;
  await phone(["add", "sample", "--hosts", host], value);
  start("secret-agent", ["daemon"], env);
  await waitFor(() => existsSync(join(env.SECRET_AGENT_HOME, "agent.sock")));

  async function decide(action) {
    const before = calls;
    const request = run("secret-agent", ["http", "--secret", "sample", "--reason", "test", `http://${host}/`]);
    const match = await waitFor(async () => /^request\s+(\S+)/m.exec(await phone(["pending"])));
    const mismatch = phonePQ !== agentPQ;
    await phone([action, match[1]], undefined, mismatch ? 77 : 0);
    const result = await request;
    const allowed = action === "approve" && !mismatch;
    assert.equal(result.code, allowed ? 0 : 77, result.stderr);
    assert.equal(calls - before, allowed ? 1 : 0);
    if (allowed) assert.equal(result.stdout.trim(), "ok");
    if (mismatch) assert.match(result.stderr, /PQ offer/);
  }

  await decide("approve");
  if (phonePQ && agentPQ) await decide("deny"); // The first lease had one use.
  console.log(`ok  phone=${prefix}, daemon=${agentPQ ? "sa-pq1" : "sa1"}`);
}

try {
  endpoint.listen(0, "127.0.0.1");
  await once(endpoint, "listening");
  if (!process.env.HUB_URL) {
    start("secret-agent-hub", ["--listen", new URL(hub).host, "--db", join(dir, "hub.db")]);
  }
  await waitFor(() => fetch(hub + "/v1/me", { redirect: "error" }).then(() => true, () => false));
  await scenario(true, true);
  await scenario(true, false);
  await scenario(false, true);
  await scenario(false, false);
} finally {
  endpoint.close();
  await Promise.all(services.map(async (child) => {
    if (child.exitCode === null && child.signalCode === null && child.kill()) await once(child, "exit");
  }));
  rmSync(dir, { recursive: true, force: true });
}
