// Access the phone opens ahead of any request, end to end: the terminal phone, a
// real hub and real daemons. Run from the repository root after `cargo build`:
//   node phone-sim/test/access.mjs            (HUB_URL=… for a hub that is already running)
import { spawn, execFile } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { join } from "node:path";
import assert from "node:assert/strict";

const BIN = join(process.cwd(), "target/debug");
const dir = mkdtempSync("/tmp/saa-"); // Short enough for a Unix socket.
const HUB = process.env.HUB_URL || "http://127.0.0.1:18861";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const exec = (name, args, env, input) => new Promise((resolve) => {
  const child = execFile(join(BIN, name), args, { env: { ...process.env, ...env }, timeout: 20000 }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }));
  child.stdin.end(input ?? "");
});
const phone = async (args, input) => {
  const r = await exec("secret-agent-phone", args, { SECRET_AGENT_PHONE_HOME: join(dir, "phone") }, input);
  assert.equal(r.code, 0, r.stderr);
  return r.stdout;
};
const home = (pc) => ({ SECRET_AGENT_HOME: join(dir, pc) });
const agent = (pc, args, session = `test:${process.pid}`) => exec("secret-agent", args, { ...home(pc), SECRET_AGENT_SESSION: session });
const get = (pc, name, session) => agent(pc, ["http", "--secret", name, "--reason", "test", `http://${ECHO}/${name}`], session);
const status = async (pc) => (await agent(pc, ["status"])).stdout;
const until = async (what, check) => { for (let i = 0; i < 80; i++) { if (await check()) return; await sleep(100); } throw new Error(`timed out: ${what}`); };
/** True when a call rings the phone. It is then denied. */
const asks = async (call) => {
  let over = false;
  const done = call().then((r) => { over = true; return r; });
  for (let i = 0; i < 100 && !over; i++) {
    const id = /^request\s+(\S+)/m.exec(await phone(["pending"]))?.[1];
    if (id) { await phone(["deny", id]); assert.equal((await done).code, 77); return true; }
    await sleep(75);
  }
  const r = await done;
  assert.equal(r.code, 0, r.stderr);
  return false;
};

const children = [], daemons = {};
const daemon = async (pc) => {
  rmSync(join(dir, pc, "agent.sock"), { force: true });
  children.push(daemons[pc] = spawn(join(BIN, "secret-agent"), ["daemon"], { env: { ...process.env, ...home(pc) }, stdio: "ignore" }));
  await until("the daemon", () => existsSync(join(dir, pc, "agent.sock")));
};
const echo = http.createServer((req, res) => res.end(req.url)).listen(0, "127.0.0.1");
await new Promise((r) => echo.on("listening", r));
const ECHO = `127.0.0.1:${echo.address().port}`;
let failed = false;
try {
  if (!process.env.HUB_URL) children.push(spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18861", "--db", join(dir, "hub.db")], { stdio: ["ignore", "ignore", "inherit"] }));
  await until("the hub", () => fetch(HUB + "/v1/me").then(() => true, () => false));
  const invite = /secret-agent join (\S+)/.exec(await phone(["init", "--hub", HUB]))[1];
  const ids = {};
  for (const pc of ["a", "b"]) {
    assert.equal((await agent(pc, ["join", invite, "--name", pc])).code, 0);
    ids[pc] = /^device\s+(\S+)/m.exec(await phone(["pending"]))[1];
    await phone(["approve-device", ids[pc]]);
    await daemon(pc);
  }
  await phone(["add", "api", "--hosts", ECHO, "--modes", "http,run", "--max-secs", "600"], "value-of-the-api-key");
  await phone(["add", "other", "--hosts", ECHO], "value-of-the-other-key");

  // Opened ahead: every agent session on that computer uses it, with no request.
  await phone(["open", "api", "--computer", ids.a, "--secs", "99999"]);
  await until("the access arrives", async () => /api\s+run\s+any command/.test(await status("a")));
  for (const session of [`one:${process.pid}`, `two:${process.pid}`]) assert.equal(await asks(() => get("a", "api", session)), false);
  const ran = await agent("a", ["run", "--need", "api", "--reason", "test", "--", "sh", "-c", "echo got ${#API}"]);
  assert.equal(ran.stdout.trim(), "got 20", ran.stderr);
  const left = /lease\s+api\s+http\s+\S+\s+(\d+):/.exec(await status("a"));
  assert.ok(left && Number(left[1]) >= 479 && Number(left[1]) <= 480, "the chosen time, up to eight hours");
  assert.match(await phone(["log"]), /used\s+api · one:\d+ · GET/, "the record names the session");
  console.log("ok  a key opened ahead is used without asking, by any session, for the chosen time");

  // Nothing beyond it: another key, another computer, a host outside the policy.
  assert.equal(await asks(() => get("a", "other")), true);
  assert.equal(await asks(() => get("b", "api")), true);
  assert.equal((await agent("a", ["http", "--secret", "api", "--reason", "x", "https://elsewhere.example/"])).code, 77);
  console.log("ok  other keys, computers and hosts are not included");

  // It survives a restart of the daemon, and ends when the phone says so.
  daemons.a.kill();
  await sleep(300);
  await daemon("a");
  assert.equal(await asks(() => get("a", "api")), false);
  await phone(["revoke", "--secret", "api"]);
  await until("the revocation arrives", async () => /leases\s+none/.test(await status("a")));
  assert.equal(await asks(() => get("a", "api")), true);
  daemons.a.kill();
  await sleep(300);
  await daemon("a");
  assert.equal(await asks(() => get("a", "api")), true, "a restart does not bring it back");
  console.log("ok  it survives a restart, and a revocation ends it for good");

  // The computer can end it too, and a short one ends by itself.
  await phone(["open", "api", "--computer", ids.a]);
  await until("the access arrives", async () => /api\s+run\s+any command/.test(await status("a")));
  assert.match((await agent("a", ["revoke", "api"])).stdout, /Ended 2/);
  assert.equal(await asks(() => get("a", "api")), true);
  await phone(["open", "api", "--computer", ids.a, "--secs", "4"]);
  assert.equal(await asks(() => get("a", "api")), false);
  await sleep(4500);
  assert.equal(await asks(() => get("a", "api")), true);

  // While the computer is off, it waits at the hub. Deleting the key takes it back.
  daemons.a.kill();
  await sleep(300);
  await phone(["open", "api", "--computer", ids.a]);
  await phone(["rm", "api"]);
  await phone(["add", "api", "--hosts", ECHO], "another-value");
  await daemon("a");
  assert.equal(await asks(() => get("a", "api")), true);
  console.log("ok  the computer, the clock and deleting the key end it as well");
} catch (e) {
  failed = true;
  console.error("FAILED", e);
} finally {
  for (const child of children) child.kill();
  echo.close();
  await sleep(300);
  rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
