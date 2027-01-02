// One command that needs several keys asks for all of them at once, end to end: the
// terminal phone, a real hub and a real daemon. Run from the repository root after `cargo build`:
//   node phone-sim/test/batch.mjs            (HUB_URL=… for a hub that is already running)
import { spawn, execFile } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";

const BIN = join(process.cwd(), "target/debug");
const dir = mkdtempSync("/tmp/sab-"); // Short enough for a Unix socket.
const HUB = process.env.HUB_URL || "http://127.0.0.1:18863";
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
const status = async (pc) => (await agent(pc, ["status"])).stdout;
const until = async (what, check) => { for (let i = 0; i < 80; i++) { if (await check()) return; await sleep(100); } throw new Error(`timed out: ${what}`); };
/** The ids that wait on the phone, by key. */
const waiting = async () => Object.fromEntries([...(await phone(["pending"])).matchAll(/^request\s+(\S+)\s+(.*)$/gm)].map(([, id, rest]) => [["one", "two", "three"].find((k) => rest.includes(k)), id]));
const both = async (...names) => { let w; await until("the requests: " + names, async () => { w = await waiting(); return Object.keys(w).length === names.length && names.every((n) => w[n]); }); return w; };
const run = (need) => agent("a", ["run", "--need", need, "--reason", "test", "--", "sh", "-c", '[ "$ONE $TWO" = "value-1 value-2" ] && echo both']);

const children = [];
let failed = false;
try {
  if (!process.env.HUB_URL) children.push(spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18863", "--db", join(dir, "hub.db")], { stdio: ["ignore", "ignore", "inherit"] }));
  await until("the hub", () => fetch(HUB + "/v1/me").then(() => true, () => false));
  const invite = /secret-agent join (\S+)/.exec(await phone(["init", "--hub", HUB]))[1];
  assert.equal((await agent("a", ["join", invite, "--name", "a"])).code, 0);
  await phone(["approve-device", /^device\s+(\S+)/m.exec(await phone(["pending"]))[1]]);
  children.push(spawn(join(BIN, "secret-agent"), ["daemon"], { env: { ...process.env, ...home("a") }, stdio: "ignore" }));
  await until("the daemon", () => existsSync(join(dir, "a", "agent.sock")));
  await phone(["add", "one", "--modes", "run"], "value-1");
  await phone(["add", "two", "--modes", "run"], "value-2");
  await phone(["add", "three", "--hosts", "api.example.com"], "value-3");

  // Both wait at the same time, and the second may be answered first.
  let call = run("one,two"), ids = await both("one", "two");
  await phone(["approve", ids.two]);
  await phone(["approve", ids.one]);
  let r = await call;
  assert.deepEqual([r.code, r.stdout.trim()], [0, "both"], r.stderr);
  console.log("ok  the keys of one command wait on the phone together");

  // Without one of them the command cannot run, so the other is not asked for any longer.
  call = run("one,two"); ids = await both("one", "two");
  await phone(["deny", ids.two]);
  r = await call;
  assert.equal(r.code, 77); assert.match(r.stderr, /denied on the phone/);
  await both();
  console.log("ok  refusing one takes the other back");

  // Access that was ended again before the last answer is not used.
  call = run("one,two"); ids = await both("one", "two");
  await phone(["approve", ids.one]);
  await until("the lease", async () => /lease\s+one/.test((await agent("a", ["status"])).stdout));
  await phone(["revoke", "--secret", "one"]);
  await until("the revocation", async () => !/lease\s+one/.test((await agent("a", ["status"])).stdout));
  await phone(["approve", ids.two]);
  r = await call;
  assert.equal(r.code, 70); assert.match(r.stderr, /access to one ended/);
  console.log("ok  a key that was revoked meanwhile is not used");

  // What cannot be allowed anyway rings for nothing.
  await phone(["revoke", "--all"]);
  for (const [need, code] of [["one,nothing", 66], ["one,three", 77]]) assert.equal((await run(need)).code, code);
  await both();
  console.log("ok  nothing is asked for when one key is missing or not for commands");
} catch (e) {
  failed = true;
  console.error("FAILED", e);
} finally {
  for (const child of children) child.kill();
  await sleep(300);
  rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
