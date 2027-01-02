// Alerts for the native iPhone app, against a stand-in for Apple's push service. Start a hub first:
//   cd hub-cf && wrangler dev --port 18871 --var DEV_SHOW_CODES:1 --var APNS_ORIGIN:http://127.0.0.1:18872 \
//     --var USE_ALERT_SECS:3 --var APNS_KEY_ID:TESTKEY --var APNS_TEAM_ID:TESTTEAM --var "APNS_KEY:$(cat test-key.p8)"
//   APNS_TEST_KEY=test-key.p8 HUB_URL=http://127.0.0.1:18871 node pwa/test/apns.mjs     (after `cargo build`)
// The key is any P-256 key: openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out test-key.p8
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import * as c from "../crypto.js";
import { Phone } from "../phone.js";

const HUB = process.env.HUB_URL || "http://127.0.0.1:18871", BIN = join(process.cwd(), "target/debug/secret-agent");
const publicKey = createPublicKey(readFileSync(process.env.APNS_TEST_KEY));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const memory = () => { const m = new Map(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v) }; };
const got = [];
let answer = [200, ""];
const apple = createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d)).on("end", () => { got.push({ path: req.url, headers: req.headers, body }); res.writeHead(answer[0]).end(answer[1]); });
}).listen(18872, "127.0.0.1");
const arrives = async (n) => { for (let i = 0; i < 80 && got.length < n; i++) await sleep(50); await sleep(150); assert.equal(got.length, n); return got[n - 1]; };

const dir = mkdtempSync("/tmp/sap-"), env = { ...process.env, SECRET_AGENT_HOME: join(dir, "pc") };
const agent = (args, input = "") => new Promise((resolve) => execFile(BIN, args, { env }, (e, stdout, stderr) => resolve({ code: e ? e.code : 0, stdout, stderr })).stdin.end(input));
let daemon, failed = false;
try {
  assert.equal((await Phone.hubInfo(HUB)).apns, true);
  const { phone } = await Phone.create({ hub: HUB, name: "iPhone", store: memory(), gate: { kek: async () => null } });
  const token = "AB".repeat(32), subscribe = (apns) => phone.call("POST", "/v1/push/subscribe", { apns });
  for (const bad of [{}, { token: "xyz" }, { token: "../".repeat(30) }, { token: 5 }]) await assert.rejects(subscribe(bad), /device token/);
  await subscribe({ token, sandbox: true });

  assert.equal((await agent(["join", await phone.invite(), "--name", "Private Mac"])).code, 0);
  let sent = await arrives(1);
  assert.equal(sent.path, `/3/device/${token.toLowerCase()}`);
  assert.equal(sent.headers["apns-topic"], "dev.lightsoft.secretagent");
  assert.equal(sent.headers["apns-push-type"], "alert");
  assert.match(JSON.parse(sent.body).aps.alert.body, /computer wants to join/);
  const [head, claims, signature] = sent.headers.authorization.replace("bearer ", "").split(".");
  assert.deepEqual(JSON.parse(Buffer.from(head, "base64url")), { alg: "ES256", kid: "TESTKEY" });
  assert.equal(JSON.parse(Buffer.from(claims, "base64url")).iss, "TESTTEAM");
  assert.ok(verify("sha256", Buffer.from(`${head}.${claims}`), { key: publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url")));
  console.log("ok  an alert for Apple, signed with the hub's key");

  await phone.approveDevice((await phone.remote()).devices.find((d) => d.status === "pending"));
  daemon = spawn(BIN, ["daemon"], { env, stdio: "ignore" });
  for (let i = 0; i < 50 && !existsSync(join(dir, "pc", "agent.sock")); i++) await sleep(50);
  assert.equal((await agent(["add", "bank.password", "--modes", "run"], "hunter2-hunter2")).code, 0);
  sent = await arrives(2);
  const use = agent(["run", "--need", "bank.password", "--reason", "private reason", "--", "echo", "private-command"]);
  await arrives(3);
  assert.equal(got[2].headers.authorization, got[1].headers.authorization, "the sender token is reused");
  for (const { body } of got) assert.doesNotMatch(body, /bank|private|hunter|echo/i, "Apple learns no name, command or reason");
  console.log("ok  alerts carry no names, commands or reasons");

  // Apple says the app was removed: the hub stops sending.
  const [request] = (await phone.remote()).requests;
  const [deposit] = (await phone.remote()).deposits;
  await phone.rejectDeposit(deposit, request);
  assert.notEqual((await use).code, 0);
  answer = [410, JSON.stringify({ reason: "Unregistered" })];
  await agent(["add", "a", "--modes", "run"], "value-value-1"); await arrives(4);
  await agent(["add", "b", "--modes", "run"], "value-value-2"); await arrives(4);
  // And when the phone turns alerts off.
  answer = [200, ""];
  await subscribe({ token, sandbox: false });
  await agent(["add", "c", "--modes", "run"], "value-value-3"); await arrives(5);
  await phone.call("POST", "/v1/push/unsubscribe", {});
  await agent(["add", "d", "--modes", "run"], "value-value-4"); await arrives(5);
  console.log("ok  no alerts after the app is removed or alerts are turned off");

  // Uses that nobody was asked about. (The hub's minute of quiet is three seconds here.)
  await subscribe({ token, sandbox: false });
  const store = async (name) => {
    assert.equal((await agent(["add", name, "--modes", "run"], "value-" + name)).code, 0);
    await phone.storeDeposit((await phone.remote()).deposits.find((d) => d.name === name), { modes: ["run"], hosts: [], maxSecs: 600 });
  };
  const run = (name) => agent(["run", "--need", name, "--reason", "r", "--minutes", "5", "--", "echo", "private-command"]);
  await store("private.one"); await arrives(6);
  const asked = run("private.one"); await arrives(7);
  await phone.decide((await phone.remote()).requests.find((r) => r.secret_id === "private.one" && r.status === "pending"), { secs: 300 });
  assert.equal((await asked).code, 0);
  await arrives(7); // the approved use itself
  assert.equal((await run("private.one")).code, 0);
  sent = await arrives(8);
  const alert = JSON.parse(sent.body);
  assert.match(alert.aps.alert.body, /used a key without asking/);
  assert.deepEqual([alert.type, alert.aps.sound, sent.headers["apns-collapse-id"]], ["lease_used", undefined, "lease_used"]);
  assert.equal((await run("private.one")).code, 0); await arrives(8);
  await sleep(4000);
  assert.equal((await run("private.one")).code, 0); await arrives(9);

  // A key turned on ahead: its first use is already one that nobody was asked about.
  await store("private.two"); await arrives(10);
  const remote = await phone.remote(), secret = remote.secrets.find((s) => s.id === "private.two"), ck = await phone.vaultKey(remote);
  const [[computer, pinned]] = Object.entries(phone.state.computers), at = Math.floor(Date.now() / 1000);
  const lease = { lease_id: c.randomId(), vault_id: phone.state.vaultLabel, secret_id: secret.id, computer_id: computer, session_id: "", mode: "run", target: "",
    issued_at: at, expires_at: at + 600, max_uses: null, header: null, ahead: true };
  const info = "secret-agent/delivery/v1\n" + c.canonicalJson(lease), sealed = await c.hpkeSeal(pinned.enc_pub, info, c.utf8("value-private.two"));
  const signed = await c.sign(phone.signKey, c.concat(c.utf8(info), c.utf8("\n"), await c.sha256(c.utf8(`${sealed.enc}.${sealed.ct}`))));
  await phone.call("POST", "/v1/access", { delivery: { lease, sealed, signature: signed } });
  assert.equal((await run("private.two")).code, 0); await arrives(11);
  for (const { body } of got) assert.doesNotMatch(body, /private|echo/i);
  assert.equal((await phone.remote()).requests.filter((r) => r.secret_id === "private.two").length, 0);
  console.log("ok  a use without asking alerts the phone: once a minute for a key, not for the use just approved");

  // One command that needs two keys rings once.
  for (const name of ["x", "y"]) { await store(name); }
  await arrives(13);
  const several = run("x,y");
  await arrives(14); await sleep(500); await arrives(14);
  const pending = (await phone.remote()).requests.filter((r) => r.status === "pending");
  assert.deepEqual([pending.length, pending[0].batch === pending[1].batch, typeof pending[0].batch], [2, true, "string"]);
  for (const r of pending) await phone.decide(r, { once: true });
  assert.equal((await several).code, 0);
  console.log("ok  the keys of one command ring once");
} catch (e) {
  failed = true;
  console.error("FAILED", e);
} finally {
  daemon?.kill();
  apple.close();
  rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
