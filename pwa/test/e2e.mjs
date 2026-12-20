// Drives the phone app's own code (phone.js, crypto.js) against a real hub
// and a real daemon. Run from the repository root after `cargo build`:
//   node pwa/test/e2e.mjs
import { spawn, execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { Phone, valueHint, liveLeases } from "../phone.js";
import * as c from "../crypto.js";

const BIN = join(process.cwd(), "target/debug");
const dir = mkdtempSync(join(tmpdir(), "sa-"));
// HUB_URL=… runs the same scenario against a hub that is already up (for example `wrangler dev`).
const HUB = process.env.HUB_URL || "http://127.0.0.1:18801", ECHO = "127.0.0.1:18802";
const env = { ...process.env, SECRET_AGENT_HOME: join(dir, "computer"), SECRET_AGENT_SESSION: `test:${process.pid}` };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const memory = () => { const m = new Map(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v) }; };

const agent = (args, input) => new Promise((resolve) => {
  const child = execFile(join(BIN, "secret-agent"), args, { env }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }));
  if (input !== undefined) child.stdin.end(input); else child.stdin.end();
});

const echo = http.createServer((req, res) => res.end(JSON.stringify({ path: req.url, auth: req.headers.authorization || null }))).listen(18802, "127.0.0.1");
const hub = process.env.HUB_URL ? { kill() {}, on() {} } : spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18801", "--db", join(dir, "hub.db")], { stdio: ["ignore", "ignore", "inherit"] });
hub.on("exit", (code) => code && console.error("hub exited with", code));
let failed = false;
try {
  for (let i = 0; i < 50; i++) {
    if (await fetch(HUB + "/v1/me").then(() => true, () => false)) break;
    await sleep(100);
  }

  // The recovery code's text form agrees with the Rust core's vector.
  assert.equal(c.recoveryText(new Uint8Array(32)), Array(13).fill("AAAA").join("-"));

  // A phone with a biometric gate (a stand-in for a passkey's PRF output).
  const prf = c.randomBytes(32);
  let gateUses = 0;
  const gate = { kek: async () => { gateUses++; return prf; } };
  const store = memory();
  const { phone, recovery } = await Phone.create({ hub: HUB, name: "Test phone", store, gate });
  assert.match(recovery, /^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);
  console.log("ok  vault created");

  // A computer joins; the phone compares fingerprints and approves.
  const joined = await agent(["join", await phone.invite(), "--name", "atlas"]);
  assert.equal(joined.code, 0, joined.stderr);
  const shown = /fingerprint\s+([0-9A-F ]{19})/.exec(joined.stdout)[1];
  const pending = (await phone.remote()).devices.find((d) => d.status === "pending");
  assert.equal(await c.fingerprint(pending.sign_pub, pending.enc_pub), shown);
  await phone.approveDevice(pending);
  console.log("ok  computer joined, fingerprints match");

  // A secret stored on the phone.
  await phone.addSecret("test.api", { hosts: [ECHO], modes: ["http", "run"], maxSecs: 600 }, c.utf8("sk_live_FROM_PHONE_9876"));
  assert.match((await agent(["ls"])).stdout, /test\.api\s+modes=http,run\s+max 600s/);

  // The agent asks; the phone approves a 5-minute lease; Rust opens what JS sealed and signed.
  const answer = async (choice) => {
    for (let i = 0; i < 50; i++) {
      const [request] = (await phone.remote()).requests;
      if (request) return phone.decide(request, choice);
      await sleep(100);
    }
    throw new Error("no request arrived");
  };
  const ask = async (args, choice) => {
    const call = agent(args);
    const lease = await answer(choice).catch(async (e) => {
      throw new Error(`${e.message}; the agent said: ${JSON.stringify(await Promise.race([call, sleep(1500).then(() => "still waiting")]))}`);
    });
    return [await call, lease];
  };
  // A revocation reaches the daemon through the hub's event stream, a moment later.
  const revoked = async () => {
    for (let i = 0; i < 100; i++) {
      if (/leases\s+none/.test((await agent(["status"])).stdout)) return;
      await sleep(100);
    }
    throw new Error("the daemon still holds a lease after revocation");
  };
  const before = gateUses;
  let [result, lease] = await ask(["http", "--secret", "test.api", "--reason", "check", "--minutes", "5", `http://${ECHO}/v1/a`], { secs: 300 });
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { path: "/v1/a", auth: "Bearer [redacted]" });
  assert.equal(lease.expires_at - lease.issued_at, 300);
  assert.equal(gateUses, before + 1, "one approval is one biometric check");
  result = await agent(["http", "--secret", "test.api", "--reason", "again", `http://${ECHO}/v1/b`]);
  assert.equal(JSON.parse(result.stdout).path, "/v1/b");
  console.log("ok  lease approved on the phone, used twice by the daemon");

  // The phone sees it as live, and revoking ends it on the computer.
  await sleep(300);
  let live = liveLeases(await phone.events(0));
  assert.equal(live.length, 1);
  assert.equal(live[0].uses, 2);
  await phone.revoke({ lease_id: live[0].lease_id });
  await revoked();
  assert.equal(liveLeases(await phone.events(0)).length, 0);
  console.log("ok  revoked from the phone");

  // The lease cannot exceed the secret's maximum, whatever is asked or chosen.
  [result, lease] = await ask(["http", "--secret", "test.api", "--reason", "long", "--minutes", "600", `http://${ECHO}/v1/c`], { secs: 36000 });
  assert.equal(lease.expires_at - lease.issued_at, 600);
  await phone.revoke({ all: true });
  await revoked();

  // Deny, and run with masking.
  [result] = await ask(["http", "--secret", "test.api", "--reason", "no", `http://${ECHO}/v1/d`], null);
  assert.equal(result.code, 77);
  [result] = await ask(["run", "--need", "test.api", "--reason", "print", "--", "sh", "-c", "echo v=$TEST_API"], { once: true });
  assert.equal(result.stdout.trim(), "v=[redacted]");
  console.log("ok  deny, single use, run with masking");

  // A key typed on the computer: sealed there by Rust, opened and confirmed here.
  result = await agent(["add", "github.token", "--hosts", ECHO, "--header", "Authorization: token {}"], "ghp_FROM_COMPUTER_wxyz\n");
  assert.equal(result.code, 0, result.stderr);
  const [deposit] = (await phone.remote()).deposits;
  assert.equal(valueHint(await phone.openDeposit(deposit)), "22 characters, ends in wxyz");
  assert.deepEqual(deposit.suggested.hosts, [ECHO]);
  await phone.storeDeposit(deposit, { hosts: deposit.suggested.hosts, header: deposit.suggested.header, maxSecs: 900 });
  [result] = await ask(["http", "--secret", "github.token", "--reason", "gh", `http://${ECHO}/gh`], { once: true });
  assert.equal(JSON.parse(result.stdout).auth, "token [redacted]");
  console.log("ok  key entered on the computer, confirmed on the phone");

  // A key stored without hosts has no destination limit; one that names hosts is held to them.
  await phone.addSecret("anywhere.key", { maxSecs: 600 }, c.utf8("sk_live_NO_HOST_LIMIT_55"));
  assert.match((await agent(["ls"])).stdout, /anywhere\.key\s+modes=http\s/);
  [result] = await ask(["http", "--secret", "anywhere.key", "--reason", "no limit", `http://${ECHO}/v1/any`], { once: true });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).path, "/v1/any");
  result = await agent(["http", "--secret", "test.api", "--reason", "wrong host", "http://localhost:1/x"]);
  assert.equal(result.code, 77, "a key that names hosts is refused elsewhere");
  console.log("ok  a key without hosts goes anywhere, a key with hosts does not");

  // A second computer pairs by showing a code that the phone scans: no invite, no fingerprint to compare.
  {
    assert.equal(c.b64u(await c.sha256(c.utf8("secret-agent/pair/v1\nAAAAAAAAAAAAAAAAAAAAAA"))), "XVaQ_DJ9Eeg7hQyVyWByDBP1_FurMJ7IfImo7uADVMA");
    const env2 = { ...env, SECRET_AGENT_HOME: join(dir, "scanned") };
    const shown = spawn(join(BIN, "secret-agent"), ["pair", "--hub", HUB, "--name", "borealis", "--code-only"], { env: env2, stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    shown.stdout.on("data", (d) => (out += d));
    const done = new Promise((resolve) => shown.on("exit", resolve));
    for (let i = 0; i < 50 && !out.includes("\n"); i++) await sleep(100);
    const scan = await phone.readPairCode(out.split("\n")[0]);
    assert.equal(scan.name, "borealis");
    await assert.rejects(phone.readPairCode("sa1.nope"), /not a computer/);
    await phone.pairScanned(scan);
    assert.equal(await done, 0);
    assert.match(out, /borealis is paired with Test phone/);
    const agent2 = (args) => new Promise((resolve) => execFile(join(BIN, "secret-agent"), args, { env: env2 }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr })).stdin.end());
    assert.match((await agent2(["status"])).stdout, /borealis \(active\)/);
    const call = agent2(["http", "--secret", "test.api", "--reason", "from the scanned computer", `http://${ECHO}/v1/scan`]);
    await answer({ once: true });
    assert.equal(JSON.parse((await call).stdout).path, "/v1/scan");
    console.log("ok  a computer paired by scanning its code, then used a key");
  }

  // A phone may separately trust a Mac to approve one local use. Test keys stand
  // in for the two user-presence keys in the Mac's Secure Enclave.
  {
    const sign = await c.newSignKey(), enc = await c.newEncKey();
    const code = { computer: pending.id, sign_pub: await c.publicOf(sign), enc_pub: await c.publicOf(enc) };
    const scan = await phone.readMacCode("sa-mac1." + c.b64u(c.utf8(JSON.stringify(code))));
    await assert.rejects(phone.checkMacCode({ ...code, enc_pub: pending.sign_pub }));
    await assert.rejects(phone.checkMacCode({ ...code, sign_pub: code.sign_pub + "=" }));
    const send = phone.call.bind(phone);
    let enable;
    phone.call = async (...args) => {
      if (args[1].endsWith("/mac-approval")) enable = args;
      return send(...args);
    };
    await phone.enableMacApproval(scan);
    phone.call = send;
    const rpc = async body => JSON.parse((await agent(["rpc"], JSON.stringify(body))).stdout);
    assert.ok((await rpc({ op: "status" })).mac_signer === code.sign_pub);
    const call = agent(["http", "--secret", "test.api", "--reason", "one Mac use", "http://" + ECHO + "/mac"]);
    let req;
    for (let i = 0; !req && i < 50; i++) {
      await sleep(100);
      [req] = (await rpc({ op: "status" })).waiting;
    }
    assert.ok(req);
    const { grant, secret } = await rpc({ op: "mac-key", id: req.id, mac_nonce: req.mac_nonce });
    const { sealed: wrap, ...scope } = grant;
    const ck = await c.hpkeOpen(enc, "secret-agent/mac-key/v1\n" + c.canonicalJson(scope), wrap);
    const value = await c.aeadOpen(ck, "secret-agent/secret/v1\n" + secret.meta, secret.box);
    ck.fill(0);
    const now = Math.floor(Date.now() / 1000);
    const lease = {
      lease_id: req.mac_nonce, vault_id: scope.vault, secret_id: req.secret, computer_id: pending.id,
      session_id: req.session, mode: req.mode, target: req.target, issued_at: now, expires_at: now + 60,
      max_uses: 1, header: JSON.parse(secret.meta).header,
    };
    const info = "secret-agent/delivery/v1\n" + c.canonicalJson(lease);
    const sealed = await c.hpkeSeal(scope.recipient, info, value);
    value.fill(0);
    const signature = await c.sign(sign, c.concat(c.utf8(info + "\n"), await c.sha256(c.utf8(sealed.enc + "." + sealed.ct))));
    const body = JSON.stringify({ approve: true, delivery: { lease, sealed, signature } });
    const post = async (key, path) => fetch(HUB + path, {
      method: "POST", body, headers: await c.requestHeaders(key, pending.id, "POST", path, body),
    });
    const path = "/v1/requests/" + req.id + "/mac-decision";
    assert.equal((await post(await c.newSignKey(), path)).status, 401);
    assert.equal((await post(sign, "/v1/requests/" + req.id + "/decide")).status, 401);
    assert.equal((await post(sign, path)).status, 200);
    const result = await call;
    assert.equal(result.code, 0);
    assert.equal(JSON.parse(result.stdout).auth, "Bearer [redacted]");
    await phone.disableMacApproval(pending.id);
    await assert.rejects(send(...enable), e => e.status === 409, "old grant cannot be replayed after revocation");
    assert.ok(!(await rpc({ op: "status" })).mac_signer);
    assert.ok([401, 403].includes((await post(sign, path)).status));
    console.log("ok  Mac approval, one local use, invalid signer rejection and revocation");
  }

  // A phone without the gate's key cannot open the vault, even with the device keys.
  const noFace = new Phone(store, { kek: async () => c.randomBytes(32) }, phone.state, phone.signKey, phone.encKey);
  await assert.rejects(noFace.vaultKey(await phone.remote()), /passkey does not open/);

  // A hub that swaps a computer's key gets nothing: the phone seals to the key it pinned.
  assert.equal(phone.keyChanged({ id: pending.id, kind: "computer", status: "active", enc_pub: "other", sign_pub: pending.sign_pub }), true);

  // A new phone takes over with the recovery code; computers must join again.
  const store2 = memory();
  const phone2 = await Phone.restore({ hub: HUB, name: "New phone", recovery, store: store2, gate: { kek: async () => null } });
  const remote = await phone2.remote();
  assert.deepEqual(remote.secrets.map((s) => s.id).sort(), ["anywhere.key", "github.token", "test.api"]);
  assert.equal((await phone2.vaultKey(remote)).length, 32);
  assert.equal(remote.devices.length, 1);
  await assert.rejects(phone.remote(), /unknown device/);
  assert.notEqual((await agent(["ls"])).code, 0);
  await assert.rejects(Phone.restore({ hub: HUB, name: "x", recovery: c.recoveryText(c.randomBytes(32)), store: memory(), gate: { kek: async () => null } }), /does not match/);
  console.log("ok  restored on a new phone with the recovery code");

  // The phone deletes the vault. A computer holding a lease loses it, the hub forgets
  // the vault, the recovery code stops working, and the phone forgets its keys.
  {
    const env3 = { ...env, SECRET_AGENT_HOME: join(dir, "deleted") };
    const agent3 = (args) => new Promise((resolve) => execFile(join(BIN, "secret-agent"), args, { env: env3 }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr })).stdin.end());
    const shown = spawn(join(BIN, "secret-agent"), ["pair", "--hub", HUB, "--name", "cassini", "--code-only"], { env: env3, stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    shown.stdout.on("data", (d) => (out += d));
    const done = new Promise((resolve) => shown.on("exit", resolve));
    for (let i = 0; i < 50 && !out.includes("\n"); i++) await sleep(100);
    await phone2.pairScanned(await phone2.readPairCode(out.split("\n")[0]));
    assert.equal(await done, 0);
    const call = agent3(["http", "--secret", "test.api", "--reason", "before the vault is deleted", "--minutes", "5", `http://${ECHO}/v1/del`]);
    let request;
    for (let i = 0; i < 50 && !request; i++) { [request] = (await phone2.remote()).requests; if (!request) await sleep(100); }
    await phone2.decide(request, { secs: 300 });
    assert.equal(JSON.parse((await call).stdout).path, "/v1/del");
    assert.doesNotMatch((await agent3(["status"])).stdout, /leases\s+none/);

    await assert.rejects(phone2.call("POST", "/v1/vault/delete", { vault_id: "000000000000000000000000" }), /must name this vault/);
    await phone2.deleteVault();
    assert.equal(await Phone.load(store2, { kek: async () => null }), null);
    await assert.rejects(phone2.remote(), /unknown device/);
    await assert.rejects(Phone.restore({ hub: HUB, name: "x", recovery, store: memory(), gate: { kek: async () => null } }), /does not match/);
    let ended = false;
    for (let i = 0; i < 150 && !ended; i++) { ended = /leases\s+none/.test((await agent3(["status"])).stdout); if (!ended) await sleep(100); }
    assert.ok(ended, "the computer still holds a lease after the vault was deleted");
    assert.notEqual((await agent3(["http", "--secret", "test.api", "--reason", "after", `http://${ECHO}/v1/after`])).code, 0);
    console.log("ok  the vault deleted: leases end, the hub forgets it, the recovery code stops working");
  }
} catch (e) {
  failed = true;
  console.error("FAILED", e);
} finally {
  await agent(["revoke"]).catch(() => {});
  execFile("pkill", ["-f", `${BIN}/secret-agent daemon`]);
  hub.kill(); echo.close();
  await sleep(200);
  rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
