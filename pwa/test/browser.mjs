// Drives the real app in headless Chrome with a virtual authenticator standing
// in for Face ID (with PRF), against a real hub and daemon.
//   node pwa/test/browser.mjs [screenshot-dir]
import { spawn, execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";

const BIN = join(process.cwd(), "target/debug");
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const dir = mkdtempSync(join(tmpdir(), "sab-"));
const APP = "http://localhost:18811/app/", ECHO = "127.0.0.1:18812";
const env = { ...process.env, SECRET_AGENT_HOME: join(dir, "computer"), SECRET_AGENT_SESSION: `claude:${process.pid}` };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const agent = (args, input) => new Promise((resolve) => {
  const child = execFile(join(BIN, "secret-agent"), args, { env }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }));
  child.stdin.end(input ?? "");
});

const echo = http.createServer((req, res) => res.end(JSON.stringify({ path: req.url, auth: req.headers.authorization || null }))).listen(18812, "127.0.0.1");
const hub = spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18811", "--db", join(dir, "hub.db"), "--pwa", join(process.cwd(), "pwa")], { stdio: "ignore" });
const chrome = spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", ["--headless=new", "--remote-debugging-port=18813", `--user-data-dir=${join(dir, "chrome")}`, "--no-first-run", "--window-size=430,900", "about:blank"], { stdio: "ignore" });

let failed = false;
try {
  let target;
  for (let i = 0; i < 60 && !target; i++) {
    await sleep(150);
    target = await fetch("http://127.0.0.1:18813/json").then((r) => r.json()).then((l) => l.find((t) => t.type === "page"), () => null);
  }
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let seq = 0;
  const waiters = new Map(), errors = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && waiters.has(msg.id)) { waiters.get(msg.id)(msg); waiters.delete(msg.id); }
    if (msg.method === "Runtime.exceptionThrown") errors.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
    if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") errors.push(msg.params.args.map((a) => a.value || a.description).join(" "));
  };
  const cdp = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++seq;
    waiters.set(id, (msg) => (msg.error ? reject(new Error(`${method}: ${msg.error.message}`)) : resolve(msg.result)));
    ws.send(JSON.stringify({ id, method, params }));
  });
  const js = async (expression) => {
    const r = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  const until = async (expression, what) => {
    for (let i = 0; i < 80; i++) { if (await js(expression)) return; await sleep(100); }
    throw new Error(`timed out waiting for ${what}: ${await js("document.getElementById('app').innerText.slice(0, 400)")}`);
  };
  const click = (label) => js(`(() => { const b = [...document.querySelectorAll("button")].find((b) => b.textContent.trim().startsWith(${JSON.stringify(label)}) && !b.disabled); if (!b) throw new Error("no button " + ${JSON.stringify(label)}); b.click(); })()`);
  const sees = (textIn) => `document.body.innerText.includes(${JSON.stringify(textIn)})`;
  const shot = async (name) => shots && writeFileSync(join(shots, `${name}.png`), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64"));

  await cdp("Runtime.enable"); await cdp("Page.enable");
  await cdp("Emulation.setDeviceMetricsOverride", { width: 430, height: 900, deviceScaleFactor: 2, mobile: true });
  await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  await cdp("WebAuthn.enable");
  await cdp("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  await cdp("Page.navigate", { url: APP });

  // First run: create the vault with the passkey, see the recovery code once.
  await until(sees("Create your vault"), "the setup screen");
  // The hub address is tucked away: only a self-hosted setup needs it. Served by a hub, the app uses that hub.
  assert.equal(await js(`!!document.getElementById("hub")`), false);
  await click("Use a self-hosted hub");
  assert.equal(await js(`document.getElementById("hub").value`), "http://localhost:18811");
  await shot("1-setup");
  await click("Create vault");
  await until(sees("Save your recovery code"), "the recovery code");
  assert.match(await js(`document.getElementById("recovery-code").textContent`), /^([A-Z2-7]{4} ){12}[A-Z2-7]{4}$/);
  await shot("2-recovery");
  await click("I wrote it down");
  await until(sees("Nothing is waiting"), "the home screen");
  assert.equal(await js(sees("no unlock step")), false, "the virtual authenticator's PRF is in use");
  assert.equal(await js(sees("does not support PRF")), false);

  // The device keys cannot be read out of the page.
  assert.equal(await js(`new Promise((res) => { const o = indexedDB.open("secret-agent"); o.onsuccess = () => { const g = o.result.transaction("kv").objectStore("kv").get("encKey"); g.onsuccess = () => crypto.subtle.exportKey("pkcs8", g.result.privateKey).then(() => res("exported"), () => res("refused")); }; })`), "refused");

  // Pair a computer.
  await click("Devices"); await click("Show the invite");
  await until(`!!document.getElementById("invite")`, "the invite");
  const invite = (await js(`document.getElementById("invite").textContent`)).replace("secret-agent join ", "");
  const joined = await agent(["join", invite, "--name", "Atlas MacBook"]);
  assert.equal(joined.code, 0, joined.stderr);
  const fingerprint = /fingerprint\s+([0-9A-F ]{19})/.exec(joined.stdout)[1];
  await click("Requests");
  await until(sees("A computer wants to join"), "the join request");
  await until(sees(fingerprint), "the same fingerprint as the computer shows");
  await shot("3-computer");
  await click("Allow this computer");
  await until(sees("can now ask for secrets"), "the approval");

  // A key typed on the computer, confirmed on the phone.
  assert.equal((await agent(["add", "stripe.prod", "--hosts", ECHO], "sk_live_typed_on_the_pc_7Q2M")).code, 0);
  await until(sees("New key from a computer"), "the deposit");
  await until(sees("28 characters, ends in 7Q2M"), "the value hint");
  await shot("4-new-key");
  await click("Store");
  await until(sees("stripe.prod stored"), "the stored key");

  // An agent asks; approve 15 minutes on the phone.
  const call = agent(["http", "--secret", "stripe.prod", "--reason", "Check the live balance before I reconcile today's payouts", "--minutes", "15", `http://${ECHO}/v1/balance`]);
  await until(sees("Approve access?") + " && " + sees("Approve"), "the request");
  await shot("5-request");
  await click("Approve");
  const result = await call;
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { path: "/v1/balance", auth: "Bearer [redacted]" });
  await agent(["http", "--secret", "stripe.prod", "--reason", "again", `http://${ECHO}/v1/charges`]);

  await click("Leases");
  await until(sees("2 uses"), "the live lease with its uses");
  await until(`/1[34]:\\d\\d/.test(document.querySelector(".ring span")?.textContent || "")`, "the countdown");
  await shot("6-leases");
  await click("Revoke all");
  await until(sees("No computer holds a secret"), "the revocation");
  await sleep(800);
  assert.match((await agent(["status"])).stdout, /leases\s+none/);

  await click("Activity");
  await until(sees("Used · stripe.prod"), "the activity log");
  await shot("7-activity");

  // Reload: the keys are still there, and the vault still opens with the passkey.
  await cdp("Page.reload");
  await until(sees("Nothing is waiting"), "the app after a reload");
  const again = agent(["http", "--secret", "stripe.prod", "--reason", "after reload", `http://${ECHO}/v1/x`]);
  await until(sees("Approve"), "a request after reload");
  await click("Approve");
  assert.equal((await again).code, 0);

  assert.deepEqual(errors.filter((e) => !/favicon/.test(e)), []);
  console.log("ok  browser run: setup, pairing, key from the PC, approval, leases, revoke, reload");
} catch (e) {
  failed = true;
  console.error("FAILED", e);
} finally {
  execFile("pkill", ["-f", `${BIN}/secret-agent daemon`]);
  chrome.kill(); hub.kill(); echo.close();
  await sleep(400);
  rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
