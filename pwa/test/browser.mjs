// Drives the real app in headless Chrome with a virtual authenticator standing
// in for Face ID (with PRF), against a real hub and daemon.
//   node pwa/test/browser.mjs [screenshot-dir]
import { spawn, execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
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

  const tap = (id) => js(`(() => { const b = document.getElementById(${JSON.stringify(id)}); if (!b) throw new Error("no #" + ${JSON.stringify(id)}); if (b.disabled) throw new Error("#" + ${JSON.stringify(id)} + " is disabled"); b.click(); })()`);
  const screen = (name) => until(`document.getElementById("app")?.dataset.screen === ${JSON.stringify(name)}`, `the ${name} screen`);
  const has = (id) => until(`!!document.getElementById(${JSON.stringify(id)}) && !document.getElementById(${JSON.stringify(id)}).disabled`, `#${id}`);
  const textOf = (sel) => js(`document.querySelector(${JSON.stringify(sel)})?.textContent ?? ""`);

  // First run: create the vault with the passkey, see the recovery code once.
  await screen("setup");
  // The hub address is tucked away: only a self-hosted setup needs it. Served by a hub, the app uses that hub.
  await tap("advanced");
  assert.equal(await js(`document.getElementById("hub-url").value`), "http://localhost:18811");
  await shot("1-setup");
  await tap("setup-submit");
  await screen("recovery");
  assert.match((await textOf("#recovery-code")).replace(/\s+/g, " ").trim(), /^([A-Z2-7]{4}[ -]){12}[A-Z2-7]{4}$/);
  await shot("2-recovery");
  await tap("finish-recovery");
  await screen("home");
  await shot("3-home-quiet");

  // The device keys cannot be read out of the page.
  assert.equal(await js(`new Promise((res) => { const o = indexedDB.open("secret-agent"); o.onsuccess = () => { const g = o.result.transaction("kv").objectStore("kv").get("encKey"); g.onsuccess = () => crypto.subtle.exportKey("pkcs8", g.result.privateKey).then(() => res("exported"), () => res("refused")); }; })`), "refused");

  // Pair a computer: the phone shows the same fingerprint the computer printed.
  await tap("open-devices"); await has("make-invite"); await tap("make-invite");
  await has("invite-home");
  const invite = (await textOf("#invite-command")).replace("secret-agent join ", "").trim();
  const joined = await agent(["join", invite, "--name", "Atlas MacBook"]);
  assert.equal(joined.code, 0, joined.stderr);
  const fingerprint = /fingerprint\s+([0-9A-F ]{19})/.exec(joined.stdout)[1];
  await tap("invite-home");
  await has("review-next"); await tap("review-next");
  await until(`(document.getElementById("fingerprint")?.textContent || "").replace(/\\s+/g, "") === ${JSON.stringify(fingerprint.replace(/ /g, ""))}`, "the same fingerprint as the computer shows");
  await shot("4-pairing");
  await js(`document.getElementById("matched").click()`);
  await has("pair"); await tap("pair");
  await screen("home");

  // A second code authorizes the existing Mac. The owner must compare the
  // fingerprint, and can revoke approval while leaving the pairing intact.
  {
    const c = await import("../crypto.js");
    const rpc = async () => JSON.parse((await agent(["rpc"], '{"op":"status"}')).stdout);
    const computer = (await rpc()).device_id;
    const sign_pub = await c.publicOf(await c.newSignKey()), enc_pub = await c.publicOf(await c.newEncKey());
    const text = "sa-mac1." + c.b64u(c.utf8(JSON.stringify({ computer, sign_pub, enc_pub })));
    await tap("open-devices"); await has("scan-computer"); await tap("scan-computer");
    await has("pair-code");
    await js('(() => { const t = document.getElementById("pair-code"); t.value = ' + JSON.stringify(text) + '; t.dispatchEvent(new Event("input")); })()');
    await tap("read-code"); await has("mac-match");
    assert.equal(await js('document.getElementById("allow-mac").disabled'), true);
    assert.equal(await textOf("#fingerprint"), await c.fingerprint(sign_pub, enc_pub));
    await tap("mac-match"); await tap("allow-mac");
    await screen("devices"); await has("disable-mac-" + computer);
    assert.ok((await rpc()).mac_signer === sign_pub);
    await tap("disable-mac-" + computer); await has("confirm-action"); await tap("confirm-action");
    await screen("devices"); await has("remove-" + computer);
    assert.ok(!(await rpc()).mac_signer);
    await tap("back");
    console.log("ok  browser Mac enrollment requires confirmation and can be revoked independently");
  }

  // A key typed on the computer, confirmed on the phone.
  assert.equal((await agent(["add", "stripe.prod", "--hosts", ECHO], "sk_live_typed_on_the_pc_7Q2M")).code, 0);
  await has("review-next"); await tap("review-next");
  await until(`(document.getElementById("value-hint")?.textContent || "").includes("7Q2M")`, "the value hint");
  await shot("5-incoming-key");
  await has("accept-key"); await tap("accept-key");
  await screen("home");

  // An SSH key sent from the computer, and one pasted into the app with a file next to it.
  {
    const data = join(process.cwd(), "core/tests/data"), key = readFileSync(join(data, "ed25519"), "utf8");
    const shown = readFileSync(join(data, "ed25519.fingerprint"), "utf8").trim();
    assert.equal((await agent(["add", "deploy.key", "--type", "ssh", "--host", "example.com", "--username", "git"], key)).code, 0);
    await has("review-next"); await tap("review-next");
    await until(`document.getElementById("value-hint")?.textContent === ${JSON.stringify(shown)}`, "the SSH key's fingerprint");
    assert.equal(await js(`document.getElementById("item-host").value`), "example.com");
    await shot("5a-incoming-ssh-key");
    await tap("accept-key"); await screen("home");

    const fill = (id, value) => js(`(() => { const t = document.getElementById(${JSON.stringify(id)}); t.value = ${JSON.stringify(value)}; t.dispatchEvent(new Event("input")); })()`);
    await tap("open-keys"); await has("new-key"); await tap("new-key"); await has("type-ssh");
    await fill("key-name", "server.key"); await tap("type-ssh"); await has("item-username");
    await fill("key-value", key); await fill("item-username", "root");
    await shot("5b-new-ssh-key");
    await tap("save-key"); await screen("keys");
    await until(`document.querySelector('[data-key="server.key"]')?.textContent.includes("SSH key · root")`, "the stored SSH key");

    await tap("new-key"); await has("type-file"); await fill("key-name", "gcp.sa"); await tap("type-file"); await has("key-file");
    await js(`(() => { const t = new DataTransfer(); t.items.add(new File(["{}\\n"], "sa.json")); const f = document.getElementById("key-file"); f.files = t.files; f.dispatchEvent(new Event("change")); })()`);
    await until(`document.getElementById("item-filename")?.value === "sa.json"`, "the chosen file's name");
    await shot("5c-new-file");
    await tap("save-key"); await screen("keys");
    await until(`document.querySelector('[data-key="gcp.sa"]')?.textContent.includes("File · sa.json")`, "the stored file");

    await tap("new-key"); await has("type-login"); await fill("key-name", "shop.login"); await tap("type-login"); await has("item-url");
    await fill("item-username", "me@example.com"); await fill("item-url", "https://shop.example"); await fill("key-value", "a password");
    await shot("5c-new-login"); await tap("save-key"); await screen("keys");
    await until(`document.querySelector('[data-key="shop.login"]')?.textContent.includes("Login · me@example.com")`, "the stored login");
    await tap("new-key"); await has("type-totp"); await fill("key-name", "shop.otp"); await tap("type-totp"); await has("item-username");
    await fill("key-value", "123456"); await tap("save-key"); await until(sees("A 6-digit code is not enough"), "a code is refused");
    await fill("key-value", "GEZD GNBV GY3T QOJQ"); await shot("5c-new-otp"); await tap("save-key"); await screen("keys");
    await until(`document.querySelector('[data-key="shop.otp"]')?.textContent.includes("One-time password")`, "the stored one-time password");
    await shot("5d-inventory"); await tap("back");

    const push = agent(["run", "--need", "deploy.key", "--reason", "Push the release tag", "--", "ssh-add", "-l"]);
    await has("review-next"); await tap("review-next"); await has("grant");
    await until(sees("git@example.com"), "where the SSH key points");
    await shot("5e-ssh-request");
    await tap("grant");
    assert.ok((await push).stdout.includes(shown.split(" ")[1]));
    await screen("home");
    // Sent and used right away: one screen shows both, and one tap decides both.
    assert.equal((await agent(["add", "fresh.key", "--type", "ssh", "--host", "example.com", "--username", "git"], key)).code, 0);
    const fresh = agent(["run", "--need", "fresh.key", "--reason", "First deploy", "--", "ssh-add", "-l"]);
    await until(`document.getElementById("waiting-count")?.textContent === "01" && ${sees("fresh.key")}`, "one item for the key and its use");
    await sleep(1500);
    await has("review-next"); await tap("review-next");
    await until(`!!document.getElementById("accept-and-grant") || !!document.getElementById("add-use")`, "the use on the key's screen");
    if (await js(`!!document.getElementById("add-use")`)) await tap("add-use");
    await has("accept-and-grant");
    assert.ok(await js(sees("ssh-add -l"))); assert.ok(await js(sees("First deploy")));
    await shot("5f-save-and-first-use");
    await js(`document.getElementById("accept-and-grant").scrollIntoView({ block: "end" })`); await shot("5g-save-and-first-use-buttons");
    await tap("accept-and-grant");
    assert.ok((await fresh).stdout.includes(shown.split(" ")[1]));
    await screen("home");
    console.log("ok  SSH keys and a file: from the computer, typed in the app, used for a command");
  }

  // An agent asks; grant 15 minutes on the phone.
  const call = agent(["http", "--secret", "stripe.prod", "--reason", "Check the live balance before I reconcile today's payouts", "--minutes", "15", `http://${ECHO}/v1/balance`]);
  await has("review-next"); await tap("review-next");
  await until(`(document.getElementById("agent-reason")?.textContent || "").includes("reconcile")`, "the agent's reason");
  await has("duration-900"); await tap("duration-900");
  await shot("6-request");
  await tap("grant");
  const result = await call;
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { path: "/v1/balance", auth: "Bearer [redacted]" });
  await agent(["http", "--secret", "stripe.prod", "--reason", "again", `http://${ECHO}/v1/charges`]);

  // The open lease runs down on the home screen; ending it ends it on the computer.
  await screen("home");
  await until(`/1[34]:\\d\\d/.test(document.querySelector("[data-lease] .timer")?.textContent || "")`, "the countdown");
  await shot("7-home-open");
  await tap("close-all"); await has("confirm-action"); await tap("confirm-action");
  await until(`!document.querySelector("[data-lease]")`, "the leases to close");
  await sleep(800);
  assert.match((await agent(["status"])).stdout, /leases\s+none/);

  await tap("open-log");
  await until(`document.querySelectorAll("[data-event]").length > 5`, "the journal");
  await shot("8-journal");
  await tap("back");
  await tap("open-keys"); await until(`!!document.querySelector('[data-key="stripe.prod"]')`, "the key inventory"); await shot("9-keys"); await tap("back");

  // A second computer shows a code; the phone reads it (pasted here: headless Chrome has no camera) and pairs.
  const env2 = { ...env, SECRET_AGENT_HOME: join(dir, "scanned") };
  const shown = spawn(join(BIN, "secret-agent"), ["pair", "--hub", "http://localhost:18811", "--name", "Borealis Linux", "--code-only"], { env: env2, stdio: ["ignore", "pipe", "ignore"] });
  let shownOut = "";
  shown.stdout.on("data", (d) => (shownOut += d));
  const paired = new Promise((resolve) => shown.on("exit", resolve));
  for (let i = 0; i < 50 && !shownOut.includes("\n"); i++) await sleep(100);
  await tap("open-devices"); await has("scan-computer"); await tap("scan-computer");
  await screen("scan");
  await until(sees("Paste the code"), "the scan screen to settle");
  await shot("10-scan");
  await js(`(() => { const t = document.getElementById("pair-code"); t.value = ${JSON.stringify(shownOut.split("\n")[0])}; t.dispatchEvent(new Event("input")); })()`);
  await tap("read-code");
  await until(`document.getElementById("scanned-name")?.textContent === "Borealis Linux"`, "the scanned computer's name");
  await shot("11-scan-confirm");
  await tap("pair-scanned");
  await screen("devices");
  assert.equal(await paired, 0);
  assert.match(shownOut, /Borealis Linux is paired with/);
  await tap("back");

  // Reload: the keys are still there, and the vault still opens with the passkey.
  await cdp("Page.reload");
  await screen("home");
  const again = agent(["http", "--secret", "stripe.prod", "--reason", "after reload", `http://${ECHO}/v1/x`]);
  await has("review-next"); await tap("review-next");
  await has("grant"); await tap("grant");
  assert.equal((await again).code, 0);

  // Delete the vault in the phone settings: the app starts over, even after a reload,
  // and the computer has nothing left to ask.
  await screen("home");
  await tap("open-settings"); await screen("settings");
  await js(`document.getElementById("delete-vault").scrollIntoView()`);
  await shot("12-settings");
  await tap("delete-vault"); await screen("confirm");
  await shot("13-delete-confirm");
  await tap("confirm-action");
  await screen("setup");
  await until(sees("The vault was deleted"), "the deletion notice");
  await shot("14-deleted");
  await cdp("Page.reload");
  await screen("setup");
  const after = await agent(["http", "--secret", "stripe.prod", "--reason", "after the vault was deleted", `http://${ECHO}/v1/after`]);
  assert.notEqual(after.code, 0);

  assert.deepEqual(errors.filter((e) => !/favicon/.test(e)), []);
  console.log("ok  browser run: setup, pairing, key from the PC, approval, leases, revoke, pairing by code, reload, delete the vault");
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
