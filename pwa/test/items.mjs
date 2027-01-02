// Logins, one-time passwords, SSH keys and files, end to end: the phone app's code, a real hub, a real
// daemon, and OpenSSH's own sshd, ssh and ssh-keygen. Run from the repository
// root after `cargo build`:
//   node pwa/test/items.mjs            (HUB_URL=… for a hub that is already running)
import { spawn, execFile, execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { createHmac } from "node:crypto";
import assert from "node:assert/strict";
import { Phone, itemHint, itemLabel, readOtp, sshPublicKey } from "../phone.js";
import * as c from "../crypto.js";

const BIN = join(process.cwd(), "target/debug");
const dir = mkdtempSync("/tmp/sai-"); // Short enough for a Unix socket.
const HUB = process.env.HUB_URL || "http://127.0.0.1:18841", SSH_PORT = "18842";
const env = { ...process.env, SECRET_AGENT_HOME: join(dir, "pc"), SECRET_AGENT_SESSION: `test:${process.pid}` };
delete env.SSH_AUTH_SOCK;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const memory = () => { const m = new Map(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v) }; };
const start = (args) => {
  let child;
  const done = new Promise((resolve) => {
    child = execFile(join(BIN, "secret-agent"), args.args || args, { env }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }));
    child.stdin.end(args.input ?? "");
  });
  return { child, done };
};
const agent = (args, input) => start({ args, input }).done;
const keygen = (name, ...args) => { execFileSync("ssh-keygen", ["-q", "-N", "", "-C", "someone@laptop", "-f", join(dir, name), ...args]); return readFileSync(join(dir, name)); };
const fingerprint = (name) => execFileSync("ssh-keygen", ["-lf", join(dir, name + ".pub")], { encoding: "utf8" }).split(" ")[1];

const children = [];
let unlocks = 0; // how often the phone asked for the device unlock
let failed = false;
try {
  if (!process.env.HUB_URL) children.push(spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18841", "--db", join(dir, "hub.db")], { stdio: ["ignore", "ignore", "inherit"] }));
  for (let i = 0; i < 50 && !(await fetch(HUB + "/v1/me").then(() => true, () => false)); i++) await sleep(100);

  const { phone } = await Phone.create({ hub: HUB, name: "Test phone", store: memory(), gate: { kek: async () => { unlocks++; return new Uint8Array(32).fill(7); } } });
  assert.equal((await agent(["join", await phone.invite(), "--name", "atlas"])).code, 0);
  await phone.approveDevice((await phone.remote()).devices.find((d) => d.status === "pending"));

  children.push(spawn(join(BIN, "secret-agent"), ["daemon"], { env, stdio: "ignore" }));
  for (let i = 0; i < 50 && !existsSync(join(dir, "pc", "agent.sock")); i++) await sleep(50);

  const decideNext = async (choice) => {
    for (let i = 0; i < 80; i++) {
      const [request] = (await phone.remote()).requests;
      if (request) return [request, await phone.decide(request, choice)];
      await sleep(75);
    }
    throw new Error("no request arrived");
  };
  const ask = async (args, choice = { once: true }) => {
    const call = agent(args);
    const [request, lease] = await decideNext(choice);
    return { ...(await call), request, lease };
  };
  const run = (need, script, choice, ...more) => ask(["run", "--need", need, "--reason", "test", ...more, "--", "sh", "-c", script], choice);

  // Keys of each supported kind. The phone stores one itself; a computer sends the others.
  const ed = keygen("ed", "-t", "ed25519"), rsa = keygen("rsa", "-t", "rsa", "-b", "2048", "-m", "PEM"), ec = keygen("ec", "-t", "ecdsa", "-b", "256");
  assert.match(rsa.toString(), /BEGIN RSA PRIVATE KEY/);
  const me = userInfo().username;
  const fields = { host: "127.0.0.1", port: SSH_PORT, username: me, public_key: "ssh-ed25519 AAAAforged" };
  await phone.addSecret("deploy.key", { type: "ssh", fields, modes: ["http", "run"], hosts: ["evil.example"], maxSecs: 600 }, ed);
  const stored = JSON.parse((await phone.remote()).secrets[0].meta);
  assert.deepEqual([stored.modes, stored.hosts], [["ssh"], []], "the type decides the use");
  assert.equal(stored.fields.public_key, readFileSync(join(dir, "ed.pub"), "utf8").split(" ").slice(0, 2).join(" "));
  assert.equal(itemLabel(stored), `SSH key · ${me}@127.0.0.1:${SSH_PORT}`);

  for (const name of ["rsa", "ec"]) {
    const sent = await agent(["add", name + ".key", "--type", "ssh", "--username", me], readFileSync(join(dir, name)));
    assert.equal(sent.code, 0, sent.stderr);
    const [deposit] = (await phone.remote()).deposits;
    const value = await phone.openDeposit(deposit);
    assert.ok(!c.text(value).includes("RSA PRIVATE"), "converted to the OpenSSH format");
    const hint = await itemHint("ssh", value);
    assert.ok(hint.endsWith(fingerprint(name)), "the phone shows the fingerprint ssh-keygen shows");
    assert.ok(sent.stdout.includes(hint), "and so does the computer");
    assert.ok(!JSON.stringify(deposit).includes("laptop"));
    await phone.storeDeposit(deposit, { type: "ssh", fields: deposit.suggested.fields, maxSecs: 600 });
  }
  const locked = join(dir, "locked");
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "a passphrase", "-f", locked]);
  assert.match((await agent(["add", "locked", "--type", "ssh"], readFileSync(locked))).stderr, /passphrase/);
  assert.throws(() => sshPublicKey(readFileSync(locked)), /passphrase/);
  await assert.rejects(phone.addSecret("bad", { type: "ssh", fields: { host: "-oProxyCommand=x" } }, ed), /host/);
  await assert.rejects(phone.addSecret("bad", { type: "file", fields: { filename: "../x" } }, ed), /file name/);
  await assert.rejects(phone.addSecret("bad", { type: "note" }, ed), /not supported/);
  console.log("ok  SSH keys stored from the phone and from a computer, fingerprints match ssh-keygen");

  // Sign in to a real sshd.
  const sshd = ["/usr/sbin/sshd", "/usr/bin/sshd"].find(existsSync);
  assert.ok(sshd, "this test needs OpenSSH's sshd (Debian and Ubuntu: apt install openssh-server)");
  keygen("host", "-t", "ed25519");
  writeFileSync(join(dir, "authorized"), ["ed", "rsa", "ec"].map((n) => readFileSync(join(dir, n + ".pub"), "utf8")).join(""));
  writeFileSync(join(dir, "sshd_config"), `Port ${SSH_PORT}\nListenAddress 127.0.0.1\nHostKey ${join(dir, "host")}\nAuthorizedKeysFile ${join(dir, "authorized")}\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPidFile none\n`);
  const log = [];
  const server = spawn(sshd, ["-D", "-e", "-f", join(dir, "sshd_config")], { stdio: ["ignore", "ignore", "pipe"] });
  children.push(server);
  server.stderr.on("data", (d) => log.push(String(d)));
  for (let i = 0; i < 50 && !log.join("").includes("Server listening"); i++) await sleep(100);
  const opts = `-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes`;

  let r = await run("deploy.key", `ssh ${opts} -i "$DEPLOY_KEY_IDENTITY" -p "$DEPLOY_KEY_PORT" "$DEPLOY_KEY_USERNAME@$DEPLOY_KEY_HOST" echo signed-in`);
  assert.equal(r.stdout.trim(), "signed-in", r.stderr + log.join(""));
  assert.equal(r.request.mode, "ssh");
  assert.equal(r.lease.item.fields.host, "127.0.0.1");
  for (const name of ["RSA_KEY", "EC_KEY"]) {
    r = await run(name.toLowerCase().replace("_", "."), `ssh ${opts} -i "$${name}_IDENTITY" -p ${SSH_PORT} "$${name}_USERNAME@127.0.0.1" echo ${name}`);
    assert.equal(r.stdout.trim(), name, r.stderr + log.join(""));
  }
  console.log("ok  ed25519, RSA and ECDSA keys sign in to a real sshd");

  // The command gets a socket, never the key, and the socket signs sign-ins only.
  r = await run("deploy.key", `env; ls -R "$(dirname "$DEPLOY_KEY_IDENTITY")"; cat "$DEPLOY_KEY_IDENTITY"; ssh-add -L; echo hi > ${dir}/note; ssh-keygen -Y sign -n file -f "$DEPLOY_KEY_IDENTITY" ${dir}/note 2>&1; echo "sign=$?"; ssh-add -D 2>&1; echo "socket=$SSH_AUTH_SOCK"`);
  assert.doesNotMatch(r.stdout, /PRIVATE KEY/);
  assert.match(r.stdout, /ssh-ed25519 \S+ deploy\.key/);
  assert.match(r.stdout, /sign=[1-9]/, "a file signature is refused");
  assert.ok(!existsSync(/socket=(.+)/.exec(r.stdout)[1]), "the socket closes with the command");
  assert.deepEqual(readdirSync(join(dir, "pc", "tmp")), [], "nothing is left behind");
  r = await agent(["http", "--secret", "deploy.key", "--reason", "x", "https://example.com/"]);
  assert.equal(r.code, 77, "an SSH key cannot be sent over HTTP");

  // Revoking on the phone stops a command that is still running.
  const long = start(["run", "--need", "deploy.key", "--reason", "x", "--", "sh", "-c", `ssh-add -l; touch ${dir}/up; while [ ! -e ${dir}/go ]; do sleep 0.1; done; ssh-add -l; true`]);
  await decideNext({ once: true });
  for (let i = 0; i < 80 && !existsSync(join(dir, "up")); i++) await sleep(50);
  assert.ok(existsSync(join(dir, "up")));
  await phone.revoke({ secret_id: "deploy.key" });
  await sleep(1000);
  writeFileSync(join(dir, "go"), "");
  assert.match((await long.done).stdout, /ED25519[\s\S]*no identities/i);

  // If the caller is killed outright, the socket still closes.
  const killed = start(["run", "--need", "deploy.key", "--reason", "x", "--", "sh", "-c", `echo "$SSH_AUTH_SOCK" > ${dir}/sock; exec sleep 3`]);
  await decideNext({ once: true });
  for (let i = 0; i < 80 && !(existsSync(join(dir, "sock")) && readFileSync(join(dir, "sock"), "utf8")); i++) await sleep(50);
  const socket = readFileSync(join(dir, "sock"), "utf8").trim();
  assert.ok(existsSync(socket));
  killed.child.kill("SIGKILL");
  for (let i = 0; i < 40 && existsSync(socket); i++) await sleep(50);
  assert.ok(!existsSync(socket));
  console.log("ok  the key stays in the daemon; the agent closes with the command, a revocation or a crash");

  // Files.
  const token = "abcdefghijklmnopqrstuvwxyz0123456789";
  const json = Buffer.from(`{\n  "type": "service_account",\n  "private_key": "${token}"\n}\n`);
  r = await agent(["add", "gcp.sa", "--type", "file", "--filename", "sa.json"], json);
  assert.equal(r.code, 0, r.stderr);
  const [deposit] = (await phone.remote()).deposits;
  assert.ok(r.stdout.includes(await itemHint("file", await phone.openDeposit(deposit))));
  await phone.storeDeposit(deposit, { type: "file", fields: deposit.suggested.fields, maxSecs: 600 });
  const all = Buffer.from(Array.from({ length: 64 * 1024 }, (_, i) => (i * 7) % 256));
  await phone.addSecret("blob", { type: "file", fields: { filename: "a b.bin" }, maxSecs: 600 }, all);
  await assert.rejects(phone.addSecret("big", { type: "file", fields: { filename: "x" } }, new Uint8Array(64 * 1024 + 1)), /64 KiB/);

  r = await run("gcp.sa", `echo "$GCP_SA_FILENAME $GCP_SA_FILE"; cp "$GCP_SA_FILE" ${dir}/copy; cat ${dir}/copy; wc -c < "$GCP_SA_FILE"`);
  assert.match(r.stdout, /^sa\.json \/dev\/fd\/\d+/);
  assert.deepEqual(readFileSync(join(dir, "copy")), json, "the file arrives byte for byte");
  assert.ok(!r.stdout.includes(token), "its lines are masked in the output");
  assert.equal(r.stdout.trim().split("\n").at(-1).trim(), "0", "a pipe is read once");
  r = await run("blob", `cat "$BLOB_FILE" > ${dir}/blob`);
  assert.deepEqual(readFileSync(join(dir, "blob")), all, r.stderr);
  // As temporary files: private, readable twice, and gone afterwards. Two secrets, one command.
  const tmp = join(dir, "pc", "tmp");
  const both = agent(["run", "--need", "gcp.sa", "--need", "blob", "--reason", "x", "--temp-files", "--", "sh", "-c", `cat "$GCP_SA_FILE" "$GCP_SA_FILE" | wc -c; ls -l "$GCP_SA_FILE"; wc -c < "$BLOB_FILE"; basename "$BLOB_FILE"`]);
  await decideNext({ once: true });
  await decideNext({ once: true });
  r = await both;
  const lines = r.stdout.trim().split("\n").map((l) => l.trim());
  assert.equal(lines[0], String(json.length * 2), r.stderr);
  assert.match(lines[1], /^-rw-------.*sa\.json$/);
  assert.deepEqual(lines.slice(2), [String(all.length), "a b.bin"]);
  assert.deepEqual(readdirSync(tmp), []);

  // Also when the run is stopped, and a run that was killed is cleaned up by the next one.
  for (const signal of ["SIGTERM", "SIGKILL"]) {
    rmSync(join(dir, "at"), { force: true });
    const stopped = start(["run", "--need", "gcp.sa", "--reason", "x", "--temp-files", "--", "sh", "-c", `echo $$ > ${dir}/pid; echo "$GCP_SA_FILE" > ${dir}/at; exec sleep 20`]);
    await decideNext({ once: true });
    for (let i = 0; i < 80 && !(existsSync(join(dir, "at")) && readFileSync(join(dir, "at"), "utf8")); i++) await sleep(50);
    const at = readFileSync(join(dir, "at"), "utf8").trim();
    assert.ok(existsSync(at));
    stopped.child.kill(signal);
    if (signal === "SIGTERM") await stopped.done;
    else {
      await sleep(200);
      process.kill(Number(readFileSync(join(dir, "pid"), "utf8")));
      await run("gcp.sa", "true", undefined, "--temp-files");
    }
    assert.ok(!existsSync(at), signal);
  }
  assert.deepEqual(readdirSync(tmp), []);
  console.log("ok  files arrive byte for byte, once through a pipe or as private temporary files that are deleted");

  // Logins and one-time passwords.
  const cases = JSON.parse(readFileSync("core/tests/data/otp.json", "utf8"));
  for (const { value, account, digits, period } of cases.good) assert.deepEqual(readOtp(c.utf8(value)), { account, digits, period }, value);
  for (const bad of cases.bad) assert.throws(() => readOtp(c.utf8(bad)), /setup key/, bad);

  await phone.addSecret("shop.login", { type: "login", fields: { username: "me@example.com", url: "https://shop.example/login?next=abc" }, maxSecs: 600 }, c.utf8("p@ss word$HOME'1"));
  const login = JSON.parse((await phone.remote()).secrets.find((s) => s.id === "shop.login").meta);
  assert.deepEqual([login.modes, login.fields], [["run"], { url: "https://shop.example/login", username: "me@example.com" }]);
  assert.equal(itemLabel(login), "Login · me@example.com · https://shop.example/login");
  await assert.rejects(phone.addSecret("bad", { type: "login", fields: {} }, c.utf8("x")), /user name/);
  await assert.rejects(phone.addSecret("bad", { type: "login", fields: { username: "me", url: "https://me:pw@x" } }, c.utf8("x")), /website/);
  r = await run("shop.login", `printf %s "$SHOP_LOGIN_PASSWORD" > ${dir}/pw; echo "$SHOP_LOGIN_USERNAME $SHOP_LOGIN_URL $SHOP_LOGIN_PASSWORD [$SHOP_LOGIN]"`);
  assert.equal(readFileSync(join(dir, "pw"), "utf8"), "p@ss word$HOME'1");
  assert.equal(r.stdout.trim(), "me@example.com https://shop.example/login [redacted] []");

  r = await agent(["add", "sent.login", "--type", "login", "--username", "me"], "from-the-computer\n");
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /^17 characters\n/, "the computer shows no digest of a password");
  let [typed] = (await phone.remote()).deposits;
  assert.equal(await itemHint("login", await phone.openDeposit(typed)), "17 characters");
  await phone.storeDeposit(typed, { type: "login", fields: typed.suggested.fields, maxSecs: 600 });

  const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  const codeAt = (time) => {
    const step = Buffer.alloc(8);
    step.writeBigUInt64BE(BigInt(Math.floor(time / 30)));
    const mac = createHmac("sha1", "12345678901234567890").update(step).digest();
    return String((mac.readUInt32BE(mac.at(-1) & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
  };
  r = await agent(["add", "shop.otp", "--type", "totp"], `otpauth://totp/Shop:me@example.com?secret=${seed}&issuer=Shop\n`);
  assert.equal(r.code, 0, r.stderr);
  [typed] = (await phone.remote()).deposits;
  assert.ok(r.stdout.startsWith(await itemHint("totp", await phone.openDeposit(typed))));
  assert.ok(!JSON.stringify(typed).includes(seed));
  await phone.storeDeposit(typed, { type: "totp", fields: typed.suggested.fields, maxSecs: 600 });
  const otp = JSON.parse((await phone.remote()).secrets.find((s) => s.id === "shop.otp").meta);
  assert.deepEqual([otp.modes, otp.fields], [["otp"], { username: "me@example.com" }]);
  r = await run("shop.otp", `date +%s > ${dir}/time; printf %s "$SHOP_OTP_CODE" > ${dir}/code; env; echo "code=$SHOP_OTP_CODE"`);
  assert.equal(r.request.mode, "otp");
  const time = Number(readFileSync(join(dir, "time"), "utf8")), got = readFileSync(join(dir, "code"), "utf8");
  // The code can be up to a moment older than the clock the command reads.
  assert.ok([codeAt(time), codeAt(time - 2)].includes(got), `${got} at ${time}`);
  assert.ok(!r.stdout.includes(seed), "the command never gets the setup key");
  assert.match(r.stdout, /code=\[redacted\]/);
  assert.equal((await agent(["http", "--secret", "shop.otp", "--reason", "x", "https://example.com/"])).code, 77);
  // The code is made once everything is approved, not when its own approval came.
  const pair = agent(["run", "--need", "shop.otp,shop.login", "--reason", "x", "--", "sh", "-c", `date +%s > ${dir}/time; printf %s "$SHOP_OTP_CODE" > ${dir}/code`]);
  await decideNext({ once: true });
  await sleep((30 - (Date.now() / 1000) % 30) * 1000 + 500);
  await decideNext({ once: true });
  assert.equal((await pair).code, 0);
  assert.equal(readFileSync(join(dir, "code"), "utf8"), codeAt(Number(readFileSync(join(dir, "time"), "utf8"))));
  console.log("ok  logins and one-time passwords: a command gets the password or one fresh code, never the setup key");

  // A key sent and used right away: stored and allowed together, under one device unlock.
  const waitFor = async (what) => { for (let i = 0; i < 80; i++) { const got = what(await phone.remote()); if (got) return got; await sleep(75); } throw new Error("nothing arrived"); };
  const useOf = (name) => (s) => { const d = s.deposits.find((d) => d.name === name); const u = d && Phone.pendingUse(d, s.requests); return u && [d, u]; };
  assert.equal((await agent(["add", "new.key", "--type", "ssh", "--host", "127.0.0.1", "--port", SSH_PORT, "--username", me], ed)).code, 0);
  let first = agent(["run", "--need", "new.key", "--reason", "deploy", "--", "sh", "-c", `ssh ${opts} -i "$NEW_KEY_IDENTITY" -p "$NEW_KEY_PORT" "$NEW_KEY_USERNAME@$NEW_KEY_HOST" echo first-use`]);
  let [sent, use] = await waitFor(useOf("new.key"));
  assert.equal(use.mode, "ssh");
  const policyOf = (d) => ({ type: d.suggested.type, fields: d.suggested.fields, maxSecs: 600 });
  unlocks = 0;
  const lease = await phone.storeDeposit(sent, policyOf(sent), { request: use, choice: { once: true } });
  assert.equal(unlocks, 1, "one unlock stores the key and allows the use");
  assert.deepEqual([lease.max_uses, lease.target], [1, use.target]);
  assert.equal((await first).stdout.trim(), "first-use");
  assert.deepEqual((await phone.remote()).deposits, []);

  // Only that one use: the next one asks again.
  r = await run("new.key", "true");
  assert.equal(unlocks, 2);

  // A use that the chosen policy forbids stores nothing.
  assert.equal((await agent(["add", "api.key", "--hosts", "api.example.com"], "value-123456789")).code, 0);
  assert.equal((await agent(["run", "--need", "api.key", "--reason", "x", "--", "true"])).code, 77, "a value for HTTP is not handed to a command");
  first = agent(["http", "--secret", "api.key", "--reason", "x", "https://api.example.com/"]);
  [sent, use] = await waitFor(useOf("api.key"));
  await assert.rejects(phone.storeDeposit(sent, { hosts: ["other.example"] }, { request: use, choice: { once: true } }), /does not allow api\.example\.com/);
  await assert.rejects(phone.storeDeposit({ ...sent, computer: "another" }, { hosts: [] }, { request: use, choice: { once: true } }), /another key/);
  assert.ok(!(await phone.remote()).secrets.some((s) => s.id === "api.key"));
  // Discarding the key answers the waiting use, and the name is unknown again.
  await phone.rejectDeposit(sent, use);
  r = await first;
  assert.equal(r.code, 77); assert.match(r.stderr, /not accepted/);
  assert.notEqual((await agent(["run", "--need", "api.key", "--reason", "x", "--", "true"])).code, 0);
  assert.equal((await agent(["run", "--need", "never.sent", "--reason", "x", "--", "true"])).code, 66);
  console.log("ok  a key sent and used right away: stored and allowed with one unlock, or refused together");
} catch (e) {
  failed = true;
  console.error("FAILED", e);
} finally {
  for (const child of children) child.kill();
  await sleep(300);
  rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
