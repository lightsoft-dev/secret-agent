// The daemon under an account of its own, for real: installs the service on
// this computer, uses it, and removes it again. It needs sudo without a
// password, and systemd on Linux. Run from the repository root after
// `cargo build`:
//   node agent/test/service.mjs
import { execFile, execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { connect } from "node:net";
import { join } from "node:path";
import assert from "node:assert/strict";
import { Phone } from "../../pwa/phone.js";
import * as c from "../../pwa/crypto.js";

const BIN = join(process.cwd(), "target/debug");
const mac = process.platform === "darwin";
const DIR = mac ? "/var/db/secret-agent" : "/var/lib/secret-agent", ACCOUNT = mac ? "_secretagent" : "secret-agent";
const SOCKET = join(DIR, "run/agent.sock");
const HUB = "http://127.0.0.1:18861";
if (existsSync(DIR)) throw new Error(`the service is already installed here (${DIR}); this test would remove it`);
const dir = mkdtempSync("/tmp/sas-");
const env = { ...process.env, SECRET_AGENT_SESSION: `test:${process.pid}` };
delete env.SECRET_AGENT_HOME;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const memory = () => { const m = new Map(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v) }; };
const exec = (file, args) => {
  let child;
  const done = new Promise((resolve) => { child = execFile(file, args, { env }, (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr })); });
  child.stdin.end();
  return Object.assign(done, { child });
};
const agent = (...args) => exec(join(BIN, "secret-agent"), args);
const service = (what) => execFileSync("sudo", ["-n", join(BIN, "secret-agent"), "service", what], { encoding: "utf8", env });
const pairing = async () => {
  const call = agent("pair", "--hub", HUB, "--name", "atlas", "--code-only");
  const code = await new Promise((resolve) => call.child.stdout.once("data", (d) => resolve(String(d).trim())));
  return { call, code };
};
const asked = async (phone) => {
  for (let i = 0; i < 80; i++) {
    const [request] = (await phone.remote()).requests;
    if (request) return request;
    await sleep(75);
  }
  throw new Error("no request arrived");
};
/** What one line to the daemon gets back. In Perl, because every account can
 *  run the system's, and `node` may be in someone's home. */
const talk = ["/usr/bin/perl", "-MIO::Socket::UNIX", "-e", `$SIG{PIPE} = "IGNORE"; my $s = IO::Socket::UNIX->new(Peer => "${SOCKET}") or die "no connection: $!"; syswrite $s, qq({"op":"status"}\n); my $r = <$s>; print defined $r ? $r : "closed"`];

let hub, failed = false;
try {
  assert.match((await agent("service", "install")).stderr, /administrator/);
  assert.equal(existsSync(DIR), false);

  hub = spawn(join(BIN, "secret-agent-hub"), ["--listen", "127.0.0.1:18861", "--db", join(dir, "hub.db")], { stdio: ["ignore", "ignore", "inherit"] });
  for (let i = 0; i < 50 && !(await fetch(HUB + "/v1/me").then(() => true, () => false)); i++) await sleep(100);
  const { phone } = await Phone.create({ hub: HUB, name: "Test phone", store: memory(), gate: { kek: async () => new Uint8Array(32).fill(7) } });

  assert.match(service("install"), /account of its own/);
  const fresh = await agent("status");
  assert.equal(fresh.code, 78, fresh.stderr);

  // A cancelled pairing leaves nothing; the next one enrolls.
  const given = await pairing();
  given.call.child.kill();
  await given.call;
  const { call, code } = await pairing();
  assert.notEqual(code, given.code);
  await phone.pairScanned(await phone.readPairCode(code));
  const paired = await call;
  assert.equal(paired.code, 0, paired.stderr);
  assert.match((await agent("status")).stdout, /\(active\)[\s\S]*account of its own/);
  assert.match((await agent("pair", "--hub", HUB, "--name", "again")).stderr, /already enrolled/);

  // What a program running as the user can reach.
  for (const path of ["state", "state/device.json"]) assert.throws(() => (path === "state" ? readdirSync : readFileSync)(join(DIR, path)), /EACCES/);
  for (const path of ["", "owner", "bin", "bin/secret-agent"]) {
    const { uid, mode } = statSync(join(DIR, path));
    assert.deepEqual([uid, mode & 0o022], [0, 0], `only root changes ${path || DIR}`);
  }
  const pid = execFileSync("pgrep", ["-u", ACCOUNT, "secret-agent"], { encoding: "utf8" }).trim();
  assert.match(pid, /^\d+$/, "one daemon, in its own account");
  if (!mac) for (const file of ["mem", "environ"]) assert.throws(() => readFileSync(`/proc/${pid}/${file}`), /EACCES/);
  assert.throws(() => process.kill(Number(pid)), /EPERM/);

  // Another account gets no answer, root included.
  for (const other of ["nobody", "root"]) {
    const said = await exec("sudo", ["-n", "-u", other, ...talk]);
    assert.equal(said.stdout.trim(), "closed", `${other} is not answered: ${said.stderr}`);
  }
  assert.match((await exec(talk[0], talk.slice(1))).stdout, /"ok":true/);

  // A value and an SSH key, through the separate daemon.
  execFileSync("ssh-keygen", ["-q", "-N", "", "-t", "ed25519", "-f", join(dir, "ed")]);
  await phone.addSecret("test.value", { modes: ["run"], hosts: [], maxSecs: 600 }, c.utf8("the-value"));
  await phone.addSecret("test.ssh", { type: "ssh", fields: {}, maxSecs: 600 }, readFileSync(join(dir, "ed")));
  const use = async (name, script) => {
    const running = agent("run", "--need", name, "--reason", "test", "--minutes", "5", "--", "sh", "-c", script);
    await phone.decide(await asked(phone), { secs: 300 });
    return running;
  };
  const value = await use("test.value", 'printf %s "$TEST_VALUE" | wc -c');
  assert.equal(value.stdout.trim(), "9", value.stderr);
  const listed = await use("test.ssh", "ssh-add -L");
  assert.equal(listed.stdout.split(" ")[1], readFileSync(join(dir, "ed.pub"), "utf8").split(" ")[1], listed.stderr);

  // Installing again updates the program and keeps the enrollment.
  assert.doesNotMatch(service("install"), /Pair this computer/);
  assert.match((await agent("status")).stdout, /\(active\)/);

  // The name of a home keeps its own daemon, as before.
  const own = await new Promise((resolve) => execFile(join(BIN, "secret-agent"), ["status"], { env: { ...env, SECRET_AGENT_HOME: join(dir, "own") } }, (e, out, err) => resolve({ code: e?.code, err })));
  assert.equal(own.code, 78);

  service("uninstall");
  assert.equal(existsSync(DIR), false);
  assert.throws(() => execFileSync("id", ["-u", ACCOUNT], { stdio: "ignore" }));
  await assert.rejects(new Promise((resolve, reject) => connect(SOCKET, resolve).on("error", reject)));
  console.log("service: ok");
} catch (error) {
  failed = true;
  console.error(error);
  if (existsSync(DIR)) service("uninstall");
} finally {
  hub?.kill();
  rmSync(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
