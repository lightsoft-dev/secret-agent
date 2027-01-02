// The phone's side of the protocol. No UI here: app.js draws it, and
// test/e2e.mjs drives this same code against a real hub and daemon.
//
// `store` keeps the device keys and a little state ({get, set}, async).
// `gate` is the biometric step: gate.kek() returns 32 bytes that exist only
// after the user unlocks the device (face, fingerprint or screen lock) (a passkey's PRF output), or
// null where that is not available.

import * as c from "./crypto.js";

const UMK_LABEL = "secret-agent/umk/v1";
const UMK_GATE_LABEL = "secret-agent/umk-gate/v1";
const CK_LABEL = "secret-agent/ck/v1\n";
const SECRET_LABEL = "secret-agent/secret/v1\n";
const DELIVERY_LABEL = "secret-agent/delivery/v1\n";
const DEPOSIT_LABEL = "secret-agent/deposit/v1\n";

/** The largest value an SSH key or a file item holds. */
export const MAX_ITEM_BYTES = 64 * 1024;

export class HubError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function hubCall(base, signKey, deviceId, method, path, body) {
  const text = body === undefined ? "" : JSON.stringify(body);
  let res;
  try {
    res = await fetch(base + path, { method, headers: await c.requestHeaders(signKey, deviceId, method, path, text), body: method === "GET" ? undefined : text });
  } catch (e) {
    throw new HubError(0, `Cannot reach the hub (${e.message}).`);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new HubError(res.status, data.error || `The hub answered ${res.status}.`);
  return data;
}

/** The user master key is sealed to this device's key, and inside that, when
 *  the phone has a biometric gate, under the gate's key: opening it takes
 *  this device and its unlock. */
async function wrapUmk(umk, encKey, gate) {
  const kek = await gate.kek();
  const inner = kek
    ? { v: 1, gate: "prf", box: await c.aeadSeal(kek, UMK_GATE_LABEL, umk) }
    : { v: 1, gate: "none", umk: c.b64u(umk) };
  return c.hpkeSeal(await c.publicOf(encKey), UMK_LABEL, c.utf8(JSON.stringify(inner)));
}

export class Phone {
  constructor(store, gate, state, signKey, encKey) {
    Object.assign(this, { store, gate, state, signKey, encKey });
  }

  static async load(store, gate) {
    const state = await store.get("state");
    if (!state) return null;
    return new Phone(store, gate, state, await store.get("signKey"), await store.get("encKey"));
  }

  /** What a hub asks of a new vault: `account_required` means an email address and a code. */
  static async hubInfo(hub) {
    try {
      const res = await fetch(hub.replace(/\/+$/, "") + "/v1/info");
      return res.ok ? await res.json() : { account_required: false };
    } catch {
      return { account_required: false };
    }
  }

  /** Asks the hub to email a sign-up code. */
  static async sendCode(hub, email) {
    let res;
    try {
      res = await fetch(hub.replace(/\/+$/, "") + "/v1/account/start", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email }) });
    } catch (e) {
      throw new HubError(0, `Cannot reach the hub (${e.message}).`);
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new HubError(res.status, data.error || `The hub answered ${res.status}.`);
    return data;
  }

  /** Creates a vault on this phone. Returns the phone and the recovery code, shown once.
   *  `account` is {email, code} on a hub that asks for one. */
  static async create({ hub, name, store, gate, account }) {
    hub = hub.replace(/\/+$/, "");
    const [signKey, encKey] = [await c.newSignKey(), await c.newEncKey()];
    const umk = c.randomBytes(32), ck = c.randomBytes(32), code = c.randomBytes(32);
    const label = c.randomId();
    await gate.enroll?.(name);
    const made = await hubCall(hub, signKey, "self", "POST", "/v1/vaults", {
      name, sign_pub: await c.publicOf(signKey), enc_pub: await c.publicOf(encKey), label,
      umk_wrap: await wrapUmk(umk, encKey, gate),
      ck_wrap: await c.aeadSeal(umk, CK_LABEL + label, ck),
      recovery_wrap: await c.aeadSeal(await c.recoveryKek(code), UMK_LABEL, umk),
      recovery_verifier: c.b64u(await c.sha256(await c.recoveryToken(code))),
      ...(account ? { email: account.email, code: account.code } : {}),
    });
    const state = { hub, name, vaultLabel: label, hubVaultId: made.vault_id, deviceId: made.device_id, computers: {} };
    await store.set("signKey", signKey);
    await store.set("encKey", encKey);
    await store.set("state", state);
    const recovery = c.recoveryText(code);
    umk.fill(0); ck.fill(0); code.fill(0);
    return { phone: new Phone(store, gate, state, signKey, encKey), recovery };
  }

  /** Takes over a vault on a new phone with the recovery code. Every
   *  computer has to join again: each pinned the old phone's keys. */
  static async restore({ hub, name, recovery, store, gate }) {
    hub = hub.replace(/\/+$/, "");
    const code = c.recoveryParse(recovery);
    const [signKey, encKey] = [await c.newSignKey(), await c.newEncKey()];
    await gate.enroll?.(name);
    const got = await hubCall(hub, signKey, "self", "POST", "/v1/recover", {
      token: c.b64u(await c.recoveryToken(code)), name, sign_pub: await c.publicOf(signKey), enc_pub: await c.publicOf(encKey),
    });
    let umk;
    try {
      umk = await c.aeadOpen(await c.recoveryKek(code), UMK_LABEL, got.recovery_wrap);
    } catch {
      throw new Error("The recovery code matched, but it does not open this vault's key.");
    }
    await hubCall(hub, signKey, got.device_id, "POST", "/v1/wrap", { umk_wrap: await wrapUmk(umk, encKey, gate) });
    const state = { hub, name, vaultLabel: got.label, hubVaultId: got.vault_id, deviceId: got.device_id, computers: {} };
    await store.set("signKey", signKey);
    await store.set("encKey", encKey);
    await store.set("state", state);
    umk.fill(0); code.fill(0);
    return new Phone(store, gate, state, signKey, encKey);
  }

  call(method, path, body) {
    return hubCall(this.state.hub, this.signKey, this.state.deviceId, method, path, body);
  }

  remote() { return this.call("GET", "/v1/state"); }

  /** Deletes the vault on the hub, then this phone's keys. The hub erases every key,
   *  computer and record, the recovery code stops working, and on a hub with accounts
   *  an account goes with its last vault. */
  async deleteVault() {
    await this.call("POST", "/v1/vault/delete", { vault_id: this.state.hubVaultId });
    for (const key of ["state", "signKey", "encKey"]) await this.store.set(key, null);
  }
  events(after, wait = 0) { return this.call("GET", `/v1/events?after=${after}&wait=${wait}`).then((r) => r.events); }
  revoke(what) { return this.call("POST", "/v1/revoke", what); }

  /** Opens the key hierarchy. This is where the device unlock is asked. */
  async vaultKey(remote) {
    const wrap = remote.vault?.umk_wraps?.[this.state.deviceId];
    if (!wrap) throw new Error("The hub has no key for this phone.");
    let inner;
    try {
      inner = JSON.parse(c.text(await c.hpkeOpen(this.encKey, UMK_LABEL, wrap)));
    } catch {
      throw new Error("This phone's key does not open the vault. Its storage may have been cleared: restore with the recovery code.");
    }
    let umk;
    if (inner.gate === "prf") {
      const kek = await this.gate.kek();
      if (!kek) throw new Error("This vault needs the passkey it was set up with.");
      try { umk = await c.aeadOpen(kek, UMK_GATE_LABEL, inner.box); } catch { throw new Error("That passkey does not open this vault."); }
    } else {
      umk = c.unb64u(inner.umk);
    }
    try {
      return await c.aeadOpen(umk, CK_LABEL + this.state.vaultLabel, remote.vault.ck_wrap);
    } finally {
      umk.fill(0);
    }
  }

  // ------------------------------------------------------------ computers

  async invite() {
    const invite = { hub: this.state.hub, vault_id: this.state.hubVaultId, phone_sign_pub: await c.publicOf(this.signKey), phone_enc_pub: await c.publicOf(this.encKey) };
    return "sa1." + c.b64u(c.utf8(JSON.stringify(invite)));
  }

  /** Call after the user compared the fingerprint with the computer's. The
   *  keys are pinned here: later the hub's copy is not trusted. */
  async approveDevice(device) {
    await this.call("POST", `/v1/devices/${device.id}/approve`, {});
    this.state.computers[device.id] = { name: device.name, enc_pub: device.enc_pub, sign_pub: device.sign_pub };
    await this.store.set("state", this.state);
  }

  /** Reads a separate approval code from a previously paired Mac. */
  async readMacCode(text) {
    if (!text.startsWith("sa-mac1.")) throw new Error("This is not a Mac approval code.");
    return this.checkMacCode(JSON.parse(c.text(c.unb64u(text.slice(8)))));
  }

  async checkMacCode({ computer, sign_pub, enc_pub }) {
    const pinned = this.state.computers[computer];
    const fresh = key => {
      if (typeof key !== "string" || key.length !== 87) return false;
      const raw = c.unb64u(key);
      return raw.length === 65 && raw[0] === 4 && c.b64u(raw) === key &&
        ![pinned.sign_pub, pinned.enc_pub].some(original => c.b64u(c.unb64u(original)) === key);
    };
    if (!pinned?.enc_pub || !pinned.sign_pub || typeof computer !== "string" ||
        sign_pub === enc_pub || !fresh(sign_pub) || !fresh(enc_pub)) {
      throw new Error("Scan the approval code on a Mac already paired with this phone.");
    }
    return { computer, sign_pub, enc_pub, name: pinned.name, fingerprint: await c.fingerprint(sign_pub, enc_pub) };
  }

  async enableMacApproval({ computer, sign_pub, enc_pub }) {
    await this.checkMacCode({ computer, sign_pub, enc_pub });
    const state = await this.remote();
    const device = state.devices.find(d => d.id === computer);
    if (device?.status !== "active" || device.admitted === false || this.keyChanged(device) || device.mac_approval !== false) {
      throw new Error("Check the paired Mac, disable any previous grant and update the hub before continuing.");
    }
    const grant = { computer, recipient: this.state.computers[computer].enc_pub, vault: this.state.vaultLabel, sign_pub, enc_pub };
    const ck = await this.vaultKey(state);
    try {
      grant.sealed = await c.hpkeSeal(enc_pub, "secret-agent/mac-key/v1\n" + c.canonicalJson(grant), ck);
    } finally { ck.fill(0); }
    const signature = await c.sign(this.signKey, c.utf8("secret-agent/mac-grant/v1\n" + c.canonicalJson(grant)));
    await this.call("POST", '/v1/devices/' + computer + '/mac-approval', { certificate: { grant, signature }, previous: device.mac_version ?? null });
  }

  async disableMacApproval(computer) {
    await this.call("POST", '/v1/devices/' + computer + '/mac-approval', { certificate: null });
  }

  /** Reads the code a computer shows (`secret-agent pair`, or the desktop app).
   *  Returns what to show for confirmation, or throws with the reason. */
  async readPairCode(text) {
    let scan;
    try { scan = JSON.parse(c.text(c.unb64u(String(text).trim().replace(/^sa2\./, "")))); } catch { scan = null; }
    if (!String(text).trim().startsWith("sa2.") || !scan || [scan.hub, scan.name, scan.sign_pub, scan.enc_pub, scan.code].some((v) => typeof v !== "string" || !v)) {
      throw new Error("That is not a computer's pairing code.");
    }
    const same = (u) => u.trim().replace(/\/+$/, "").toLowerCase();
    if (same(scan.hub) !== same(this.state.hub)) throw new Error(`That computer points at another hub (${scan.hub}). Start it with this vault's hub: ${this.state.hub}`);
    return { ...scan, name: scan.name.slice(0, 64), fingerprint: await c.fingerprint(scan.sign_pub, scan.enc_pub) };
  }

  /** Pairs the computer whose code was scanned. Its keys came from its own
   *  screen, so they are pinned as scanned; the reply is sealed to them. */
  async pairScanned(scan) {
    const made = await this.call("POST", "/v1/devices", { name: scan.name, sign_pub: scan.sign_pub, enc_pub: scan.enc_pub });
    this.state.computers[made.device_id] = { name: scan.name, enc_pub: scan.enc_pub, sign_pub: scan.sign_pub };
    await this.store.set("state", this.state);
    const reply = { code: scan.code, device_id: made.device_id, phone_name: this.state.name,
      phone_sign_pub: await c.publicOf(this.signKey), phone_enc_pub: await c.publicOf(this.encKey) };
    const sealed = await c.hpkeSeal(scan.enc_pub, "secret-agent/pair/v1", c.utf8(JSON.stringify(reply)));
    const rid = c.b64u(await c.sha256(c.utf8("secret-agent/pair/v1\n" + scan.code)));
    await this.call("POST", "/v1/pair/" + rid, { sealed });
    return made.device_id;
  }

  async removeDevice(id) {
    await this.call("POST", `/v1/devices/${id}/remove`, {});
    delete this.state.computers[id];
    await this.store.set("state", this.state);
    await this.revoke({ all: true }).catch(() => {});
  }

  computerName(id) { return this.state.computers[id]?.name || "an unknown computer"; }

  /** True when the hub shows other keys for a computer than the ones approved here. */
  keyChanged(device) {
    const pinned = this.state.computers[device.id];
    return device.kind === "computer" && device.status === "active" && (!pinned || pinned.enc_pub !== device.enc_pub || pinned.sign_pub !== device.sign_pub);
  }

  // -------------------------------------------------------------- secrets

  /** The secret's metadata. It is bound into the ciphertext, so stored policy cannot be loosened. */
  static meta(name, policy = {}, value) {
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) throw new Error("A name is 1 to 64 letters, digits, dots, dashes or underscores.");
    const hosts = (policy.hosts || []).map((h) => h.trim().toLowerCase()).filter(Boolean);
    let modes = (policy.modes || []).filter(Boolean);
    // The default keeps the value away from the agent: the daemon sends it, the agent never holds it.
    if (!modes.length) modes = ["http"];
    for (const m of modes) if (!["http", "run", "ssh", "fill"].includes(m)) throw new Error(`Unknown mode ${m}.`);
    const header = policy.header || "Authorization: Bearer {}";
    if (policy.type) {
      // The type decides the use, whatever was suggested. A command has no host to check.
      return c.canonicalJson({ name, type: policy.type, fields: itemFields(policy.type, policy.fields, value), modes: [itemMode(policy.type)], hosts: [],
        header: "Authorization: Bearer {}", max_lease_secs: Math.max(1, Math.floor(policy.maxSecs || 3600)) });
    }
    if (!header.includes("{}") || !header.includes(":")) throw new Error("The header looks like “Authorization: Bearer {}”.");
    return c.canonicalJson({ name, modes, hosts, header, max_lease_secs: Math.max(1, Math.floor(policy.maxSecs || 3600)) });
  }

  async addSecret(name, policy, value) {
    const meta = Phone.meta(name, policy, value);
    const ck = await this.vaultKey(await this.remote());
    try {
      await this.call("POST", "/v1/secrets", { id: name, meta, box: await c.aeadSeal(ck, SECRET_LABEL + meta, value) });
    } finally {
      ck.fill(0);
    }
  }

  async deleteSecret(name) {
    await this.call("POST", `/v1/secrets/${name}/delete`, {});
    await this.revoke({ secret_id: name }).catch(() => {});
  }

  /** A key a computer sealed for this phone. Returns its bytes. */
  async openDeposit(deposit) {
    try {
      return await c.hpkeOpen(this.encKey, DEPOSIT_LABEL + deposit.name, deposit.sealed);
    } catch {
      throw new Error("This was not sealed for this phone.");
    }
  }

  /** The use that waits on a key the same computer has just sent, or undefined. */
  static pendingUse(deposit, requests) {
    return requests.filter((r) => r.computer === deposit.computer && r.secret_id === deposit.name && r.created >= deposit.created)
      .sort((a, b) => a.created - b.created)[0];
  }

  /** Stores a key a computer sent. `use` is {request, choice}: a use of this key that was
   *  approved on the same screen, granted under the same device unlock. */
  async storeDeposit(deposit, policy, use) {
    const value = await this.openDeposit(deposit);
    let ck;
    try {
      const meta = Phone.meta(deposit.name, policy, value);
      if (use) {
        // Checked before anything is stored.
        const { request } = use;
        if (request.secret_id !== deposit.name || request.computer !== deposit.computer) throw new Error("That use is for another key.");
        const refusal = Phone.refusal(request, JSON.parse(meta), this.state.computers[request.computer]);
        if (refusal) throw new Error(refusal);
      }
      ck = await this.vaultKey(await this.remote());
      const secret = { id: deposit.name, meta, box: await c.aeadSeal(ck, SECRET_LABEL + meta, value) };
      await this.call("POST", "/v1/secrets", secret);
      await this.call("POST", `/v1/deposits/${deposit.id}/done`, {});
      if (!use) return null;
      try {
        return await this.#grant(use.request, use.choice, secret, ck);
      } catch (e) {
        throw new Error(`The key was saved, but this use was not allowed: ${e.message}`);
      }
    } finally {
      value.fill(0);
      ck?.fill(0);
    }
  }

  /** Discards a key a computer sent. `request` is a use that cannot go on without it. */
  async rejectDeposit(deposit, request) {
    await this.call("POST", `/v1/deposits/${deposit.id}/done`, {});
    if (request) await this.call("POST", `/v1/requests/${request.id}/decide`, { approve: false, note: "The key was not accepted on the phone." });
  }

  // ------------------------------------------------------------- requests

  /** Why policy forbids a request, or null. */
  static refusal(request, meta, pinned) {
    if (!meta) return "The secret no longer exists.";
    if (!meta.modes.includes(request.mode)) return `This secret's policy does not allow ${request.mode}.`;
    // An empty host list is a key with no destination limit.
    if (!["run", "ssh", "otp"].includes(request.mode) && meta.hosts.length && !meta.hosts.includes(request.target)) return `This secret's policy does not allow ${request.target}.`;
    if (!pinned) return "This computer was not approved on this phone.";
    return null;
  }

  /** choice: null to deny, {once: true}, or {secs}. Returns the lease, or null when denied. */
  async decide(request, choice) {
    const path = `/v1/requests/${request.id}/decide`;
    if (!choice) {
      await this.call("POST", path, { approve: false });
      return null;
    }
    const remote = await this.remote();
    const secret = remote.secrets.find((s) => s.id === request.secret_id);
    const meta = secret && JSON.parse(secret.meta);
    const pinned = this.state.computers[request.computer];
    const refusal = Phone.refusal(request, meta, pinned);
    if (refusal) {
      // Answer the computer now instead of leaving it waiting.
      await this.call("POST", path, { approve: false, note: refusal }).catch(() => {});
      throw new Error(refusal);
    }
    const ck = await this.vaultKey(remote);
    try {
      return await this.#grant(request, choice, secret, ck);
    } finally {
      ck.fill(0);
    }
  }

  /** Signs and sends the lease for a request that policy allows. */
  async #grant(request, choice, secret, ck) {
    const meta = JSON.parse(secret.meta), pinned = this.state.computers[request.computer];
    const issued = Math.floor(Date.now() / 1000);
    const secs = Math.max(1, Math.min(choice.once ? 300 : choice.secs, meta.max_lease_secs));
    const lease = {
      lease_id: c.randomId(), vault_id: this.state.vaultLabel, secret_id: request.secret_id,
      computer_id: request.computer, session_id: request.session || "", mode: request.mode, target: request.target,
      issued_at: issued, expires_at: issued + secs, max_uses: choice.once ? 1 : null,
      header: request.mode === "http" ? meta.header : null,
    };
    // Signed with the lease, so the computer takes the host and user from here and not from the hub.
    if (meta.type) lease.item = { type: meta.type, fields: meta.fields };
    let value;
    try {
      value = await c.aeadOpen(ck, SECRET_LABEL + secret.meta, secret.box);
    } catch {
      throw new Error("The stored secret does not open: its policy was changed outside this phone.");
    }
    // Sealed to the key pinned when the computer was approved, with the lease bound in, then signed.
    const info = DELIVERY_LABEL + c.canonicalJson(lease);
    const sealed = await c.hpkeSeal(pinned.enc_pub, info, value);
    value.fill(0);
    const digest = await c.sha256(c.utf8(`${sealed.enc}.${sealed.ct}`));
    const signature = await c.sign(this.signKey, c.concat(c.utf8(info), c.utf8("\n"), digest));
    await this.call("POST", `/v1/requests/${request.id}/decide`, { approve: true, delivery: { lease, sealed, signature } });
    return lease;
  }
}

// ----------------------------------------------------------- typed items
// The same rules as core/src/item.rs.

export function itemMode(type) {
  const mode = { ssh: "ssh", totp: "otp", login: "run", file: "run" }[type];
  if (!mode) throw new Error("This item type is not supported.");
  return mode;
}

/** Reads what a site hands out for two-step sign-in: the otpauth:// address
 *  behind its QR code, or the setup key alone. Checks it, and returns only
 *  what may be shown. */
export function readOtp(value) {
  const bad = () => new Error("Enter the setup key, or the otpauth://totp/ address. A 6-digit code is not enough.");
  const text = c.text(value).trim();
  let key = text, account = "", digits = "6", period = "30", algorithm = "SHA1";
  if (text.includes(":")) {
    const m = /^otpauth:\/\/totp\/([^?]*)\?(.*)$/is.exec(text);
    if (!m) throw bad();
    key = "";
    try {
      const label = decodeURIComponent(m[1]);
      account = label.slice(label.indexOf(":") + 1).trim();
      for (const pair of m[2].split("&")) {
        const at = pair.indexOf("="), name = at < 0 ? pair : pair.slice(0, at), v = at < 0 ? "" : decodeURIComponent(pair.slice(at + 1));
        if (name === "secret") key = v;
        if (name === "algorithm") algorithm = v.toUpperCase();
        if (name === "digits") digits = v;
        if (name === "period") period = v;
      }
    } catch { throw bad(); }
  }
  key = key.replace(/=+$/, "").replace(/[ -]/g, "");
  const bytes = Math.floor(key.length * 5 / 8);
  if (!/^[A-Za-z2-7]+$/.test(key) || bytes < 8 || bytes > 128 || !["SHA1", "SHA256", "SHA512"].includes(algorithm) ||
      !/^[678]$/.test(digits) || !/^[0-9]{1,3}$/.test(period) || Number(period) < 10 || Number(period) > 300) throw bad();
  return { account, digits: Number(digits), period: Number(period) };
}

/** The public key inside an OpenSSH private key file, as "type base64". */
export function sshPublicKey(value) {
  const bad = () => new Error("Paste an OpenSSH private key. For another format, send the file from a computer.");
  const m = /^-----BEGIN OPENSSH PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END OPENSSH PRIVATE KEY-----$/.exec(c.text(value).trim());
  if (!m) throw bad();
  let blob;
  try { blob = Uint8Array.from(atob(m[1].replace(/\s+/g, "")), (ch) => ch.charCodeAt(0)); } catch { throw bad(); }
  const magic = "openssh-key-v1\0";
  if (c.text(blob.slice(0, magic.length)) !== magic) throw bad();
  let at = magic.length;
  const view = new DataView(blob.buffer);
  const number = () => {
    if (at + 4 > blob.length) throw bad();
    at += 4;
    return view.getUint32(at - 4);
  };
  const take = () => {
    const n = number();
    if (at + n > blob.length) throw bad();
    at += n;
    return blob.slice(at - n, at);
  };
  try {
    if (c.text(take()) !== "none") throw new Error("This SSH key has a passphrase. Remove it from a copy of the key first.");
    take(); take();
    if (number() !== 1) throw bad();
    const key = take();
    if (key.length < 4) throw bad();
    const n = new DataView(key.buffer).getUint32(0);
    const type = c.text(key.slice(4, 4 + n));
    if (4 + n > key.length || !/^[A-Za-z0-9@.-]+$/.test(type)) throw bad();
    return `${type} ${btoa(String.fromCharCode(...key))}`;
  } finally {
    blob.fill(0);
  }
}

/** Checks the visible fields. The public key always comes from the key itself. */
function itemFields(type, given = {}, value) {
  itemMode(type);
  if (!value?.length || value.length > MAX_ITEM_BYTES) throw new Error("A value can be up to 64 KiB, and not empty.");
  const get = (k) => (typeof given[k] === "string" ? given[k].trim() : "");
  if (type === "file") {
    const filename = get("filename");
    if (!/^(?!-)[A-Za-z0-9._ -]{1,128}$/.test(filename) || filename === "." || filename === "..") {
      throw new Error("A file name is letters, digits, spaces, dots, dashes and underscores.");
    }
    return { filename };
  }
  const fitsUser = (s) => /^(?!-)[A-Za-z0-9@._+-]{1,254}$/.test(s);
  const needUser = () => new Error("A user name is letters, digits and @ . _ + -");
  if (type === "login") {
    // What follows the path can carry a session or a token, and the hub sees this field.
    const user = get("username"), url = get("url").split(/[?#]/)[0];
    if (/[\u0000-\u001f\u007f-\u009f]/.test(c.text(value))) throw new Error("A password is one line of text.");
    if (!fitsUser(user)) throw user ? needUser() : new Error("Enter the user name.");
    if (url && !/^(?!-)[A-Za-z0-9.:/_~%-]{1,512}$/.test(url)) throw new Error("Enter the website as an address, such as https://example.com.");
    return url ? { url, username: user } : { username: user };
  }
  if (type === "totp") {
    const { account } = readOtp(value), user = get("username");
    if (user && !fitsUser(user)) throw needUser();
    // The name inside the setup address is a help, so one that does not fit is left out.
    return user || fitsUser(account) ? { username: user || account } : {};
  }
  const fields = { public_key: sshPublicKey(value) };
  const [host, port, username] = [get("host"), get("port"), get("username")];
  if (host && !/^(?!-)[A-Za-z0-9.:[\]-]{1,253}$/.test(host)) throw new Error("Enter the host as a name or an address only.");
  if (port && !(/^[0-9]+$/.test(port) && Number(port) >= 1 && Number(port) <= 65535)) throw new Error("A port is a number from 1 to 65535.");
  if (username && !/^(?!-)[A-Za-z0-9._-]{1,64}$/.test(username)) throw new Error("A user name is letters, digits, dots, dashes and underscores.");
  if (host) fields.host = host;
  if (port) fields.port = port;
  if (username) fields.username = username;
  return fields;
}

/** What to compare before storing an item: an SSH key's fingerprint as
 *  `ssh-keygen -l` prints it, a file's size and the start of its SHA-256, or
 *  the length of a password. */
export async function itemHint(type, bytes) {
  if (type === "ssh") {
    const [name, blob] = sshPublicKey(bytes).split(" ");
    const digest = await c.sha256(Uint8Array.from(atob(blob), (ch) => ch.charCodeAt(0)));
    return `${name} SHA256:${btoa(String.fromCharCode(...digest)).replace(/=+$/, "")}`;
  }
  if (type === "login") return `${[...c.text(bytes)].length} characters`;
  if (type === "totp") {
    const { digits, period } = readOtp(bytes);
    return `${digits} digits, new every ${period} s`;
  }
  const digest = [...(await c.sha256(bytes)).slice(0, 8)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${bytes.length} bytes, SHA-256 ${digest}`;
}

/** An item in a few words: "SSH key · git@example.com:22", "File · sa.json". Null for a plain value. */
export function itemLabel(meta) {
  const f = meta?.fields || {};
  if (meta?.type === "ssh") {
    const where = [f.username, f.host].filter(Boolean).join("@") + (f.host && f.port ? ":" + f.port : "");
    return "SSH key" + (where ? " · " + where : "");
  }
  if (meta?.type === "login") return ["Login", f.username, f.url].filter(Boolean).join(" · ");
  if (meta?.type === "totp") return ["One-time password", f.username].filter(Boolean).join(" · ");
  return meta?.type === "file" ? "File · " + f.filename : null;
}

/** A short description of a secret's value for the user to compare: never the value. */
export function valueHint(bytes) {
  const s = c.text(bytes);
  const n = [...s].length;
  return `${n} characters` + (n > 8 ? `, ends in ${[...s].slice(-4).join("")}` : "");
}

/** The leases that are live now, worked out from the vault's event log. */
export function liveLeases(events, now = Math.floor(Date.now() / 1000)) {
  const live = new Map();
  for (const e of events) {
    if ((e.type === "request_approved" || e.type === "access_opened") && e.lease_id) live.set(e.lease_id, { lease_id: e.lease_id, secret_id: e.secret_id, computer: e.computer, expires_at: e.expires_at, max_uses: e.max_uses, uses: 0, request: e.request });
    else if (e.type === "lease_used" && live.has(e.lease_id)) {
      const l = live.get(e.lease_id);
      l.uses += 1; l.last = e.detail;
      if (l.max_uses && l.uses >= l.max_uses) live.delete(e.lease_id);
    } else if (e.type === "lease_ended") live.delete(e.lease_id);
    else if (e.type === "lease_revoked") {
      for (const [id, l] of live) if (e.all || e.secret_id === l.secret_id || (e.lease_id && id.startsWith(e.lease_id))) live.delete(id);
    } else if (e.type === "secret_deleted") {
      for (const [id, l] of live) if (l.secret_id === e.secret_id) live.delete(id);
    } else if (e.type === "device_removed") {
      for (const [id, l] of live) if (l.computer === e.device) live.delete(id);
    }
  }
  return [...live.values()].filter((l) => l.expires_at > now);
}
